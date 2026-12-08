// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::{patch, post},
};
use config::meta::dashboards::reports::{Report, ReportExecutionContext};
use serde_json::{Value, json};
use tower::ServiceExt;

const ORG: &str = "reports_rbac";
const ROOT: &str = "root@reports.test";

fn app() -> Router {
    use crate::request::{dashboards::reports::move_reports, folders::create_folder};
    Router::new()
        .route("/v2/{org_id}/folders/{folder_type}", post(create_folder))
        .route("/v2/{org_id}/reports/move", patch(move_reports))
}

async fn call(method: &str, uri: &str, body: Value) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .header("user_id", ROOT)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = infra::rbac::caller::scope(
        infra::rbac::caller::Caller::User(ROOT.into()),
        app().oneshot(request),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn fixture() {
    infra::db_init().await.unwrap();
    infra::table::migrate().await.unwrap();
    let org_type = config::meta::organization::OrganizationType::Default;
    infra::table::organizations::add(ORG, "Reports fixture", org_type)
        .await
        .unwrap();
    infra::table::users::add(infra::table::users::UserRecord {
        email: ROOT.into(),
        first_name: String::new(),
        last_name: String::new(),
        password: String::new(),
        salt: String::new(),
        is_root: true,
        password_ext: None,
        user_type: config::meta::user::UserType::Internal,
        created_at: 0,
        updated_at: 0,
        must_reset_password: false,
        password_reset_reason: None,
        flagged_at: None,
        password_updated_at: None,
    })
    .await
    .unwrap();
    infra::rbac::bootstrap(ROOT, ORG).await.unwrap();
}

/// A report stored straight in `default`, so the test needs no renderer.
async fn report(name: &str, scoped: bool) -> String {
    let board: config::meta::dashboards::v8::Dashboard = serde_json::from_value(json!({
        "version": 8, "title": name, "description": "", "owner": ROOT,
        "tabs": [{"tabId": "main", "name": "Main", "panels": []}]
    }))
    .unwrap();
    let board = openobserve_core::dashboards::create_dashboard(ORG, "default", board.into())
        .await
        .unwrap();
    let dashboard = json!({
        "dashboard": board.dashboard_id().unwrap(), "folder": "default", "tabs": ["main"]
    });
    let report = Report {
        name: name.into(),
        org_id: ORG.into(),
        dashboards: vec![serde_json::from_value(dashboard).unwrap()],
        execution_context: scoped.then(|| ReportExecutionContext {
            author_subject: "author".into(),
            renderer_subject: "renderer".into(),
            folder_id: "default".into(),
            destination_names: vec![],
        }),
        ..Default::default()
    };
    let conn = infra::db::get_orm_client_rw().await;
    db::dashboards::reports::create_without_updating_trigger(conn, "default", report)
        .await
        .unwrap()
}

async fn folder_of(report_id: &str) -> String {
    let (folder, _) = openobserve_core::dashboards::reports::get_by_id(ORG, report_id)
        .await
        .unwrap();
    folder.folder_id
}

#[tokio::test]
async fn rbac_refuses_moving_a_scoped_report_out_of_its_folder() {
    if std::env::var_os("O2_REPORTS_RBAC_CHILD").is_none() {
        let directory = std::env::temp_dir().join(format!("reports-rbac-{}", config::ider::uuid()));
        let test = "rbac::reports_tests::rbac_refuses_moving_a_scoped_report_out_of_its_folder";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env("O2_REPORTS_RBAC_CHILD", "1")
            .env("ZO_RBAC_ENABLED", "true")
            .env("ZO_DATA_DIR", &directory)
            .status()
            .unwrap();
        if directory.exists() {
            std::fs::remove_dir_all(directory).unwrap();
        }
        assert!(status.success());
        return;
    }
    fixture().await;
    let (scoped, plain) = (report("scoped", true).await, report("plain", false).await);
    let body = json!({"name": "elsewhere", "description": ""});
    let (status, created) = call("POST", &format!("/v2/{ORG}/folders/reports"), body).await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let destination = created["folderId"].as_str().unwrap().to_owned();
    let mv = |ids: Vec<&String>| {
        let body = json!({"report_ids": ids, "dst_folder_id": destination});
        async move { call("PATCH", &format!("/v2/{ORG}/reports/move"), body).await }
    };

    let (status, refused) = mv(vec![&scoped]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["message"], "Scoped report moves are unsupported");
    assert_eq!(folder_of(&scoped).await, "default");
    assert_eq!(mv(vec![&plain, &scoped]).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        folder_of(&plain).await,
        "default",
        "a refused batch moves nothing"
    );

    assert_eq!(mv(vec![&plain]).await.0, StatusCode::OK);
    assert_eq!(folder_of(&plain).await, destination);
}
