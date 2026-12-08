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

use super::*;

#[tokio::test]
async fn rbac_rejects_report_execution_without_scoped_identity() {
    let scoped_report = Report {
        execution_context: Some(config::meta::dashboards::reports::ReportExecutionContext {
            author_subject: "author".into(),
            renderer_subject: "renderer".into(),
            folder_id: "folder".into(),
            destination_names: vec![],
        }),
        ..Default::default()
    };
    if std::env::var_os("O2_REPORT_RBAC_TEST_CHILD").is_none() {
        assert!(!infra::rbac::enabled());
        assert!(scoped::check_movable(&scoped_report).is_ok());
        assert!(matches!(
            Report::default().send_subscribers().await,
            Err(SendReportError::NoDashboards)
        ));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "dashboards::reports::rbac_tests::rbac_rejects_report_execution_without_scoped_identity", "--nocapture"])
            .env("O2_REPORT_RBAC_TEST_CHILD", "1").env("ZO_RBAC_ENABLED", "true").status().unwrap();
        assert!(status.success());
        return;
    }
    // The move writes back the row it read, so this check covers a save racing the move.
    assert!(scoped::check_movable(&scoped_report).is_err());
    assert!(scoped::check_movable(&Report::default()).is_ok());
    let error = Report::default().send_subscribers().await.unwrap_err();
    assert!(
        error.to_string().contains("scoped RBAC execution identity"),
        "{error}"
    );
    assert_eq!(error.delivery_attempted(), Some(false));
}

#[test]
fn a_report_send_refused_by_rbac_is_403_not_500() {
    use axum::{http::StatusCode, response::Response};
    let denied = Response::from(ReportError::SendReportError(
        SendReportError::AuthorizationDenied,
    ));
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let other = Response::from(ReportError::SendReportError(SendReportError::NoDashboards));
    assert_eq!(other.status(), StatusCode::INTERNAL_SERVER_ERROR);
}
