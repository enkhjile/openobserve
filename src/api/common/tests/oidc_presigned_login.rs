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

//! Own test binary: the OIDC policy is read once per process, at the first configuration load.

use common::infra::config::ORG_USERS;
use config::{
    DEFAULT_ORG,
    meta::user::{UserRole, UserType},
};
use infra::table::{org_users::OrgUserRecord, users::UserRecord};
use openobserve_api_common::auth::validator::validate_user_for_query_params;
use openobserve_core::auth::{generate_presigned_url, get_hash, get_user_details};

const MEMBER: &str = "member@example.com";
const EMERGENCY_ROOT: &str = "root@example.com";
const PASSWORD: &str = "Complexpass#123";
const EXPIRES_IN: i64 = 300;

fn env(key: &str, value: &str) {
    // This binary has one test and sets configuration before starting any worker.
    unsafe { std::env::set_var(key, value) };
}

async fn add_password_user(email: &str, is_root: bool) {
    let now = chrono::Utc::now().timestamp_micros();
    infra::table::users::add(UserRecord {
        email: email.into(),
        first_name: "Presigned".into(),
        last_name: "User".into(),
        password: get_hash(PASSWORD, "user-salt"),
        salt: "user-salt".into(),
        is_root,
        password_ext: Some(get_hash(PASSWORD, &config::get_ext_auth_salt())),
        user_type: UserType::Internal,
        created_at: now,
        updated_at: now,
        must_reset_password: false,
        password_reset_reason: None,
        flagged_at: None,
        password_updated_at: Some(now),
    })
    .await
    .unwrap();
    let role = if is_root {
        UserRole::Root
    } else {
        UserRole::Admin
    };
    ORG_USERS.insert(
        format!("{DEFAULT_ORG}/{email}"),
        OrgUserRecord {
            email: email.into(),
            org_id: DEFAULT_ORG.into(),
            role,
            token: String::new(),
            rum_token: None,
            created_at: now,
            allow_static_token: false,
        },
    );
}

/// Opens the login link `/auth/presigned-url` would hand out for this user.
async fn presigned_login(email: &str) -> bool {
    let time = chrono::Utc::now().timestamp();
    let url = generate_presigned_url(
        email,
        PASSWORD,
        &config::get_ext_auth_salt(),
        "https://observe.example",
        EXPIRES_IN,
        time,
    );
    let auth = url.split("auth=").nth(1).unwrap();
    let (user, credential) =
        get_user_details(config::utils::base64::decode(auth).unwrap()).unwrap();
    validate_user_for_query_params(&user, &credential, Some(&time.to_string()), EXPIRES_IN)
        .await
        .is_ok_and(|response| response.is_valid)
}

#[tokio::test]
async fn oidc_only_refuses_presigned_login_except_for_the_emergency_root() {
    let dir = std::env::temp_dir().join(format!("o2-oidc-presigned-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("db")).unwrap();
    let env_file = dir.join("empty.env");
    std::fs::write(&env_file, "").unwrap();
    config::config_path_manager::set_config_file_path(env_file).unwrap();
    env("ZO_LOCAL_MODE", "true");
    env("ZO_META_STORE", "sqlite");
    env("ZO_DATA_DIR", &format!("{}/", dir.display()));
    env("ZO_DATA_DB_DIR", &format!("{}/db/", dir.display()));
    env("ZO_OIDC_ENABLED", "true");
    env("ZO_OIDC_ONLY", "true");
    env("ZO_OIDC_EMERGENCY_USER", EMERGENCY_ROOT);
    env("ZO_OIDC_CLIENT_ID", "test-client");
    env("ZO_OIDC_ISSUER", "https://issuer.example");
    env(
        "ZO_OIDC_REDIRECT_URI",
        "https://observe.example/auth/oidc/callback",
    );
    let cfg = config::get_config();
    assert!(cfg.oidc.enabled && cfg.oidc.only);
    infra::db::create_table().await.unwrap();
    infra::db_init().await.unwrap();
    infra::table::migrate().await.unwrap();

    add_password_user(MEMBER, false).await;
    add_password_user(EMERGENCY_ROOT, true).await;

    // The emergency root proves the link itself is genuine, so the member's refusal is the policy.
    assert!(presigned_login(EMERGENCY_ROOT).await);
    assert!(
        !presigned_login(MEMBER).await,
        "OIDC-only must refuse a presigned login for a non-root account"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
