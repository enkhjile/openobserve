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

#[path = "rbac_destinations.rs"]
mod destinations;
#[cfg(test)]
#[path = "rbac_forwarding_tests.rs"]
mod forwarding_tests;

use axum::{
    Json, Router,
    extract::{FromRequestParts, MatchedPath, OriginalUri, Path, RawPathParams, Request},
    http::{Method, StatusCode, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use config::meta::user::OrgIngestionPrincipal;
use infra::rbac::{
    self, Action, Resource, ResourceKind,
    caller::{self, Caller},
};
use openobserve_api_common::auth::validator::{AuthError, AuthValidationResult};
use serde::Deserialize;

/// Data nodes serve a router's forwarded requests under this prefix, and only with RBAC on.
pub(crate) const FORWARD_PREFIX: &str = "/internal/rbac/v1";

/// The ingestion routes whose handlers authorize each destination for an org ingestion token.
const TOKEN_INGEST_ROUTES: [&str; 6] = [
    "/api/{org_id}/{stream_name}/_json",
    "/api/{org_id}/{stream_name}/_multi",
    "/api/{org_id}/ingest/metrics/_json",
    "/api/{org_id}/v1/traces",
    "/api/{org_id}/otel/v1/traces",
    "/api/{org_id}/v1/logs",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Disposition {
    Public,
    Identity,
    Member,
    Query,
    MetricsQuery,
    Permission(Action, ResourceKind, &'static str),
    Unsupported,
}

#[derive(Clone)]
pub(super) struct VerifiedUser(pub String);

#[derive(Deserialize)]
pub(super) struct PolicyUpdate {
    expected_version: u64,
    grants: Vec<rbac::Grant>,
}

/// The RBAC management API, mounted with the other `/api` service routes.
#[rustfmt::skip]
pub(super) fn routes() -> Router {
    Router::new()
        .route("/{org_id}/rbac/me", get(me))
        .route("/{org_id}/rbac/destinations", put(destinations::put))
        .route("/{org_id}/rbac/destinations/available", post(destinations::available))
        .route("/{org_id}/rbac/subjects", get(subjects))
        .route("/{org_id}/rbac/policy", get(get_policy).put(put_policy))
        .route("/{org_id}/rbac/bootstrap", post(bootstrap))
}

/// Adds the service routes again under [`FORWARD_PREFIX`], on enforcing data nodes only.
/// Merging an empty router instead would replace the node's fallback, so it is left untouched.
pub(super) fn with_forwarding_routes(router: Router) -> Router {
    if !rbac::enabled() {
        return router;
    }
    router.nest(
        "/internal/rbac/v1/api",
        super::service_routes().layer(middleware::from_fn(require_enabled_forwarding)),
    )
}

/// A router node's `/api` routes under RBAC: authorized here, then dispatched to a data node.
pub(crate) fn router_routes() -> Option<Router> {
    rbac::enabled().then(|| Router::new().nest("/api", proxy_service_routes()))
}

/// The data-node URL path for a proxied `path`, which keeps the base URI.
pub(crate) fn forwarded_path(path: &str) -> String {
    if !rbac::enabled() {
        return path.to_owned();
    }
    let base = config::get_config()
        .common
        .base_uri
        .trim_end_matches('/')
        .to_owned();
    let path = path.strip_prefix(&base).unwrap_or(path);
    format!("{base}{FORWARD_PREFIX}{path}")
}

/// The forwarding mount already sees the base removed; upstream's proxied path keeps it.
pub(crate) fn proxied_path<'a>(api_path: &'a str, path: &'a str) -> &'a str {
    if rbac::enabled() { api_path } else { path }
}

pub(super) fn disposition(method: &str, path: &str) -> Disposition {
    use Disposition::{Identity, Member, MetricsQuery, Permission, Public, Query, Unsupported};
    use ResourceKind::{Alert, Dashboard, Organization, Report, SavedQuery, Stream};
    match (method, path) {
        ("GET" | "HEAD", "/healthz")
        | ("GET", "/config/" | "/config")
        | ("GET" | "POST", "/auth/login")
        | ("GET", "/config/logout")
        | ("GET", "/auth/oidc/login" | "/auth/oidc/callback" | "/auth/oidc/session")
        | ("POST", "/auth/oidc/logout") => Public,
        ("POST", "/api/{org_id}/rbac/destinations/available") => Member,
        ("GET", "/api/{org_id}/rbac/me") | ("POST", "/api/{org_id}/rbac/bootstrap") => Identity,
        ("PUT", "/api/{org_id}/rbac/destinations")
        | ("GET" | "PUT", "/api/{org_id}/rbac/policy")
        | ("GET", "/api/{org_id}/rbac/subjects") => Permission(Action::Manage, Organization, ""),
        ("POST", "/api/{org_id}/_search")
        | ("POST", "/api/{org_id}/_search_multi")
        | ("POST", "/api/{org_id}/_search_stream")
        | ("POST", "/api/{org_id}/_search_multi_stream")
        | ("POST", "/api/{org_id}/_search_partition")
        | ("POST", "/api/{org_id}/_search_partition_multi") => Query,
        ("GET" | "POST", "/api/{org_id}/{stream_name}/_around")
        | ("GET", "/api/{org_id}/{stream_names}/_around_multi")
        | ("POST", "/api/{org_id}/_values_stream" | "/api/{org_id}/result_schema")
        | (
            "GET",
            "/api/{org_id}/{stream_name}/traces/{trace_id}/details"
            | "/api/{org_id}/{stream_name}/traces/{trace_id}/dag",
        ) => Query,
        ("GET", "/api/{org_id}/{stream_name}/_values") => {
            Permission(Action::Query, Stream, "stream_name")
        }
        ("GET" | "POST", "/api/{org_id}/prometheus/api/v1/query")
        | ("GET" | "POST", "/api/{org_id}/prometheus/api/v1/query_range") => MetricsQuery,
        ("GET", "/api/organizations") => Identity,
        ("GET", "/api/{org_id}/config") => Member,
        ("GET" | "POST", "/api/{org_id}/settings")
        | ("GET" | "POST", "/api/{org_id}/users")
        | ("POST" | "PUT" | "DELETE", "/api/{org_id}/users/{email_id}")
        | ("GET", "/api/{org_id}/users/roles")
        | ("GET" | "POST", "/api/{org_id}/ingestion-tokens")
        | ("PATCH", "/api/{org_id}/ingestion-tokens/{name}")
        | ("GET" | "POST", "/api/{org_id}/alerts/templates")
        | ("GET" | "PUT" | "DELETE", "/api/{org_id}/alerts/templates/{template_name}")
        | ("GET" | "POST", "/api/{org_id}/alerts/destinations")
        | ("GET" | "PUT" | "DELETE", "/api/{org_id}/alerts/destinations/{destination_name}")
        | ("GET" | "POST", "/api/{org_id}/service_accounts")
        | ("PUT" | "DELETE", "/api/{org_id}/service_accounts/{email_id}") => {
            Permission(Action::Manage, Organization, "")
        }
        ("GET", "/api/{org_id}/streams") => Member,
        ("POST", "/api/{org_id}/ingest/metrics/_json") => Member,
        ("POST", "/api/{org_id}/v1/traces" | "/api/{org_id}/otel/v1/traces") => Member,
        ("POST", "/api/{org_id}/v1/logs") => Member,
        (
            "GET",
            "/api/{org_id}/{stream_name}/traces/latest"
            | "/api/{org_id}/{stream_name}/traces/latest_stream",
        ) => Query,
        ("POST", "/api/{org_id}/{stream_name}/_json" | "/api/{org_id}/{stream_name}/_multi") => {
            Permission(Action::Ingest, Stream, "stream_name")
        }
        ("GET", "/api/{org_id}/streams/{stream_name}/schema") => {
            Permission(Action::Read, Stream, "stream_name")
        }
        ("POST", "/api/{org_id}/streams/{stream_name}")
        | ("PUT", "/api/{org_id}/streams/{stream_name}/settings") => {
            Permission(Action::Write, Stream, "stream_name")
        }
        ("DELETE", "/api/{org_id}/streams/{stream_name}") => {
            Permission(Action::Delete, Stream, "stream_name")
        }
        ("GET", "/api/v2/{org_id}/reports") => Member,
        ("POST", "/api/v2/{org_id}/reports") => Permission(Action::Write, Report, "*"),
        ("GET", "/api/v2/{org_id}/reports/{report_id}") => {
            Permission(Action::Read, Report, "report_id")
        }
        ("PUT", "/api/v2/{org_id}/reports/{report_id}") => {
            Permission(Action::Write, Report, "report_id")
        }
        ("DELETE", "/api/v2/{org_id}/reports/{report_id}") => {
            Permission(Action::Delete, Report, "report_id")
        }
        ("PUT", "/api/v2/{org_id}/reports/{report_id}/trigger")
        | ("PATCH", "/api/v2/{org_id}/reports/{report_id}/enable") => {
            Permission(Action::Write, Report, "report_id")
        }
        ("GET", "/api/v2/{org_id}/alerts") => Member,
        ("POST", "/api/v2/{org_id}/alerts") => Permission(Action::Write, Alert, "*"),
        ("GET", "/api/v2/{org_id}/alerts/{alert_id}") => {
            Permission(Action::Read, Alert, "alert_id")
        }
        ("PUT", "/api/v2/{org_id}/alerts/{alert_id}")
        | ("PATCH", "/api/v2/{org_id}/alerts/{alert_id}/enable")
        | ("PATCH", "/api/v2/{org_id}/alerts/{alert_id}/trigger") => {
            Permission(Action::Write, Alert, "alert_id")
        }
        ("DELETE", "/api/v2/{org_id}/alerts/{alert_id}") => {
            Permission(Action::Delete, Alert, "alert_id")
        }
        ("GET", "/api/{org_id}/dashboards") => Member,
        ("POST", "/api/{org_id}/dashboards") => Permission(Action::Write, Dashboard, "*"),
        ("GET", "/api/{org_id}/dashboards/{dashboard_id}") => {
            Permission(Action::Read, Dashboard, "dashboard_id")
        }
        ("PUT", "/api/{org_id}/dashboards/{dashboard_id}")
        | ("POST", "/api/{org_id}/dashboards/{dashboard_id}/panels")
        | ("PUT" | "DELETE", "/api/{org_id}/dashboards/{dashboard_id}/panels/{panel_id}") => {
            Permission(Action::Write, Dashboard, "dashboard_id")
        }
        ("DELETE", "/api/{org_id}/dashboards/{dashboard_id}") => {
            Permission(Action::Delete, Dashboard, "dashboard_id")
        }
        ("GET" | "PUT", "/api/{org_id}/pipelines") => Member,
        ("POST", "/api/{org_id}/pipelines") => {
            Permission(Action::Write, ResourceKind::Pipeline, "*")
        }
        ("GET", "/api/{org_id}/pipelines/{pipeline_id}") => {
            Permission(Action::Read, ResourceKind::Pipeline, "pipeline_id")
        }
        ("DELETE", "/api/{org_id}/pipelines/{pipeline_id}") => {
            Permission(Action::Delete, ResourceKind::Pipeline, "pipeline_id")
        }
        ("PUT", "/api/{org_id}/pipelines/{pipeline_id}/enable") => {
            Permission(Action::Write, ResourceKind::Pipeline, "pipeline_id")
        }
        (
            "GET",
            "/api/v2/{org_id}/folders/{folder_type}"
            | "/api/v2/{org_id}/folders/{folder_type}/{folder_id}"
            | "/api/v2/{org_id}/folders/{folder_type}/name/{folder_name}",
        )
        | ("PATCH", "/api/{org_id}/dashboards/move")
        | ("PUT", "/api/{org_id}/folders/dashboards/{dashboard_id}")
        | ("PATCH", "/api/v2/{org_id}/alerts/move" | "/api/v2/{org_id}/reports/move") => Member,
        ("POST", "/api/v2/{org_id}/folders/{folder_type}")
        | ("PUT" | "DELETE", "/api/v2/{org_id}/folders/{folder_type}/{folder_id}") => {
            Permission(Action::Manage, Organization, "")
        }
        ("GET", "/api/{org_id}/savedviews") => Member,
        ("POST", "/api/{org_id}/savedviews") => Permission(Action::Write, SavedQuery, "*"),
        ("GET", "/api/{org_id}/savedviews/{view_id}") => {
            Permission(Action::Read, SavedQuery, "view_id")
        }
        ("PUT", "/api/{org_id}/savedviews/{view_id}") => {
            Permission(Action::Write, SavedQuery, "view_id")
        }
        ("DELETE", "/api/{org_id}/savedviews/{view_id}") => {
            Permission(Action::Delete, SavedQuery, "view_id")
        }
        _ => Unsupported,
    }
}

pub(super) fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, Json(serde_json::json!({
        "code": 403, "message": "Access denied by organization RBAC policy", "reason": "rbac_denied"
    }))).into_response()
}

/// Any RBAC error is a denial, so callers never learn which check failed.
pub(super) fn json_or_forbidden<T: serde::Serialize>(result: anyhow::Result<T>) -> Response {
    match result {
        Ok(body) => Json(body).into_response(),
        Err(_) => forbidden(),
    }
}

pub(super) async fn require_enabled_forwarding(request: Request, next: Next) -> Response {
    if !rbac::enabled() {
        return forbidden();
    }
    next.run(request).await
}

pub(super) async fn route_gate(request: Request, next: Next) -> Response {
    gate(rbac::enabled(), request, next).await
}

/// `credential` is the value upstream authenticated; a token is identified from it, not a header.
pub(super) async fn authorize(
    parts: &mut Parts,
    credential: &str,
    result: &mut AuthValidationResult,
) -> Result<(), Response> {
    let has_user_role = result.user_role.is_some();
    let token_name = result.token_name.as_deref();
    let email = &mut result.user_email;
    if !rbac::enabled() {
        parts.extensions.insert(VerifiedUser(email.clone()));
        return Ok(());
    }
    if token_name.is_some() {
        // A token acts as its own row; the username it was sent with must reach no caller.
        email.clear();
        let principal = authorize_token(parts, credential).await?;
        parts.extensions.insert(principal);
        return Ok(());
    }
    authorize_enabled(parts, email, has_user_role).await
}

/// Runs the handler as the caller [`authorize`] verified, so deeper checks see that identity.
pub(super) async fn run(request: Request, next: Next) -> Response {
    let extensions = request.extensions();
    let caller = match extensions.get::<OrgIngestionPrincipal>() {
        Some(principal) => Caller::Token(principal.clone()),
        None => Caller::User(
            extensions
                .get::<VerifiedUser>()
                .map(|user| user.0.clone())
                .unwrap_or_default(),
        ),
    };
    caller::scope(caller, next.run(request))
        .await
        .unwrap_or_else(|_| StatusCode::FORBIDDEN.into_response())
}

pub(super) async fn me(
    Path(org): Path<String>,
    axum::Extension(user): axum::Extension<VerifiedUser>,
) -> Response {
    if !rbac::enabled() {
        return Json(serde_json::json!({"enabled": false, "can_manage": false, "grants": []}))
            .into_response();
    }
    json_or_forbidden(async {
        let subject = rbac::user_subject(&user.0).await?;
        let can_manage = rbac::authorize_subject(&subject, &org, Action::Manage, Resource::organization()).await.is_ok();
        rbac::validate_subject(&subject, &org).await?;
        let policy = rbac::read_policy(&org).await?;
        let grants: Vec<_> = policy.grants.into_iter().filter(|grant| grant.subject == subject).collect();
        anyhow::ensure!(!grants.is_empty(), "No organization grants");
        Ok(serde_json::json!({"enabled": true, "subject": subject, "version": policy.version, "grants": grants, "can_manage": can_manage}))
    }.await)
}

pub(super) async fn get_policy(Path(org): Path<String>) -> Response {
    if !rbac::enabled() {
        return forbidden();
    }
    json_or_forbidden(rbac::read_policy(&org).await)
}

pub(super) async fn put_policy(
    Path(org): Path<String>,
    axum::Extension(user): axum::Extension<VerifiedUser>,
    Json(update): Json<PolicyUpdate>,
) -> Response {
    json_or_forbidden(
        rbac::replace_policy(&user.0, &org, update.expected_version, update.grants).await,
    )
}

pub(super) async fn bootstrap(
    Path(org): Path<String>,
    axum::Extension(user): axum::Extension<VerifiedUser>,
) -> Response {
    json_or_forbidden(rbac::bootstrap(&user.0, &org).await)
}

pub(super) async fn organizations(
    headers: openobserve_api_common::extractors::Headers<openobserve_core::auth::UserEmail>,
    query: axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Response {
    if !rbac::enabled() {
        return openobserve_api_management::request::organization::org::organizations(
            headers, query,
        )
        .await;
    }
    use common::meta::organization::{OrgDetails, OrgUser, OrganizationResponse, THRESHOLD};

    let email = &headers.0.user_id;
    let result = async {
        let organizations = rbac::visible_organizations(email).await?;
        let data = organizations
            .into_iter()
            .enumerate()
            .map(|(index, org)| OrgDetails {
                id: index as i64 + 1,
                identifier: org.identifier,
                name: org.org_name,
                user_email: email.clone(),
                org_type: config::meta::organization::OrganizationType::from(org.org_type)
                    .to_string(),
                created_at: org.created_at,
                user_obj: OrgUser {
                    email: email.clone(),
                    first_name: String::new(),
                    last_name: String::new(),
                },
                owner_email: String::new(),
                owner_first_name: String::new(),
                plan: 0,
                ingest_threshold: THRESHOLD,
                search_threshold: THRESHOLD,
            })
            .collect();
        Ok::<_, anyhow::Error>(OrganizationResponse { data })
    }
    .await;
    json_or_forbidden(result)
}

pub(super) async fn subjects(Path(org): Path<String>) -> Response {
    if !rbac::enabled() {
        return forbidden();
    }
    let result = async {
        let mut subjects: Vec<_> = rbac::member_subjects(&org).await?.into_iter()
            .map(|(subject, email)| serde_json::json!({"subject": subject, "email": email})).collect();
        for token in rbac::ingestion_token_subjects(&org).await? {
            subjects.push(serde_json::json!({"subject": token.subject, "name": token.name, "kind": "ingestion_token"}));
        }
        Ok::<_, anyhow::Error>(subjects)
    }
    .await;
    json_or_forbidden(result)
}

pub(super) fn canonical_route(path: &str) -> &str {
    let base = &config::get_config().common.base_uri;
    let path = if base.is_empty() || base == "/" {
        path
    } else {
        path.strip_prefix(base.trim_end_matches('/'))
            .unwrap_or(path)
    };
    path.strip_prefix(FORWARD_PREFIX).unwrap_or(path)
}

pub(super) async fn gate(enabled: bool, request: Request, next: Next) -> Response {
    if !enabled {
        return next.run(request).await;
    }
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or("");
    let path = canonical_route(path);
    let static_asset =
        request.method() == Method::GET && matches!(path, "/" | "/web" | "/web/" | "/web/{*path}");
    if !static_asset && disposition(request.method().as_str(), path) == Disposition::Unsupported {
        return forbidden();
    }
    next.run(request).await
}

async fn authorize_enabled(
    parts: &mut Parts,
    email: &str,
    has_user_role: bool,
) -> Result<(), Response> {
    if !has_user_role {
        return Err(forbidden());
    }
    let path = parts
        .extensions
        .get::<MatchedPath>()
        .map(|p| p.as_str())
        .unwrap_or("");
    let rule = disposition(parts.method.as_str(), canonical_route(path));
    if rule == Disposition::Identity {
        parts.extensions.insert(VerifiedUser(email.to_owned()));
        return Ok(());
    }
    let params = RawPathParams::from_request_parts(parts, &())
        .await
        .map_err(|_| forbidden())?;
    let org = org_param(&params)?;
    if params
        .iter()
        .any(|(key, value)| key == "folder_type" && !folder_type_supported(value))
    {
        return Err(forbidden());
    }
    match rule {
        Disposition::Member => {
            let subject = rbac::user_subject(email).await.map_err(|_| forbidden())?;
            rbac::validate_subject(&subject, org)
                .await
                .map_err(|_| forbidden())?;
            let policy = rbac::read_policy(org).await.map_err(|_| forbidden())?;
            if !policy.grants.iter().any(|grant| grant.subject == subject) {
                return Err(forbidden());
            }
        }
        Disposition::Query | Disposition::MetricsQuery => {
            // Resolved-source checks own data access; this rejects an uninitialized org before
            // parsing.
            rbac::read_policy(org).await.map_err(|_| forbidden())?;
        }
        Disposition::Permission(action, kind, parameter) => {
            let name = if parameter == "*" || parameter.is_empty() {
                parameter
            } else {
                params
                    .iter()
                    .find(|(key, _)| *key == parameter)
                    .map(|(_, value)| value)
                    .ok_or_else(forbidden)?
            };
            let resource = resource_for(parts, kind, name)?;
            rbac::authorize_user(email, org, action, resource)
                .await
                .map_err(|_| forbidden())?;
        }
        Disposition::Identity | Disposition::Public | Disposition::Unsupported => {
            return Err(forbidden());
        }
    }
    parts.extensions.insert(VerifiedUser(email.to_owned()));
    Ok(())
}

/// Admits a token only on its ingestion routes, as its primary-store row so revocation is
/// immediate.
async fn authorize_token(
    parts: &mut Parts,
    credential: &str,
) -> Result<OrgIngestionPrincipal, Response> {
    let route = parts
        .extensions
        .get::<MatchedPath>()
        .map(|path| canonical_route(path.as_str()))
        .unwrap_or("");
    if parts.method != Method::POST || !TOKEN_INGEST_ROUTES.contains(&route) {
        return Err(forbidden());
    }
    let password = config::utils::base64::basic_password(credential).ok_or_else(forbidden)?;
    let params = RawPathParams::from_request_parts(parts, &())
        .await
        .map_err(|_| forbidden())?;
    let org = org_param(&params)?;
    let row = infra::table::org_ingestion_tokens::find_enabled_token_primary(org, &password)
        .await
        .map_err(|_| forbidden())?
        .ok_or_else(|| {
            AuthError::Unauthorized("Invalid ingestion credential".into()).into_response()
        })?;
    // The handlers authorize each destination; this refuses an org without a policy up front.
    rbac::read_policy(org).await.map_err(|_| forbidden())?;
    Ok(OrgIngestionPrincipal {
        org_id: row.org_id,
        token_id: row.id,
    })
}

fn proxy_service_routes() -> Router {
    let dispatch = |mut request: Request, _next: Next| async move {
        if let Some(original) = request.extensions().get::<OriginalUri>() {
            let uri = original.0.clone();
            *request.uri_mut() = uri;
        }
        crate::router::http::dispatch(request).await
    };
    super::with_service_layers(super::service_route_table().layer(middleware::from_fn(dispatch)))
}

fn org_param(params: &RawPathParams) -> Result<&str, Response> {
    params
        .iter()
        .find(|(key, _)| *key == "org_id")
        .map(|(_, value)| value)
        .ok_or_else(forbidden)
}

fn folder_type_supported(folder_type: &str) -> bool {
    matches!(folder_type, "dashboards" | "alerts" | "reports")
}

fn resource_for(parts: &Parts, kind: ResourceKind, name: &str) -> Result<Resource, Response> {
    if kind == ResourceKind::Organization {
        return Ok(Resource::organization());
    }
    if kind != ResourceKind::Stream {
        return Ok(Resource::new(kind, name));
    }
    if name != "*"
        && !config::get_config().common.skip_formatting_stream_name
        && config::utils::schema::format_stream_name(name.to_owned()) != name
    {
        return Err(forbidden());
    }
    let types: Vec<_> = url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
        .filter(|(key, _)| key == "type")
        .map(|(_, value)| value.into_owned())
        .collect();
    if types.len() > 1 {
        return Err(forbidden());
    }
    let stream_type = types.first().map(String::as_str).unwrap_or("logs");
    if !matches!(stream_type, "logs" | "metrics" | "traces") {
        return Err(forbidden());
    }
    Ok(Resource::stream(stream_type, name))
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, middleware, routing::get};
    use tower::ServiceExt;

    use super::*;

    const TOKEN_ORG: &str = "token-org";

    async fn token_probe(request: Request) -> Response {
        let (mut parts, _) = request.into_parts();
        let credential = parts.headers["authorization"].to_str().unwrap().to_owned();
        let mut result = AuthValidationResult {
            user_email: "root@example.test".to_owned(),
            user_role: None,
            is_internal_user: false,
            token_name: Some("collector".to_owned()),
            delegation: None,
        };
        if let Err(response) = authorize(&mut parts, &credential, &mut result).await {
            return response;
        }
        let email = result.user_email;
        let principal = parts
            .extensions
            .get::<OrgIngestionPrincipal>()
            .map(|principal| principal.token_id.clone());
        Json(serde_json::json!({"email": email, "token": principal})).into_response()
    }

    async fn send_token(path: &str, token: &str) -> (StatusCode, serde_json::Value) {
        let app = Router::new()
            .route(
                "/api/{org_id}/{stream_name}/_json",
                axum::routing::any(token_probe),
            )
            .route("/api/{org_id}/streams", axum::routing::any(token_probe));
        let basic = config::utils::base64::encode(&format!("root@example.test:{token}"));
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("authorization", format!("Basic {basic}"))
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// A token acts only as its own primary-store row, never as the username sent with it.
    #[tokio::test]
    async fn rbac_ingestion_token_drops_the_claimed_username_and_is_re_read() {
        if std::env::var_os("O2_RBAC_TOKEN_CHILD").is_none() {
            let directory =
                std::env::temp_dir().join(format!("rbac-token-{}", config::ider::uuid()));
            let test = "handler::http::router::rbac::tests::rbac_ingestion_token_drops_the_claimed_username_and_is_re_read";
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env("O2_RBAC_TOKEN_CHILD", "1")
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
        infra::db_init().await.unwrap();
        infra::table::migrate().await.unwrap();
        openobserve_core::organization::check_and_create_org_without_ofga(TOKEN_ORG)
            .await
            .unwrap();
        infra::table::users::add(infra::table::users::UserRecord {
            email: "root@example.test".into(),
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
        let token = infra::table::org_ingestion_tokens::generate_token();
        let id = config::ider::uuid();
        infra::table::org_ingestion_tokens::add(
            &infra::table::org_ingestion_tokens::OrgIngestionTokenRecord {
                id: id.clone(),
                org_id: TOKEN_ORG.into(),
                name: "collector".into(),
                token: token.clone(),
                description: String::new(),
                is_default: false,
                enabled: true,
                created_by: "root@example.test".into(),
                created_at: 0,
                updated_at: 0,
                splunk_token: None,
            },
        )
        .await
        .unwrap();
        let policy = rbac::bootstrap("root@example.test", TOKEN_ORG)
            .await
            .unwrap();
        let mut grants = policy.grants;
        grants.push(rbac::Grant {
            subject: format!("org-token:{id}"),
            role: rbac::Role::Ingester,
            resources: vec![Resource::stream("logs", "permitted")],
        });
        rbac::replace_policy("root@example.test", TOKEN_ORG, policy.version, grants)
            .await
            .unwrap();

        let ingest = format!("/api/{TOKEN_ORG}/permitted/_json");
        let (status, body) = send_token(&ingest, &token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["email"], "", "the claimed username must not survive");
        assert_eq!(body["token"], id.as_str());
        let unknown = format!(
            "{}unknown",
            infra::table::org_ingestion_tokens::ORG_INGESTION_TOKEN_PREFIX
        );
        assert_eq!(
            send_token(&ingest, &unknown).await.0,
            StatusCode::UNAUTHORIZED
        );
        let read = format!("/api/{TOKEN_ORG}/streams");
        assert_eq!(send_token(&read, &token).await.0, StatusCode::FORBIDDEN);
        infra::table::org_ingestion_tokens::set_enabled(TOKEN_ORG, "collector", false)
            .await
            .unwrap();
        assert_eq!(
            send_token(&ingest, &token).await.0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn ingestion_credential_cannot_be_used_as_a_user_without_an_adapted_route() {
        let request = Request::builder()
            .method("POST")
            .uri("/api/org/_search")
            .body(Body::empty())
            .unwrap();
        let (mut parts, _) = request.into_parts();
        let credential = format!("Basic {}", config::utils::base64::encode("root:o2oi_token"));
        assert!(authorize_token(&mut parts, &credential).await.is_err());
    }

    #[test]
    fn token_routes_are_upstream_ingestion_writes_the_route_gate_admits() {
        for route in TOKEN_INGEST_ROUTES {
            let path = route
                .trim_start_matches("/api/")
                .replace("{org_id}", "org")
                .replace("{stream_name}", "logs");
            assert!(
                common::meta::ingestion_routes::is_ingestion_write(
                    &Method::POST,
                    &path,
                    Some(route)
                ),
                "{route}"
            );
            assert_ne!(
                disposition("POST", route),
                Disposition::Unsupported,
                "{route}"
            );
        }
    }

    #[tokio::test]
    async fn unknown_direct_api_and_alternate_auth_routes_deny() {
        for path in [
            "/api/org/future",
            "/aws/org/logs/_kinesis_firehose",
            "/api/public_dashboards/slug/data",
            "/proxy/org/target",
        ] {
            let app = Router::new()
                .route(path, get(|| async { "sensitive" }))
                .layer(middleware::from_fn(|req, next| gate(true, req, next)));
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header("user_id", "root@example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[tokio::test]
    async fn disabled_mode_and_public_health_retain_behavior() {
        for (enabled, path) in [(false, "/api/org/future"), (true, "/healthz")] {
            let app = Router::new()
                .route(path, get(|| async { "ok" }))
                .layer(middleware::from_fn(move |req, next| {
                    gate(enabled, req, next)
                }));
            let response = app
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn serving_router_denies_unsupported_operations_before_authentication() {
        for (method, path) in [
            ("POST", "/api/org/_bulk"),
            ("GET", "/api/public_dashboards/slug/data"),
            ("POST", "/api/org/prometheus/api/v1/query_exemplars"),
        ] {
            let app = super::super::create_app_router(|_| Router::new())
                .layer(middleware::from_fn(|req, next| gate(true, req, next)));
            let response = app
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .header("user_id", "root@example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[tokio::test]
    async fn future_web_api_is_not_a_static_asset_exception() {
        let app = Router::new()
            .route("/web/admin/export", get(|| async { "secret" }))
            .layer(middleware::from_fn(|req, next| gate(true, req, next)));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/web/admin/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn only_scoped_promql_execution_routes_are_declared() {
        for method in ["GET", "POST"] {
            for endpoint in ["query", "query_range"] {
                assert_eq!(
                    disposition(
                        method,
                        &format!("/api/{{org_id}}/prometheus/api/v1/{endpoint}")
                    ),
                    Disposition::MetricsQuery
                );
            }
            for endpoint in [
                "query_exemplars",
                "query_data",
                "metadata",
                "series",
                "labels",
                "format_query",
                "parse_tree",
                "write",
            ] {
                assert_eq!(
                    disposition(
                        method,
                        &format!("/api/{{org_id}}/prometheus/api/v1/{endpoint}")
                    ),
                    Disposition::Unsupported
                );
            }
        }
        assert_eq!(
            disposition("POST", "/api/{org_id}/ingest/metrics/_json"),
            Disposition::Member
        );
    }

    #[test]
    fn only_otlp_log_export_is_declared_among_alternate_log_protocols() {
        assert_eq!(
            disposition("POST", "/api/{org_id}/v1/logs"),
            Disposition::Member
        );
        for path in [
            "/api/{org_id}/_bulk",
            "/api/{org_id}/_hec",
            "/api/{org_id}/loki/api/v1/push",
            "/api/{org_id}/v1/metrics",
        ] {
            assert_eq!(
                disposition("POST", path),
                Disposition::Unsupported,
                "{path}"
            );
        }
    }

    #[test]
    fn stream_type_ambiguity_and_noncanonical_names_deny() {
        let (parts, _) = Request::builder()
            .uri("/api/org/streams/logs?type=logs&type=metrics")
            .body(Body::empty())
            .unwrap()
            .into_parts();
        assert!(resource_for(&parts, ResourceKind::Stream, "logs").is_err());
        let (parts, _) = Request::builder()
            .uri("/api/org/streams/logs?type=unknown")
            .body(Body::empty())
            .unwrap()
            .into_parts();
        assert!(resource_for(&parts, ResourceKind::Stream, "logs").is_err());
    }

    #[tokio::test]
    async fn a_login_without_an_org_role_is_refused() {
        let (mut parts, _) = Request::new(Body::empty()).into_parts();
        assert!(
            authorize_enabled(&mut parts, "root@example.com", false)
                .await
                .is_err()
        );
    }
    #[test]
    fn folders_list_for_members_change_for_admins_and_moves_check_each_object() {
        let folders = "/api/v2/{org_id}/folders/{folder_type}";
        let folder = "/api/v2/{org_id}/folders/{folder_type}/{folder_id}";
        let by_name = "/api/v2/{org_id}/folders/{folder_type}/name/{folder_name}";
        for (method, path) in [("GET", folders), ("GET", folder), ("GET", by_name)] {
            assert_eq!(disposition(method, path), Disposition::Member, "{path}");
        }
        for (method, path) in [("POST", folders), ("PUT", folder), ("DELETE", folder)] {
            assert_eq!(
                disposition(method, path),
                Disposition::Permission(Action::Manage, ResourceKind::Organization, ""),
                "{method} {path}"
            );
        }
        for (method, path) in [
            ("PATCH", "/api/{org_id}/dashboards/move"),
            ("PUT", "/api/{org_id}/folders/dashboards/{dashboard_id}"),
            ("PATCH", "/api/v2/{org_id}/alerts/move"),
            ("PATCH", "/api/v2/{org_id}/reports/move"),
        ] {
            assert_eq!(disposition(method, path), Disposition::Member, "{path}");
        }
        for supported in ["dashboards", "alerts", "reports"] {
            assert!(folder_type_supported(supported));
        }
        for refused in [
            "synthetics",
            "workflows",
            "prompts",
            "downtimes",
            "fleets",
            "",
        ] {
            assert!(!folder_type_supported(refused), "{refused}");
        }
    }

    #[test]
    fn oidc_sign_in_routes_stay_reachable_like_password_login() {
        for (method, path) in [
            ("GET", "/auth/oidc/login"),
            ("GET", "/auth/oidc/callback"),
            ("GET", "/auth/oidc/session"),
            ("POST", "/auth/oidc/logout"),
        ] {
            assert_eq!(disposition(method, path), Disposition::Public, "{path}");
        }
    }

    #[test]
    fn search_helpers_check_their_streams_and_index_lookups_stay_refused() {
        for (method, path) in [
            ("GET", "/api/{org_id}/{stream_name}/_around"),
            ("POST", "/api/{org_id}/{stream_name}/_around"),
            ("GET", "/api/{org_id}/{stream_names}/_around_multi"),
            ("POST", "/api/{org_id}/_values_stream"),
            ("POST", "/api/{org_id}/result_schema"),
            (
                "GET",
                "/api/{org_id}/{stream_name}/traces/{trace_id}/details",
            ),
            ("GET", "/api/{org_id}/{stream_name}/traces/{trace_id}/dag"),
        ] {
            assert_eq!(disposition(method, path), Disposition::Query, "{path}");
        }
        assert_eq!(
            disposition("GET", "/api/{org_id}/{stream_name}/_values"),
            Disposition::Permission(Action::Query, ResourceKind::Stream, "stream_name")
        );
        for path in [
            "/api/{org_id}/traces/time_range",
            "/api/{org_id}/{stream_name}/traces/time_range",
        ] {
            assert_eq!(disposition("GET", path), Disposition::Unsupported, "{path}");
        }
        assert_eq!(
            disposition("POST", "/api/{org_id}/_search_history"),
            Disposition::Unsupported
        );
    }

    #[test]
    fn scoped_collections_delegate_to_permission_filtered_handlers() {
        for path in [
            "/api/{org_id}/dashboards",
            "/api/{org_id}/savedviews",
            "/api/v2/{org_id}/alerts",
            "/api/v2/{org_id}/reports",
        ] {
            assert!(matches!(disposition("GET", path), Disposition::Member));
            assert!(matches!(
                disposition("POST", path),
                Disposition::Permission(Action::Write, _, "*")
            ));
        }
    }
}
