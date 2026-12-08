// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use infra::errors::{Error, Result};
use promql::ast::{name_visitor::MetricNameVisitor, visitor::walk_expr};

pub fn sources(query: &str) -> Result<Vec<infra::rbac::Resource>> {
    let ast = promql_parser::parser::parse(query).map_err(denied)?;
    let mut visitor = MetricNameVisitor::new();
    walk_expr(&mut visitor, &ast).map_err(denied)?;
    let names = visitor.into_names();
    if names.is_empty() {
        return Err(denied("Explicit metric source required"));
    }
    Ok(names
        .into_iter()
        .map(|name| infra::rbac::Resource::stream("metrics", &name))
        .collect())
}

pub async fn authorize(subject: Option<&str>, org: &str, query: &str) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let subject = subject
        .filter(|s| !s.is_empty())
        .ok_or_else(|| denied("Metrics execution identity required"))?;
    authorize_query(infra::rbac::Subject::Id(subject), org, query).await?;
    Ok(())
}

/// Authorizes a metrics query request: an explicitly named query only, never data,
/// exemplar or download operations.
pub async fn guard(req: &proto::cluster_rpc::MetricsQueryRequest) -> Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let query = req
        .query
        .as_ref()
        .ok_or_else(|| denied("Missing metrics query"))?;
    if query.query_data || query.query_exemplars || req.search_event_type == "download" {
        return Err(denied("Metrics operation requires a scoped adapter"));
    }
    authorize(req.rbac_subject.as_deref(), &req.org_id, &query.query).await
}

/// The subject a metrics search runs as after its query is authorized; `None` with RBAC off.
pub async fn search_subject(
    org: &str,
    req: &crate::MetricsQueryRequest,
    user_email: &str,
) -> Result<Option<String>> {
    if !infra::rbac::enabled() {
        return Ok(None);
    }
    if req.query_exemplars
        || req.search_type == Some(config::meta::search::SearchEventType::Download)
    {
        return Err(denied("Metrics operation requires a scoped adapter"));
    }
    let subject = infra::rbac::Subject::Email(user_email);
    authorize_query(subject, org, &req.query).await
}

/// Query on the metric stream a PromQL scan reads, as the subject the request carried.
pub async fn authorize_scan(
    subject: Option<&str>,
    org: &str,
    stream: &str,
) -> datafusion::error::Result<()> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let subject = subject.ok_or_else(|| {
        datafusion::error::DataFusionError::Execution("Metrics identity required".into())
    })?;
    infra::rbac::authorize_subject(
        subject,
        org,
        infra::rbac::Action::Query,
        infra::rbac::Resource::stream("metrics", stream),
    )
    .await
    .map_err(|e| datafusion::error::DataFusionError::Execution(e.to_string()))
}

/// The raw-data RPC has no per-metric adapter, so RBAC refuses it outright.
pub fn refuse_data() -> Result<()> {
    infra::rbac::refuse_when_enabled("PromQL RPC requires a scoped RBAC execution adapter")
}

pub fn denied(message: impl std::fmt::Display) -> Error {
    infra::rbac::denied(message)
}

/// Query on every metric `query` names, as `subject`; returns the subject ID it resolved to.
async fn authorize_query(
    subject: infra::rbac::Subject<'_>,
    org: &str,
    query: &str,
) -> Result<Option<String>> {
    let resources = sources(query)?;
    let action = [infra::rbac::Action::Query];
    infra::rbac::authorize_all(subject, org, &action, &resources)
        .await
        .map_err(|e| denied(e.context("Metrics access denied")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_selector_must_resolve() {
        for query in [
            "up + {job=\"secret\"}",
            "up or {__name__=~\"secret.*\"}",
            "sum(rate({job=\"secret\"}[5m]))",
            "vector(1)",
        ] {
            assert!(sources(query).is_err(), "{query}");
        }
        let names = sources("sum(rate(up[5m])) + secret_metric").unwrap();
        assert!(names.iter().any(|r| r.name == "up"));
        assert!(names.iter().any(|r| r.name == "secret_metric"));
        assert_eq!(sources("{__name__=\"up\"}").unwrap()[0].name, "up");
    }
}
