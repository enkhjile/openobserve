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

use std::future::Future;

use ::datafusion::common::TableReference;
use config::{
    datafusion::request::FlightSearchRequest,
    meta::{
        search::{self, StreamResponses},
        sql::TableReferenceExt,
        stream::StreamType,
    },
};
use infra::{
    errors::Error,
    rbac::caller::{self, Caller},
};
use proto::cluster_rpc::MetricsQueryRequest;
use tokio::sync::mpsc;
use tonic::Status;

/// Runs a gRPC search as the identity its sender resolved. A delegated subject runs `direct`,
/// skipping the cache layer, whose delta tasks would not carry it.
pub async fn grpc_search(
    subject: &Option<String>,
    user: &Option<String>,
    direct: impl Future<Output = Result<search::Response, Error>>,
    cached: impl Future<Output = Result<search::Response, Error>>,
) -> Result<search::Response, Error> {
    let ret = if let Some(subject) = subject.clone().filter(|_| infra::rbac::enabled()) {
        caller::scope(Caller::Subject(subject), direct).await
    } else {
        let caller = Caller::User(user.clone().unwrap_or_default());
        caller::scope(caller, cached).await
    };
    ret.map_err(infra::rbac::denied)?
}

/// Authorizes a flight leg for the subject its leader delegated, else for its user.
pub async fn authorize_flight(
    req: &FlightSearchRequest,
    stream_type: StreamType,
    stream: &TableReference,
) -> Result<(), Error> {
    if !infra::rbac::enabled() {
        return Ok(());
    }
    let resource = infra::rbac::Resource::stream(stream_type.as_str(), &stream.stream_name());
    let org = &req.query_identifier.org_id;
    let decision = if let Some(subject) = req.super_cluster_info.rbac_subject.as_deref() {
        infra::rbac::authorize_subject(subject, org, infra::rbac::Action::Query, resource).await
    } else {
        let user = req
            .super_cluster_info
            .user_id
            .as_deref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| infra::rbac::denied("Flight requires an execution identity"))?;
        infra::rbac::authorize_user(user, org, infra::rbac::Action::Query, resource).await
    };
    decision.map_err(infra::rbac::denied)
}

/// Authorizes every query of a multi-stream search before any of them runs.
pub async fn authorize_multi(
    queries: &[search::Request],
    multi_req: &search::MultiStreamRequest,
    org: &str,
    stream_type: StreamType,
    user: &Option<String>,
) -> Result<(), Error> {
    ::search::rbac::authorize_batch(
        queries.iter().map(|req| req.query.sql.as_str()),
        org,
        stream_type,
        user.as_deref(),
        multi_req.search_type,
        multi_req.query_fn.is_some() || multi_req.sql.iter().any(|query| query.query_fn.is_some()),
    )
    .await
    .map_err(|_| infra::rbac::denied("Batch search access denied"))
}

/// Authorizes a streaming search; a denial is sent to `sender` and the stream must end.
pub async fn stream_denied(
    req: &search::Request,
    org: &str,
    stream_type: StreamType,
    user: &str,
    sender: &mpsc::Sender<Result<StreamResponses, Error>>,
) -> bool {
    let search = &req.query;
    let rbac = ::search::rbac::authorize_search(
        &search.sql,
        org,
        stream_type,
        user,
        req.search_type,
        search.query_fn.is_some(),
    );
    let Err(denial) = rbac.await else {
        return false;
    };
    if let Err(error) = sender.send(Err(denial)).await {
        log::debug!("RBAC denial receiver closed: {error}");
    }
    true
}

/// A metrics query must carry the subject its leader resolved.
pub fn require_metrics_subject(req: &MetricsQueryRequest) -> Result<(), Status> {
    if infra::rbac::enabled() && req.rbac_subject.as_deref().is_none_or(str::is_empty) {
        return Err(Status::permission_denied(
            "Metrics execution identity required",
        ));
    }
    Ok(())
}
