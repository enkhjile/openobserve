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

use config::meta::user::OrgIngestionPrincipal;
use infra::{
    rbac::caller::{self, Caller},
    table::org_ingestion_tokens::ORG_INGESTION_TOKEN_PREFIX,
};
use tonic::{Request, Status, metadata::MetadataMap};

use super::{auth_token, basic_password, is_internal_token};

/// Under RBAC an OTLP export needs the caller's own credential: an internal token can assert any
/// `user_id`. The gRPC gate leaves only the logs export reachable, so only it is affected.
pub(crate) fn refuse_internal_token(req: &Request<()>) -> Result<(), Status> {
    if infra::rbac::enabled() && is_internal_token(auth_token(req.metadata())?) {
        return Err(Status::permission_denied(
            "Scoped OTLP export requires the caller's own credential",
        ));
    }
    Ok(())
}

/// Runs an OTLP logs export as the org ingestion token it authenticated with, if any; an RBAC
/// denial becomes the outer `PermissionDenied`.
pub(crate) async fn export<R>(
    metadata: &MetadataMap,
    org_id: &str,
    export: impl Future<Output = infra::errors::Result<R>>,
) -> Result<infra::errors::Result<R>, Status> {
    let principal = if infra::rbac::enabled() {
        scoped_otlp_principal(metadata, org_id).await?
    } else {
        None
    };
    let denied = || Status::permission_denied("Access denied by organization RBAC policy");
    let result = match principal {
        Some(principal) => caller::scope(Caller::Token(principal), export)
            .await
            .map_err(|_| denied())?,
        None => export.await,
    };
    match result {
        Err(e) if infra::rbac::is_denied(&e) => Err(denied()),
        result => Ok(result),
    }
}

/// The org ingestion token an authenticated OTLP export used, re-read from the primary store.
async fn scoped_otlp_principal(
    metadata: &MetadataMap,
    org_id: &str,
) -> Result<Option<OrgIngestionPrincipal>, Status> {
    let Some(password) = basic_password(metadata) else {
        return Err(Status::unauthenticated("No valid auth token[3]"));
    };
    if !password.starts_with(ORG_INGESTION_TOKEN_PREFIX) {
        return Ok(None);
    }
    let row = infra::table::org_ingestion_tokens::find_enabled_token_primary(org_id, &password)
        .await
        .map_err(|_| Status::permission_denied("Ingestion credential verification failed"))?
        .ok_or_else(|| Status::unauthenticated("Invalid ingestion credential"))?;
    Ok(Some(OrgIngestionPrincipal {
        org_id: row.org_id,
        token_id: row.id,
    }))
}
