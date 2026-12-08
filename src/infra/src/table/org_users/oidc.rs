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

use config::meta::meta_store::MetaStore;
use sea_orm::{
    ColumnTrait, DatabaseConnection, EntityTrait, Order, QueryFilter, QueryOrder, QuerySelect,
    sea_query::Query,
};

use super::UserOrgExpandedRecord;
use crate::{
    db::{get_orm_client_ro, get_orm_client_rw},
    errors::{self, DbError, Error},
    table::entity::{
        org_users::{Column, Entity},
        organizations, users,
    },
};

/// Compare the canonical foreign key exactly so the (email, org_id) index serves session checks.
/// Where OIDC session checks read: SQLite's WAL readers see every commit without queueing on the
/// single writer, while a PostgreSQL replica could lag a revocation.
pub async fn session_reader() -> &'static DatabaseConnection {
    match MetaStore::from(config::get_config().common.meta_store.as_str()) {
        MetaStore::PostgreSQL => get_orm_client_rw().await,
        _ => get_orm_client_ro().await,
    }
}

pub async fn list_orgs_by_user_id(id: &str) -> Result<Vec<UserOrgExpandedRecord>, errors::Error> {
    let email = Query::select()
        .column(users::Column::Email)
        .from(users::Entity)
        .and_where(users::Column::Id.eq(id))
        .to_owned();
    Entity::find()
        .filter(Column::Email.in_subquery(email))
        .order_by(Column::CreatedAt, Order::Desc)
        .inner_join(organizations::Entity)
        .select_only()
        .column(Column::Email)
        .column(Column::OrgId)
        .column(Column::Role)
        .column(Column::Token)
        .column(Column::RumToken)
        .column(Column::CreatedAt)
        .column(organizations::Column::OrgName)
        .column(organizations::Column::OrgType)
        .column(Column::AllowStaticToken)
        .column_as(organizations::Column::CreatedAt, "org_created_at")
        .into_model::<UserOrgExpandedRecord>()
        .all(session_reader().await)
        .await
        .map_err(|e| Error::DbError(DbError::SeaORMError(e.to_string())))
}
