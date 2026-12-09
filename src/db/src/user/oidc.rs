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

use config::meta::user::DBUser;

/// Read the immutable account and its current memberships, fresh, for session validation.
pub async fn get_db_user_by_id(id: &str) -> anyhow::Result<Option<DBUser>> {
    use sea_orm::EntityTrait;

    let client = infra::table::org_users::oidc::session_reader().await;
    let Some(user) = infra::table::entity::users::Entity::find_by_id(id.to_owned())
        .one(client)
        .await?
    else {
        return Ok(None);
    };
    let orgs = infra::table::org_users::oidc::list_orgs_by_user_id(id).await?;
    Ok(Some(super::db_user_with_organizations(user.into(), orgs)))
}
