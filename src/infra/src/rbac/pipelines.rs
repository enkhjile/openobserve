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

use std::{collections::HashSet, sync::Arc};

use anyhow::{Result, ensure};

use super::{Action, Engine, Resource, Subject};

/// `resolved` is a subject already checked in this request, with the policy it was checked on.
pub async fn authorize_pipeline_permissions(
    org: &str,
    resolved: Option<(&str, Arc<Engine>)>,
    permissions: &[(String, Action, Resource)],
) -> Result<()> {
    let mut checked: HashSet<&str> = resolved.iter().map(|(subject, _)| *subject).collect();
    let mut engine = resolved.map(|(_, engine)| engine);
    for (subject, ..) in permissions {
        if !checked.insert(subject) {
            continue;
        }
        match engine {
            Some(_) => super::validate_subject(subject, org).await?,
            None => engine = Some(super::policy_for(Subject::Id(subject), org).await?.1),
        }
    }
    let Some(engine) = engine else {
        return Ok(());
    };
    for (subject, action, resource) in permissions {
        ensure!(
            engine.authorize(subject, org, *action, resource)?,
            "Pipeline access denied"
        );
    }
    Ok(())
}
