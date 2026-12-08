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

#[test]
fn rbac_password_changes_cannot_cross_identity_boundaries() {
    use UserUpdateMode::{CliUpdate, OtherUpdate, SelfUpdate};
    for (enabled, initiator, target, mode, password, denied) in [
        (
            true,
            "alice@example.com",
            "bob@example.com",
            OtherUpdate,
            Some("new"),
            true,
        ),
        (
            true,
            "root@example.com",
            "bob@example.com",
            OtherUpdate,
            Some("new"),
            true,
        ),
        (
            true,
            "alice@example.com",
            "bob@example.com",
            SelfUpdate,
            Some("new"),
            true,
        ),
        (
            true,
            "alice@example.com",
            "alice@example.com",
            OtherUpdate,
            Some("new"),
            true,
        ),
        (
            true,
            "alice@example.com",
            "alice@example.com",
            CliUpdate,
            Some("new"),
            true,
        ),
        (
            true,
            "alice@example.com",
            "alice@example.com",
            SelfUpdate,
            Some("new"),
            false,
        ),
        (
            false,
            "alice@example.com",
            "bob@example.com",
            OtherUpdate,
            Some("new"),
            false,
        ),
        (
            true,
            "alice@example.com",
            "bob@example.com",
            OtherUpdate,
            None,
            false,
        ),
    ] {
        assert_eq!(
            enabled
                && infra::rbac::password_change_denied(
                    initiator,
                    target,
                    mode.is_self_update(),
                    password.is_some()
                ),
            denied,
            "{enabled} {initiator} -> {target} {mode:?}"
        );
    }
}

/// The behaviour is tested in `infra::rbac`; this pins the upstream hooks a sync could drop, which
/// would let a re-invited member get their old grants back.
#[test]
fn removal_paths_still_revoke_departed_grants() {
    let source = include_str!("users.rs");
    for function in [
        "pub async fn remove_user_from_org_with(",
        "pub async fn delete_user(",
    ] {
        let body = &source[source.find(function).expect(function)..];
        let body = &body[..body.find("\n}\n").expect(function)];
        assert!(
            body.contains("infra::rbac::revoke_departed("),
            "{function} no longer revokes the departed member's grants"
        );
    }
}
