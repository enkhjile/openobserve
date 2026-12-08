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

use anyhow::{Result, bail};
use config::meta::user::OrgIngestionPrincipal;

use super::{Action, Resource, ResourceKind, Subject};

tokio::task_local! {
    static CALLER: Caller;
}

/// Who the current task searches as; only a verified boundary sets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    /// An authenticated user or service account, by its verified email.
    User(String),
    /// A stable policy subject a trusted boundary already resolved.
    Subject(String),
    /// An organization ingestion token, verified against its primary-store row.
    Token(OrgIngestionPrincipal),
}

/// Runs `fut` as `caller`; a nested scope may only repeat the current caller.
pub async fn scope<F: Future>(caller: Caller, fut: F) -> Result<F::Output> {
    if !super::enabled() {
        return Ok(fut.await);
    }
    match current() {
        Some(existing) if existing != caller => bail!("RBAC caller cannot change within a request"),
        _ => Ok(CALLER.scope(caller, fut).await),
    }
}

/// `fut` carrying the caller of the task that creates it, for work handed to `tokio::spawn`.
pub fn inherit<F: Future>(fut: F) -> impl Future<Output = F::Output> {
    let caller = current();
    async move {
        match caller {
            Some(caller) => CALLER.scope(caller, fut).await,
            None => fut.await,
        }
    }
}

/// `tokio::spawn` for search work that must keep the spawning task's caller.
pub fn spawn<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(inherit(fut))
}

pub fn current() -> Option<Caller> {
    CALLER.try_with(Clone::clone).ok()
}

/// The current caller's subject when a trusted boundary already resolved it.
pub fn subject() -> Option<String> {
    CALLER
        .try_with(|caller| match caller {
            Caller::Subject(subject) => Some(subject.clone()),
            Caller::User(_) | Caller::Token(_) => None,
        })
        .ok()
        .flatten()
}

/// The org ingestion token the current request authenticated with.
pub fn token() -> Option<OrgIngestionPrincipal> {
    CALLER
        .try_with(|caller| match caller {
            Caller::Token(principal) => Some(principal.clone()),
            Caller::User(_) | Caller::Subject(_) => None,
        })
        .ok()
        .flatten()
}

/// The current caller's stable policy subject; no caller denies.
pub async fn current_subject() -> Result<String> {
    match policy_subject(current().as_ref())? {
        Subject::Id(subject) => Ok(subject.to_owned()),
        Subject::Email(email) => super::user_subject(email).await,
    }
}

/// `caller` as a decision subject, so a check can resolve an email in its own read.
pub fn policy_subject(caller: Option<&Caller>) -> Result<Subject<'_>> {
    match caller {
        Some(Caller::Subject(subject)) => Ok(Subject::Id(subject)),
        Some(Caller::User(email)) => Ok(Subject::Email(email)),
        Some(Caller::Token(_)) | None => bail!("RBAC execution identity required"),
    }
}

/// [`super::readable_object_ids`] for the request's verified user.
pub async fn readable_object_ids(
    organization: &str,
    kind: ResourceKind,
) -> Result<Option<std::collections::BTreeSet<String>>> {
    if !super::enabled() {
        return Ok(None);
    }
    super::readable_object_ids(&user_email()?, organization, kind).await
}

/// [`super::retain_allowed`] for the request's verified user.
pub async fn retain_allowed<T>(
    organization: &str,
    action: Action,
    items: Vec<T>,
    resource: impl Fn(&T) -> Resource,
) -> Result<Vec<T>> {
    if !super::enabled() {
        return Ok(items);
    }
    super::retain_allowed(&user_email()?, organization, action, items, resource).await
}

/// The verified email of the request's user; any other caller is denied.
fn user_email() -> Result<String> {
    match current() {
        Some(Caller::User(email)) => Ok(email),
        _ => bail!("RBAC user identity required"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn caller_scope_and_inheritance() {
        if std::env::var_os("O2_RBAC_CALLER_CHILD").is_none() {
            let inside = scope(Caller::User("a@example.test".into()), async { current() });
            assert_eq!(inside.await.unwrap(), None);
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "rbac::caller::tests::caller_scope_and_inheritance",
                    "--nocapture",
                ])
                .env("O2_RBAC_CALLER_CHILD", "1")
                .env("ZO_RBAC_ENABLED", "true")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        assert!(super::super::enabled());
        assert!(current_subject().await.is_err());
        let user = Caller::User("a@example.test".into());
        let delegated = Caller::Subject("subject-id".into());
        let nested = scope(user.clone(), async {
            let same = scope(user.clone(), async { current() }).await.unwrap();
            let other = scope(delegated.clone(), async { current() }).await;
            let lost = tokio::spawn(async { current() }).await.unwrap();
            let kept = tokio::spawn(inherit(async { current() })).await.unwrap();
            (same, other.is_err(), lost, kept)
        });
        let (same, switched, lost, kept) = nested.await.unwrap();
        assert_eq!(same, Some(user.clone()));
        assert!(switched, "a nested scope must not switch callers");
        assert_eq!(lost, None);
        assert_eq!(kept, Some(user));
        let resolved = scope(delegated, async { (subject(), current_subject().await) });
        let (carried, resolved) = resolved.await.unwrap();
        assert_eq!(carried.as_deref(), Some("subject-id"));
        assert_eq!(resolved.unwrap(), "subject-id");
    }

    #[test]
    fn policy_subject_keeps_an_email_for_the_one_statement_read() {
        let user = Caller::User("a@example.test".into());
        let delegated = Caller::Subject("subject-id".into());
        let token = Caller::Token(OrgIngestionPrincipal {
            org_id: "org".into(),
            token_id: "token".into(),
        });
        assert!(matches!(
            policy_subject(Some(&user)),
            Ok(Subject::Email("a@example.test"))
        ));
        assert!(matches!(
            policy_subject(Some(&delegated)),
            Ok(Subject::Id("subject-id"))
        ));
        assert!(policy_subject(Some(&token)).is_err());
        assert!(policy_subject(None).is_err());
    }
}
