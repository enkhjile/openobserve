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

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

/// What one hash-table entry and its string header cost beyond the string's own bytes.
const ENTRY_BYTES: usize = 2 * std::mem::size_of::<String>();

/// The string forms of `config::meta::stream::StreamType`, which this crate cannot depend on.
pub const STREAM_TYPES: [&str; 9] = [
    "logs",
    "metrics",
    "traces",
    "profiles",
    "service_graph",
    "enrichment_tables",
    "file_list",
    "metadata",
    "index",
];

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Read,
    Write,
    Delete,
    Query,
    Export,
    Ingest,
    Manage,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Organization,
    Stream,
    Dashboard,
    Alert,
    Pipeline,
    Report,
    SavedQuery,
    ServiceAccount,
    User,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub kind: ResourceKind,
    pub stream_type: String,
    pub name: String,
}

impl Resource {
    pub fn organization() -> Self {
        Self::new(ResourceKind::Organization, "organization")
    }
    pub fn new(kind: ResourceKind, name: &str) -> Self {
        Self {
            kind,
            stream_type: String::new(),
            name: name.into(),
        }
    }
    pub fn stream(stream_type: &str, name: &str) -> Self {
        Self {
            kind: ResourceKind::Stream,
            stream_type: stream_type.into(),
            name: name.into(),
        }
    }
    fn validate(&self, request: bool) -> Result<()> {
        ensure!(
            !self.name.is_empty() && !self.name.contains(['/', '\0']),
            "invalid resource name"
        );
        if self.kind == ResourceKind::Stream {
            ensure!(
                STREAM_TYPES.contains(&self.stream_type.as_str())
                    || (!request && self.stream_type == "*"),
                "invalid stream type"
            );
        } else {
            ensure!(
                self.kind != ResourceKind::Organization || self.name == "organization",
                "invalid organization resource"
            );
            ensure!(
                self.stream_type.is_empty(),
                "non-stream resource has stream type"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Editor,
    Viewer,
    Ingester,
    Exporter,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub subject: String,
    pub role: Role,
    pub resources: Vec<Resource>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationApproval {
    pub destination_id: String,
    pub destination_name: String,
    pub target_fingerprint: String,
    pub sources: Vec<Resource>,
}

impl DestinationApproval {
    fn estimated_bytes(&self) -> usize {
        let strings = [
            &self.destination_id,
            &self.destination_name,
            &self.target_fingerprint,
        ];
        let sources: usize = self
            .sources
            .iter()
            .map(|source| ENTRY_BYTES + source.stream_type.len() + source.name.len())
            .sum();
        ENTRY_BYTES + strings.iter().map(|s| s.len()).sum::<usize>() + sources
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub schema_version: u32,
    pub version: u64,
    pub organization: String,
    pub grants: Vec<Grant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_approvals: Vec<DestinationApproval>,
}

impl PolicyDocument {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1 && self.version > 0,
            "unsupported policy version"
        );
        ensure!(
            !self.organization.is_empty() && !self.organization.contains(['/', '*', '\0']),
            "invalid organization"
        );
        ensure!(!self.grants.is_empty(), "policy has no grants");
        for approval in &self.destination_approvals {
            ensure!(
                !approval.destination_id.is_empty() && !approval.destination_name.is_empty(),
                "invalid destination identity"
            );
            ensure!(
                approval.target_fingerprint.len() == 64
                    && approval
                        .target_fingerprint
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit()),
                "invalid destination fingerprint"
            );
            ensure!(
                !approval.sources.is_empty(),
                "destination requires source streams"
            );
            for source in &approval.sources {
                source.validate(true)?;
                ensure!(
                    source.kind == ResourceKind::Stream
                        && source.name != "*"
                        && source.stream_type != "*",
                    "destination requires exact streams"
                );
            }
        }
        for grant in &self.grants {
            if token_subject_id(&grant.subject)?.is_some() {
                ensure!(
                    grant.role == Role::Ingester,
                    "token subjects require the ingester role"
                );
            }
            ensure!(
                !grant.subject.is_empty() && !grant.subject.contains(['@', '*', '\0']),
                "invalid stable subject"
            );
            ensure!(!grant.resources.is_empty(), "grant has no resources");
            for resource in &grant.resources {
                resource.validate(false)?;
                if matches!(grant.role, Role::Ingester | Role::Exporter) {
                    ensure!(
                        resource.kind == ResourceKind::Stream
                            && resource.name != "*"
                            && resource.stream_type != "*",
                        "role requires explicit streams"
                    );
                }
            }
        }
        Ok(())
    }
}

/// A policy compiled once into each subject's own permissions, so a decision never scans the
/// rest of the organization's grants.
pub struct Engine {
    organization: String,
    subjects: HashMap<String, Permissions>,
    destination_approvals: Vec<DestinationApproval>,
}

impl Engine {
    pub fn new(document: &PolicyDocument) -> Result<Self> {
        document.validate()?;
        let mut subjects: HashMap<String, Permissions> = HashMap::new();
        for grant in &document.grants {
            let permissions = subjects.entry(grant.subject.clone()).or_default();
            for resource in &grant.resources {
                permissions.add(grant.role, resource);
            }
        }
        Ok(Self {
            organization: document.organization.clone(),
            subjects,
            destination_approvals: document.destination_approvals.clone(),
        })
    }

    pub fn authorize(
        &self,
        subject: &str,
        organization: &str,
        action: Action,
        resource: &Resource,
    ) -> Result<bool> {
        resource.validate(true)?;
        Ok(organization == self.organization
            && self
                .subjects
                .get(subject)
                .is_some_and(|permissions| permissions.allows(action, resource)))
    }

    /// The `kind` names `subject` may read; `None` when it may read every object of the kind.
    pub fn readable_names(
        &self,
        subject: &str,
        organization: &str,
        kind: ResourceKind,
    ) -> Result<Option<BTreeSet<String>>> {
        // A stream name is ambiguous without its type, and the organization has no named objects.
        ensure!(
            !matches!(kind, ResourceKind::Organization | ResourceKind::Stream),
            "resource kind has no listable names"
        );
        match self.subjects.get(subject) {
            Some(permissions) if organization == self.organization => {
                Ok(permissions.readable_names(kind))
            }
            _ => Ok(Some(BTreeSet::new())),
        }
    }

    /// Whether the policy grants `subject` anything at all.
    pub fn has_grants(&self, subject: &str) -> bool {
        self.subjects.contains_key(subject)
    }

    /// The policy's delivery approvals, kept so a delivery check needs no policy decode.
    pub fn destination_approvals(&self) -> &[DestinationApproval] {
        &self.destination_approvals
    }

    /// Heap bytes of the compiled index: every string it holds plus a per-entry estimate.
    pub fn estimated_bytes(&self) -> usize {
        let approvals: usize = self
            .destination_approvals
            .iter()
            .map(DestinationApproval::estimated_bytes)
            .sum();
        approvals
            + self.organization.len()
            + self
                .subjects
                .iter()
                .map(|(subject, permissions)| {
                    ENTRY_BYTES + subject.len() + permissions.estimated_bytes()
                })
                .sum::<usize>()
    }
}

/// One subject's allowed scopes: stream type, then names, per resource kind and action.
#[derive(Default)]
struct Permissions {
    everything: bool,
    scopes: HashMap<(ResourceKind, Action), HashMap<String, HashSet<String>>>,
}

impl Permissions {
    fn add(&mut self, role: Role, resource: &Resource) {
        // Admin on the organization holds every action, the `*` kind of `model.conf`.
        if role == Role::Admin && resource.kind == ResourceKind::Organization {
            self.everything = true;
            return;
        }
        for action in actions(role, resource.kind) {
            self.scopes
                .entry((resource.kind, *action))
                .or_default()
                .entry(resource.stream_type.clone())
                .or_default()
                .insert(resource.name.clone());
        }
    }

    fn allows(&self, action: Action, resource: &Resource) -> bool {
        if self.everything {
            return true;
        }
        let Some(scopes) = self.scopes.get(&(resource.kind, action)) else {
            return false;
        };
        [resource.stream_type.as_str(), "*"]
            .into_iter()
            .any(|stream_type| {
                scopes.get(stream_type).is_some_and(|names| {
                    names.contains(resource.name.as_str()) || names.contains("*")
                })
            })
    }

    /// The names [`Self::allows`] reads for a non-stream `kind`, whose stream type is empty.
    fn readable_names(&self, kind: ResourceKind) -> Option<BTreeSet<String>> {
        if self.everything {
            return None;
        }
        let mut readable = BTreeSet::new();
        let Some(scopes) = self.scopes.get(&(kind, Action::Read)) else {
            return Some(readable);
        };
        for names in ["", "*"].iter().filter_map(|t| scopes.get(*t)) {
            if names.contains("*") {
                return None;
            }
            readable.extend(names.iter().cloned());
        }
        Some(readable)
    }

    fn estimated_bytes(&self) -> usize {
        let names = |names: &HashSet<String>| -> usize {
            names.iter().map(|name| ENTRY_BYTES + name.len()).sum()
        };
        self.scopes
            .values()
            .flat_map(HashMap::iter)
            .map(|(stream_type, set)| 2 * ENTRY_BYTES + stream_type.len() + names(set))
            .sum()
    }
}

pub fn token_subject_id(subject: &str) -> Result<Option<&str>> {
    if !subject.contains(':') {
        return Ok(None);
    }
    let id = subject
        .strip_prefix("org-token:")
        .context("unknown subject namespace")?;
    ensure!(
        id.len() == 27 && id.bytes().all(|b| b.is_ascii_alphanumeric()),
        "invalid ingestion token identity"
    );
    Ok(Some(id))
}

fn actions(role: Role, kind: ResourceKind) -> &'static [Action] {
    use Action::{Delete, Export, Ingest, Manage, Query, Read, Write};
    match role {
        Role::Admin => &[Read, Write, Delete, Query, Export, Ingest, Manage],
        Role::Ingester => &[Ingest],
        Role::Exporter => &[Read, Query, Export],
        Role::Viewer => match kind {
            ResourceKind::Stream => &[Read, Query],
            ResourceKind::Dashboard
            | ResourceKind::Alert
            | ResourceKind::SavedQuery
            | ResourceKind::Report => &[Read],
            _ => &[],
        },
        Role::Editor => match kind {
            ResourceKind::Stream => &[Read, Query],
            ResourceKind::Dashboard
            | ResourceKind::Alert
            | ResourceKind::SavedQuery
            | ResourceKind::Report => &[Read, Write, Delete],
            _ => &[],
        },
    }
}

#[cfg(test)]
mod tests {
    use casbin::{CoreApi, DefaultModel, Enforcer, MemoryAdapter, MgmtApi};

    use super::*;

    const KINDS: [ResourceKind; 9] = [
        ResourceKind::Organization,
        ResourceKind::Stream,
        ResourceKind::Dashboard,
        ResourceKind::Alert,
        ResourceKind::Pipeline,
        ResourceKind::Report,
        ResourceKind::SavedQuery,
        ResourceKind::ServiceAccount,
        ResourceKind::User,
    ];
    const ACTIONS: [Action; 7] = [
        Action::Read,
        Action::Write,
        Action::Delete,
        Action::Query,
        Action::Export,
        Action::Ingest,
        Action::Manage,
    ];
    const ROLES: [Role; 5] = [
        Role::Admin,
        Role::Editor,
        Role::Viewer,
        Role::Ingester,
        Role::Exporter,
    ];
    const TOKEN: &str = "org-token:000000000000000000000000001";
    const SUBJECTS: [&str; 3] = ["uuid-alice", "uuid-bob", TOKEN];
    const STREAMS: [&str; 5] = ["logs", "metrics", "profiles", "service_graph", "*"];
    const NAMES: [&str; 3] = ["a", "b", "*"];

    /// A fixed-seed xorshift, so a failing case reproduces.
    struct Rng(u64);

    impl Rng {
        fn pick<T: Copy>(&mut self, items: &[T]) -> T {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            items[(self.0 % items.len() as u64) as usize]
        }
    }

    fn resource(kind: ResourceKind, stream_type: &str, name: &str) -> Resource {
        match kind {
            ResourceKind::Organization => Resource::organization(),
            ResourceKind::Stream => Resource::stream(stream_type, name),
            kind => Resource::new(kind, name),
        }
    }

    /// The Casbin model and policy expansion this evaluator replaced.
    async fn casbin(document: &PolicyDocument) -> Enforcer {
        let model = DefaultModel::from_str(include_str!("../model.conf"))
            .await
            .unwrap();
        let mut enforcer = Enforcer::new(model, MemoryAdapter::default())
            .await
            .unwrap();
        enforcer.enable_auto_save(false);
        let org = document.organization.clone();
        for (index, grant) in document.grants.iter().enumerate() {
            let role = format!("grant:{index}");
            let link = vec![grant.subject.clone(), role.clone(), org.clone()];
            enforcer.add_grouping_policy(link).await.unwrap();
            for resource in &grant.resources {
                for action in actions(grant.role, resource.kind) {
                    let (kind, stream_type, name) = if grant.role == Role::Admin
                        && resource.kind == ResourceKind::Organization
                    {
                        ("*".into(), "*".into(), "*".into())
                    } else {
                        (
                            format!("{:?}", resource.kind),
                            resource.stream_type.clone(),
                            resource.name.clone(),
                        )
                    };
                    let rule = vec![
                        role.clone(),
                        org.clone(),
                        kind,
                        stream_type,
                        name,
                        format!("{action:?}"),
                    ];
                    enforcer.add_policy(rule).await.unwrap();
                }
            }
        }
        enforcer
    }

    fn random_document(rng: &mut Rng) -> PolicyDocument {
        let grants = (0..rng.pick(&[1, 2, 3, 4, 6]))
            .map(|_| {
                let subject = rng.pick(&SUBJECTS);
                let role = if subject == TOKEN {
                    Role::Ingester
                } else {
                    rng.pick(&ROLES)
                };
                let resources = (0..rng.pick(&[1, 2, 3]))
                    .map(|_| resource(rng.pick(&KINDS), rng.pick(&STREAMS), rng.pick(&NAMES)))
                    .collect();
                Grant {
                    subject: subject.into(),
                    role,
                    resources,
                }
            })
            .collect();
        PolicyDocument {
            schema_version: 1,
            version: 1,
            organization: "a".into(),
            grants,
            destination_approvals: vec![],
        }
    }

    fn requests() -> Vec<Resource> {
        let mut requests = vec![Resource::organization()];
        for name in NAMES {
            for stream_type in &STREAMS[..4] {
                requests.push(Resource::stream(stream_type, name));
            }
            for kind in &KINDS[2..] {
                requests.push(Resource::new(*kind, name));
            }
        }
        requests
    }

    #[tokio::test]
    async fn index_decides_as_the_casbin_model_does() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let requests = requests();
        let (mut documents, mut allowed) = (0, 0);
        while documents < 120 {
            let document = random_document(&mut rng);
            if document.validate().is_err() {
                assert!(Engine::new(&document).is_err());
                continue;
            }
            documents += 1;
            let engine = Engine::new(&document).unwrap();
            let oracle = casbin(&document).await;
            for subject in SUBJECTS.into_iter().chain(["uuid-unknown"]) {
                for organization in ["a", "b"] {
                    for action in ACTIONS {
                        for resource in &requests {
                            let expected = oracle
                                .enforce((
                                    subject,
                                    organization,
                                    format!("{:?}", resource.kind),
                                    resource.stream_type.as_str(),
                                    resource.name.as_str(),
                                    format!("{action:?}"),
                                ))
                                .unwrap();
                            let decision = engine
                                .authorize(subject, organization, action, resource)
                                .unwrap();
                            assert_eq!(
                                decision, expected,
                                "{subject} {organization} {action:?} {resource:?} {document:?}"
                            );
                            allowed += usize::from(decision);
                        }
                    }
                }
            }
        }
        assert!(allowed > 1000, "too few allowed cases: {allowed}");
    }

    /// The grant scan `readable_names` replaced: a wildcard read, else each granted name.
    fn scanned_names(
        engine: &Engine,
        document: &PolicyDocument,
        subject: &str,
        organization: &str,
        kind: ResourceKind,
    ) -> Result<Option<BTreeSet<String>>> {
        let wildcard = Resource::new(kind, "*");
        if engine.authorize(subject, organization, Action::Read, &wildcard)? {
            return Ok(None);
        }
        let mut names = BTreeSet::new();
        for resource in document
            .grants
            .iter()
            .filter(|grant| grant.subject == subject)
            .flat_map(|grant| &grant.resources)
            .filter(|resource| resource.kind == kind)
        {
            if engine.authorize(subject, organization, Action::Read, resource)? {
                names.insert(resource.name.clone());
            }
        }
        Ok(Some(names))
    }

    #[test]
    fn readable_names_match_the_grant_scan() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let (mut documents, mut restricted, mut unrestricted) = (0, 0, 0);
        while documents < 400 {
            let document = random_document(&mut rng);
            let Ok(engine) = Engine::new(&document) else {
                continue;
            };
            documents += 1;
            for subject in SUBJECTS.into_iter().chain(["uuid-unknown"]) {
                for organization in ["a", "b"] {
                    for kind in KINDS {
                        let expected =
                            scanned_names(&engine, &document, subject, organization, kind);
                        let names = engine.readable_names(subject, organization, kind);
                        let context = format!("{subject} {organization} {kind:?} {document:?}");
                        match (expected, names) {
                            (Ok(expected), Ok(names)) => assert_eq!(names, expected, "{context}"),
                            (Err(_), Err(_)) => {}
                            (expected, names) => panic!("{expected:?} != {names:?}: {context}"),
                        }
                    }
                }
            }
            for kind in &KINDS[2..] {
                match engine.readable_names("uuid-alice", "a", *kind).unwrap() {
                    Some(names) if !names.is_empty() => restricted += 1,
                    Some(_) => {}
                    None => unrestricted += 1,
                }
            }
        }
        assert!(
            restricted > 50 && unrestricted > 50,
            "{restricted} {unrestricted}"
        );
    }

    #[test]
    fn estimated_bytes_grow_with_the_compiled_strings() {
        let mut document = PolicyDocument {
            schema_version: 1,
            version: 1,
            organization: "a".into(),
            grants: vec![Grant {
                subject: "uuid-alice".into(),
                role: Role::Viewer,
                resources: vec![Resource::new(ResourceKind::Dashboard, "d")],
            }],
            destination_approvals: vec![],
        };
        let small = Engine::new(&document).unwrap().estimated_bytes();
        document.grants[0].resources[0].name = "d".repeat(1000);
        let large = Engine::new(&document).unwrap().estimated_bytes();
        assert!(
            small > "uuid-alice".len() && large >= small + 999,
            "{small} {large}"
        );
    }

    #[test]
    fn every_stream_type_is_a_valid_request_and_wildcards_only_scope_grants() {
        for stream_type in STREAM_TYPES {
            assert!(Resource::stream(stream_type, "s").validate(true).is_ok());
        }
        assert!(Resource::stream("*", "s").validate(true).is_err());
        assert!(Resource::stream("*", "s").validate(false).is_ok());
        assert!(Resource::stream("unknown", "s").validate(false).is_err());
    }
}
