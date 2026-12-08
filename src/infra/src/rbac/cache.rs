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

use std::sync::{Arc, LazyLock};

use anyhow::Result;
use config::memory::{MemoryConsumer, memory_budget};
use hashlink::LinkedHashMap;
use openobserve_rbac::Engine;
use parking_lot::Mutex;

/// What an entry costs beyond its strings: the map node, the `Arc` and the engine's own fields.
const ENTRY_OVERHEAD: usize = 256;

static CACHE: LazyLock<PolicyCache> = LazyLock::new(PolicyCache::default);

/// Compiled policies by organization, least recently used first, held under a byte quota.
#[derive(Default)]
struct PolicyCache {
    lru: Mutex<Lru>,
}

impl PolicyCache {
    /// The engine compiled from `raw`; only the exact stored text it came from reuses it.
    fn get(&self, organization: &str, raw: &str, quota: usize) -> Result<Arc<Engine>> {
        if quota == 0 {
            return compile(organization, raw).map(Arc::new);
        }
        // The text is compared after the lock is released, so hits on other orgs never wait on it.
        let cached = self.lru.lock().touch(organization);
        if let Some((stored, engine)) = cached
            && *stored == *raw
        {
            return Ok(engine);
        }
        let engine = Arc::new(compile(organization, raw)?);
        self.lru
            .lock()
            .insert(organization, raw, engine.clone(), quota);
        Ok(engine)
    }

    fn used_bytes(&self) -> usize {
        self.lru.lock().bytes
    }
}

#[derive(Default)]
struct Lru {
    entries: LinkedHashMap<String, Entry>,
    /// The sum of the entries' `bytes`, so removing an entry cannot underflow it.
    bytes: usize,
}

impl Lru {
    /// The organization's entry, moved to the most recently used end.
    fn touch(&mut self, organization: &str) -> Option<(Arc<str>, Arc<Engine>)> {
        let entry = self.entries.to_back(organization)?;
        Some((entry.raw.clone(), entry.engine.clone()))
    }

    /// An entry larger than the whole quota is not kept, so it cannot evict every other org.
    fn insert(&mut self, organization: &str, raw: &str, engine: Arc<Engine>, quota: usize) {
        if let Some(replaced) = self.entries.remove(organization) {
            self.bytes -= replaced.bytes;
        }
        let bytes = ENTRY_OVERHEAD + organization.len() + raw.len() + engine.estimated_bytes();
        if bytes > quota {
            return;
        }
        let entry = Entry {
            raw: raw.into(),
            engine,
            bytes,
        };
        self.entries.insert(organization.to_owned(), entry);
        self.bytes += bytes;
        while self.bytes > quota
            && let Some((_, evicted)) = self.entries.pop_front()
        {
            self.bytes -= evicted.bytes;
        }
    }
}

struct Entry {
    raw: Arc<str>,
    engine: Arc<Engine>,
    bytes: usize,
}

/// The engine for `organization`'s stored policy text `raw`.
pub(super) fn engine(organization: &str, raw: &str) -> Result<Arc<Engine>> {
    let quota = memory_budget().quota(MemoryConsumer::RbacPolicyCache);
    CACHE.get(organization, raw, quota)
}

/// Bytes the compiled policies hold, as counted against their quota.
pub fn used_bytes() -> usize {
    CACHE.used_bytes()
}

fn compile(organization: &str, raw: &str) -> Result<Engine> {
    Engine::new(&super::decode_policy(raw.as_bytes(), organization)?)
}

#[cfg(test)]
mod tests {
    use openobserve_rbac::{Action, Grant, PolicyDocument, Resource, Role};

    use super::*;

    const SUBJECT: &str = "a7b93c01-169d-4e95-a542-e6b48c929046";

    fn raw(organization: &str, stream: &str) -> String {
        serde_json::to_string(&PolicyDocument {
            schema_version: 1,
            version: 1,
            organization: organization.into(),
            grants: vec![Grant {
                subject: SUBJECT.into(),
                role: Role::Viewer,
                resources: vec![Resource::stream("logs", stream)],
            }],
            destination_approvals: vec![],
        })
        .unwrap()
    }

    fn reads(engine: &Engine, organization: &str, stream: &str) -> bool {
        let resource = Resource::stream("logs", stream);
        engine
            .authorize(SUBJECT, organization, Action::Query, &resource)
            .unwrap()
    }

    fn cached(cache: &PolicyCache) -> Vec<String> {
        cache.lru.lock().entries.keys().cloned().collect()
    }

    /// The bytes one cached entry for `raw` is counted at.
    fn entry_bytes(organization: &str, raw: &str) -> usize {
        let cache = PolicyCache::default();
        cache.get(organization, raw, usize::MAX).unwrap();
        cache.used_bytes()
    }

    #[test]
    fn rbac_compiled_policy_requires_the_exact_stored_text() {
        let cache = PolicyCache::default();
        let granted = raw("first", "audit");
        let first = cache.get("first", &granted, usize::MAX).unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &cache.get("first", &granted, usize::MAX).unwrap()
        ));
        let revoked = cache
            .get("first", &raw("first", "other"), usize::MAX)
            .unwrap();
        assert!(!Arc::ptr_eq(&first, &revoked));
        assert!(reads(&first, "first", "audit") && !reads(&revoked, "first", "audit"));
        assert_eq!(
            cache.used_bytes(),
            entry_bytes("first", &raw("first", "other"))
        );
        assert!(cache.get("second", &granted, usize::MAX).is_err());
        assert!(cache.get("first", "not json", usize::MAX).is_err());
    }

    #[test]
    fn rbac_policy_cache_hits_refresh_recency_and_eviction_keeps_the_quota() {
        let cache = PolicyCache::default();
        let quota = entry_bytes("a", &raw("a", "s")) * 2;
        for organization in ["a", "b"] {
            cache
                .get(organization, &raw(organization, "s"), quota)
                .unwrap();
        }
        cache.get("a", &raw("a", "s"), quota).unwrap();
        cache.get("c", &raw("c", "s"), quota).unwrap();
        assert_eq!(cached(&cache), ["a", "c"]);
        for organization in ["d", "e", "f", "g"] {
            cache
                .get(organization, &raw(organization, "longer-name"), quota)
                .unwrap();
            assert!(cache.used_bytes() <= quota, "{}", cache.used_bytes());
        }
        for organization in ["x", "y"] {
            cache
                .get(organization, &raw(organization, "s"), quota)
                .unwrap();
        }
        assert_eq!(cached(&cache), ["x", "y"]);
        let wide = "w".repeat(quota);
        let oversized = cache.get("h", &raw("h", &wide), quota).unwrap();
        assert!(reads(&oversized, "h", &wide));
        let again = cache.get("h", &raw("h", &wide), quota).unwrap();
        assert!(!Arc::ptr_eq(&oversized, &again));
        assert_eq!(
            cached(&cache),
            ["x", "y"],
            "an oversized entry evicts nobody"
        );
        cache.get("x", &raw("x", &wide), quota).unwrap();
        assert_eq!(cached(&cache), ["y"], "only the org's own stale entry goes");
    }

    #[test]
    fn rbac_policy_cache_with_no_quota_keeps_nothing() {
        let cache = PolicyCache::default();
        let granted = raw("first", "audit");
        let first = cache.get("first", &granted, 0).unwrap();
        assert!(!Arc::ptr_eq(
            &first,
            &cache.get("first", &granted, 0).unwrap()
        ));
        assert!(cached(&cache).is_empty());
        assert_eq!(cache.used_bytes(), 0);
    }
}
