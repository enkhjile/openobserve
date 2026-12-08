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

//! The dashboard list narrowed in SQL to the dashboards an RBAC caller may read.

use std::{collections::BTreeSet, sync::Arc};

use sea_orm::{ColumnTrait, QueryFilter};

use super::super::entity::dashboards;

tokio::task_local! {
    static READABLE: Arc<BTreeSet<String>>;
}

/// IDs bound in one `IN` list, well under SQLite's 32766 and PostgreSQL's 65535 parameters.
pub const IDS_PER_QUERY: usize = 10_000;

/// Runs `list` with each dashboard list query in it narrowed to `ids`. Callers keep `ids` at
/// most [`IDS_PER_QUERY`] long.
pub async fn scope<F: Future>(ids: Arc<BTreeSet<String>>, list: F) -> F::Output {
    READABLE.scope(ids, list).await
}

/// The page `list_models` would fetch: none or an invalid size or offset keeps every item.
pub fn page<T>(items: Vec<T>, page_size_and_idx: Option<(u64, u64)>) -> Vec<T> {
    let Some((size, offset)) = page_size_and_idx
        .filter(|(size, _)| *size > 0)
        .and_then(|(size, idx)| Some((size, size.checked_mul(idx)?)))
    else {
        return items;
    };
    let skip = usize::try_from(offset).unwrap_or(usize::MAX);
    let take = usize::try_from(size).unwrap_or(usize::MAX);
    items.into_iter().skip(skip).take(take).collect()
}

/// `query` limited to the IDs of the enclosing [`scope`]; unchanged outside one.
pub(super) fn narrow<Q: QueryFilter>(query: Q) -> Q {
    match READABLE.try_with(|ids| dashboards::Column::DashboardId.is_in(ids.iter().cloned())) {
        Ok(readable) => query.filter(readable),
        Err(_) => query,
    }
}

#[cfg(test)]
mod tests {
    use sea_orm::{DbBackend, EntityTrait, QueryTrait};

    use super::*;

    #[test]
    fn in_memory_pages_match_the_sql_pagination_rules() {
        let items: Vec<u32> = (0..5).collect();
        assert_eq!(page(items.clone(), Some((2, 0))), [0, 1]);
        assert_eq!(page(items.clone(), Some((2, 2))), [4]);
        assert!(page(items.clone(), Some((2, 3))).is_empty());
        assert_eq!(page(items.clone(), None), items);
        assert_eq!(page(items.clone(), Some((0, 1))), items);
        assert_eq!(page(items.clone(), Some((u64::MAX, 2))), items);
    }

    #[tokio::test]
    async fn only_a_scoped_list_is_narrowed() {
        let sql = || {
            narrow(dashboards::Entity::find())
                .build(DbBackend::Sqlite)
                .to_string()
        };
        assert!(!sql().contains("WHERE"), "{}", sql());
        let ids = Arc::new(BTreeSet::from(["a".to_string(), "b".to_string()]));
        let narrowed = scope(ids, async { sql() }).await;
        assert!(
            narrowed.ends_with(r#"WHERE "dashboards"."dashboard_id" IN ('a', 'b')"#),
            "{narrowed}"
        );
        let none = scope(Arc::default(), async { sql() }).await;
        assert!(none.ends_with("WHERE 1 = 2"), "{none}");
    }
}
