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

//! The fork's own migrations, recorded in `seaql_migrations_rbac` apart from upstream's history.

mod m20261223_000001_add_alert_execution_subject;
mod m20261224_000001_add_report_execution_context;
mod m20261225_000001_add_pipeline_execution_subject;

use sea_orm::DatabaseConnection;
use sea_orm_migration::{MigrationTrait, MigratorTrait, prelude::*};

use crate::{db::get_orm_client_ddl, dist_lock};

const HISTORY_TABLE: &str = "seaql_migrations_rbac";
const ALTERED_TABLES: [&str; 3] = ["alerts", "reports", "pipeline"];

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261223_000001_add_alert_execution_subject::Migration),
            Box::new(m20261224_000001_add_report_execution_context::Migration),
            Box::new(m20261225_000001_add_pipeline_execution_subject::Migration),
        ]
    }

    fn migration_table_name() -> DynIden {
        Alias::new(HISTORY_TABLE).into_iden()
    }
}

/// Applies pending fork migrations; `init_db` skips everything when the schema version matches.
pub async fn migrate() -> Result<(), anyhow::Error> {
    run_locked(get_orm_client_ddl().await).await
}

/// Runs the fork migrator once `upstream` succeeds; the caller holds the migration locks.
pub(super) async fn after_upstream(
    client: &DatabaseConnection,
    upstream: impl Future<Output = Result<(), anyhow::Error>>,
) -> Result<(), anyhow::Error> {
    upstream.await?;
    run(client).await
}

async fn run_locked(client: &DatabaseConnection) -> Result<(), anyhow::Error> {
    let _turn = super::MIGRATION_LOCK.lock().await;
    let locker = dist_lock::lock("/database/migration", 0).await?;
    let applied = run(client).await;
    dist_lock::unlock(&locker).await?;
    applied
}

async fn run(client: &DatabaseConnection) -> Result<(), anyhow::Error> {
    let manager = SchemaManager::new(client);
    for table in ALTERED_TABLES {
        // Upstream's migrations create it; without it nothing is recorded, so a later run applies.
        if !manager.has_table(table).await? {
            log::warn!("[RBAC] fork migrations postponed: table {table} does not exist yet");
            return Ok(());
        }
    }
    Ok(Migrator::up(client, None).await?)
}

async fn add_text_column(
    manager: &SchemaManager<'_>,
    table: &str,
    column: &str,
) -> Result<(), DbErr> {
    // SQLite runs a migration without a transaction, so a crash can leave the column unrecorded.
    if manager.has_column(table, column).await? {
        return Ok(());
    }
    manager
        .alter_table(
            Table::alter()
                .table(Alias::new(table))
                .add_column(ColumnDef::new(Alias::new(column)).text().null())
                .to_owned(),
        )
        .await
}

async fn drop_column(manager: &SchemaManager<'_>, table: &str, column: &str) -> Result<(), DbErr> {
    if !manager.has_column(table, column).await? {
        return Ok(());
    }
    manager
        .alter_table(
            Table::alter()
                .table(Alias::new(table))
                .drop_column(Alias::new(column))
                .to_owned(),
        )
        .await
}

#[cfg(test)]
mod tests {
    use sea_orm::{ConnectionTrait, Statement};

    use super::*;
    use crate::table::migration::{self, Migrator as UpstreamMigrator};

    const FORK_COLUMNS: [(&str, &str); 3] = [
        ("alerts", "execution_subject"),
        ("reports", "execution_context"),
        ("pipeline", "execution_subject"),
    ];

    /// Upstream's history fully applied and the three tables the fork migrations alter.
    async fn upstream_schema(db: &DatabaseConnection) {
        UpstreamMigrator::install(db).await.unwrap();
        for m in UpstreamMigrator::migrations() {
            record(db, "seaql_migrations", m.name()).await;
        }
        db.execute_unprepared("CREATE TABLE folders (id VARCHAR(27) NOT NULL PRIMARY KEY)")
            .await
            .unwrap();
        for table in ALTERED_TABLES {
            db.execute_unprepared(&format!(
                "CREATE TABLE {table} (id VARCHAR(27) NOT NULL PRIMARY KEY)"
            ))
            .await
            .unwrap();
        }
    }

    async fn record(db: &DatabaseConnection, history: &str, name: &str) {
        db.execute_unprepared(&format!(
            "INSERT INTO {history} (version, applied_at) VALUES ('{name}', 1)"
        ))
        .await
        .unwrap();
    }

    async fn fork_history(db: &DatabaseConnection) -> Vec<String> {
        db.query_all(Statement::from_string(
            db.get_database_backend(),
            format!("SELECT version FROM {HISTORY_TABLE} ORDER BY version"),
        ))
        .await
        .unwrap()
        .iter()
        .map(|row| row.try_get::<String>("", "version").unwrap())
        .collect()
    }

    fn fork_names() -> Vec<String> {
        Migrator::migrations()
            .iter()
            .map(|m| m.name().to_owned())
            .collect()
    }

    async fn has_fork_columns(db: &DatabaseConnection) -> bool {
        let manager = SchemaManager::new(db);
        for (table, column) in FORK_COLUMNS {
            if !manager.has_column(table, column).await.unwrap() {
                return false;
            }
        }
        true
    }

    #[tokio::test]
    async fn test_migrate_runs_the_fork_migrations_after_upstream() {
        for db in migration::sqlite_and_postgres_for_test("rbac_after_upstream").await {
            upstream_schema(&db).await;

            crate::table::migrate_on(&db).await.unwrap();

            assert!(has_fork_columns(&db).await);
            assert_eq!(fork_history(&db).await, fork_names());
            let upstream: Vec<String> = UpstreamMigrator::get_applied_migrations(&db)
                .await
                .unwrap()
                .iter()
                .map(|m| m.name().to_owned())
                .collect();
            assert!(fork_names().iter().all(|name| !upstream.contains(name)));
        }
    }

    #[tokio::test]
    async fn test_startup_run_applies_a_pending_fork_migration() {
        for db in migration::sqlite_and_postgres_for_test("rbac_pending").await {
            upstream_schema(&db).await;
            let names = fork_names();
            let (last, earlier) = names.split_last().unwrap();
            Migrator::install(&db).await.unwrap();
            for name in earlier {
                record(&db, HISTORY_TABLE, name).await;
            }

            run_locked(&db).await.unwrap();

            let manager = SchemaManager::new(&db);
            assert!(
                manager
                    .has_column("pipeline", "execution_subject")
                    .await
                    .unwrap()
            );
            assert!(
                !manager
                    .has_column("alerts", "execution_subject")
                    .await
                    .unwrap()
            );
            assert!(fork_history(&db).await.contains(last));
        }
    }

    #[tokio::test]
    async fn test_fork_migrations_run_twice_are_a_no_op() {
        for db in migration::sqlite_and_postgres_for_test("rbac_twice").await {
            upstream_schema(&db).await;

            let (first, second) = tokio::join!(run_locked(&db), run_locked(&db));
            first.unwrap();
            second.unwrap();
            run_locked(&db).await.unwrap();

            assert!(has_fork_columns(&db).await);
            assert_eq!(fork_history(&db).await, fork_names());
            assert!(
                Migrator::get_pending_migrations(&db)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[tokio::test]
    async fn test_fork_migrations_wait_for_the_tables_upstream_creates() {
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        let manager = SchemaManager::new(&db);
        assert!(
            m20261223_000001_add_alert_execution_subject::Migration
                .up(&manager)
                .await
                .is_err()
        );

        run_locked(&db).await.unwrap();
        assert!(!manager.has_table(HISTORY_TABLE).await.unwrap());

        upstream_schema(&db).await;
        run_locked(&db).await.unwrap();
        assert!(has_fork_columns(&db).await);
        assert_eq!(fork_history(&db).await, fork_names());
    }
}
