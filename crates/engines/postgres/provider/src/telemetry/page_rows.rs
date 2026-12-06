//! Queries and original rows for each registered PostgreSQL stream.
use crate::{
    native::{self, metadata::Metadata},
    rows::Row,
};
use culprit_model::{GrammarProfile, Result};
use culprit_postgres_knowledge::{
    family::catalog::DefinitionIdentity as _,
    paged_capture::{PageRead as Recipe, PageRow},
    retention::{self, RetentionCoverage},
};
use culprit_protocol::CollectionBudget;
pub(super) fn sources(recipe: Recipe, meta: &Metadata) -> Vec<String> {
    match recipe {
        Recipe::Statements | Recipe::Definitions => vec!["pg_stat_statements".into()],
        Recipe::Operational => native::operational::selected_sources(meta, native::operational::Selection::Database)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        Recipe::InstanceOperational => {
            native::operational::selected_sources(meta, native::operational::Selection::Instance)
                .into_iter()
                .map(str::to_owned)
                .collect()
        }
        Recipe::Settings => vec!["pg_settings".into()],
        Recipe::Tables => vec!["pg_stat_user_tables".into()],
        Recipe::Indexes => vec!["pg_index".into()],
        Recipe::Replication => native::replication::sources(meta.standby),
        Recipe::Sequences => vec!["pg_sequences".into()],
        Recipe::Cleanup => culprit_postgres_knowledge::retention::read::sources(),
        Recipe::Catalog(kind) => vec![kind.source().into()],
    }
}
pub(super) fn query(
    recipe: Recipe,
    meta: &Metadata,
    budget: &CollectionBudget,
    memory_access: native::memory::Access,
    profile: &culprit_model::Profile,
) -> Result<String> {
    let limit = budget.max_snapshot_rows as usize + 1;
    match recipe {
        Recipe::Statements | Recipe::Definitions => native::statements::query(
            meta,
            matches!(recipe, Recipe::Definitions),
            limit,
            budget.max_sql_bytes as usize,
            profile,
        ),
        Recipe::Operational => Ok(native::operational::selected_query(
            meta,
            limit,
            native::operational::Selection::Database,
            memory_access,
            profile,
        )),
        Recipe::InstanceOperational => Ok(native::operational::selected_query(
            meta,
            limit,
            native::operational::Selection::Instance,
            memory_access,
            profile,
        )),
        Recipe::Settings => Ok(native::settings::capture_query(limit)),
        Recipe::Catalog(kind) => Ok(native::catalog::DefinitionRead::new(
            kind,
            meta.version,
            native::catalog::DefinitionText::Withheld,
            limit,
        )
        .sql()),
        Recipe::Sequences => Ok(culprit_postgres_knowledge::catalog_scan::sequence_query(Some(limit))),
        Recipe::Cleanup => {
            culprit_postgres_knowledge::retention::read::capture_query(meta.version, meta.standby, limit)
        }
        Recipe::Replication => native::replication::query(
            meta.version,
            meta.standby,
            &meta.database_oid_string(),
            meta.replay_pause_access,
            limit,
        ),
        Recipe::Indexes => {
            Ok(culprit_postgres_knowledge::catalog_scan::index_query(meta.version, false, false, Some(limit)))
        }
        Recipe::Tables => Ok(culprit_postgres_knowledge::catalog_scan::table_query(
            meta.version,
            culprit_postgres_knowledge::catalog_scan::SizeRead::CatalogEstimate,
            Some(limit),
        )),
    }
}

pub(super) fn decode(
    recipe: Recipe,
    row: &Row,
    meta: &Metadata,
    budget: &CollectionBudget,
    grammar: &GrammarProfile,
    qualified: bool,
) -> Result<PageRow> {
    Ok(match recipe {
        Recipe::Statements => {
            let sample = native::statements::counters(row, meta)?;
            if qualified {
                native::statements::validate_guarded_sample(&sample, meta)?;
            }
            PageRow::StatementCounters(Box::new(sample))
        }
        Recipe::Definitions => {
            let (identity, original) = native::statements::definition(row, meta)?;
            if qualified {
                native::statements::validate_guarded_definition(
                    &identity,
                    &native::text(row, "observed_at")?,
                    meta,
                    Some(&meta.at),
                )?;
            }
            PageRow::StatementDefinition(identity, original)
        }
        Recipe::Settings => PageRow::Setting(native::settings::decode(row)?),
        Recipe::Catalog(kind) => {
            let declaration = native::catalog::DefinitionRead::new(
                kind,
                meta.version,
                native::catalog::DefinitionText::Withheld,
                budget.max_snapshot_rows as usize + 1,
            );
            PageRow::Catalog(kind, declaration.decode(row)?)
        }
        Recipe::Tables => PageRow::Table(native::relations::table(row, &meta.database_oid_string())?),
        Recipe::Indexes => PageRow::CatalogCounters(
            "pg_index",
            Box::new(native::indexes::decode(row.clone(), Some(&meta.database_oid_string()), grammar)?.native),
        ),
        Recipe::Sequences => PageRow::CatalogCounters("pg_sequences", Box::new(native::sequences::decode(row)?)),
        Recipe::Cleanup => {
            if native::text(row, "native_source")? == RetentionCoverage::SOURCE {
                PageRow::RetentionCoverage(retention::read::decode_coverage(row, meta.standby)?)
            } else {
                PageRow::Retention(Box::new(retention::read::decode(row)?))
            }
        }
        Recipe::Replication => PageRow::Replication(Box::new(native::replication::decode(row)?)),
        Recipe::Operational | Recipe::InstanceOperational => {
            let selection = if matches!(recipe, Recipe::InstanceOperational) {
                native::operational::Selection::Instance
            } else {
                native::operational::Selection::Database
            };
            let (source, counters) = native::operational::decode(row, meta, selection)?;
            PageRow::Counters(source, counters)
        }
    })
}
