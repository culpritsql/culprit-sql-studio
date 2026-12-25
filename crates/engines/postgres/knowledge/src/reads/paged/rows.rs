//! Queries and original rows for each registered PostgreSQL stream.
use super::native::{self, metadata::Metadata};
use crate::{
    family::{
        catalog::DefinitionIdentity as _,
        statement_history::{CounterEpoch, StatementRead, StatementRecord},
    },
    paged_capture::{INDEXES, PageRead as Recipe, PageRow, STATEMENTS, TABLES},
    retention::{self, RetentionCoverage},
};
use culprit_model::{GrammarProfile, Result};
use culprit_protocol::CollectionBudget;
use culprit_protocol::text_query::Row;
pub(super) fn sources(recipe: Recipe, meta: &Metadata) -> Vec<String> {
    match recipe {
        Recipe::Statements | Recipe::Definitions => vec![STATEMENTS.into()],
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
        Recipe::Settings => vec![crate::family::settings::SOURCE.into()],
        Recipe::Tables => vec![TABLES.into()],
        Recipe::Indexes => vec![INDEXES.into()],
        Recipe::Replication => native::replication::sources(meta.standby),
        Recipe::Sequences => vec![crate::catalog_scan::SEQUENCES_SOURCE.into()],
        Recipe::Cleanup => crate::retention::read::sources(),
        Recipe::Catalog(kind) => vec![kind.source().into()],
    }
}
pub(super) fn query(
    recipe: Recipe,
    meta: &Metadata,
    budget: &CollectionBudget,
    memory_access: native::memory::Access,
    profile: &culprit_model::Profile,
    limit: usize,
) -> Result<String> {
    match recipe {
        Recipe::Statements | Recipe::Definitions => native::statements::query(
            meta,
            matches!(recipe, Recipe::Definitions),
            None,
            limit,
            budget.max_sql_bytes as usize,
            profile,
        ),
        Recipe::Operational => native::operational::selected_query(
            meta,
            limit,
            native::operational::Selection::Database,
            memory_access,
            profile,
        ),
        Recipe::InstanceOperational => native::operational::selected_query(
            meta,
            limit,
            native::operational::Selection::Instance,
            memory_access,
            profile,
        ),
        Recipe::Settings => Ok(native::settings::capture_query(limit)),
        Recipe::Catalog(kind) => Ok(native::catalog::DefinitionRead::new(
            kind,
            meta.version,
            native::catalog::DefinitionText::Withheld,
            limit,
        )
        .sql()),
        Recipe::Sequences => Ok(crate::catalog_scan::sequence_query(Some(limit))),
        Recipe::Cleanup => crate::retention::read::capture_query(meta.version, meta.standby, limit),
        Recipe::Replication => native::replication::query(
            meta.version,
            meta.standby,
            &meta.database_oid_string(),
            meta.replay_pause_access,
            limit,
        ),
        Recipe::Indexes => Ok(crate::catalog_scan::index_query(meta.version, false, false, Some(limit))),
        Recipe::Tables => Ok(crate::catalog_scan::table_query(
            meta.version,
            crate::catalog_scan::SizeRead::CatalogEstimate,
            Some(limit),
        )),
    }
}

pub(super) fn statements(
    read: &mut StatementRead,
    rows: &[Row],
    last: bool,
    meta: &Metadata,
    qualified: bool,
) -> Result<Vec<PageRow>> {
    let sample = |row| {
        let sample = native::statements::counters(row, meta)?;
        if qualified {
            native::statements::validate_guarded_sample(&sample, meta)?;
        }
        Ok(sample)
    };
    let epoch = rows.first().map(|row| native::statements::counter_epoch(row, meta)).transpose()?;
    let samples = rows.iter().map(sample).collect::<Result<_>>()?;
    let records = read.records(epoch.unwrap_or(CounterEpoch::UNKNOWN), samples, last)?;
    Ok(records
        .into_iter()
        .map(|record| match record {
            StatementRecord::Listed(block) => PageRow::StatementCounters(Box::new(block)),
            StatementRecord::All(all) => PageRow::StatementPopulation(Box::new(all)),
        })
        .collect())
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
        // These rows share a record, see `statements`.
        Recipe::Statements => return Err(native::invalid()),
        Recipe::Definitions => {
            let original = native::statements::definition(row, meta)?;
            if qualified {
                native::statements::validate_guarded_definition(
                    original.identity(),
                    &native::text(row, "observed_at")?,
                    meta,
                    Some(&meta.at),
                )?;
            }
            PageRow::StatementDefinition(original)
        }
        Recipe::Settings => PageRow::Setting(native::settings::decode(row)?.into_observation(None)?),
        Recipe::Catalog(kind) => {
            let declaration = native::catalog::DefinitionRead::new(
                kind,
                meta.version,
                native::catalog::DefinitionText::Withheld,
                budget.max_snapshot_rows as usize + 1,
            );
            let catalog = declaration.decode(row)?.bind(kind, &meta.database_oid_string())?;
            let evidence = if kind == culprit_protocol::CatalogDefinitionKind::Statistics {
                catalog.measured(culprit_model::MeasurementScope::Database, vec![])
            } else {
                culprit_model::catalog::CatalogEvidence::Definition(Box::new(catalog))
            };
            PageRow::Catalog(kind, evidence)
        }
        Recipe::Tables => PageRow::Table(native::relations::table(row, &meta.database_oid_string())?),
        Recipe::Indexes => PageRow::Index(Box::new(
            native::indexes::decode(row.clone(), Some(&meta.database_oid_string()), grammar)?.native,
        )),
        Recipe::Sequences => PageRow::Sequence(Box::new(native::sequences::decode(row)?)),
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
