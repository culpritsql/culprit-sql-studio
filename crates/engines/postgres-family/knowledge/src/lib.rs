//! Reads and session contracts shared by the PostgreSQL wire family.

use culprit_model::{i18n::ReportText, message};
#[cfg(test)]
mod bindings;

pub mod activity_point;
pub mod family_member;
pub mod plan_labels;
mod read_sql;
pub use family_member::{FamilyMember, classify_build, require_member, yugabyte_product_label};
pub use read_sql::{
    CULPRIT_TAG, MIN_GENERIC_VERSION, NATIVE_GENERIC_VERSION, QuotedRelation, activity, catalog, elevated_sql,
    generic_explain_mode, iso_micros, iso_seconds, quote_ident_for, settings,
};
pub mod connection_limit_words;
pub mod hypopg;
pub mod invalid_index;
pub mod maintenance_command;
pub mod maintenance_progress;
pub mod replica_view;
pub mod retained_catalog;
pub mod row_helpers;
pub mod session;
pub mod sql_lint;
pub mod statement_family;
pub mod statements;

use culprit_model::{DatabaseIdentity, Source};
use culprit_protocol::EngineTypes;

/// One shared shape can be captured by either provider. The description binds the actual owner.
pub struct FamilyCapture;

impl EngineTypes for FamilyCapture {
    type Row = FamilyRow;
    type Scope = DatabaseIdentity;
    type Target = ();
    type Dataset = FamilyRead;
}

macro_rules! reads {
    ($($kind:ident($row:ty) => ($name:expr, $description:expr, $capabilities:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(rename_all = "kebab-case")]
        pub enum FamilyRead { $($kind),+ }

        #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
        pub enum FamilyRow { $($kind($row)),+ }

        impl FamilyRead {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub const fn source(self) -> Source {
                match self {
                    $(Self::$kind => Source { name: $name, reads: $description, delivers: $capabilities }),+
                }
            }

            pub fn accepts(self, row: &FamilyRow) -> bool {
                matches!((self, row), $((Self::$kind, FamilyRow::$kind(_)))|+)
            }

            /// Check dataset/source coherence before any native row interpretation.
            pub fn validate_capture(self, capture: &culprit_protocol::CapturedRead<FamilyCapture>) -> culprit_model::Result<()> {
                capture.validate()?;
                let source = self.source().name;
                if capture.description.target.database() == Some(&capture.description.scope)
                    && capture.description.source.as_str() == source
                    && capture.rows.iter().all(|sample| {
                        sample.source.as_str() == source && self.accepts(&sample.row)
                    })
                {
                    Ok(())
                } else {
                    Err(culprit_protocol::CollectionStop::InvalidPage.error())
                }
            }
        }
    };
}

reads! {
    StatementCounters(statements::StatementCounters) => (culprit_model::coverage::sources::WORKLOAD, culprit_model::catalog_key!("provider.postgres.source.statements"), &[culprit_model::Capability::StatementStats]),
    StatementDefinitions(statements::StatementDefinition) => (culprit_model::coverage::sources::WORKLOAD, culprit_model::catalog_key!("provider.postgres.source.statements"), &[culprit_model::Capability::StatementStats]),
    Tables(catalog::TableRow) => (culprit_model::coverage::sources::TABLES, culprit_model::catalog_key!("provider.postgres.source.tables"), &[culprit_model::Capability::TableStats, culprit_model::Capability::Statistics]),
    Indexes(catalog::IndexRow) => (culprit_model::coverage::sources::INDEXES, culprit_model::catalog_key!("provider.postgres.source.indexes"), &[]),
    Columns(catalog::CatalogRow) => (culprit_model::coverage::sources::COLUMNS, culprit_model::catalog_key!("provider.postgres.source.columns"), &[]),
    ForeignKeys(catalog::CatalogRow) => (culprit_model::coverage::sources::FOREIGN_KEYS, culprit_model::catalog_key!("provider.postgres.source.foreign_keys"), &[]),
    Statistics(catalog::CatalogRow) => (culprit_model::coverage::sources::STATISTICS, culprit_model::catalog_key!("provider.postgres.source.tables"), &[]),
    Constraints(catalog::CatalogRow) => (culprit_model::coverage::sources::CONSTRAINTS, culprit_model::catalog_key!("provider.postgres.source.constraints"), &[]),
    Sequences(catalog::SequenceRow) => (culprit_model::coverage::sources::SEQUENCE_CAPACITY, culprit_model::catalog_key!("provider.postgres.source.sequence_capacity"), &[]),
    Partitions(catalog::CatalogRow) => ("partitions", culprit_model::catalog_key!("provider.postgres.source.tables"), &[]),
    Triggers(catalog::CatalogRow) => ("triggers", culprit_model::catalog_key!("provider.postgres.source.tables"), &[]),
    Objects(catalog::CatalogRow) => ("objects", culprit_model::catalog_key!("provider.postgres.source.tables"), &[]),
    CurrentRequestWork(Box<activity::ActivityRow>) => ("current-request-work", culprit_model::catalog_key!("provider.postgres.source.open_transactions"), &[]),
    Settings(settings::SettingRow) => (culprit_model::coverage::sources::SETTINGS, culprit_model::catalog_key!("provider.postgres.source.settings"), &[]),
}

/// The counters and definitions are separate reads of the same workload source.
pub fn sources() -> Vec<Source> {
    let mut names = std::collections::BTreeSet::new();
    FamilyRead::ALL.iter().copied().map(FamilyRead::source).filter(|source| names.insert(source.name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_inventory_follows_declarations() {
        let names: Vec<_> = sources().iter().map(|source| source.name).collect();
        assert_eq!(
            names,
            [
                "workload",
                "tables",
                "indexes",
                "columns",
                "foreign_keys",
                "statistics",
                "constraints",
                "sequence_capacity",
                "partitions",
                "triggers",
                "objects",
                "current-request-work",
                "settings"
            ]
        );
        for read in FamilyRead::ALL {
            assert!(culprit_model::SourceId::parse(read.source().name).is_ok());
            assert!(names.contains(&read.source().name));
        }
    }
}

/// A maintenance point is context for the commit read. It does not identify a producer.
pub fn maintenance_commit_context() -> ReportText {
    ReportText::from(message!("view.commit_pipeline.context.maintenance"))
}

pub mod partition_bound;
