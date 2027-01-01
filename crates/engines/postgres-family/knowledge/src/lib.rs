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
    generic_explain_mode, iso_micros, iso_seconds, quote_ident_for, session_text, settings,
};
pub mod connection_limit_words;
pub mod declared;
pub mod hypopg;
pub mod index_builds;
pub mod index_parts;
pub mod invalid_index;
pub mod lost_read;
pub mod maintenance_command;
pub mod maintenance_progress;
mod own_session;
#[cfg(any(test, feature = "native-test-support"))]
pub mod recorded;
pub mod recorded_statement;
pub mod replica_view;
pub mod request_words;
pub mod retained_catalog;
pub mod rights;
pub mod row_helpers;
#[cfg(any(test, feature = "native-test-support"))]
pub mod scripted;
pub mod server_log;
pub mod session;
pub mod sql_lint;
pub mod statement_family;
pub mod statement_history;
pub mod statement_selection;
pub mod statement_texts;
pub mod statements;

use culprit_model::Source;

macro_rules! reads {
    ($($kind:ident => ($name:expr, $description:expr, $capabilities:expr, $needs:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(rename_all = "kebab-case")]
        pub enum FamilyRead { $($kind),+ }

        impl FamilyRead {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub const fn source(self) -> Source {
                match self {
                    $(Self::$kind => Source { name: $name, reads: $description, delivers: $capabilities, needs: $needs }),+
                }
            }
        }
    };
}

reads! {
    StatementCounters => (culprit_model::coverage::sources::WORKLOAD, culprit_model::catalog_key!("provider.postgres.source.statements"), &[culprit_model::Capability::StatementStats], rights::ALL_STATS),
    StatementDefinitions => (culprit_model::coverage::sources::WORKLOAD, culprit_model::catalog_key!("provider.postgres.source.statements"), &[culprit_model::Capability::StatementStats], rights::ALL_STATS),
    Tables => (culprit_model::coverage::sources::TABLES, culprit_model::catalog_key!("provider.postgres.source.tables"), &[culprit_model::Capability::TableStats, culprit_model::Capability::Statistics], rights::OPEN),
    Indexes => (culprit_model::coverage::sources::INDEXES, culprit_model::catalog_key!("provider.postgres.source.indexes"), &[], rights::OPEN),
    Columns => (culprit_model::coverage::sources::COLUMNS, culprit_model::catalog_key!("provider.postgres.source.columns"), &[], rights::OPEN),
    ForeignKeys => (culprit_model::coverage::sources::FOREIGN_KEYS, culprit_model::catalog_key!("provider.postgres.source.foreign_keys"), &[], rights::OPEN),
    Statistics => (culprit_model::coverage::sources::STATISTICS, culprit_model::catalog_key!("provider.postgres.source.tables"), &[], rights::TABLES),
    Constraints => (culprit_model::coverage::sources::CONSTRAINTS, culprit_model::catalog_key!("provider.postgres.source.constraints"), &[], rights::OPEN),
    Sequences => (culprit_model::coverage::sources::SEQUENCE_CAPACITY, culprit_model::catalog_key!("provider.postgres.source.sequence_capacity"), &[], rights::SEQUENCES),
    Partitions => ("partitions", culprit_model::catalog_key!("provider.postgres.source.tables"), &[], rights::OPEN),
    Triggers => ("triggers", culprit_model::catalog_key!("provider.postgres.source.tables"), &[], rights::OPEN),
    Objects => ("objects", culprit_model::catalog_key!("provider.postgres.source.tables"), &[], rights::OPEN),
    CurrentRequestWork => ("current-request-work", culprit_model::catalog_key!("provider.postgres.source.open_transactions"), &[], rights::ALL_STATS),
    Settings => (culprit_model::coverage::sources::SETTINGS, culprit_model::catalog_key!("provider.postgres.source.settings"), &[], rights::OPEN),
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
