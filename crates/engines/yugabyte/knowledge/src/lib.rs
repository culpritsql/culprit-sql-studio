//! YugabyteDB-owned reads, DocDB measurements and plan experiments.

#[cfg(test)]
mod bindings;

pub use check_list::YugabyteCheck;
pub use culprit_yugabyte_portable::ID;
pub use family_knowledge as family;
pub mod activity;
pub mod analysis_policy;
pub mod capture_dataset;
mod check_list;
mod dashboard;
pub mod diagnostic_incident;
pub mod docdb;
pub mod evidence;
pub mod evidence_rules;
pub mod hints;
mod live_scan;
pub mod long_waits;
pub mod maintenance_progress;
pub mod native_failures;
pub mod node_work;
#[cfg(test)]
mod operational_fixture;
mod own_answers;
pub mod own_catalog;
pub mod own_checks;
mod own_commits;
pub mod own_conditions;
mod own_failures;
mod own_incidents;
mod own_logs;
mod own_machines;
pub mod own_node;
pub mod own_policies;
pub mod own_reports;
pub mod own_rows;
mod own_saved_catalog;
pub mod own_scans;
mod own_waits;
mod questions;
pub mod reads;
pub mod recorded_statement;
mod request_policy;
pub mod retries;
pub mod retry_check;
mod saved_nodes;
pub mod schema;
pub mod settings;
pub mod source_question;
pub mod sql_lint;
pub mod statement_metrics;
pub mod statement_report;
pub mod statements;
pub mod terminated_queries;
pub mod wait_policy;

use culprit_model::{Source, catalog_key, error::DeclaredRight};

macro_rules! reads {
    ($($kind:ident($row:ty) => ($name:literal, $description:expr, $capabilities:expr, $needs:expr)),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
        #[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[serde(rename_all = "kebab-case")]
        pub enum DocdbRead { $($kind),+ }

        #[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize, ts_rs::TS, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
        #[engine_owners(fixed = culprit_yugabyte_portable::ID)]
        #[serde(tag = "kind", content = "value", rename_all = "kebab-case")]
        pub enum YugabyteRow { $($kind($row)),+ }

        impl DocdbRead {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub const fn source(self) -> Source {
                match self {
                    $(Self::$kind => Source { name: $name, reads: $description, delivers: $capabilities, needs: $needs }),+
                }
            }
        }
    };
}

/// The CPU and the memory of the hosts.
const CLUSTER: &[DeclaredRight] = &[DeclaredRight::everywhere("yb_db_admin")];

reads! {
    CounterEpochs(docdb::CounterEpoch) => ("docdb-counter-epochs", catalog_key!("provider.yugabyte.source.epochs"), &[], family::rights::OPEN),
    IndexUsage(docdb::IndexUsage) => ("docdb-index-usage", catalog_key!("provider.yugabyte.source.index_usage"), &[culprit_model::Capability::IndexUsage], family::rights::OPEN),
    PlanHistory(docdb::PlanHistoryRow) => ("docdb-plan-history", catalog_key!("provider.yugabyte.source.plan_history"), &[], family::rights::ALL_STATS),
    ActivityHistory(docdb::ActivityRow) => ("docdb-activity-history", catalog_key!("provider.yugabyte.source.activity_history"), &[], family::rights::ALL_STATS),
    Terminations(docdb::TerminationRow) => ("docdb-terminations", catalog_key!("provider.yugabyte.source.terminations"), &[], family::rights::ALL_STATS),
    NodeResources(docdb::NodeResourceRow) => ("docdb-node-resources", catalog_key!("provider.yugabyte.source.node_resources"), &[], CLUSTER),
}

pub fn sources() -> impl Iterator<Item = Source> {
    DocdbRead::ALL.iter().copied().map(DocdbRead::source)
}

#[cfg(test)]
mod tests {
    use super::*;

    mod reports;

    #[test]
    fn source_inventory_matches_the_exact_docdb_sources() {
        let names: Vec<_> = sources().map(|source| source.name).collect();
        assert_eq!(
            names,
            [
                "docdb-counter-epochs",
                "docdb-index-usage",
                "docdb-plan-history",
                "docdb-activity-history",
                "docdb-terminations",
                "docdb-node-resources"
            ]
        );
    }
}

pub mod catalog_scan;
pub mod row;
pub mod scan;

pub mod paged_capture;
pub mod plan_capture;
pub mod probe;

pub mod index_advice;
pub mod interactive;

pub mod operational;
pub mod who;

pub mod scan_sources;
