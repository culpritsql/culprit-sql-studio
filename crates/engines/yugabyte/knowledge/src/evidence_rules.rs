//! YugabyteDB evidence policy and DocDB catalog sharding prerequisites.

use crate::catalog_scan::{DocdbIndex, DocdbTable};
use culprit_check_kit::evidence::requirements::EvidencePolicy;
use culprit_model::coverage::{source_problem, sources};
use culprit_model::{SourceOutcome, catalog::TableDdlSource, i18n::Message, message, t};

/// YugabyteDB-owned evidence source declarations.
pub const POLICY: EvidencePolicy = EvidencePolicy {
    settings_sources: &[],
    per_node_index_usage_source: Some(crate::DocdbRead::IndexUsage.source().name),
};

/// DocDB sharding metadata prerequisite for index catalog completeness.
pub fn index_catalog_problem(outcomes: &[SourceOutcome], missing_sharding: bool) -> Option<String> {
    if let Some(reason) = source_problem(outcomes, &[sources::TABLE_STORAGE]) {
        return Some(reason);
    }
    missing_sharding.then(|| t!("evidence.docdb_sharding_missing"))
}

/// Without table sharding only the engine's original definition can be used.
pub fn table_ddl_source(sharding: Option<&DocdbTable>) -> TableDdlSource {
    if sharding.is_some() {
        TableDdlSource::Catalog {
            missing_generated: culprit_model::TextSpec {
                key: culprit_model::catalog_key!("ui.schema_model.generated_missing"),
                args: &[],
            },
        }
    } else {
        TableDdlSource::CapturedOnly(message!("ui.schema_model.docdb_missing"))
    }
}

pub fn primary_key_sharding(index: Option<&DocdbIndex>) -> Result<&DocdbIndex, Message> {
    index.ok_or_else(|| message!("ui.schema_model.primary_key_sharding_missing"))
}
