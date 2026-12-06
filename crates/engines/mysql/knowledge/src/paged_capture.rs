//! One row decoded from the active native snapshot query, before host publication.

use crate::{
    catalog::RetainedCatalogRow,
    digest_history::{DigestCounters, DigestDefinition},
    settings::GlobalVariableReading,
};
use culprit_model::native_counters::NativeCounterSet;

pub enum MysqlSnapshotRow {
    Catalog(RetainedCatalogRow),
    Replication(NativeCounterSet),
    Operational(NativeCounterSet),
    StatementCounters(DigestCounters),
    StatementDefinition(DigestDefinition),
    Setting(GlobalVariableReading),
}
