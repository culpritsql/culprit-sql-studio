//! One row decoded from the active native snapshot query, before host publication.

use crate::{
    catalog::Kind as CatalogKind, digest_history::DigestDefinition, reads::Flavor, settings::GlobalVariableReading,
};
use culprit_model::{DatabaseIdentity, native_counters::NativeCounterSet};
use culprit_protocol::NativeReadContext;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MysqlSnapshotKind {
    Settings,
    StatementCounters,
    StatementDefinitions,
    Replication,
    Catalog(CatalogKind),
    Cleanup,
    Operational,
}

pub struct MysqlPagedHeader {
    pub(crate) kind: MysqlSnapshotKind,
    pub(crate) database: DatabaseIdentity,
    pub(crate) observed_from: String,
    pub(crate) recipes: &'static [crate::reads::capture::paged::Recipe],
    pub(crate) execution: Option<Box<NativeReadContext>>,
    pub(crate) settings: Option<MysqlSettingsFrame>,
}

#[derive(Clone)]
pub struct MysqlSettingsFrame {
    pub flavor: Flavor,
    pub version: String,
}

#[derive(Clone)]
pub enum MysqlSnapshotRow {
    Catalog(CatalogKind, culprit_model::catalog::CatalogEvidence),
    Replication(NativeCounterSet),
    Operational(NativeCounterSet),
    StatementCounters(Box<culprit_protocol::StatementCounterBlock>),
    /// What a read of the counters says about all statements.
    StatementPopulation(Box<culprit_protocol::StatementPopulation>),
    /// The SQL of the digests that lead such a read.
    ShownStatements(Vec<DigestDefinition>),
    StatementDefinition(DigestDefinition),
    Setting(GlobalVariableReading),
}
