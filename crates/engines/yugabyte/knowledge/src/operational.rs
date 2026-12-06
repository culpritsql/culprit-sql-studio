//! Source-qualified observations from the local operational read.
use crate::evidence::YsqlTerminationObservation;
use culprit_model::{DatabaseIdentity, native_counters::NativeCounterSet};
pub struct OperationalHeader {
    pub target: DatabaseIdentity,
    pub node: String,
    pub observed_from: String,
}
#[derive(Clone)]
pub enum OperationalRow {
    Counters(NativeCounterSet),
    Termination(YsqlTerminationObservation),
}
#[derive(Clone, Copy)]
pub enum OperationalRead {
    Database,
    Resources,
    Activity,
    Terminations,
}
impl OperationalRead {
    pub const ALL: &[Self] = &[Self::Database, Self::Resources, Self::Activity, Self::Terminations];
    pub fn source(self) -> &'static str {
        match self {
            Self::Database => "pg_stat_database",
            Self::Resources => "yb_servers_metrics",
            Self::Activity => "yb_active_session_history",
            Self::Terminations => "yb_terminated_queries",
        }
    }
}
