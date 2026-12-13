//! The exact saved connection admits these historical originals without a live route/member join.
use super::{Operational, ScanAttachment};
use crate::LocalCaptureAnalysisKind as Kind;
use culprit_core::{analysis, facts::mysql as facts, local_capture_analysis::MysqlCaptureAnalysis as Analysis};
use culprit_portable_roster::engine_ids;

pub(in crate::scan) const GROUP_REPLICATION: Operational = Operational {
    engine: engine_ids::MYSQL,
    validate: |read, _| analysis::group_replication::explain_captured(read).map(drop),
    append: |snapshot, read| facts::GROUP_REPLICATION.append(snapshot, read),
};
pub(in crate::scan) const GALERA: Operational = Operational {
    engine: engine_ids::MYSQL,
    validate: |read, _| analysis::galera::explain_captured(read).map(drop),
    append: |snapshot, read| facts::GALERA.append(snapshot, read),
};

impl ScanAttachment {
    pub const GROUP_REPLICATION: Self =
        Self::new(Kind::Mysql(Analysis::GroupReplication), |capture, owner| GROUP_REPLICATION.local(capture, owner));
    pub const GALERA: Self = Self::new(Kind::Mysql(Analysis::Galera), |capture, owner| GALERA.local(capture, owner));
}
