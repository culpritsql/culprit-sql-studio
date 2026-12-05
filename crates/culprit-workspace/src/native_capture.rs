//! The host binds the available native read validators to its admitted roster.

use std::sync::Arc;

use culprit_collector_host::capture::CaptureAdmission;
use culprit_core::telemetry::protocol::CaptureFileAdmission;
use culprit_core::{
    Engine, EngineId, Result, Roster, engine_ids,
    facts::clickhouse,
    telemetry::{CollectionDescription, SnapshotDataset, TelemetryRecord, is_clickhouse_operational_source},
};

mod mssql;

use crate::Workspace;

pub(super) struct DeclaredCaptures {
    roster: Arc<Roster>,
}

impl DeclaredCaptures {
    pub(super) fn new(roster: Arc<Roster>) -> Self {
        Self { roster }
    }
}

impl Workspace {
    pub(super) fn capture_admission(&self) -> Arc<dyn CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>> {
        Arc::new(DeclaredCaptures::new(self.shared_roster()))
    }
}

enum Declaration {
    ClickHouseOperational,
    SuspectPages,
}

impl Declaration {
    fn for_source(source: &CollectionDescription, owner: Engine) -> Option<Self> {
        let header = source.observation.snapshot()?;
        if owner.id() == engine_ids::CLICKHOUSE
            && header.dataset == SnapshotDataset::Operational
            && is_clickhouse_operational_source(&source.source)
        {
            return Some(Self::ClickHouseOperational);
        }
        if mssql::applies(owner, &header.dataset) {
            return Some(Self::SuspectPages);
        }
        None
    }

    fn check_description(self, source: &CollectionDescription) -> Result<()> {
        match self {
            Self::ClickHouseOperational => clickhouse::check_operational_header(source),
            Self::SuspectPages => mssql::check_description(source),
        }
    }

    fn check_record(self, source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
        match self {
            Self::ClickHouseOperational => clickhouse::check_operational_record(source, record),
            Self::SuspectPages => mssql::check_record(source, record),
        }
    }
}

impl CaptureFileAdmission<CollectionDescription, TelemetryRecord> for DeclaredCaptures {
    fn require(&self, id: &EngineId) -> Result<Engine> {
        self.roster.require(id)
    }

    fn check_description(&self, source: &CollectionDescription) -> Result<()> {
        let owner = self.require(&source.target.engine())?;
        Declaration::for_source(source, owner).map_or(Ok(()), |declaration| declaration.check_description(source))
    }

    fn check_record(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
        let owner = self.require(&source.target.engine())?;
        Declaration::for_source(source, owner).map_or(Ok(()), |declaration| declaration.check_record(source, record))
    }
}

#[cfg(any(feature = "store-adx", feature = "store-clickhouse"))]
mod publication {
    use super::*;
    use culprit_core::evidence::{NativePublication, NativePublicationDomain};
    use culprit_core::telemetry::{DeliveryProblem, ExportedRecord};
    use culprit_evidence::analytical::publication::{PublicationDomain, PublicationRow, PublicationSource};
    use serde_json::Value;

    pub(crate) fn publication_domain(roster: Arc<Roster>) -> Arc<NativePublicationDomain> {
        Arc::new(DeclaredCaptures::new(roster))
    }

    impl PublicationDomain<CollectionDescription, ExportedRecord> for DeclaredCaptures {
        fn observation(&self, source: PublicationSource<'_, CollectionDescription>) -> Result<Value> {
            self.check_description(source.source()).map_err(integrity)?;
            NativePublication.observation(source)
        }

        fn prepare_row(
            &self,
            input: &mut Value,
            row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
        ) -> Result<()> {
            self.check_record(row.source(), &row.row().record).map_err(integrity)?;
            NativePublication.prepare_row(input, row)
        }
    }

    fn integrity(cause: culprit_core::Error) -> culprit_core::Error {
        DeliveryProblem::Integrity.error().with_diagnostic_from(&cause)
    }
}

#[cfg(any(feature = "store-adx", feature = "store-clickhouse"))]
pub(crate) use publication::publication_domain;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::evidence::test_support::SuspectPageHistoryCase;
    use culprit_core::evidence::test_support::clickhouse_failure;
    use culprit_core::evidence::test_support::suspect_page_history_evidence;

    #[test]
    fn host_admission_checks_declared_rows_against_their_source() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::MSSQL]).unwrap();
        let host = DeclaredCaptures::new(Arc::new(roster));
        let (clickhouse, row) = clickhouse_failure();
        host.check_description(&clickhouse).unwrap();
        host.check_record(&clickhouse, &row).unwrap();
        let (suspect_pages, rows) = suspect_page_history_evidence(SuspectPageHistoryCase::Active);
        host.check_description(&suspect_pages).unwrap();
        host.check_record(&suspect_pages, &rows[0]).unwrap();
        assert!(host.check_record(&clickhouse, &rows[0]).is_err());
        assert!(host.check_record(&suspect_pages, &row).is_err());
        let excluded =
            DeclaredCaptures::new(Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()));
        assert!(excluded.check_description(&clickhouse).is_err());
        assert!(excluded.check_description(&suspect_pages).is_err());
    }
}
