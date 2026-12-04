//! The host binds the available native read validators to its admitted roster.

use std::sync::Arc;

use culprit_collector::capture::CaptureAdmission;
use culprit_core::{
    Engine, EngineId, ObservationBody, Result, Roster, engine_ids,
    facts::{EngineFact, MssqlFact, clickhouse},
    telemetry::{
        CollectionDescription, CollectionStop, MssqlDataset, SnapshotDataset, TelemetryRecord,
        is_clickhouse_operational_source, suspect_page_context,
    },
};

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
    pub(super) fn capture_admission(&self) -> Arc<dyn CaptureAdmission> {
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
        if owner.id() == engine_ids::MSSQL && header.dataset == SnapshotDataset::Mssql(MssqlDataset::SuspectPages) {
            return Some(Self::SuspectPages);
        }
        None
    }

    fn check_description(self, source: &CollectionDescription) -> Result<()> {
        match self {
            Self::ClickHouseOperational => clickhouse::check_operational_header(source),
            Self::SuspectPages => suspect_page_context(source).map(|_| ()),
        }
    }

    fn check_record(self, source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
        match self {
            Self::ClickHouseOperational => clickhouse::check_operational_record(source, record),
            Self::SuspectPages => {
                let TelemetryRecord::Operational(row) = record else { return Err(invalid()) };
                let ObservationBody::Engine(EngineFact::Mssql(MssqlFact::SuspectPageHistory(point))) = &row.body else {
                    return Err(invalid());
                };
                if row.source != culprit_core::source_id::SUSPECT_PAGES
                    || !point.fits_source(source)
                    || point.key()? != row.key
                {
                    return Err(invalid());
                }
                Ok(())
            }
        }
    }
}

fn invalid() -> culprit_core::Error {
    CollectionStop::InvalidPage.error()
}

impl CaptureAdmission for DeclaredCaptures {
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
    use culprit_core::telemetry::{DeliveryProblem, ExportedRecord, TelemetryStream};
    use culprit_evidence::analytical::{
        ProjectionCatalog, RowProjection,
        publication::{PublicationDomain, PublicationRow, PublicationSource},
    };
    use serde_json::Value;

    pub(crate) fn publication_catalog(
        catalog: Arc<dyn ProjectionCatalog>,
        roster: Arc<Roster>,
    ) -> Arc<dyn ProjectionCatalog> {
        Arc::new(DeclaredCatalog { catalog, captures: DeclaredCaptures::new(roster) })
    }

    struct DeclaredCatalog {
        catalog: Arc<dyn ProjectionCatalog>,
        captures: DeclaredCaptures,
    }

    impl ProjectionCatalog for DeclaredCatalog {
        fn digest(&self) -> &str {
            self.catalog.digest()
        }

        fn schema(&self, stream: TelemetryStream) -> Result<&dyn RowProjection> {
            self.catalog.schema(stream)
        }

        fn streams(&self) -> Vec<(TelemetryStream, &dyn RowProjection)> {
            self.catalog.streams()
        }

        fn publication(&self) -> &dyn RowProjection {
            self.catalog.publication()
        }

        fn publication_domain(&self) -> &dyn PublicationDomain<CollectionDescription, ExportedRecord> {
            self
        }
    }

    impl PublicationDomain<CollectionDescription, ExportedRecord> for DeclaredCatalog {
        fn observation(&self, source: PublicationSource<'_, CollectionDescription>) -> Result<Value> {
            self.captures.check_description(source.source()).map_err(integrity)?;
            self.catalog.publication_domain().observation(source)
        }

        fn prepare_row(
            &self,
            input: &mut Value,
            row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
        ) -> Result<()> {
            self.captures.check_record(row.source(), &row.row().record).map_err(integrity)?;
            self.catalog.publication_domain().prepare_row(input, row)
        }
    }

    fn integrity(cause: culprit_core::Error) -> culprit_core::Error {
        DeliveryProblem::Integrity.error().with_diagnostic_from(&cause)
    }
}

#[cfg(any(feature = "store-adx", feature = "store-clickhouse"))]
pub(crate) use publication::publication_catalog;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_evidence::analytical::test_support::{
        SuspectPageHistoryCase, clickhouse_failure, suspect_page_history_evidence,
    };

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
