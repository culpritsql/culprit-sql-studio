//! The host binds the available native read validators to its admitted roster.

use std::sync::Arc;

use crate::collector::capture::CaptureAdmission;
use culprit_core::{
    retained_synthesis::collected_evidence::native_operations::DeclaredCapture,
    telemetry::{CollectionDescription, TelemetryRecord},
};
use culprit_model::{Engine, EngineId, Roster, error::Result};
use culprit_protocol::CaptureFileAdmission;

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

impl CaptureFileAdmission<CollectionDescription, TelemetryRecord> for DeclaredCaptures {
    fn require(&self, id: &EngineId) -> Result<Engine> {
        self.roster.require(id)
    }

    fn check_description(&self, source: &CollectionDescription) -> Result<()> {
        let owner = self.require(&source.target.engine())?;
        if let Some(read) = DeclaredCapture::admit(source, owner)? {
            return read.check_description();
        }
        Ok(())
    }

    fn check_record(&self, source: &CollectionDescription, record: &TelemetryRecord) -> Result<()> {
        let owner = self.require(&source.target.engine())?;
        if let Some(read) = DeclaredCapture::admit(source, owner)? {
            return read.check_record(record);
        }
        Ok(())
    }
}

#[cfg(feature = "analytical-delivery")]
mod publication {
    use culprit_model::{Roster, error::Result};

    use super::*;
    use culprit_core::evidence::{NativePublication, NativePublicationDomain};
    use culprit_core::telemetry::ExportedRecord;
    use culprit_evidence::analytical::publication::{PublicationDomain, PublicationRow, PublicationSource};
    use culprit_model::error_detail::DeliveryProblem;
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
            input: &mut culprit_evidence::analytical::schema::ProjectedRow,
            row: PublicationRow<'_, CollectionDescription, ExportedRecord>,
        ) -> Result<()> {
            self.check_record(row.source(), &row.row().record).map_err(integrity)?;
            NativePublication.prepare_row(input, row)
        }
    }

    fn integrity(cause: culprit_model::error::Error) -> culprit_model::error::Error {
        DeliveryProblem::Integrity.error().with_diagnostic_from(&cause)
    }
}

#[cfg(feature = "analytical-delivery")]
pub(crate) use publication::publication_domain;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_fixtures::clickhouse::clickhouse_failure;
    use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
    use crate::capture_fixtures::suspect_pages::suspect_page_history_evidence;
    use culprit_portable_roster::engine_ids;

    #[test]
    fn a_reserved_file_source_is_checked_even_before_paging() {
        use culprit_core::telemetry::{PagedSnapshotDescription, SnapshotDataset, SourceObservation};
        use culprit_protocol::SourcePartition;
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE, engine_ids::POSTGRES]).unwrap();
        let host = DeclaredCaptures::new(Arc::new(roster));
        let mut file = culprit_model::identity::DatabaseIdentity::file(engine_ids::SQLITE, "demo", "/demo.db".into());
        file.incarnation = Some("file-id-v1-0123456789abcdef".into());
        let mut description = CollectionDescription {
            target: file.clone().into(),
            partition: SourcePartition::Target,
            source: "sqlite-file-metadata".into(),
            observation: SourceObservation::paged(PagedSnapshotDescription {
                dataset: SnapshotDataset::Settings,
                observed_from: "2026-01-01T00:00:00Z".into(),
                sources: vec!["sqlite-file-metadata".into()],
            }),
            continuity: culprit_model::time::SourceContinuity::Unverified,
        };
        host.check_description(&description).unwrap();
        file.engine = engine_ids::POSTGRES;
        description.target = file.into();
        assert!(host.check_description(&description).is_err());
    }

    #[test]
    fn host_admission_checks_declared_rows_against_their_source() {
        let roster = culprit_portable_roster::builtin_subset(&[engine_ids::CLICKHOUSE, engine_ids::MSSQL]).unwrap();
        let host = DeclaredCaptures::new(Arc::new(roster));
        let (clickhouse, row) = clickhouse_failure();
        host.check_description(&clickhouse).unwrap();
        host.check_record(&clickhouse, &row).unwrap();
        let mut wrong_family = clickhouse.clone();
        wrong_family.source = culprit_clickhouse_knowledge::evidence::CLICKHOUSE_NODE_SOURCE.into();
        assert!(host.check_description(&wrong_family).is_err());
        assert!(host.check_record(&wrong_family, &row).is_err());
        let mut foreign_owner = clickhouse.clone();
        let culprit_protocol::CollectionTarget::Database(target) = &mut foreign_owner.target else {
            panic!("expected database target");
        };
        target.engine = engine_ids::MSSQL;
        let error = host.check_description(&foreign_owner).unwrap_err();
        assert_eq!(
            error.detail,
            Some(culprit_model::error::ErrorDetail::Delivery(culprit_model::error_detail::DeliveryProblem::Integrity))
        );
        let (suspect_pages, rows) = suspect_page_history_evidence(SuspectPageHistoryCase::Active);
        host.check_description(&suspect_pages).unwrap();
        host.check_record(&suspect_pages, &rows[0]).unwrap();
        let mut wrong_source = suspect_pages.clone();
        wrong_source.source = "other-source".into();
        assert!(host.check_description(&wrong_source).is_err());
        assert!(host.check_record(&wrong_source, &rows[0]).is_err());
        let mut foreign = suspect_pages.clone();
        let culprit_protocol::CollectionTarget::Database(target) = &mut foreign.target else {
            panic!("expected database target")
        };
        target.engine = engine_ids::CLICKHOUSE;
        assert!(host.check_description(&foreign).is_err());
        assert!(host.check_record(&foreign, &rows[0]).is_err());
        assert!(host.check_record(&clickhouse, &rows[0]).is_err());
        assert!(host.check_record(&suspect_pages, &row).is_err());
        let excluded =
            DeclaredCaptures::new(Arc::new(culprit_portable_roster::builtin_subset(&[engine_ids::SQLITE]).unwrap()));
        assert!(excluded.check_description(&clickhouse).is_err());
        assert!(excluded.check_description(&suspect_pages).is_err());
    }
}
