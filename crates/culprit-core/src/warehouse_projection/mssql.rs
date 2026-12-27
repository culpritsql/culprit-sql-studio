use crate::telemetry::NativeDataset;
use crate::{
    EngineReportKind, WindowSpillPoint, WindowTelemetry,
    collected_resource_analysis::{CollectedCompletedSpillAnalysis, CollectedResourceAnalysis},
    evidence::EvidenceCapture,
    facts::{EngineFact, MssqlFact},
    retained_synthesis::collected_resources::{completed_spills_in, engine_report_in},
    telemetry::{CollectionDescription, SnapshotDataset, SourceObservation},
};
use culprit_check_kit::own_reports::OwnReport;
use culprit_model::{GenericSection, Result, error_detail::DeliveryProblem};
use culprit_mssql::{
    own_reports::MssqlReportKind, read_sources::resources::MEMORY_CLERKS, warehouse_replay::PrimaryObservation,
};
use culprit_protocol::{OperationalWindowRead, WarehouseWindowGap};

impl CollectionDescription {
    pub(super) fn mssql_companion_primary(&self) -> Option<culprit_protocol::WarehousePrimary> {
        let activity = self.original_poll();
        let observation = match &self.observation {
            SourceObservation::QueryHistory(history) => PrimaryObservation::History(history),
            SourceObservation::Snapshot { snapshot, header, scope } => {
                let SnapshotDataset::Native(NativeDataset::Mssql(dataset)) = snapshot.dataset else { return None };
                let cache_focus = match (header, scope) {
                    (None, Some(EngineFact::Mssql(MssqlFact::CacheEntryMemoryScope { focus }))) => Some(focus.as_ref()),
                    _ => None,
                };
                PrimaryObservation::Snapshot { dataset, cache_focus, activity: activity.as_ref() }
            }
            _ => return None,
        };
        observation.companion_primary(&self.target, &self.partition)
    }
}

impl super::operational::WindowCapture<'_> {
    /// `None` when the capture holds no memory clerks.
    pub(super) fn memory_clerks(
        &self,
        sources: &[culprit_model::StateSourceCoverage],
    ) -> Option<Result<CollectedResourceAnalysis<Box<GenericSection>>>> {
        let holds_clerks = sources.iter().any(|read| read.source == MEMORY_CLERKS.id);
        holds_clerks.then(|| {
            let kind = EngineReportKind::Mssql(MssqlReportKind::MemoryClerks);
            let CollectedResourceAnalysis { context, report } = engine_report_in(self.capture, self.roster, kind)?;
            let report = report.into_labels().map_err(|_| DeliveryProblem::Integrity.error())?;
            Ok(CollectedResourceAnalysis { context, report })
        })
    }

    /// Its read that a window explains by itself.
    pub(super) fn append_native(
        &self,
        read: OperationalWindowRead,
        captures: &[&EvidenceCapture],
        projection: &super::BuiltinWarehouseProjection,
        telemetry: &mut WindowTelemetry,
        gaps: &mut Vec<WarehouseWindowGap>,
    ) -> Result<()> {
        match read {
            OperationalWindowRead::CompletedSpills => {
                if let Some(analysis) = self.explained(Some(self.completed_spills(captures, projection)), gaps)? {
                    telemetry.spills.push(WindowSpillPoint {
                        original: self.reference()?,
                        native_clock: self.native_clock.clone(),
                        read_complete: self.capture.is_read_complete(),
                        report: analysis.report,
                    });
                }
            }
        }
        Ok(())
    }

    fn completed_spills(
        &self,
        captures: &[&EvidenceCapture],
        projection: &super::BuiltinWarehouseProjection,
    ) -> Result<CollectedCompletedSpillAnalysis> {
        use culprit_evidence::analytical::evidence::EvidenceFamily;
        use culprit_protocol::WarehouseProjection;
        let capture = self.capture;
        let definitions = captures.iter().copied().find(|candidate| {
            culprit_mssql::warehouse_replay::spill_definition_candidate(
                candidate.range_id() != capture.range_id(),
                candidate.families().contains(&EvidenceFamily::ObjectDefinitions),
                || {
                    candidate
                        .source()
                        .observation
                        .snapshot()
                        .is_some_and(|snapshot| projection.spill_definitions(snapshot.dataset))
                },
            )
        });
        // The definitions only name the statements. The counters are explained without them too.
        definitions
            .and_then(|definitions| completed_spills_in(capture, Some(definitions), self.roster).ok())
            .map_or_else(|| completed_spills_in(capture, None, self.roster), Ok)
    }
}
