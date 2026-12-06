//! Native source qualification for the protocol's range framework.
use super::{
    CollectionDescription, CollectionRequest, CollectionSubject, CollectionTarget, DeliveryProblem,
    DiagnosticInvestigationLineage, ReadWorkMetrics, Result, TelemetryStream,
};
use culprit_model::locate_error;
use culprit_protocol::StreamAdvance;

#[derive(Clone, Debug, PartialEq)]
pub struct NativeRange;

impl culprit_protocol::RangeDomain for NativeRange {
    type Source = CollectionDescription;
    type Investigation = DiagnosticInvestigationLineage;
    type ReadMetrics = ReadWorkMetrics;

    fn streams(source: &CollectionDescription) -> &[TelemetryStream] {
        source.observation.collection().streams()
    }

    fn source_is_complete(source: &CollectionDescription) -> bool {
        source.observation.covers_request() && source.partition_is_consistent()
    }

    fn target(source: &CollectionDescription) -> Option<&CollectionTarget> {
        Some(&source.target)
    }

    fn logical_source_id(source: &CollectionDescription) -> Result<String> {
        source.logical_source_id()
    }

    fn captured_range(source: &CollectionDescription) -> Result<culprit_protocol::CapturedRange> {
        source.captured_range()
    }

    fn read_work_is_settled(metrics: &ReadWorkMetrics) -> bool {
        metrics.is_valid() && !metrics.has_unconfirmed_work()
    }

    fn file_feed_advance(source: &CollectionDescription) -> Result<Option<StreamAdvance>> {
        source.observation.file_feed_range().map(StreamAdvance::from_file_range).transpose()
    }

    fn validate_investigation(source: &CollectionDescription, owner: &DiagnosticInvestigationLineage) -> Result<()> {
        let intent = owner.intent_for_source(source).map_err(|_| {
            locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_intent")
        })?;
        let request = CollectionRequest {
            subject: match &source.target {
                CollectionTarget::Database(_) => CollectionSubject::Database,
                CollectionTarget::ConfiguredConnection(_) => {
                    return Err(locate_error!(
                        DeliveryProblem::UnsupportedSchema.error(),
                        "evidence.range_manifest.investigation_target"
                    ));
                }
                CollectionTarget::Shared(resource) => CollectionSubject::Shared { resource: resource.clone() },
            },
            selection: intent.selection()?,
            budget: intent.budget.clone(),
        };
        let invalid_binding =
            || locate_error!(DeliveryProblem::Integrity.error(), "evidence.range_manifest.investigation_binding");
        if !owner.matches_request(&request) {
            return Err(invalid_binding());
        }
        source.matches_request(&request).map_err(|mismatch| invalid_binding().with_diagnostic_from(&mismatch))?;
        if !intent.matches_result_source(source) {
            return Err(invalid_binding());
        }
        Ok(())
    }
}
