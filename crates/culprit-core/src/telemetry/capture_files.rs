//! The built-in union binds captured rows and source policies to portable file framing.
use super::{
    CollectionDescription, CollectionRequest, CollectionSelection, DiagnosticInvestigationLineage, ReadWorkMetrics,
    Result, SourceCompletion, SourceObservation, TelemetryCollection, TelemetryRecord,
};
use culprit_model::{error::ReadInterval, error_detail::CollectionStop};
use culprit_protocol::{CaptureFileDomain, SourceDomain};
use culprit_protocol::{CollectedFile, CollectionBudget, TelemetryStream};

pub struct BuiltinCaptureFiles;

impl SourceDomain for BuiltinCaptureFiles {
    type Request = CollectionRequest;
    type Description = CollectionDescription;
    type Row = TelemetryRecord;
    type ReadMetrics = ReadWorkMetrics;
    type Completion = SourceCompletion;

    fn budget(request: &CollectionRequest) -> &CollectionBudget {
        &request.budget
    }

    fn validate_request(request: &CollectionRequest) -> Result<()> {
        request.validate()
    }

    fn source_streams(request: &CollectionRequest) -> &'static [TelemetryStream] {
        request.collection().source_streams()
    }

    fn interval(request: &CollectionRequest) -> Option<ReadInterval> {
        match &request.selection {
            CollectionSelection::QueryHistory { from, until }
            | CollectionSelection::ResourceHistory { from, until }
            | CollectionSelection::DeadlockHistory { from, until, .. } => {
                Some(ReadInterval { from: from.clone(), until: until.clone() })
            }
            CollectionSelection::Activity { .. }
            | CollectionSelection::Snapshot { .. }
            | CollectionSelection::SourceRead { .. }
            | CollectionSelection::CollectorConnection { .. }
            | CollectionSelection::Diagnostics { .. }
            | CollectionSelection::DerivedDiagnosis { .. } => None,
        }
    }

    fn describe(request: &CollectionRequest, description: &CollectionDescription) -> Result<()> {
        description.matches_request(request)
    }
}

impl CaptureFileDomain for BuiltinCaptureFiles {
    type Investigation = DiagnosticInvestigationLineage;

    fn streams(request: &CollectionRequest) -> &'static [TelemetryStream] {
        request.collection().streams()
    }

    fn is_snapshot(request: &CollectionRequest) -> bool {
        matches!(request.selection, CollectionSelection::Snapshot { .. })
    }

    fn validate_investigation(request: &CollectionRequest, investigation: &DiagnosticInvestigationLineage) -> bool {
        investigation.matches_request(request)
    }

    fn complete(
        description: &CollectionDescription,
        completion: SourceCompletion,
    ) -> Result<Option<CollectionDescription>> {
        description.completed(completion)
    }

    fn matches_file_counts(description: &CollectionDescription, files: &[CollectedFile]) -> bool {
        description.observation.matches_file_counts(files)
    }

    fn coverage_stop(description: &CollectionDescription) -> Option<CollectionStop> {
        if description.observation.covers_request() {
            return None;
        }
        Some(if let Some(history) = description.observation.sample_history() {
            history.coverage_stop().unwrap_or(CollectionStop::InvalidPage)
        } else if matches!(description.observation, SourceObservation::Activity { .. }) {
            CollectionStop::SourceUnavailable
        } else {
            CollectionStop::RetentionGap
        })
    }

    fn incomplete_references(request: &CollectionRequest) -> CollectionStop {
        if matches!(
            request.collection(),
            TelemetryCollection::Activity | TelemetryCollection::Diagnostics | TelemetryCollection::Snapshot(_)
        ) {
            CollectionStop::InvalidPage
        } else {
            CollectionStop::MissingDefinitions
        }
    }

    fn valid_read_metrics(metrics: &ReadWorkMetrics) -> bool {
        metrics.is_valid()
    }
}
