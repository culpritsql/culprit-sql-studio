//! Offline query analysis retains its authenticated native input; it is not a newly collected database snapshot.

use crate::{
    Finding, Workload,
    telemetry::{CollectionDescription, ExportedRecord},
};
pub type CollectedAnalysisRecord = culprit_protocol::CollectedAnalysisRecord<ExportedRecord>;
pub type CollectedEvidenceContext = culprit_protocol::CollectedEvidenceContext<CollectionDescription, ExportedRecord>;

pub type CollectedQueryAnalysis = culprit_protocol::collected_analysis::CollectedQueryAnalysis<
    CollectionDescription,
    ExportedRecord,
    Workload,
    Finding,
>;
pub type CollectedQueryAnalysisResult =
    culprit_protocol::collected_analysis::CollectedQueryAnalysisResult<Workload, Finding>;
