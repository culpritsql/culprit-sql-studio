//! Native binding of the portable evidence and recovery contracts.
mod capture_context;
mod diagnostics;
mod domain;
pub use diagnostics::{diagnostic_completion, settled_diagnostic_parent};
mod native_rows;
mod publication;
mod resource_hint;
pub use crate::telemetry::NativeRange;
pub use capture_context::capture_context;
pub use native_rows::NativeCaptureRows;
pub(crate) use publication::publication_content;
pub use publication::{NativePublication, NativePublicationDomain, publication_input};
pub use resource_hint::matches_resource_hint;

use crate::telemetry::{ExportedRecord, TelemetryRecord};
use culprit_evidence::{analytical, delivery, original_projection};

pub type RangeManifest = delivery::range::RangeManifest<NativeRange>;
pub type CommittedRange = delivery::recovery::CommittedRange<NativeRange>;
pub type RecoveryPage = delivery::recovery::RecoveryPage<NativeRange>;
pub type NativeRecoveryRead = dyn delivery::recovery::RecoveryRead<NativeRange>;
pub type ObjectRecoveryReader = delivery::object_store::TypedRecoveryReader<NativeRange>;
pub type RecoveryRecords = delivery::recovery::TypedRecoveryRecords<ExportedRecord>;
pub type Envelope<'a> = analytical::envelope::Envelope<'a, NativeRange>;
pub type EvidenceCapture = analytical::evidence::EvidenceCapture<NativeRange>;
pub type EvidenceCaptureMetadata = analytical::evidence::EvidenceCaptureMetadata<NativeRange>;
pub type SelectedEvidenceRecords = analytical::evidence::SelectedEvidenceRecords<NativeRange>;
pub type VerifiedEvidenceRecord = analytical::evidence::VerifiedEvidenceRecord<TelemetryRecord>;
pub type EvidenceDefinitionLink = analytical::evidence::EvidenceDefinitionLink<NativeRange>;
pub type VerifiedOriginal<'a> = original_projection::VerifiedOriginal<'a, NativeRange>;
pub type NativeProjection = original_projection::ExportProjection<TelemetryRecord>;
pub type OriginalProjectionRecord<'a> = original_projection::OriginalProjectionRecord<'a, ExportedRecord>;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
