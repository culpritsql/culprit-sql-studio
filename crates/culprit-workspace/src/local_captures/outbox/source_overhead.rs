//! The metadata route neither requires complete native rows nor opens result streams.

use super::*;
use culprit_core::{
    CapturedSourceAcquisition, HistoricalSourceOverhead, RecordedSourceAcquisition, SourceAcquisitionSeal,
    SourceOverheadEvidence,
};
use culprit_model::error::Result;
use culprit_model::message;
use culprit_native_collector::collector::outbox::InspectedCaptureManifest;

pub(super) fn explain(label: String, capture: Option<InspectedCaptureManifest>) -> Result<LocalSourceOverhead> {
    let Some(capture) = capture else {
        let reason = message!("view.source_overhead.initial_missing");
        return Ok(LocalSourceOverhead {
            connection: label,
            bytes_read: 0,
            original: RecordedSourceAcquisition::Unavailable { reason: reason.clone() },
            report: HistoricalSourceOverhead::Unavailable { reason: reason.render() },
            route: None,
        });
    };
    let connection = capture.connection().to_owned();
    let evidence = SourceOverheadEvidence::from_manifest(capture.manifest());
    let seal = if capture.is_sealed() { SourceAcquisitionSeal::Sealed } else { SourceAcquisitionSeal::Provisional };
    let original = Box::new(CapturedSourceAcquisition::captured(capture.sha256().into(), seal, evidence.summary()?)?);
    let report = Box::new(culprit_core::analysis::source_overhead::explain_recorded(&original)?);
    Ok(LocalSourceOverhead {
        connection,
        bytes_read: capture.bytes_read(),
        report: HistoricalSourceOverhead::Available { manifest_sha256: original.manifest_sha256.clone(), report },
        original: RecordedSourceAcquisition::Captured { read: original },
        route: capture.binding().cloned(),
    })
}
