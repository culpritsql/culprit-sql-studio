use super::fixture::{Fixture, section};
use crate::capture_fixtures::assert_operational_capture;
use crate::capture_fixtures::tempdb_metadata_memory::TempdbMetadataMemoryCase;
use crate::capture_fixtures::tempdb_metadata_memory::tempdb_metadata_memory_evidence;
use culprit_core::analysis::labelled::explain_recorded;
use culprit_core::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::original_projection::state::reports::SnapshotEvidence;
use culprit_model::{SectionCell, SectionStatus, message};
use culprit_mssql_portable::capture::LabelledSection;

#[tokio::test]
async fn authenticated_tempdb_metadata_points_preserve_native_scope_nullable_feature_and_exact_bytes_without_recovery()
{
    for case in TempdbMetadataMemoryCase::ALL {
        let (source, records) = tempdb_metadata_memory_evidence(case);
        let fixture = Fixture::new(source.clone(), records.clone()).await;
        let reads = fixture.recovery_object_reads();
        let capture = fixture.read_families(&[EvidenceFamily::OperationalSamples]).await;
        assert_operational_capture(&capture, &source, &records);
        let analysis = section(&capture, LabelledSection::TempdbMetadataMemory).unwrap();
        assert_eq!(analysis.context.source, source);
        assert_eq!(analysis.context.records.len(), records.len(), "independent originals remain retained once");
        let recorded = records.iter().map(|record| record.operational().unwrap()).collect::<Vec<_>>();
        let expected = explain_recorded(
            LabelledSection::TempdbMetadataMemory,
            SnapshotEvidence { source: &source, observations: &recorded, read_complete: true },
        )
        .unwrap();
        assert_eq!(analysis.report.as_ref(), &expected);
        if matches!(case, TempdbMetadataMemoryCase::Reserved | TempdbMetadataMemoryCase::NativePartial) {
            assert_eq!(analysis.report.value("metadata_enabled").unwrap().shown(), "1");
            let [entry] = analysis.report.body.entries.as_slice() else { panic!("one consumer") };
            assert_eq!(entry.value("allocated_bytes").unwrap().shown(), "9007199254740993");
            assert_eq!(entry.value("used_bytes").unwrap().shown(), "9007199254740992");
            assert_eq!(entry.explanation, message!("view.tempdb_metadata_memory.usage.reservation").into());
        } else {
            assert!(analysis.report.body.entries.is_empty());
            let disabled = (case == TempdbMetadataMemoryCase::Disabled).then(|| culprit_model::Counter::new(0));
            let enabled = disabled.map_or(SectionCell::Missing, |code| SectionCell::Code { code });
            assert_eq!(analysis.report.value("metadata_enabled"), Some(&enabled));
        }
        if matches!(case, TempdbMetadataMemoryCase::Unknown | TempdbMetadataMemoryCase::NativePartial) {
            assert_eq!(analysis.report.header.status, SectionStatus::Partial);
            let partial = message!("view.tempdb_metadata_memory.limit.partial").into();
            assert!(analysis.report.header.limitations.contains(&partial));
        }
        for row in &records {
            let original = ExportedRecord::new(&source, capture.capture(), row.clone()).unwrap();
            assert!(analysis.context.records.iter().any(|record| record.row == original));
        }
        assert_eq!(fixture.recovery_object_reads(), reads);
    }
}
