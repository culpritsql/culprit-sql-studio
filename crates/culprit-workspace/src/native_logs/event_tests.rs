use super::*;
use culprit_model::{
    coverage::SourceState,
    error_detail::CollectionStop,
    plan::{NativeLogLimits, NativeLogProblem, digest},
};
use culprit_model::{
    events::{EventKind, EventSource},
    limits::OperationGuard,
};
use culprit_mssql_portable::plan::MssqlExtendedEventKind;
use std::io::Write;
fn xml(at: &str) -> String {
    format!(
        "<event name=\"attention\" package=\"sqlserver\" timestamp=\"{at}\"><action name=\"session_id\" package=\"sqlserver\"><value>59</value></action><action name=\"client_app_name\" package=\"sqlserver\"><value>native-driver-label</value></action><action name=\"database_name\" package=\"sqlserver\"><value>native-db-label</value></action><action name=\"sql_text\" package=\"sqlserver\"><value>SELECT 'private-sql-canary'</value></action></event>"
    )
}
fn analyze(xml: &str) -> NativeLogAnalysis {
    analyze_bytes(xml.as_bytes(), NativeLogFormat::MssqlExtendedEventsXml, Default::default()).unwrap()
}
#[test]
fn log_presentation_needs_the_registered_importer_and_matching_evidence_owner() {
    let mut analysis = analyze(&xml("2020-01-01T12:00:00Z"));
    let roster = culprit_portable_roster::builtin_roster();
    let excluded = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::POSTGRES]).unwrap();
    for level in [culprit_model::AdviceDisclosure::Redacted, culprit_model::AdviceDisclosure::Granted] {
        let (published, target) = prepare_presentation(analysis.clone(), &roster, level).unwrap();
        assert_eq!(published.input, analysis.input);
        assert_eq!(published.report, analysis.report);
        let wire = serde_json::to_string(&published).unwrap();
        assert_eq!(wire.contains("native-driver-label"), level.allows_original());
        assert_eq!(wire.contains("native-db-label"), level.allows_original());
        assert_eq!(target.engine, Some(formats::EVENT_XML.engine));
        assert!(prepare_presentation(analysis.clone(), &excluded, level).is_err());
    }
    analysis.input.format = NativeLogFormat::PostgresJson;
    assert!(prepare_presentation(analysis, &roster, culprit_model::AdviceDisclosure::Granted).is_err());
}

#[test]
fn explicit_xml_intake_reuses_the_native_failure_view_and_places_only_qualified_artifact_utc_without_ownership() {
    let input = format!("<events>{}{}</events>", xml("2020-01-01T14:00:00+02:00"), xml("2026-10-25T03:30:00"));
    let result = analyze(&input);
    assert!(result.is_read_complete());
    let culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExtendedEvents(ev)) = &result.evidence
    else {
        panic!()
    };
    assert!(ev.resource.is_none());
    assert_eq!(result.input.sha256, digest(input.as_bytes()));
    assert_eq!(
        result.report,
        culprit_core::analysis::native_failures::explain(&result.evidence, Some(&result.source)).unwrap()
    );
    let events = result.native_events.as_ref().unwrap();
    assert_eq!(events.timeline.len(), 1);
    assert_eq!(events.unplaced_positions, [1]);
    let text = crate::presentation::native::log_lines(&result).collect::<Vec<_>>().join("\n");
    assert_eq!(text.matches(&culprit_model::t!("native_logs.mssql.unplaced")).count(), 1);
    assert!(text.contains(&events.timeline[0].when()));
    assert_eq!(events.timeline[0].kind, EventKind::NativeEvent);
    assert_eq!(events.timeline[0].source, EventSource::ImportedArtifact);
    assert_eq!(events.timeline[0].at, "2020-01-01T12:00:00.000000000Z");
    assert!(events.timeline[0].table.is_none());
    let row = &ev.observations[0];
    assert!(matches!(row.kind, MssqlExtendedEventKind::Attention { .. }));
    assert_eq!(row.client.as_ref().unwrap().application.as_deref(), Some("native-driver-label"));
    assert!(!serde_json::to_string(&result).unwrap().contains("private-sql-canary"));
    assert_ne!(row.timestamp_utc.as_deref(), Some(ev.observed_until.as_str()));
}
#[test]
fn selected_regular_xml_file_has_the_same_artifact_and_report_and_unknown_prefixes_never_become_healthy_absence() {
    let input = xml("2020-01-01T12:00:00Z");
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(input.as_bytes()).unwrap();
    file.flush().unwrap();
    let actual = analyze_file(file.path(), NativeLogFormat::MssqlExtendedEventsXml, Default::default()).unwrap();
    let expected = analyze(&input);
    assert_eq!(actual.input, expected.input);
    assert_eq!(actual.report, expected.report);
    assert_eq!(actual.native_events, expected.native_events);
    for bad in ["<events><event", "binary .xel is not XML", "<event name='not_supported' package='sqlserver'/>"] {
        let actual = analyze(bad);
        assert_eq!(actual.source.state, SourceState::Partial);
        assert!(!actual.is_read_complete());
        assert_eq!(actual.evidence.native_failures_count(), Some(0));
        assert_eq!(&actual.evidence.engine(), formats::EVENT_XML.engine);
        prepare_presentation(
            actual,
            &culprit_portable_roster::builtin_roster(),
            culprit_model::AdviceDisclosure::Redacted,
        )
        .unwrap();
    }
    let partial = analyze_bytes(
        input.as_bytes(),
        NativeLogFormat::MssqlExtendedEventsXml,
        NativeLogLimits {
            input_bytes: input.len() - 1,
            record_bytes: input.len() - 1,
            field_bytes: 128,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!partial.is_read_complete());
    assert_eq!(partial.input.limitation, Some(NativeLogProblem::InputLimit));
    assert_eq!(partial.input.sha256, digest(&input.as_bytes()[..input.len() - 1]));
    assert!(!serde_json::to_string(&actual).unwrap().contains(&file.path().display().to_string()));
}
#[test]
fn caller_drop_expiry_and_mid_read_cancellation_stop_the_existing_bounded_owner_before_publication() {
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT).unwrap();
    let handle = guard.handle();
    drop(guard);
    let result = analyze_file_with(
        Path::new("not-opened-private-path"),
        NativeLogFormat::MssqlExtendedEventsXml,
        Default::default(),
        &handle,
    )
    .unwrap_err();
    assert_eq!(result.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    let expired = OperationGuard::new(std::time::Duration::ZERO).unwrap();
    assert!(check(&expired.handle()).is_err());
    struct CancelRead {
        guard: Option<OperationGuard>,
        reads: usize,
    }
    impl Read for CancelRead {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.reads += 1;
            out[0] = b'<';
            self.guard.take();
            Ok(1)
        }
    }
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT).unwrap();
    let operation = guard.handle();
    let mut reader = CancelRead { guard: Some(guard), reads: 0 };
    assert!(read_bounded(&mut reader, 8192, &operation).is_err());
    assert_eq!(reader.reads, 1);
}

#[test]
fn supplied_xml_uses_the_original_callers_cancel_deadline_and_input_bounds() {
    let input = xml("2020-01-01T12:00:00Z");
    let guard = OperationGuard::new(LOG_IMPORT_TIMEOUT).unwrap();
    let operation = guard.handle();
    let actual =
        analyze_bytes_with(input.as_bytes(), NativeLogFormat::MssqlExtendedEventsXml, Default::default(), &operation)
            .unwrap();
    let expected = analyze(&input);
    assert_eq!(actual.input, expected.input);
    assert_eq!(actual.report, expected.report);
    assert_eq!(actual.native_events, expected.native_events);
    drop(guard);
    let error =
        analyze_bytes_with(input.as_bytes(), NativeLogFormat::MssqlExtendedEventsXml, Default::default(), &operation)
            .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    let expired = OperationGuard::new(std::time::Duration::ZERO).unwrap();
    let error = analyze_bytes_with(
        input.as_bytes(),
        NativeLogFormat::MssqlExtendedEventsXml,
        Default::default(),
        &expired.handle(),
    )
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::TimedOut)));
}

#[test]
fn binary_xel_intake_preserves_buffer_locations_unassigned_resource_and_rejects_xml_cross_presentation() {
    const SAMPLE_XEL: &[u8] =
        include_bytes!("../../../engines/mssql/portable/src/plan/test_support/mssql-events.sample.xel");
    let mut file =
        tempfile::Builder::new().prefix("production-db-name-must-not-bind-").suffix(".xel").tempfile().unwrap();
    file.write_all(SAMPLE_XEL).unwrap();
    file.flush().unwrap();

    let result = analyze_file(file.path(), NativeLogFormat::MssqlExtendedEventsXel, Default::default()).unwrap();
    assert_eq!(result.input.format, NativeLogFormat::MssqlExtendedEventsXel);
    assert!(result.input.complete);
    assert_eq!(result.input.sha256, digest(SAMPLE_XEL));
    let culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::ExtendedEvents(evidence)) =
        &result.evidence
    else {
        panic!()
    };
    assert!(evidence.resource.is_none());
    assert_eq!(evidence.source, "supplied-mssql-event-xel");
    // Sample contains 2 unsupported sql_batch_completed events alongside 4 supported events, so state is Partial.
    assert_eq!(result.source.state, SourceState::Partial);
    assert_eq!(evidence.observations.len(), 4);
    let events = result.native_events.as_ref().unwrap();
    assert_eq!(events.timeline.len(), 4);
    assert_eq!(events.deadlocks.len(), 1);
    assert_eq!(events.locations.len(), 4);
    assert_eq!(events.locations[0].buffer_offset, Some(0x5000));
    assert_eq!(events.locations[2].buffer_offset, Some(0x6000));
    assert_eq!(events.locations[3].buffer_offset, Some(0x7000));
    assert!(!serde_json::to_string(&result).unwrap().contains(&file.path().display().to_string()));
    assert!(!serde_json::to_string(&result).unwrap().contains("private-xel-error-canary"));

    // XML is never accepted on the binary .xel route, and binary .xel is never accepted on the XML route.
    let xml_as_xel = analyze_bytes(b"<events/>", NativeLogFormat::MssqlExtendedEventsXel, Default::default()).unwrap();
    assert_eq!(xml_as_xel.stopped, Some(NativeLogProblem::NativeShape));
    let xel_as_xml = analyze_bytes(SAMPLE_XEL, NativeLogFormat::MssqlExtendedEventsXml, Default::default()).unwrap();
    assert!(!xel_as_xml.is_read_complete());
    assert_eq!(xel_as_xml.evidence.native_failures_count(), Some(0));
}
