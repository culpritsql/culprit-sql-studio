use culprit_model::MeasurementScope;
use culprit_model::SourceOutcome;
use culprit_model::coverage::SourceState;
use culprit_model::t;
use culprit_mssql::memory_failures::MemoryFailureJsonDocument;
use culprit_mssql::memory_failures::MemoryFailureSnapshot;
use culprit_mssql::memory_failures::MssqlOutOfMemoryObservation;

fn explain(
    evidence: &MemoryFailureSnapshot,
    source: Option<&SourceOutcome>,
) -> culprit_model::Result<crate::RetainedFailureReport> {
    culprit_mssql::memory_failures::explain(
        evidence,
        source,
        crate::telemetry::diagnostic_original_input_qualification(None),
    )
}

fn observation(position: u32, cause: u8) -> MssqlOutOfMemoryObservation {
    MssqlOutOfMemoryObservation {
        position,
        event_time_without_offset: "2026-11-13T11:30:00.123".into(),
        oom_cause: cause,
        oom_cause_desc: "native-classification".into(),
        oom_factor: 11,
        oom_factor_desc: "native-internal-factor".into(),
        available_physical_memory_mb: -1,
        process_memory_usage_mb: i32::MAX,
        non_sos_memory_usage_mb: 64,
        committed_memory_target_mb: 1024,
        committed_memory_mb: 1000,
        allocation_potential_memory_mb: -1,
        initial_job_object_memory_limit_mb: None,
        current_job_object_memory_limit_mb: Some(0),
        possible_non_sos_leaked_memory_mb: None,
        oom_resource_pools: Some(MemoryFailureJsonDocument::from_raw("null").expect("native JSON null")),
        top_memory_clerks: Some(
            MemoryFailureJsonDocument::from_raw("{\"unrecognized-key\":\"raw-owned-once\"}").expect("opaque JSON"),
        ),
        top_resource_pools: None,
        possible_leaked_memory_clerks: None,
    }
}

fn evidence(observations: Vec<MssqlOutOfMemoryObservation>) -> MemoryFailureSnapshot {
    MemoryFailureSnapshot {
        source: "native-memory-failures".into(),
        observed_from: "2026-11-13T08:00:00Z".into(),
        observed_until: "2026-11-13T08:00:01Z".into(),
        scope: MeasurementScope::Server,
        resource: None,
        observations,
    }
}

fn source(evidence: &MemoryFailureSnapshot, state: SourceState) -> SourceOutcome {
    SourceOutcome { source: culprit_model::SourceId::parse(&evidence.source).unwrap(), state, reason: None }
}

#[test]
fn every_native_cause_selects_its_own_bounded_investigation_from_the_code_only() {
    let expected = [
        culprit_model::t!("view.memory_failures.cause.unknown.title"),
        culprit_model::t!("view.memory_failures.cause.in_memory.title"),
        culprit_model::t!("view.memory_failures.cause.engine.title"),
        culprit_model::t!("view.memory_failures.cause.os.title"),
        culprit_model::t!("view.memory_failures.cause.other_instances.title"),
        culprit_model::t!("view.memory_failures.cause.non_sos.title"),
        culprit_model::t!("view.memory_failures.cause.serverless.title"),
        culprit_model::t!("view.memory_failures.cause.sos.title"),
        culprit_model::t!("view.memory_failures.cause.shrink.title"),
        culprit_model::t!("view.memory_failures.cause.internal.title"),
        culprit_model::t!("view.memory_failures.cause.system.title"),
        culprit_model::t!("view.memory_failures.cause.grants.title"),
        culprit_model::t!("view.memory_failures.cause.replicas.title"),
    ];
    let evidence = evidence((0..=12).map(|code| observation(u32::from(code), code)).collect());
    let report = explain(&evidence, Some(&source(&evidence, SourceState::Collected))).expect("native observations");
    assert_eq!(report.entries.len(), expected.len());
    for (code, (entry, expected)) in report.entries.iter().zip(expected).enumerate() {
        assert_eq!(entry.position, code as u32);
        assert_eq!(entry.title, expected);
        assert!(!entry.explanation.is_empty());
        assert!(!entry.investigation.is_empty());
        assert!(!entry.verify.is_empty());
    }
    assert_eq!(report.source_state, Some(SourceState::Collected));
    assert!(report.limitations.iter().any(|text| text.contains("heuristic")));
    let serialized = serde_json::to_string(&report).expect("derived report");
    assert!(!serialized.contains("raw-owned-once"), "the report references raw rows instead of cloning their JSON");
    assert!(!serialized.contains("current database opportunity"));
}

#[test]
fn unknown_and_future_codes_cannot_inherit_a_cause_from_native_text_values_or_internal_factor() {
    let mut unknown = observation(0, 0);
    unknown.oom_cause_desc = "QUERY_MEMORY_GRANTS".into();
    unknown.oom_factor = 10;
    unknown.oom_factor_desc = "QUERY_MEM_QUEUE".into();
    let unknown_evidence = evidence(vec![unknown]);
    let report = explain(&unknown_evidence, None).expect("unknown is valid evidence");
    assert_eq!(report.entries[0].title, t!("view.memory_failures.cause.unknown.title"));
    let future = evidence(vec![observation(0, 255)]);
    let report = explain(&future, None).expect("unrecognized native code is retained");
    assert_eq!(report.entries[0].title, t!("view.memory_failures.cause.unrecognized.title"));
}

#[test]
fn duplicate_native_rows_preserve_positions_without_incident_count_or_utc_window_claims() {
    let mut first = observation(8, 11);
    // A native clock token can appear later than capture UTC: no offset was established.
    first.event_time_without_offset = "2099-01-01T00:00:00.003".into();
    let mut second = first.clone();
    second.position = 2;
    let evidence = evidence(vec![first, second]);
    let report = explain(&evidence, Some(&source(&evidence, SourceState::Collected))).expect("distinct frozen rows");
    assert_eq!(report.entries.iter().map(|entry| entry.position).collect::<Vec<_>>(), vec![8, 2]);
    assert!(report.summary.contains("2 retained observations"));
    assert!(report.limitations.iter().any(|text| text.contains("UTC offset")));
    assert!(report.limitations.iter().any(|text| text.contains("query owner")));
    let first = &evidence.observations[0];
    assert_eq!(first.available_physical_memory_mb, -1);
    assert_eq!(first.process_memory_usage_mb, i32::MAX);
}

#[test]
fn empty_partial_and_unavailable_reads_never_establish_failure_absence_or_current_pressure() {
    let empty = evidence(vec![]);
    for state in [SourceState::Empty, SourceState::Partial, SourceState::Unavailable, SourceState::NotApplicable] {
        let mut source = source(&empty, state);
        source.reason = Some(culprit_model::LocalizedText::engine("native source qualification"));
        let report = explain(&empty, Some(&source)).expect("empty source qualification");
        assert!(report.entries.is_empty());
        assert_eq!(report.source_state, Some(state));
        assert_eq!(report.source_reason.as_deref(), source.reason_text());
        let words = if state == SourceState::Empty { "doesn't record every one" } else { "does not establish" };
        assert!(report.summary.contains(words), "{state:?}: {}", report.summary);
    }
    let retained = evidence(vec![observation(0, 11)]);
    let report = explain(&retained, Some(&source(&retained, SourceState::Partial))).expect("partial positive evidence");
    assert_eq!(report.entries.len(), 1);
    assert!(report.limitations.iter().any(|text| text.contains("partly read")));
    let report = explain(&retained, None).expect("unknown qualification does not erase a positive observation");
    assert_eq!(report.source_state, None);
    assert!(report.limitations.iter().any(|text| text.contains("not established")));
}

#[test]
fn malformed_scope_generation_clock_or_source_cannot_be_rendered_as_qualified_evidence() {
    let mut invalid = evidence(vec![observation(0, 11)]);
    for state in [SourceState::Empty, SourceState::Unavailable, SourceState::NotApplicable] {
        assert!(explain(&invalid, Some(&source(&invalid, state))).is_err());
    }
    let mismatched = SourceOutcome {
        source: culprit_model::SourceId::parse("another-source").expect("a valid source identifier"),
        ..source(&invalid, SourceState::Collected)
    };
    assert!(explain(&invalid, Some(&mismatched)).is_err());
    invalid.observations.push(invalid.observations[0].clone());
    assert!(explain(&invalid, None).is_err(), "positions are capture-local keys and must be unique");
    invalid.observations.truncate(1);
    invalid.scope = MeasurementScope::Database;
    assert!(explain(&invalid, None).is_err(), "hosting-engine OOM cannot be assigned to the current database");
    invalid.scope = MeasurementScope::Server;
    invalid.observed_until = "2020-01-01T00:00:00Z".into();
    assert!(explain(&invalid, None).is_err());
}

#[test]
fn public_pipeline_preserves_the_captured_custom_sources_partial_qualification() {
    let captured = evidence(vec![observation(0, 11)]);
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    culprit_mssql::facts::scan::set_memory_failures(&mut snapshot, Some(captured.clone())).unwrap();
    let mut custom = source(&captured, SourceState::Partial);
    custom.reason = Some(culprit_model::LocalizedText::engine("bounded native read was partial"));
    snapshot.sources = vec![custom.clone()];
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    let memory =
        crate::test_support::memory_failures(&report.sections).expect("same pure view in the ordinary pipeline");
    assert_eq!(memory.source_state, Some(SourceState::Partial));
    assert_eq!(memory.source_reason.as_deref(), custom.reason_text());
    assert_eq!(memory.entries[0].position, 0);
    assert_eq!(culprit_mssql::facts::scan::memory_failures(&report.snapshot), Some(&captured));
}

#[test]
fn malformed_native_capture_withholds_only_its_derived_view_and_retains_raw_evidence_with_a_localized_note() {
    let mut captured = evidence(vec![observation(0, 11)]);
    captured.observed_until = "2020-01-01T00:00:00Z".into();
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MSSQL);
    culprit_mssql::facts::scan::set_memory_failures(&mut snapshot, Some(captured.clone())).unwrap();
    let canonical = SourceOutcome {
        source: culprit_model::SourceId::parse(culprit_mssql::read_sources::resources::MEMORY_FAILURES.id)
            .expect("a valid source identifier"),
        state: SourceState::Collected,
        reason: None,
    };
    snapshot.sources = vec![source(&captured, SourceState::Collected), canonical.clone()];
    let report = {
        let roster = culprit_portable_roster::builtin_subset(&[snapshot.server.engine.clone()]).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
    };
    assert!(crate::test_support::memory_failures(&report.sections).is_none());
    assert_eq!(culprit_mssql::facts::scan::memory_failures(&report.snapshot), Some(&captured));
    let custom =
        report.snapshot.sources.iter().find(|source| *source.source == *captured.source).expect("actual source");
    assert_eq!(custom.state, SourceState::Unavailable);
    assert_eq!(custom.reason_text(), Some(t!("view.memory_failures.invalid_capture").as_str()));
    assert!(custom.reason.as_ref().and_then(culprit_model::LocalizedText::source).is_some());
    assert!(report.snapshot.sources.contains(&canonical), "another source must not be overwritten");
    assert!(report.snapshot.notes.iter().any(|note| {
        note.collector == captured.source
            && note.message.text() == t!("view.memory_failures.invalid_capture")
            && matches!(&note.message.source().cloned(), Some(culprit_model::i18n::Message::Catalog { key, .. }) if key == "view.memory_failures.invalid_capture")
    }));
}

#[test]
fn saved_memory_failure_requires_the_observed_native_clock_and_document_qualification() {
    let roster = culprit_portable_roster::builtin_roster();
    let original = evidence(vec![observation(0, 11)]);
    let restored: MemoryFailureSnapshot = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    roster.admit_value(&restored).unwrap();
    assert_eq!(explain(&original, None).unwrap().entries, explain(&restored, None).unwrap().entries);

    let mut invalid_clock = restored.clone();
    invalid_clock.observations[0].event_time_without_offset.push('Z');
    assert!(roster.admit_value(&invalid_clock).is_err());
    assert!(explain(&invalid_clock, None).is_err());

    let mut changed_qualification = restored;
    changed_qualification.observations[0].oom_resource_pools.as_mut().unwrap().qualification =
        culprit_mssql::memory_failures::MemoryFailureJsonQualification::Unparsed;
    assert!(roster.admit_value(&changed_qualification).is_err());
    assert!(explain(&changed_qualification, None).is_err());
}
