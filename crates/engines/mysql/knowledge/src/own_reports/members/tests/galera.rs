use super::*;
use crate::galera::MARIADB_GALERA_FIELDS;
use culprit_model::{Counter, NativeIdentity, SharedResourceKind, SourceState, error::ErrorCode, format};

fn point() -> MariadbGaleraPoint {
    MariadbGaleraPoint {
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        available_variables: MARIADB_GALERA_FIELDS.map(str::to_owned).into(),
        ready: Some(true),
        connected: Some(true),
        component_status: Some("Primary".into()),
        local_state: Some("4".into()),
        local_state_comment: Some("Synced".into()),
        cluster_size: Some(Counter::new(3)),
        cluster_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        local_state_uuid: Some("aaaaaaaa-0000-4000-8000-000000000001".into()),
        node_uuid: Some("bbbbbbbb-0000-4000-8000-000000000002".into()),
        receive_queue: Some(Counter::new(2)),
        send_queue: Some(Counter::new(3)),
        certification_failures: Some(Counter::new(9_007_199_254_740_993)),
        applier_aborts: Some(Counter::new(7)),
        replays: Some(Counter::new(11)),
        local_commits: Some(Counter::new(u64::MAX)),
        paused_fraction: Some("0.125000".into()),
        paused_nanoseconds: Some(Counter::new(123_456_789)),
    }
}

fn row(point: MariadbGaleraPoint) -> Row {
    Row {
        source: ObservedSourceId::new(MARIADB_GALERA_SOURCE),
        key: point.key().unwrap(),
        fact: Fact::MariadbGalera(Box::new(point)),
    }
}

fn capture(point: MariadbGaleraPoint) -> Capture {
    Capture {
        context: context(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("mariadb-server-uid"),
            native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
        }),
        source: MARIADB_GALERA_SOURCE,
        dataset: MysqlCaptureDataset::Galera,
        scope: Fact::GaleraScope {
            metadata: Box::new(MariadbGaleraMetadata {
                observed_at: "2020-01-01T00:00:00Z".into(),
                enabled: Some(true),
            }),
        },
        sources: vec![StateSourceCoverage::collected(MARIADB_GALERA_SOURCE.into(), 1)],
        records: 1,
        rows: vec![row(point)],
    }
}

fn enabled(capture: &mut Capture, enabled: Option<bool>) {
    let Fact::GaleraScope { metadata } = &mut capture.scope else { panic!() };
    metadata.enabled = enabled;
}

#[test]
fn a_capture_says_itself_which_read_it_is_and_what_it_recorded() {
    refuses_what_only_a_capture_says::<GaleraReport>(&capture(point()));
}

#[test]
fn current_queues_and_wide_independent_totals_remain_visible_without_rate_or_cause() {
    let report = capture(point()).report::<GaleraReport>(true).unwrap();
    assert_eq!(report.observed_rows, 1);
    assert_eq!(report.native_rows, Some(1));
    assert_eq!(report.entries[0].scope, MeasurementScope::Server);
    let entry = &report.entries[0];
    assert_eq!(entry.groups[0].fields[0].value.as_deref(), Some("2"));
    assert_eq!(entry.groups[1].fields[0].value.as_deref(), Some(format::digits("9007199254740993".into()).as_str()));
    assert_eq!(
        entry.groups[1].fields[3].value.as_deref(),
        Some(format::digits("18446744073709551615".into()).as_str())
    );
    assert_eq!(entry.groups[1].fields[5].value.as_deref(), Some(format::digits("0.125000".into()).as_str()));
    assert!(entry.session.is_none());
    assert!(report.original.as_ref().unwrap().context.target.database().is_none());
    assert!(report.limitations.contains(&t!("view.galera.reset")));
    assert!(report.limitations.contains(&t!("view.galera.non_atomic")));
}
#[test]
fn native_null_absent_and_known_zero_are_distinct_without_health_from_zero() {
    let mut point = point();
    point.receive_queue = Some(Counter::new(0));
    point.certification_failures = None;
    point.available_variables.retain(|name| name != "wsrep_local_send_queue");
    point.send_queue = None;
    let mut capture = capture(point);
    capture.sources[0] = StateSourceCoverage::observed(MARIADB_GALERA_SOURCE.into(), 1, false);
    let report = capture.report::<GaleraReport>(true).unwrap();
    let entry = &report.entries[0];
    assert_eq!(entry.groups[0].fields[0].value.as_deref(), Some("0"));
    assert_eq!(entry.groups[0].fields[1].value.as_deref(), Some(t!("view.galera.variable_absent").as_str()));
    assert_eq!(entry.groups[1].fields[0].value, None);
    assert_eq!(entry.explanation, t!("view.galera.node_context"));
    assert_eq!(report.sources[0].state, SourceState::Partial);
    assert!(report.limitations.contains(&t!("view.galera.partial")));
}
#[test]
fn disabled_or_denied_preserves_native_metadata_without_a_healthy_empty_or_rows() {
    for denied in [false, true] {
        let mut capture = capture(point());
        let row = capture.rows.pop().unwrap();
        capture.records = 0;
        enabled(&mut capture, Some(denied));
        capture.sources[0] = if denied {
            StateSourceCoverage::unavailable(MARIADB_GALERA_SOURCE.into(), ErrorCode::PermissionDenied, None)
        } else {
            StateSourceCoverage::not_applicable(MARIADB_GALERA_SOURCE.into())
        };
        let result = capture.report::<GaleraReport>(true).unwrap();
        assert!(result.entries.is_empty());
        assert!(result.original.is_some());
        assert_ne!(result.sources[0].state, SourceState::Empty);
        assert_eq!(result.summary, if denied { t!("view.galera.no_status") } else { t!("view.galera.disabled") });
        capture.rows.push(row);
        assert!(capture.report::<GaleraReport>(false).is_err());
    }
}
#[test]
fn partial_missing_rows_remain_unknown_and_duplicate_or_foreign_originals_cannot_borrow_authority() {
    let original = capture(point());
    let without_its_row = Capture { rows: vec![], ..original.clone() };
    let incomplete = without_its_row.report::<GaleraReport>(false).unwrap();
    assert!(incomplete.entries.is_empty());
    assert_eq!(incomplete.native_rows, Some(1));
    assert_eq!(incomplete.sources[0].state, SourceState::Partial);
    assert!(without_its_row.report::<GaleraReport>(true).is_err());
    let twice = Capture { rows: vec![row(point()), row(point())], ..original.clone() };
    assert!(twice.report::<GaleraReport>(false).is_err());
    let mut foreign = original;
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut foreign.context.partition else { panic!() };
    member.native.id = "other-member".into();
    assert!(foreign.report::<GaleraReport>(true).is_err());
    let mut clock = point();
    clock.observed_until = "2020-01-01T00:00:02Z".into();
    assert!(capture(clock).report::<GaleraReport>(true).is_err());
}

/// What one node can answer. Nothing of it may look like something else to a reader.
fn answers() -> Vec<(&'static str, Capture)> {
    let changed = |change: &dyn Fn(&mut MariadbGaleraPoint)| {
        let mut point = point();
        change(&mut point);
        capture(point)
    };
    let without_status = |coverage: StateSourceCoverage, configured: Option<bool>| {
        let mut capture = Capture { rows: vec![], records: 0, sources: vec![coverage], ..capture(point()) };
        enabled(&mut capture, configured);
        capture
    };
    let partial = StateSourceCoverage::observed(MARIADB_GALERA_SOURCE.into(), 1, false);
    let unread = |error| StateSourceCoverage::unavailable(MARIADB_GALERA_SOURCE.into(), error, None);
    let mut missing_variable = changed(&|point| {
        point.available_variables.retain(|name| name != "wsrep_local_send_queue");
        point.send_queue = None;
    });
    missing_variable.sources = vec![partial.clone()];
    vec![
        ("queued", capture(point())),
        ("zero", changed(&|point| point.receive_queue = Some(Counter::new(0)))),
        ("null", changed(&|point| point.receive_queue = None)),
        ("missing variable", missing_variable),
        ("partial", Capture { sources: vec![partial], ..capture(point()) }),
        ("disabled", without_status(StateSourceCoverage::not_applicable(MARIADB_GALERA_SOURCE.into()), Some(false))),
        ("denied", without_status(unread(ErrorCode::PermissionDenied), Some(true))),
        ("unsupported", without_status(unread(ErrorCode::Unsupported), Some(true))),
    ]
}

#[test]
fn canonical_member_state_exact_wide_totals_queues_and_next_steps_are_bounded_without_native_proof_payloads() {
    let report = capture(point()).report::<GaleraReport>(true).unwrap();
    let text = text(&report);
    assert!(text.contains(report.title.as_str()));
    assert!(text.contains(report.entries[0].explanation.as_str()));
    assert!(text.contains(&format::digits("9007199254740993".into())));
    for limitation in &report.limitations {
        assert!(text.contains(limitation));
    }
    assert!(text.contains("2020-01-01T00:00:00Z"));
    assert!(text.chars().count() < 8192);
    withholds_native_names(&text);
}

#[test]
fn independent_denied_partial_native_null_and_zero_remain_distinct_in_every_shown_report() {
    for (case, capture) in answers() {
        let report = capture.report::<GaleraReport>(true).unwrap();
        for outcome in &report.sources {
            if let Some(reason) = &outcome.reason {
                assert!(reason.source().is_some(), "the reason must come from the catalog ({case})");
            }
        }
        let value = shown(&report, redacted());
        assert_eq!(value["sources"], serde_json::to_value(&report.sources).unwrap(), "{case}");
        assert_eq!(value["read_complete"], true, "{case}");
        assert_eq!(value["native_rows"], report.native_rows.unwrap(), "{case}");
        assert_eq!(value["original_read_bounds"]["from"], "2020-01-01T00:00:00Z", "{case}");
        withholds_native_names(&value.to_string());
        assert!(!value.to_string().contains("iFL88RG7XPipmQ5HOnA9iLqJw6w="), "{case}");
        let queue = &value["entries"][0]["groups"][0]["fields"][0]["value"];
        let failures = &value["entries"][0]["groups"][1]["fields"][0]["value"];
        match case {
            "queued" => assert_eq!(*failures, format::digits("9007199254740993".into())),
            "zero" => assert_eq!(*queue, "0"),
            "null" => assert!(queue.is_null()),
            "disabled" | "denied" | "unsupported" => assert!(value["entries"].as_array().unwrap().is_empty(), "{case}"),
            _ => assert_eq!(value["entries"].as_array().unwrap().len(), 1, "{case}"),
        }
    }
}

#[test]
fn unavailable_original_does_not_regain_clock_identity_or_zero_count_in_compact_output() {
    let value = shown(&GaleraReport::unavailable(&culprit_model::message!("view.galera.invalid")), redacted());
    assert!(value["original_read_bounds"].is_null());
    assert!(value["native_rows"].is_null());
    assert!(value["entries"].as_array().unwrap().is_empty());
    assert_eq!(value["sources"][0]["state"], "unavailable");
}

#[test]
fn native_component_text_is_escaped_without_mutating_the_original_derived_report() {
    let mut report = capture(point()).report::<GaleraReport>(true).unwrap();
    let field = report.entries[0].fields.iter_mut().find(|field| field.key == "wsrep_cluster_status").unwrap();
    field.value = Some("component\n\u{1b}[31m🌿".into());
    let original = serde_json::to_value(&report).unwrap();
    let text = text(&report);
    assert!(!text.contains("component\n"));
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains("component\\n"));
    assert_eq!(serde_json::to_value(&report).unwrap(), original);
}

#[test]
fn shared_output_projects_only_declared_fields_and_keeps_native_group_order() {
    let mut report = capture(point()).report::<GaleraReport>(true).unwrap();
    let entry = &mut report.entries[0];
    let unknown = ReplicationField {
        key: "unregistered".into(),
        label: "Unregistered native field".into(),
        value: Some("private-field-canary".into()),
    };
    entry.fields.push(unknown.clone());
    entry.groups[0].fields.push(unknown);
    let value = shown(&report, redacted());
    let fields = value["entries"][0]["fields"].as_array().unwrap();
    let keys = fields.iter().map(|field| field["key"].as_str().unwrap()).collect::<Vec<_>>();
    assert_eq!(
        keys,
        [
            "wsrep_ready",
            "wsrep_connected",
            "wsrep_cluster_status",
            "wsrep_local_state",
            "wsrep_local_state_comment",
            "wsrep_cluster_size",
        ]
    );
    let queues = value["entries"][0]["groups"][0]["fields"].as_array().unwrap();
    assert_eq!(queues.len(), 2);
    assert_eq!(queues[0]["key"], "wsrep_local_recv_queue");
    assert_eq!(queues[1]["key"], "wsrep_local_send_queue");
    assert!(!value.to_string().contains("private-field-canary"));
    assert!(!text(&report).contains("private-field-canary"));
}
