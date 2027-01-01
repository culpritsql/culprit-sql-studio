use super::{super::FleetResourceQuery, *};
use culprit_protocol::{PublishedResourceRequest, PublishedResourceWindow, WarehouseFleetRequest};
use serde_json::json;
fn contract() -> Contract {
    Contract::new("pipeline".into(), "shard".into(), "test:warehouse".into(), "a".repeat(64)).unwrap()
}
fn request() -> PublishedResourceQuery {
    PublishedResourceQuery {
        selection: PublishedResourceRequest {
            as_of: "2026-11-22T12:00:00Z".into(),
            window: None,
            after: None,
            page_rows: 2,
        },
        recovery_store_id: "b".repeat(64),
        database: None,
        servers: vec![],
        clock: PublishedResourceClock::Acquisition,
        content: PublishedResourceContent::All,
        rules: crate::analytical::test_support::reader_rules(),
    }
}
fn values(n: u32) -> Map<String, Value> {
    json!({"ResourceId":format!("{n:064x}"),"SourceId":"c".repeat(64),"RangeId":"d".repeat(64),
        "DatabaseSelector":"a".repeat(64),"IntervalFrom":null,"IntervalUntil":null,"LogicalSourceId":"e".repeat(64),"ManifestSha256":"f".repeat(64),"ResourceKind":"database",
        "ContractId":contract().id().unwrap(),"SchemaDigest":contract().schema_digest(),"RecoveryStoreId":request().recovery_store_id,
        "CollectedFrom":"2026-11-22T10:00:00Z","CollectedUntil":"2026-11-22T10:00:01Z"}).as_object().unwrap().clone()
}
fn hint(n: u32) -> PublishedResourceHint {
    PublishedResourceHint::from_values(&contract(), &request(), request().targets(), &values(n)).unwrap()
}
#[test]
fn resource_lookahead_cursor_keeps_original_last_returned_position_and_charges_all_candidates() {
    let first = page(&contract(), &request(), Listed::of(vec![hint(1), hint(2), hint(3)], 2)).unwrap();
    assert_eq!(first.candidates.len(), 2);
    assert_eq!(first.charged_candidate_rows, 3);
    let mut next = request();
    next.selection.after = first.next;
    assert_eq!(next.selection.after.as_ref().unwrap().position, hint(2).position);
    assert!(page(&contract(), &next, Listed::of(vec![hint(3)], 2)).unwrap().next.is_none());
    assert!(page(&contract(), &next, Listed::of(vec![hint(2)], 2)).is_err());
    assert!(page(&contract(), &request(), Listed::of(vec![hint(2), hint(1)], 2)).is_err());
}
#[test]
fn resource_cursor_cannot_cross_namespace_contract_cutoff_or_window() {
    let cursor = page(&contract(), &request(), Listed::of(vec![hint(1), hint(2), hint(3)], 2)).unwrap().next;
    let mut selected = request();
    selected.selection.after = cursor;
    assert!(selected.validate(&contract()).is_ok());
    selected.recovery_store_id = "c".repeat(64);
    assert!(selected.validate(&contract()).is_err());
    selected.recovery_store_id = request().recovery_store_id;
    selected.selection.as_of = "2026-11-22T13:00:00Z".into();
    assert!(selected.validate(&contract()).is_err());
    selected.selection.as_of = request().selection.as_of;
    selected.selection.window =
        Some(PublishedResourceWindow { from: "2026-11-22T10:00:00Z".into(), until: "2026-11-22T11:00:00Z".into() });
    assert!(selected.validate(&contract()).is_err());
    selected.selection.window = None;
    let other = Contract::new("other".into(), "shard".into(), "test:warehouse".into(), "a".repeat(64)).unwrap();
    assert!(selected.validate(&other).is_err());
}
#[test]
fn publication_hints_refuse_foreign_non_database_future_unknown_clock_and_malformed_keys() {
    for (key, value) in [
        ("ContractId", json!("a".repeat(64))),
        ("SchemaDigest", json!("b".repeat(64))),
        ("RecoveryStoreId", json!("c".repeat(64))),
        ("ResourceKind", json!("instance")),
        ("ResourceId", json!("label")),
        ("CollectedUntil", json!("2026-11-22T12:00:00.000000001Z")),
        ("CollectedFrom", json!("2026-11-22T10:00:00")),
    ] {
        let mut candidate = values(1);
        candidate.insert(key.into(), value);
        assert!(
            PublishedResourceHint::from_values(&contract(), &request(), request().targets(), &candidate).is_err(),
            "{key}"
        );
    }
}
#[test]
fn a_list_has_only_databases_and_a_selector_also_finds_a_server() {
    let mut server = values(1);
    server.insert("ResourceKind".into(), json!("instance"));
    let mut request = request();
    let is_found = |request: &PublishedResourceQuery, row: &Map<String, Value>| {
        PublishedResourceHint::from_values(&contract(), request, request.targets(), row).is_ok()
    };
    assert!(!is_found(&request, &server));
    request.database = Some(IncidentDatabaseSelector::from_key(server["DatabaseSelector"].as_str().unwrap()).unwrap());
    assert!(is_found(&request, &server));
    server.insert("DatabaseSelector".into(), Value::Null);
    assert!(!is_found(&request, &server), "nobody can tell whose it is");
}
#[test]
fn an_overview_has_only_databases_and_a_name_also_finds_a_server() {
    let mut server = values(1);
    server.insert("ResourceKind".into(), json!("instance"));
    let is_found = |name: Option<&str>, row: &Map<String, Value>| {
        let query = FleetResourceQuery {
            selection: WarehouseFleetRequest { as_of: request().selection.as_of, ..Default::default() },
            recovery_store_id: request().recovery_store_id,
            name: name.map(str::to_owned),
            content: PublishedResourceContent::All,
            rules: request().rules,
        };
        query.hint_from_values(&contract(), row).is_ok()
    };
    assert!(is_found(None, &values(1)));
    assert!(!is_found(None, &server));
    assert!(is_found(Some("shop-primary"), &values(1)));
    assert!(is_found(Some("shop-primary"), &server));
}
#[test]
fn the_servers_of_a_database_are_asked_for_with_it_and_at_most_eight() {
    let selector = |n: usize| IncidentDatabaseSelector::from_key(&format!("{n:064x}")).unwrap();
    let is_accepted = |database: Option<usize>, servers: usize| {
        let query = PublishedResourceQuery {
            database: database.map(selector),
            servers: (1..=servers).map(selector).collect(),
            ..request()
        };
        query.validate(&contract()).is_ok()
    };
    assert!(is_accepted(Some(0), 0));
    assert!(is_accepted(Some(0), 1));
    assert!(is_accepted(Some(0), 8));
    assert!(!is_accepted(Some(0), 9));
    assert!(is_accepted(None, 0));
    assert!(!is_accepted(None, 1), "nobody said whose servers these are");
}
#[test]
fn resource_page_reserves_lookahead_without_inventing_a_native_population() {
    assert!(request().within_budget(&contract(), EvidenceReadBudget { max_rows: 1, ..Default::default() }).is_err());
    assert_eq!(
        request()
            .within_budget(&contract(), EvidenceReadBudget { max_rows: 2, page_rows: 1, ..Default::default() })
            .unwrap()
            .selection
            .page_rows,
        1
    );
    let empty = page(&contract(), &request(), Listed::of(vec![], 2)).unwrap();
    assert!(empty.candidates.is_empty() && empty.next.is_none());
    assert_eq!(empty.metrics.selected_rows, 0);
}

#[test]
fn native_window_discovery_keeps_late_history_empty_analysis_and_unplaced_context_without_borrowing_acquisition_time() {
    let mut request = request();
    let database = IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap();
    request.database = Some(database.clone());
    request.clock = PublishedResourceClock::NativeWindowCandidates;
    request.selection.window =
        Some(PublishedResourceWindow { from: "2020-01-01T12:00:00Z".into(), until: "2020-01-01T13:00:00Z".into() });
    let mut row = values(1);
    row.insert("DatabaseSelector".into(), json!(database.key()));
    row.insert("IntervalFrom".into(), json!("2020-01-01T12:00:00Z"));
    row.insert("IntervalUntil".into(), json!("2020-01-01T13:00:00Z"));
    assert!(
        PublishedResourceHint::from_values(&contract(), &request, request.targets(), &row).is_ok(),
        "acquired in2026, native interval2020"
    );
    request.clock = PublishedResourceClock::Acquisition;
    assert!(PublishedResourceHint::from_values(&contract(), &request, request.targets(), &row).is_err());
    request.clock = PublishedResourceClock::NativeWindowCandidates;
    row.insert("IntervalFrom".into(), Value::Null);
    row.insert("IntervalUntil".into(), Value::Null);
    assert!(
        PublishedResourceHint::from_values(&contract(), &request, request.targets(), &row).is_ok(),
        "empty Gold/unplaced context stays a candidate, not an evaluated native window"
    );
    row.insert("DatabaseSelector".into(), json!("b".repeat(64)));
    assert!(PublishedResourceHint::from_values(&contract(), &request, request.targets(), &row).is_err());
}
#[test]
fn native_selection_cursor_binds_database_and_clock_and_still_charges_lookahead() {
    let mut request = request();
    request.database = Some(IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap());
    let mut hints = vec![hint(1), hint(2), hint(3)];
    for hint in &mut hints {
        hint.database = request.database.clone();
    }
    request.selection.after = page(&contract(), &request, Listed::of(hints, 2)).unwrap().next;
    assert!(request.validate(&contract()).is_ok());
    request.database = Some(IncidentDatabaseSelector::from_key(&"b".repeat(64)).unwrap());
    assert!(request.validate(&contract()).is_err());
    request.database = Some(IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap());
    request.clock = PublishedResourceClock::NativeWindowCandidates;
    request.selection.window =
        Some(PublishedResourceWindow { from: "2020-01-01T12:00:00Z".into(), until: "2020-01-01T13:00:00Z".into() });
    assert!(request.validate(&contract()).is_err());
    request.selection.after = None;
    assert!(request.validate(&contract()).is_ok());
    request.database = None;
    assert!(request.validate(&contract()).is_err(), "conservative native search requires one selected route");
}

#[test]
fn derived_header_selection_is_protocol_typed_and_cursor_bound_without_changing_all_reader_defaults() {
    let all = request();
    let mut selected = all.clone();
    selected.content = PublishedResourceContent::DerivedDiagnosis;
    assert_ne!(all.key(&contract()).unwrap(), selected.key(&contract()).unwrap());
    assert!(!selected.content.accepts_publication(&values(1)));
    let mut derived = values(1);
    derived.insert("SourceDescription".into(), json!({"observation":{"kind":"derived-diagnosis"}}));
    let candidate = PublishedResourceHint::from_values(&contract(), &selected, selected.targets(), &derived).unwrap();
    let at = |resource: u32| {
        let mut hint = candidate.clone();
        hint.position.resource_id = format!("{resource:064x}");
        hint
    };
    let listed = Listed::of(vec![at(1), at(2), at(3)], 2);
    let result = page(&contract(), &selected, listed).unwrap();
    let mut foreign_content = all;
    foreign_content.selection.after = result.next;
    assert!(foreign_content.validate(&contract()).is_err());
    let mut ordinary = derived.clone();
    ordinary["SourceDescription"] = json!({"observation":{"kind":"query-history"}});
    assert!(PublishedResourceHint::from_values(&contract(), &selected, selected.targets(), &ordinary).is_err());
    assert!(request().content.accepts_publication(&ordinary));
}

#[test]
fn window_parts_require_a_database_a_window_and_a_bounded_set_of_catalog_times() {
    use crate::analytical::evidence::WindowPartsQuery;
    let mut query = WindowPartsQuery {
        window: request(),
        catalogs_as_of: vec![culprit_model::UtcInstant::parse("2026-11-22T11:00:00Z").unwrap()],
    };
    let interval =
        PublishedResourceWindow { from: "2026-11-22T10:00:00Z".into(), until: "2026-11-22T11:00:00Z".into() };
    let database = IncidentDatabaseSelector::from_key(&"a".repeat(64)).unwrap();
    let accepted = |q: &WindowPartsQuery| q.validate(&contract()).is_ok();
    assert!(!accepted(&query));
    query.window.database = Some(database.clone());
    assert!(!accepted(&query));
    query.window.selection.window = Some(interval);
    query.window.database = None;
    assert!(!accepted(&query));
    query.window.database = Some(database);
    assert!(accepted(&query));
    let time = query.catalogs_as_of.pop().unwrap();
    assert!(!accepted(&query));
    query.catalogs_as_of = vec![time.clone(); culprit_protocol::MAX_COLLECTED_WINDOW_INPUTS];
    assert!(accepted(&query));
    query.catalogs_as_of.push(time);
    assert!(!accepted(&query));
}

#[test]
fn the_warehouse_uses_only_the_week_of_arrivals_before_the_window_to_estimate_delay() {
    use crate::analytical::test_support::window_arrival;
    let mut query = request();
    query.selection.window =
        Some(PublishedResourceWindow { from: "2026-11-22T10:00:00Z".into(), until: "2026-11-22T11:00:00Z".into() });
    let interval = |day: u32| {
        let mut record = values(day);
        record.insert("SourceDescription".into(), json!({"observation":{"kind":"query-history"}}));
        record.insert("IntervalFrom".into(), json!(format!("2026-11-{day}T08:00:00Z")));
        record.insert("IntervalUntil".into(), json!(format!("2026-11-{day}T09:00:00Z")));
        record.insert("CollectedUntil".into(), json!(format!("2026-11-{day}T10:00:00Z")));
        record
    };
    let page = window_arrival(&[interval(14), interval(15)], &query);
    let known = super::super::window_arrival::decode(&page.rows[0]).unwrap();
    assert_eq!(known.history.len(), 1);
    assert_eq!(known.history[0].until, culprit_model::UtcInstant::parse("2026-11-15T09:00:00Z").unwrap());
}

#[test]
fn a_publication_hint_cannot_turn_an_observation_into_a_diagnosis() {
    use crate::analytical::publication::PublishedSource;
    use culprit_model::SourceContinuity;
    use culprit_protocol::{
        DatasetFields, SourcePartition, StateSnapshotDescription, source_observation::SourceObservationEnvelope,
    };

    type Observation<'a> = SourceObservationEnvelope<'a, DatasetFields<()>, ()>;
    struct Publication<'a>(Observation<'a>);
    impl PublishedSource for Publication<'_> {
        type NativeDataset = ();
        type DiagnosticScope = ();

        fn observation_envelope(&self) -> Observation<'_> {
            self.0
        }
        fn source_name(&self) -> &str {
            "fixture"
        }
        fn continuity(&self) -> &SourceContinuity {
            &SourceContinuity::Unverified
        }
        fn partition(&self) -> &SourcePartition {
            &SourcePartition::Target
        }
    }

    let analysis = crate::analytical::test_support::diagnosis();
    let snapshot = StateSnapshotDescription {
        dataset: DatasetFields::Tables,
        observed_from: analysis.observed_from.clone(),
        observed_until: analysis.observed_until.clone(),
        records: 0,
        sources: vec![],
    };
    let original = Publication(Observation::StateSnapshot(&snapshot));
    let derived = Publication(Observation::DerivedDiagnosis(&analysis));
    for content in [PublishedResourceContent::DerivedDiagnosis, PublishedResourceContent::EarlyWarnings] {
        assert!(content.accepts_source(&derived));
        assert!(!content.accepts_source(&original));
    }
    let logged = StateSnapshotDescription { dataset: DatasetFields::NativeFailures, ..snapshot.clone() };
    let logged = Publication(Observation::StateSnapshot(&logged));
    let of_a_log = |source: &Publication<'_>| PublishedResourceContent::LoggedFailures.accepts_source(source);
    assert_eq!([&original, &derived, &logged].map(of_a_log), [false, false, true]);

    use culprit_model::{
        StateSourceCoverage,
        coverage::{SkippedEntries, UnreadFiles, UnreadLog},
    };
    let earlier = UnreadFiles { earlier_run: 1, ..UnreadFiles::default() };
    let without_zone = UnreadFiles { without_zone: 2, ..earlier.clone() };
    let unusable = Some(UnreadFiles { earlier_run: 0, ..without_zone.clone() });
    let skipped = UnreadFiles { skipped: Some(SkippedEntries::default()), ..UnreadFiles::default() };
    for (failures, left_out, found, entries) in [
        (0, None, false, None),
        (0, Some(earlier), false, None),
        (3, None, true, None),
        (0, Some(without_zone.clone()), false, unusable.clone()),
        (3, Some(without_zone), true, unusable),
        (0, Some(skipped.clone()), false, Some(skipped)),
    ] {
        let source = StateSourceCoverage::collected("native-failures".into(), failures);
        let source = source.with_unread_log(left_out.clone().map(UnreadLog::Files));
        let read = StateSnapshotDescription {
            dataset: DatasetFields::NativeFailures,
            records: failures,
            sources: vec![source],
            ..snapshot.clone()
        };
        let of_kind = |kind: &str| {
            let description = json!({"observation": {"kind": kind, "data": {"snapshot": &read}}});
            json!({"SourceDescription": description}).as_object().unwrap().clone()
        };
        let (published, polled) = (of_kind("file-feed"), of_kind("snapshot"));
        let original = Publication(Observation::StateSnapshot(&read));
        for (content, is_wanted) in [
            (PublishedResourceContent::LoggedFailures, true),
            (PublishedResourceContent::FoundFailures, found),
            (PublishedResourceContent::MissingEntries, entries.is_some()),
        ] {
            assert_eq!(content.accepts_publication(&published), is_wanted, "{content:?} {left_out:?}");
            assert_eq!(content.accepts_source(&original), is_wanted, "{content:?} {left_out:?}");
            assert!(!content.accepts_publication(&polled), "a poll is no log");
        }
        let told = PublishedLogRead::of_publication(&published["SourceDescription"]);
        assert_eq!(told, Some(PublishedLogRead { failures, missing: entries }));
        assert_eq!(PublishedLogRead::of_publication(&polled["SourceDescription"]), None);
    }
    let broken = json!({"SourceDescription": {"observation": {"kind": "file-feed"}}}).as_object().unwrap().clone();
    assert!(PublishedResourceContent::LoggedFailures.accepts_publication(&broken));
    for content in [PublishedResourceContent::FoundFailures, PublishedResourceContent::MissingEntries] {
        assert!(
            !content.accepts_publication(&broken)
                && !content.accepts_source(&Publication(Observation::StateSnapshot(&snapshot)))
        );
    }
}
