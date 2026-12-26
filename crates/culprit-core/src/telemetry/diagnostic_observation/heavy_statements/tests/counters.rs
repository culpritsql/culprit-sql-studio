//! The counters that a server keeps itself have the same incidents. Each of their captures names the run of the server that
//! it read, and an incident goes on in the next one.
use super::{Captured, ORDERS, heavy, hour_of_day, query, reopened};
use crate::telemetry::DiagnosticRecoveryProof;
use crate::{
    ObservationBody,
    telemetry::{DiagnosticEpisode, ExportedRecord, OriginalEvidence, SourceObservation, TelemetryRecord},
    test_support::captures,
};
use culprit_model::{
    CaptureIdentity, CaptureRevision, DatabaseIdentity, Digest, SharedResourceIdentity, StateSourceCoverage,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit, StatementCounter},
};
use culprit_mysql_knowledge::{instance::resource, reads::Flavor};
use culprit_postgres_knowledge::instance::endpoint;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, RecordedHour, SourcePartition,
};
use culprit_yugabyte_knowledge::statements::node_member;

/// Two servers of each engine that counts its own hours. The second one answers at the address of the first.
fn servers() -> [[SharedResourceIdentity; 2]; 5] {
    let uuid = |end: &str| resource(Flavor::Mysql, &format!("3e11fa47-71ca-11e1-9e33-c80aa942956{end}")).unwrap();
    let uid = |start: &str| resource(Flavor::Mariadb, &format!("{start}bcdefghijklmnopqrstuvwxyzA=")).unwrap();
    let node = |first: &str| node_member(&format!("{first}123456789abcdef0123456789abcdef")).unwrap();
    [
        // The standby of a cluster has the same system identifier, and a new cluster has another one.
        [endpoint("10.0.0.1", "5432", "42").unwrap(), endpoint("10.0.0.2", "5432", "42").unwrap()],
        [endpoint("10.0.0.1", "5432", "42").unwrap(), endpoint("10.0.0.1", "5432", "43").unwrap()],
        [node("0"), node("1")],
        [uuid("2"), uuid("3")],
        [uid("a"), uid("b")],
    ]
}

/// What this server had counted for the statement of the orders at the end of the hour. Only the first two were busy.
fn counted_by(server: &SharedResourceIdentity, run: &str, number: i64) -> Captured {
    let (mut source, mut rows) = captures::statement_work();
    rows.truncate(1);
    let at = hour_of_day(number + 1).start().unwrap();
    let engine = server.engine.clone();
    let policies = crate::engines::builtin_analysis_policies();
    source.source = policies.counted_source(&engine).unwrap().name.into();
    source.target = DatabaseIdentity::server(engine, "shop", "fixture.invalid", 5000, None).into();
    source.partition = SourcePartition::InstanceLocal { member: Some(server.clone()), epoch: Some(run.into()) };
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    (snapshot.observed_from, snapshot.observed_until) = (at.to_string(), at.to_string());
    (snapshot.records, snapshot.sources) = (1, vec![StateSourceCoverage::collected("counters".into(), 1)]);

    let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!("counters") };
    let ObservationBody::StatementCounters(sample) = &mut row.body else { panic!("one statement") };
    (sample.identity, sample.observed_at) = (query("4", ORDERS), at.clone());
    let (key, unit) = (RuntimeMetricKey::Duration, RuntimeMetricUnit::Milliseconds);
    sample.totals = vec![StatementCounter { key, unit, total: MeasurementValue::Real(600_000.0) }];
    let key = sample.key().unwrap();
    (row.key, row.source) = (key, "counters".into());

    let sequence = (number + 1).to_string();
    let revision = CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence };
    let capture = CaptureIdentity { observation_id: format!("{run} {number}"), revision: Some(revision) };
    let input = DiagnosticCaptureRef {
        manifest_sha256: Digest::json(&(&capture, server)).unwrap().into_string().into(),
        source_scope_id: source.captured_range().unwrap().scope_id,
        capture,
    };
    let roster = culprit_portable_roster::builtin_roster();
    let engine = crate::test_support::engine(&roster, &source.target.engine());
    let record = rows.remove(0);
    let exported = ExportedRecord::new_in(&source, &input.capture, record.clone(), engine).unwrap();
    let reference = DiagnosticEvidenceRef::from_export(&source, &input.manifest_sha256, &exported, 0).unwrap();
    let history = source.counted_history().unwrap().population;
    let heavy = (number < 2).then(|| heavy(number, ORDERS, &["4"], true)).into_iter().collect();
    let recorded = RecordedHour { heavy, ..RecordedHour::new(history, hour_of_day(number).start().unwrap(), at) };
    Captured { source, input, rows: vec![(reference, record)], recorded }
}

#[test]
fn an_incident_of_counters_opens_and_goes_on_after_the_server_was_restarted() {
    for [server, _] in servers() {
        let first = counted_by(&server, "first start", 0);
        let opened = first.observe(None).unwrap();
        let [before] = opened.revisions.as_slice() else { panic!("one incident on {}", server.engine) };
        let before = &before.episode;
        assert_eq!((&before.first, before.is_valid()), (&first.rows[0].0, true));

        let second = counted_by(&server, "second start", 1);
        assert_ne!(second.input.source_scope_id, first.input.source_scope_id, "each capture names its run");
        let next = second.observe(Some(&reopened(&opened.checkpoint))).unwrap();
        let [revision] = next.revisions.as_slice() else { panic!("the same incident on {}", server.engine) };
        let after = &revision.episode;
        assert_eq!((&after.id, &after.first, &after.latest), (&before.id, &before.first, &second.rows[0].0));
        assert_eq!((after.lifecycle, after.is_valid()), (DiagnosticLifecycle::Active, true));
        assert!(revision.check_predecessor(Some(before)).is_ok());
        assert!(after.was_last_seen_in(&second.source) && !after.was_last_seen_in(&first.source));
        for hour in [&first, &second] {
            assert!(after.original_observation_matches(&hour.source, &hour.rows[0].1), "{}", server.engine);
        }
    }
}

#[test]
fn an_incident_of_counters_ends_after_quiet_hours_of_a_later_run() {
    for [server, other] in servers() {
        let opened = counted_by(&server, "first start", 0).observe(None).unwrap();
        let last = counted_by(&server, "second start", 4);
        let ended = last.observe(Some(&reopened(&opened.checkpoint))).unwrap();
        let [revision] = ended.revisions.as_slice() else { panic!("the same incident on {}", server.engine) };
        let over = &revision.episode;
        assert_eq!((over.lifecycle, over.is_valid()), (DiagnosticLifecycle::Resolved, true), "{}", server.engine);
        assert!(revision.check_predecessor(Some(&opened.revisions[0].episode)).is_ok());
        let proof = over.recovery.clone().unwrap();
        assert!(last.evidence().unwrap().confirms_recovery(over, &proof));
        assert!(over.matches_recovery_header(&proof, &last.source, &last.input, None));

        // The same hours of the other server say nothing about this one, whatever the proof names.
        let foreign = counted_by(&other, "second start", 4);
        let DiagnosticRecoveryProof::QuietHours { since, until, .. } = proof else { panic!("quiet hours") };
        let proof = DiagnosticRecoveryProof::QuietHours { capture: foreign.input.clone(), since, until };
        let mut forged = over.clone();
        forged.recovery = Some(proof.clone());
        assert!(forged.is_valid(), "by itself, nothing is wrong with it");
        assert!(!foreign.evidence().unwrap().confirms_recovery(&forged, &proof), "{other:?}");
        assert!(!forged.matches_recovery_header(&proof, &foreign.source, &foreign.input, None), "{other:?}");
    }
}

/// Everybody who opens what an incident refers to asks this for each reference.
#[test]
fn a_capture_is_only_accepted_in_the_role_that_its_own_description_allows() {
    use culprit_protocol::{DiagnosticAncestryReference, DiagnosticAncestryRole as Role, DiagnosticAncestryTarget};
    for [server, other] in servers() {
        let (first, foreign) = (counted_by(&server, "first start", 0), counted_by(&other, "first start", 0));
        let opened = first.observe(None).unwrap().revisions.remove(0).episode;
        let last = counted_by(&server, "second start", 4);
        let ended = last.observe(Some(&reopened(&first.observe(None).unwrap().checkpoint))).unwrap();
        let over = &ended.revisions[0].episode;
        for role in [Role::FirstObservation, Role::LatestObservation, Role::PeakObservation, Role::ReportedEvidence] {
            let link = |row| DiagnosticAncestryReference { role, target: DiagnosticAncestryTarget::Record(row) };
            assert!(opened.accepts_link(&link(&first.rows[0].0), &first.source), "{role:?}");
            assert!(!opened.accepts_link(&link(&foreign.rows[0].0), &foreign.source), "{role:?} {other:?}");
        }
        let link = DiagnosticAncestryReference {
            role: Role::Recovery,
            target: DiagnosticAncestryTarget::Capture(&last.input),
        };
        assert!(over.accepts_link(&link, &last.source));
        assert!(!over.accepts_link(&link, &counted_by(&other, "second start", 4).source));
        // Its first capture didn't read the last hour.
        assert!(!over.accepts_link(&link, &first.source));
    }
}

/// The scope ID of a capture can't say whose counters these are any more, so its description has to.
#[test]
fn another_server_at_the_same_address_never_goes_on_with_an_incident_of_counters() {
    for [server, other] in servers() {
        let first = counted_by(&server, "first start", 0);
        let opened = first.observe(None).unwrap();
        let before = &opened.revisions[0].episode;
        let of_other = counted_by(&other, "first start", 1);
        let (reference, row) = &of_other.rows[0];
        assert!(!before.original_observation_matches(&of_other.source, row), "{other:?}");
        assert!(!before.was_last_seen_in(&of_other.source));

        let update = of_other.observe(Some(&opened.checkpoint));
        let changed = update.iter().flat_map(|update| &update.revisions).find(|step| step.episode.id == before.id);
        // Only another cluster in the place of this one says that its incidents are over.
        let replaced = server.native == other.native;
        assert_eq!(changed.map(|step| step.episode.lifecycle), replaced.then_some(DiagnosticLifecycle::Resolved));

        // An incident with a row of the other server looks valid by itself. Whoever opens that row refuses it.
        let mut forged = before.clone();
        (forged.latest, forged.last_seen_at) = (reference.clone(), of_other.recorded.until.clone());
        assert!(forged.is_valid());
        assert!(
            !forged.original_observation_matches(&of_other.source, row) && !forged.was_last_seen_in(&of_other.source)
        );
        assert!(!of_other.evidence().unwrap().matches_episode(&forged), "{other:?}");
    }
}
