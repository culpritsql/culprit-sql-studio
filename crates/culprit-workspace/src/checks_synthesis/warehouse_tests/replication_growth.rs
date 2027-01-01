use super::*;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_model::Counter;
use culprit_model::events::EventKind;
use culprit_mysql_knowledge::incidents::MysqlPurgedGtids;
use culprit_mysql_knowledge::replication_trends::MysqlReplicationGauge;
use culprit_protocol::declared_reads::ReadRow;
use culprit_protocol::{
    counter_history::HistoryBoundary,
    replication_pressure::{
        ReplicationMeasurement, ReplicationReadings, ReplicationSource, replication_history,
        replication_scope_complete, replication_series,
    },
};

fn galera_sample(
    case: crate::capture_fixtures::galera::GaleraCase,
    minute: u8,
    queue: u64,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = crate::capture_fixtures::galera::galera_evidence(case);
    let from = format!("2020-01-01T00:{minute:02}:00Z");
    let until = format!("2020-01-01T00:{minute:02}:01Z");
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                metadata,
            })),
    } = &mut source.observation
    else {
        unreachable!()
    };
    metadata.observed_at.clone_from(&from);
    snapshot.observed_from.clone_from(&from);
    snapshot.observed_until.clone_from(&until);
    let [TelemetryRecord::Operational(row)] = rows.as_mut_slice() else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(point),
    )) = &mut row.body
    else {
        unreachable!()
    };
    point.observed_from.clone_from(&from);
    point.observed_until.clone_from(&until);
    point.receive_queue = Some(Counter::new(queue));
    row.key = point.key().unwrap();
    (source, rows)
}

async fn galera_capture(case: crate::capture_fixtures::galera::GaleraCase, minute: u8, queue: u64) -> EvidenceCapture {
    let (source, rows) = galera_sample(case, minute, queue);
    let header = source.observation.snapshot().unwrap();
    let (from, until) = (header.observed_from.clone(), header.observed_until.clone());
    let warehouse =
        Warehouse::open(ReadOnlyFixture::capture_at(source, rows, u64::from(minute), &from, &until).await, false).await;
    hydrate(&warehouse, EvidenceFamily::OperationalSamples).await
}

#[tokio::test]
async fn shared_replication_growth_requires_comparable_originals_and_replays_both_rows() {
    use crate::capture_fixtures::galera::GaleraCase::{Partial, Queued};
    let previous = galera_capture(Queued, 1, 7).await;
    let partial = galera_capture(Partial, 2, 8).await;
    let minor = galera_capture(Queued, 3, 15).await;
    let current = galera_capture(Queued, 4, 107).await;
    let analyzer = policy(false);
    let derive = |anchor, related: &[&EvidenceCapture]| {
        analyzer.synthesize_captures(anchor, related, RECORDED_AT, &display()).unwrap()
    };
    for (anchor, others) in
        [(&minor, vec![&previous]), (&previous, vec![&current]), (&current, vec![&previous, &partial])]
    {
        assert!(derive(anchor, &others).changes.is_empty());
    }
    let report = derive(&current, &[&previous]);
    report.validate().unwrap();
    let [growth] = report.changes.as_slice() else {
        panic!("expected one receive queue increase: {:?}", report.description)
    };
    assert_eq!(growth.change.kind, EventKind::Replication);
    let target = &current.source().target;
    assert!(target.database().is_none());
    assert_eq!(growth.database, culprit_protocol::IncidentDatabaseSelector::of(target).unwrap());
    assert_eq!(growth.inputs.len(), 2);
    assert!(growth.change.title.text().contains("107"));
    let mut reversed = growth.clone();
    reversed.inputs.reverse();
    assert!(!reversed.fits_description(&report.description));
    let mut unproved = report.description.clone();
    unproved.change_evaluations.clear();
    assert!(!growth.fits_description(&unproved));
}

#[cfg(feature = "collector")]
#[tokio::test]
async fn scheduled_replication_growth_uses_the_indexed_earlier_capture_without_source_reads() {
    use culprit_model::limits::OperationGuard;
    use culprit_native_collector::collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::CompletedCaptureBudget,
        synthesis::{AutomaticSynthesis, SynthesisTurn},
    };
    let automatic = AutomaticSynthesis::new(Arc::new(policy(false)), CompletedCaptureBudget::default()).unwrap();
    let (earlier, before) = galera_sample(crate::capture_fixtures::galera::GaleraCase::Queued, 1, 2);
    let mut fixture = Box::pin(LocalCaptureFixture::with_automatic_synthesis(earlier, before, &automatic)).await;
    let previous = fixture.original_reference();
    let (current, after) = galera_sample(crate::capture_fixtures::galera::GaleraCase::Queued, 5, 107);
    let latest = Box::pin(fixture.append_original(current, after)).await;
    let outbox = fixture.outbox.as_mut().unwrap();
    let mut found = false;
    loop {
        let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        let turn = outbox.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap();
        let SynthesisTurn::Committed { primary, output, .. } = turn else { break };
        if primary != latest {
            continue;
        }
        let sealed = outbox.verify(&output.capture.observation_id).await.unwrap();
        assert_eq!(sealed.source_queries, 0);
        let SourceObservation::DerivedDiagnosis(header) = sealed.description.unwrap().observation else { panic!() };
        assert!(header.inputs.iter().any(|input| input.capture == previous), "missing authenticated predecessor");
        assert_eq!(header.counts.changes, 1);
        found = true;
    }
    assert!(found);
}

#[test]
fn replication_history_requires_consecutive_unambiguous_captures() {
    use crate::capture_fixtures::galera::GaleraCase::Queued;
    let (anchor, _) = galera_sample(Queued, 4, 240);
    let (earliest, _) = galera_sample(Queued, 1, 0);
    let (baseline, _) = galera_sample(Queued, 2, 7);
    let (increase, _) = galera_sample(Queued, 3, 200);
    let (future, _) = galera_sample(Queued, 5, 0);
    let history = |candidates: &[&CollectionDescription]| {
        replication_history(&anchor, candidates.iter().copied().enumerate()).unwrap()
    };
    let ordered = history(&[&future, &earliest, &increase, &baseline]);
    assert_eq!(ordered.preceding, [2, 3]);
    assert_eq!(ordered.boundary, None);

    let (partial, _) = galera_sample(crate::capture_fixtures::galera::GaleraCase::Partial, 3, 200);
    let interrupted = history(&[&baseline, &partial]);
    assert!(interrupted.preceding.is_empty());
    assert_eq!(interrupted.boundary, Some(HistoryBoundary::UnqualifiedCapture));

    let tied = history(&[&earliest, &increase, &increase]);
    assert!(tied.preceding.is_empty());
    assert_eq!(tied.boundary, Some(HistoryBoundary::AmbiguousClock));

    let mut overlapping = baseline.clone();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope { .. })),
    } = &mut overlapping.observation
    else {
        unreachable!()
    };
    snapshot.observed_until = "2020-01-01T00:03:00.500Z".into();
    assert!(history(&[&overlapping, &increase]).preceding.is_empty());

    let mut crossing = anchor.clone();
    let SourceObservation::Snapshot {
        snapshot,
        header: None,
        scope:
            Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                metadata,
            })),
    } = &mut crossing.observation
    else {
        unreachable!()
    };
    snapshot.observed_from = "2020-01-01T00:04:00.500Z".into();
    snapshot.observed_until = "2020-01-01T00:04:02Z".into();
    metadata.observed_at.clone_from(&snapshot.observed_from);
    let interrupted = history(&[&increase, &crossing]);
    assert!(interrupted.preceding.is_empty());
    assert_eq!(interrupted.boundary, Some(HistoryBoundary::AmbiguousClock));
}

#[test]
fn a_series_goes_on_where_measures_cannot_be_subtracted_but_not_past_the_hour() {
    use crate::capture_fixtures::galera::GaleraCase::{Partial, Queued};
    let (anchor, _) = galera_sample(Queued, 59, 240);
    let (partial, _) = galera_sample(Partial, 30, 200);
    let (earlier, _) = galera_sample(Queued, 10, 7);
    let candidates = || [&earlier, &partial].into_iter().enumerate();
    assert!(replication_history(&anchor, candidates()).unwrap().preceding.is_empty());
    let series = replication_series(&anchor, candidates()).unwrap();
    assert_eq!((series.preceding.as_slice(), series.boundary), ([1, 0].as_slice(), None));

    let mut elsewhere = partial.clone();
    elsewhere.source = "another-read".into();
    assert_eq!(replication_series(&anchor, [(0, &elsewhere)]).unwrap().preceding, [0; 0]);

    // Another kind of capture from the same source is no earlier round of this one.
    let mut another_kind = partial.clone();
    let SourceObservation::Snapshot { snapshot, .. } = &mut another_kind.observation else { unreachable!() };
    snapshot.dataset = SnapshotDataset::Settings;
    assert_eq!(replication_series(&anchor, [(0, &another_kind)]).unwrap().preceding, [0; 0]);

    let (late, _) = crate::capture_fixtures::replication::read_at(galera_sample(Queued, 0, 7), "02:30");
    let stale = replication_series(&late, [(0, &anchor)]).unwrap();
    assert!(stale.preceding.is_empty());
    assert_eq!(stale.boundary, Some(HistoryBoundary::OutsideWindow));
}

#[test]
fn replication_predecessors_keep_the_exact_hour_and_reject_one_more_nanosecond() {
    use crate::capture_fixtures::galera::GaleraCase::Queued;
    let (anchor, _) = galera_sample(Queued, 4, 240);
    let at = |until: &str| {
        let (mut prior, _) = galera_sample(Queued, 2, 1);
        let SourceObservation::Snapshot {
            snapshot,
            scope:
                Some(culprit_core::facts::EngineFact::Mysql(culprit_mysql_knowledge::facts::MysqlFact::GaleraScope {
                    metadata,
                })),
            ..
        } = &mut prior.observation
        else {
            unreachable!()
        };
        metadata.observed_at = "2019-12-31T23:03:59Z".into();
        snapshot.observed_from.clone_from(&metadata.observed_at);
        snapshot.observed_until = until.into();
        assert!(prior.replication_trend_context().is_some());
        replication_history(&anchor, [(17, &prior)]).unwrap()
    };
    let exact = at("2019-12-31T23:04:00Z");
    assert_eq!(exact.preceding, [17]);
    assert_eq!(exact.boundary, None);
    let stale = at("2019-12-31T23:03:59.999999999Z");
    assert!(stale.preceding.is_empty());
    assert_eq!(stale.boundary, Some(HistoryBoundary::OutsideWindow));
}

#[test]
fn replication_readings_retain_original_positions_and_refuse_duplicate_gauges() {
    use crate::capture_fixtures::galera::GaleraCase::Queued;
    let (source, rows) = galera_sample(Queued, 2, u64::MAX);
    let (_, foreign_clock) = galera_sample(Queued, 3, 0);
    let readings = ReplicationReadings::from_records(&source, [&foreign_clock[0], &rows[0]]).unwrap();
    let (_, queue) = readings.iter().find(|(_, reading)| reading.value == u64::MAX).unwrap();
    assert_eq!(queue.row, 1);
    assert!(ReplicationReadings::from_records(&source, [&rows[0], &rows[0]]).is_err());
}

/// The second of two captures left out rows. A channel or a slot that it doesn't have can still be there.
#[test]
fn a_replication_capture_that_was_cut_is_not_compared_with_the_one_before() {
    use crate::capture_fixtures::galera::GaleraCase::Queued;
    use culprit_model::coverage::SourcePart;
    use culprit_protocol::replication_pressure::qualified_context;
    let (mut source, _) = galera_sample(Queued, 2, 110);
    assert!(qualified_context(&source).is_some());
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    snapshot.sources[0] = snapshot.sources[0].clone().with_part(Some(SourcePart::FirstRows { of: None }));
    assert!(snapshot.is_valid());
    assert!(!replication_scope_complete(&source) && qualified_context(&source).is_none());
}

#[test]
fn sustained_pressure_requires_two_material_observations_of_the_same_queue() {
    use crate::capture_fixtures::galera::GaleraCase::Queued;
    let readings = |minute, count| {
        let (source, rows) = galera_sample(Queued, minute, count);
        assert!(replication_scope_complete(&source));
        ReplicationReadings::from_records(&source, &rows).unwrap()
    };
    let baseline = readings(1, 9);
    let spike = readings(2, 110);
    let plateau = readings(3, 109);
    let smaller = readings(3, 108);
    let confirmations = plateau.confirmed(&baseline, &spike).collect::<Vec<_>>();
    assert_eq!(confirmations.len(), 1);
    let cause = &confirmations[0];
    assert_eq!(cause.key.gauge, ReplicationGauge::Mysql(MysqlReplicationGauge::GaleraReceiveQueue));
    assert_eq!((cause.baseline.value, cause.increase.value, cause.current.value), (9, 110, 109));
    assert_eq!(cause.current.subject, cause.baseline.subject);
    assert!(smaller.confirmed(&baseline, &spike).next().is_none());
    assert!(spike.confirmed(&baseline, &smaller).next().is_none());
}

async fn default_channel_lag(minute: u8, lag: u64) -> EvidenceCapture {
    use crate::capture_fixtures::replication::{ReplicationCase, replication_evidence};
    use culprit_core::telemetry::{ReplicationFact, ReplicationObservation, SnapshotCaptureHeader};
    use culprit_model::{
        NativeIdentity,
        native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
        replication::NativeReplicationSample,
    };
    use culprit_mysql_knowledge::replication_trends::CHANNEL_SOURCE;

    let (mut source, _) = replication_evidence(ReplicationCase::MySqlPurgedGtids);
    let SourceObservation::Snapshot {
        snapshot,
        header: Some(SnapshotCaptureHeader::Acquisition { execution, .. }),
        ..
    } = &mut source.observation
    else {
        unreachable!()
    };
    let from = format!("2020-01-01T12:{minute:02}:00Z");
    let until = format!("2020-01-01T12:{minute:02}:01Z");
    snapshot.observed_from.clone_from(&from);
    snapshot.observed_until.clone_from(&until);
    execution.observed_from.clone_from(&from);
    execution.observed_until.clone_from(&until);

    let scope = MeasurementScope::Server;
    let sample = NativeReplicationSample::new(NativeCounterSet {
        identity: NativeIdentity::new(serde_json::to_string("").unwrap()),
        scope,
        properties: [
            ("channel", ""),
            ("io_running", "Yes"),
            ("sql_running", "Yes"),
            ("source_host", "source.fixture.invalid"),
        ]
        .map(|(key, value)| (key.into(), value.into()))
        .into(),
        counters: [
            ("configured-delay", 0, CounterUnit::Seconds, "sql_delay"),
            ("source-port", 3306, CounterUnit::Count, "source_port"),
            ("source-server-id", 13, CounterUnit::Count, "source_server_id"),
            ("lag-seconds", lag, CounterUnit::Seconds, "seconds_behind_source"),
        ]
        .map(|(key, value, unit, native)| NativeCounterSample::gauge(key, value, unit, scope, CHANNEL_SOURCE, native))
        .into(),
        ratios: vec![],
        ratio_gaps: vec![],
    })
    .unwrap();
    let channel =
        ReplicationObservation { source: CHANNEL_SOURCE.into(), fact: ReplicationFact::Native(Box::new(sample)) };
    let fixture = ReadOnlyFixture::capture_at(
        source,
        vec![TelemetryRecord::Replication(channel)],
        u64::from(minute),
        &from,
        &until,
    )
    .await;
    hydrate(&Warehouse::open(fixture, false).await, EvidenceFamily::ReplicationSamples).await
}

#[tokio::test]
async fn the_default_channel_keeps_its_native_label_recipe_in_saved_changes() {
    let previous = default_channel_lag(1, 0).await;
    let current = default_channel_lag(2, 30).await;
    let report = policy(false).synthesize_captures(&current, &[&previous], RECORDED_AT, &display()).unwrap();
    report.validate().unwrap();
    let [growth] = report.changes.as_slice() else { panic!("expected exactly one channel increase") };
    assert_eq!(growth.inputs.len(), 2);
    assert_eq!(growth.change.title.source(), Some(&MysqlReplicationGauge::ChannelLag.change("", 0, 30)));
}

#[tokio::test]
async fn a_stopped_receiver_replays_its_sources_gtid_refusal_and_recovery_options_without_another_read() {
    let (source, records) = crate::capture_fixtures::replication::replication_evidence(
        crate::capture_fixtures::replication::ReplicationCase::MySqlPurgedGtids,
    );
    let snapshot = source.observation.snapshot().unwrap();
    let (from, until) = (snapshot.observed_from.clone(), snapshot.observed_until.clone());
    let warehouse = Warehouse::open(ReadOnlyFixture::capture_at(source, records, 40, &from, &until).await, false).await;
    let capture = hydrate(&warehouse, EvidenceFamily::ReplicationSamples).await;
    let original = capture.verified_original().unwrap();
    let reference = original.reference(0).unwrap();
    let record = &original.records()[0].row().record;
    let work = warehouse.work();
    let rows = [DiagnosticOriginalRow { reference: &reference, record }];
    let update =
        observe_diagnostic_original(original.source(), original.original(), &rows, None, &[], RECORDED_AT).unwrap();
    let [revision] = update.revisions.as_slice() else { panic!("expected one stopped channel") };
    let report = revision.episode.report.as_ref().unwrap();
    let mut generic_error = original.records()[0].row().clone();
    let TelemetryRecord::Replication(row) = &mut generic_error.record else { unreachable!() };
    let ReplicationFact::Native(point) = &mut row.fact else { unreachable!() };
    point.measurements.properties.remove(MysqlPurgedGtids::PROPERTY);
    assert!(!revision.episode.report_matches_observation(original.source(), &generic_error));

    let mut generic = revision.episode.clone();
    let mut without_reason = serde_json::to_value(report).unwrap();
    assert!(without_reason.as_object_mut().unwrap().remove("verdict").is_some());
    generic.report = Some(serde_json::from_value(without_reason).unwrap());
    let signal = serde_json::to_string(&generic.signal).unwrap();
    assert!(signal.contains(r#""source_purged":true"#), "the incident itself has the reason too");
    let signal = signal.replace(r#""source_purged":true"#, r#""source_purged":false"#);
    generic.signal = serde_json::from_str(&signal).unwrap();
    assert!(generic.report_matches_observation(original.source(), &generic_error));
    // The same generic answer cannot erase a specific verdict present in the sealed source.
    assert!(!generic.report_matches_observation(original.source(), original.records()[0].row()));

    let payload = serde_json::to_vec(revision).unwrap();
    let restored: DiagnosticRevision = serde_json::from_slice(&payload).unwrap();
    let history = culprit_checks::views::incident_history::explain(
        &[culprit_checks::views::incident_history::HistoryRevision { revision: &restored, original: None }],
        culprit_protocol::reports::incident_history_report::IncidentHistoryProvenance::ImportedArtifact,
        false,
    )
    .unwrap();
    let [entry] = history.entries.as_slice() else { panic!("expected the incident in Studio history") };
    assert!(entry.title.contains("purged binary logs") && entry.next_step.contains("another source"));
    let episode = revision.episode.finish_original_observation_planning().unwrap();
    let originals: &[&NativeProjection<'_>] = &[&original];
    let answer = explanations::IncidentExplanations::new(originals)
        .for_episode_in(&episode, crate::fixture_admission::fixture_roster())
        .unwrap();
    assert!(answer.blames_no_statement());
    let answer = answer.explanation;
    let mechanism = answer.claimed();
    assert!(mechanism.contains("orders") && mechanism.contains("purged binary logs"));
    assert!(answer.action.unwrap().render().contains("another source"));
    assert_eq!(warehouse.work(), work);
}
