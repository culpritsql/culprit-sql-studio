use super::*;

fn galera_sample(
    case: test_support::GaleraCase,
    minute: u8,
    queue: u64,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, mut rows) = test_support::galera_evidence(case);
    let from = format!("2020-01-01T00:{minute:02}:00Z");
    let until = format!("2020-01-01T00:{minute:02}:01Z");
    let SourceObservation::Galera { snapshot, metadata } = &mut source.observation else { unreachable!() };
    metadata.observed_at.clone_from(&from);
    snapshot.observed_from.clone_from(&from);
    snapshot.observed_until.clone_from(&until);
    let [TelemetryRecord::Operational(row)] = rows.as_mut_slice() else { unreachable!() };
    let OperationalFact::MariadbGalera(point) = &mut row.fact else { unreachable!() };
    point.observed_from.clone_from(&from);
    point.observed_until.clone_from(&until);
    point.receive_queue = Some(queue.to_string());
    row.key = point.key().unwrap();
    (source, rows)
}

async fn galera_capture(case: test_support::GaleraCase, minute: u8, queue: u64) -> EvidenceCapture {
    let (source, rows) = galera_sample(case, minute, queue);
    let header = source.observation.snapshot().unwrap();
    let (from, until) = (header.observed_from.clone(), header.observed_until.clone());
    let warehouse =
        Warehouse::open(ReadOnlyFixture::capture_at(source, rows, u64::from(minute), &from, &until).await, false).await;
    hydrate(&warehouse, EvidenceFamily::OperationalSamples).await
}

#[tokio::test]
async fn shared_replication_growth_requires_comparable_originals_and_replays_both_rows() {
    use test_support::GaleraCase::{Partial, Queued};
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
    assert!(growth.database.is_none());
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
    use culprit_collector::{
        analytical::test_support::LocalCaptureFixture,
        outbox::CompletedCaptureBudget,
        synthesis::{AutomaticSynthesis, SynthesisTurn},
    };
    use culprit_core::limits::OperationGuard;
    let automatic = AutomaticSynthesis::new(Arc::new(policy(false)), CompletedCaptureBudget::default()).unwrap();
    let (earlier, before) = galera_sample(test_support::GaleraCase::Queued, 1, 2);
    let mut fixture = Box::pin(LocalCaptureFixture::with_automatic_synthesis(earlier, before, &automatic)).await;
    let previous = fixture.original_reference();
    let (current, after) = galera_sample(test_support::GaleraCase::Queued, 5, 107);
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
    use test_support::GaleraCase::Queued;
    let (anchor, _) = galera_sample(Queued, 4, 240);
    let (earliest, _) = galera_sample(Queued, 1, 0);
    let (baseline, _) = galera_sample(Queued, 2, 7);
    let (increase, _) = galera_sample(Queued, 3, 200);
    let (future, _) = galera_sample(Queued, 5, 0);
    let history = |candidates: &[&CollectionDescription]| {
        ReplicationHistory::select(&anchor, candidates.iter().copied().enumerate()).unwrap()
    };
    let ordered = history(&[&future, &earliest, &increase, &baseline]);
    assert_eq!(ordered.preceding, [2, 3]);
    assert_eq!(ordered.boundary, None);

    let (partial, _) = galera_sample(test_support::GaleraCase::Partial, 3, 200);
    let interrupted = history(&[&baseline, &partial]);
    assert!(interrupted.preceding.is_empty());
    assert_eq!(interrupted.boundary, Some(ReplicationHistoryBoundary::UnqualifiedCapture));

    let tied = history(&[&earliest, &increase, &increase]);
    assert!(tied.preceding.is_empty());
    assert_eq!(tied.boundary, Some(ReplicationHistoryBoundary::AmbiguousClock));

    let mut overlapping = baseline.clone();
    let SourceObservation::Galera { snapshot, .. } = &mut overlapping.observation else { unreachable!() };
    snapshot.observed_until = "2020-01-01T00:03:00.500Z".into();
    assert!(history(&[&overlapping, &increase]).preceding.is_empty());

    let mut crossing = anchor.clone();
    let SourceObservation::Galera { snapshot, metadata } = &mut crossing.observation else { unreachable!() };
    snapshot.observed_from = "2020-01-01T00:04:00.500Z".into();
    snapshot.observed_until = "2020-01-01T00:04:02Z".into();
    metadata.observed_at.clone_from(&snapshot.observed_from);
    let interrupted = history(&[&increase, &crossing]);
    assert!(interrupted.preceding.is_empty());
    assert_eq!(interrupted.boundary, Some(ReplicationHistoryBoundary::AmbiguousClock));
}

#[test]
fn sustained_pressure_requires_two_material_observations_of_the_same_queue() {
    use test_support::GaleraCase::Queued;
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
    assert_eq!(cause.key.gauge, ReplicationGauge::GaleraReceiveQueue);
    assert_eq!((cause.baseline.value, cause.increase.value, cause.current.value), (9, 110, 109));
    assert_eq!(cause.current.subject, cause.baseline.subject);
    assert!(smaller.confirmed(&baseline, &spike).next().is_none());
    assert!(spike.confirmed(&baseline, &smaller).next().is_none());
}
