//! Incidents that brought a question to their server. What the question started from is private, and nobody needs it to
//! know the incident. The archive's fixture refuses to open an original that a test didn't allow.
use super::*;
use crate::capture_fixtures::{
    incident_history::{IncidentHistoryCase, incident_history_evidence},
    mysql_metadata_context::metadata_lock_original,
    transaction_metadata::transaction_metadata_original,
};
use culprit_core::{WarehouseWindowReport, telemetry::publication as public};
use culprit_evidence::delivery::recovery::RangeProof;
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;
use culprit_protocol::{
    DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS, MAX_DIAGNOSTIC_INPUTS, PublishedResourceRequest, PublishedResourceWindow,
    UnreadReason, WarehouseWindowGap, WarehouseWindowQuery, WarehouseWindowView,
    reports::incident_history_report::IncidentHistoryProvenance::{AuthenticatedCapture, PublishedRow},
};

/// The incident as it was recorded when it asked its question.
fn asked(episode: &DiagnosticEpisode, focus: SourceReadFocus) -> DiagnosticRevision {
    let episode = episode.enroll_source_read(focus).unwrap();
    DiagnosticRevision::between(None, episode, "2020-01-01T12:00:02Z").unwrap().unwrap()
}

fn mysql() -> DiagnosticRevision {
    let wait = metadata_lock_original();
    asked(&wait.episode, wait.focus)
}

fn postgres() -> DiagnosticRevision {
    let wait = transaction_metadata_original(TransactionMetadataWait::Subtransaction);
    asked(&wait.episode, wait.focus)
}

fn sql_server() -> DiagnosticRevision {
    let (_, records) = incident_history_evidence(IncidentHistoryCase::TemporaryResources);
    let revision = records.into_iter().find_map(|record| match record {
        TelemetryRecord::Operational(row) => match row.body {
            culprit_core::ObservationBody::DiagnosticRevision(revision) => Some(*revision),
            _ => None,
        },
        _ => None,
    });
    revision.unwrap()
}

/// An archive with these revisions of one incident, and each revision's capture there. What they started from isn't.
async fn archived(revisions: Vec<DiagnosticRevision>) -> (Scenario, Vec<CommittedRange>) {
    let fixture = Fixture::new().await;
    let mut ranges = Vec::new();
    let target = revisions[0].episode.scope.target.clone();
    let original = revisions[0].episode.first.clone();
    for (sequence, revision) in (100_002..).zip(revisions) {
        let parent = revision.episode.latest.capture_ref();
        let (source, records) = capture_of_revision(&target, revision, parent, sequence);
        ranges.push(fixture.append_unchecked(source, records, sequence).await);
    }
    (analyzed(fixture, target, original, &ranges).await, ranges)
}

/// The collector had the originals when it wrote its analysis. Nobody who reads the archive has them until a test says so.
async fn analyzed(
    fixture: Fixture,
    target: CollectionTarget,
    original: DiagnosticEvidenceRef,
    ranges: &[CommittedRange],
) -> Scenario {
    let mut entries = Vec::new();
    fixture.objects.allow_payloads.store(true, Ordering::SeqCst);
    for range in ranges {
        let token = CancellationToken::new();
        let mut session = fixture.service.session(IncidentRequest::default_budget(), &token).unwrap();
        let read = session.read(range.range_id(), &[EvidenceFamily::OperationalSamples]).await.unwrap();
        entries.extend(crate::collected_resources::incident_history(&read).unwrap().report.entries);
    }
    fixture.objects.allow_payloads.store(false, Ordering::SeqCst);
    let mut description = analysis_of(&target, ranges.iter().map(capture_ref), [original.capture_ref()]);
    let first = entries.iter().map(|entry| &entry.first_seen_at).min().unwrap();
    let last = entries.iter().map(|entry| &entry.last_seen_at).max().unwrap();
    (description.observed_from, description.observed_until) = (first.to_string(), last.to_string());
    let empty = original.capture_ref();
    let sequence = 100_002 + ranges.len() as u64;
    published(Recorded { fixture, target, description, entries, original, empty }, sequence).await
}

async fn window(scenario: &Scenario) -> WarehouseWindowReport {
    let (service, token) = (&scenario.fixture.service, CancellationToken::new());
    let everything = PublishedResourceRequest::default();
    let resources = service.resources(&everything, EvidenceReadBudget::default(), &token).await.unwrap().resources;
    let is_asked_for = |found: &&PublishedResourceSelector| found.database == scenario.request.database;
    let query = WarehouseWindowQuery {
        resource: resources.iter().map(|found| &found.selector).find(is_asked_for).unwrap().clone(),
        window: PublishedResourceWindow { from: scenario.request.from.clone(), until: scenario.request.until.clone() },
        as_of: scenario.request.recorded_before.clone(),
        view: WarehouseWindowView::CompatibleWorkload,
        after: None,
        page_rows: DEFAULT_WAREHOUSE_WINDOW_PAGE_ROWS,
    };
    service.window(&query, IncidentRequest::default_budget(), &token).await.unwrap()
}

async fn detail(scenario: &Scenario) -> culprit_core::IncidentReadReport {
    scenario.fixture.objects.allow_payloads.store(true, Ordering::SeqCst);
    scenario.fixture.service.incident(&scenario.request, &CancellationToken::new()).await.unwrap()
}

/// What the window says of incidents that it can't show.
fn unread(report: &WarehouseWindowReport) -> Vec<&WarehouseWindowGap> {
    let names_one = |gap: &&WarehouseWindowGap| {
        matches!(gap, WarehouseWindowGap::UnreadCase { .. } | WarehouseWindowGap::MoreCases { .. })
    };
    report.gaps.iter().filter(names_one).collect()
}

#[tokio::test]
async fn a_window_shows_an_incident_with_a_question_and_opens_no_original() {
    for revision in [mysql(), postgres(), sql_server()] {
        let engine = revision.episode.scope.target.engine();
        let (scenario, _) = archived(vec![revision]).await;
        let report = window(&scenario).await;
        assert!(unread(&report).is_empty(), "{engine:?}: {:?}", report.gaps);
        let [incident] = report.incidents.incidents.as_slice() else { panic!("{engine:?}: {:?}", report.gaps) };
        let [entry] = report.incidents.history.entries.as_slice() else { panic!("{engine:?}") };
        assert_eq!((&entry.title, &entry.first_seen_at), (&incident.entry.title, &incident.entry.first_seen_at));
        assert_eq!(report.incidents.history.provenance, PublishedRow, "{engine:?}: nobody opened the original");
        assert_eq!(report.incidents.archive_work.recovery_objects, 0);
    }
}

#[tokio::test]
async fn a_detail_opens_the_original_and_still_shows_the_incident_if_that_is_damaged() {
    for revision in [mysql(), postgres(), sql_server()] {
        let engine = revision.episode.scope.target.engine();
        for is_damaged in [false, true] {
            let (scenario, ranges) = archived(vec![revision.clone()]).await;
            if is_damaged {
                scenario.fixture.objects.corrupt_originals_of(&ranges[0], TelemetryStream::OperationalSamples);
            }
            let report = detail(&scenario).await;
            assert_eq!(report.incidents.len(), 1, "{engine:?}: {:?}", report.gaps);
            assert_eq!(report.history.provenance, if is_damaged { PublishedRow } else { AuthenticatedCapture });
            let names_it = |gap: &IncidentReadGap| {
                matches!(gap, IncidentReadGap::OriginalUnavailable { reference, gaps }
                    if **reference == report.incidents[0].revision_reference
                        && gaps.iter().all(|gap| gap.reason == EvidenceGapReason::OriginalDamaged))
            };
            assert_eq!(report.gaps.iter().any(names_it), is_damaged, "{engine:?}: {:?}", report.gaps);
        }
    }
}

/// The digest of the public row proves the row and nothing else. So whoever has opened the original says if it differs.
#[tokio::test]
async fn an_original_that_says_something_else_than_its_public_copy_is_named() {
    let kept = mysql();
    let [stage] = kept.episode.source_reads.iter().collect::<Vec<_>>()[..] else { panic!("one question") };
    let begun = kept.episode.transition_source_read(&stage.focus, SourceReadStageState::Collecting).unwrap();
    let mut shown = DiagnosticRevision { episode: begun, ..kept.clone() };
    shown.id = kept.id.clone();
    let fixture = Fixture::new().await;
    let (target, original) = (kept.episode.scope.target.clone(), kept.episode.first.clone());
    let (source, records) = capture_of_revision(&target, kept.clone(), kept.episode.latest.capture_ref(), 100_002);
    let shown = record_of(shown);
    let range = fixture.append_contradicting(source, records, 100_002, shown).await;
    let scenario = analyzed(fixture, target, original, &[range]).await;

    let listed = window(&scenario).await;
    assert_eq!(listed.incidents.incidents.len(), 1, "{:?}", listed.gaps);
    assert_eq!(listed.incidents.history.provenance, PublishedRow);
    scenario.list_to_one_reader();
    let report = detail(&scenario).await;
    assert_eq!(report.incidents.len(), 1);
    assert_eq!(report.history.provenance, PublishedRow, "the original doesn't prove this copy");
    let differs = |gap: &IncidentReadGap| {
        matches!(gap, IncidentReadGap::OriginalDiffers { episode_id, revision, .. }
            if *episode_id == kept.episode.id && *revision == kept.episode.revision)
    };
    assert!(report.gaps.iter().any(differs), "{:?}", report.gaps);
    let printed = crate::presentation::native::incidents(&report);
    assert!(printed.contains("says something else than its public copy"), "{printed}");
}

/// An answer may open eight originals. That number says nothing about how many incidents it can show.
#[tokio::test]
async fn an_incident_has_all_its_revisions_also_if_there_is_no_room_for_their_originals() {
    let mut recorded = vec![mysql()];
    for number in 2..=10 {
        let before: &DiagnosticRevision = recorded.last().unwrap();
        let mut next = before.episode.clone();
        next.lifecycle = if number % 2 == 0 { DiagnosticLifecycle::Uncertain } else { DiagnosticLifecycle::Active };
        next.analysis = DiagnosticAnalysisStatus::Deferred;
        next.issue = Some(DiagnosticAnalysisIssue::CostUnqualified);
        let at = before.analyzed_at.as_str();
        recorded.push(DiagnosticRevision::between(Some(&before.episode), next, at).unwrap().unwrap());
    }
    let (scenario, _) = archived(recorded).await;
    let all: BTreeSet<u64> = (1..=10).collect();

    let listed = window(&scenario).await;
    assert!(unread(&listed).is_empty(), "{:?}", listed.gaps);
    assert_eq!(revisions(&listed.incidents), all);
    assert_eq!(listed.incidents.archive_work.recovery_objects, 0);
    scenario.list_to_one_reader();
    let report = detail(&scenario).await;
    assert_eq!(revisions(&report), all, "{:?}", report.gaps);
    assert_eq!(report.archive_work.recovery_objects, RecoveryPayloadBudget::default().max_objects);
    assert_eq!(report.history.provenance, PublishedRow, "two of them were shown without their original");
}

/// "One more incident" says too little. Whoever investigates has to know which one, and when it was.
#[tokio::test]
async fn an_incident_that_cannot_be_read_is_named_with_its_reason() {
    let revision = mysql();
    let episode = revision.episode.id.clone();
    let (scenario, ranges) = archived(vec![revision]).await;
    scenario.fixture.objects.remove_range_index(ranges[0].range_id());
    let report = window(&scenario).await;
    assert!(report.incidents.incidents.is_empty());
    let [named @ WarehouseWindowGap::UnreadCase { case }] = unread(&report)[..] else { panic!("{:?}", report.gaps) };
    assert_eq!(case.case_id, episode);
    let UnreadReason::Unavailable { gaps } = &case.reason else { panic!("{:?}", case.reason) };
    assert!(gaps.iter().all(|gap| gap.reason == EvidenceGapReason::OriginalNotCommitted), "{gaps:?}");
    let title = case.title.as_deref().unwrap();
    assert!(named.explanation().contains(title), "{}", named.explanation());
}

/// The largest incidents list so many rows of one read.
const MOST_ROWS: usize = MAX_DIAGNOSTIC_INPUTS / 2;

/// An incident that lists so many rows. Each of them has a name of this length.
fn crowded(rows: usize, name: usize) -> DiagnosticRevision {
    let mut episode = sql_server().episode;
    let Some(DiagnosticReport::OriginalObservation { observation, peers, .. }) = &mut episode.report else {
        panic!("it began with a row of the server")
    };
    let NativeRecordIdentity::Operational { source, .. } = &observation.native_key else { panic!("another row") };
    *peers = (1..rows as u32)
        .map(|place| DiagnosticEvidenceRef {
            native_key: NativeRecordIdentity::Operational { source: source.clone(), key: format!("{place:0>name$}") },
            record_id: digest(format!("record {place}").as_bytes()).into(),
            payload_sha256: digest(format!("payload {place}").as_bytes()).into(),
            row_ordinal: observation.row_ordinal + place,
            ..observation.clone()
        })
        .collect();
    let revision = DiagnosticRevision::between(None, episode, "2020-01-01T12:00:02Z").unwrap().unwrap();
    assert!(revision.inputs.len() >= rows);
    revision
}

/// What the archive's row of the first revision says about its own details.
fn detail_state(scenario: &Scenario, range: &CommittedRange) -> serde_json::Value {
    scenario.fixture.first_cell(range, TelemetryStream::OperationalSamples, "DetailState")
}

/// Nobody may lose the text of the largest incidents, because those are the worst ones.
#[tokio::test]
async fn an_incident_with_as_many_rows_as_one_can_list_has_room_in_the_archive() {
    let revision = crowded(MOST_ROWS, "node 12, scheduler 1234".len());
    let named_twice = serde_json::to_vec(&public::published(&revision).unwrap()).unwrap().len();
    assert!(named_twice > 128 * 1024, "{named_twice} bytes had room anyway");
    let (scenario, ranges) = archived(vec![revision]).await;
    assert_eq!(detail_state(&scenario, &ranges[0]), "inline");

    let report = window(&scenario).await;
    assert!(unread(&report).is_empty(), "{:?}", report.gaps);
    let [incident] = report.incidents.incidents.as_slice() else { panic!("{:?}", report.gaps) };
    assert!(incident.entry.input_references as usize >= MOST_ROWS);
    assert_eq!(report.incidents.history.provenance, PublishedRow);
    assert_eq!(report.incidents.archive_work.recovery_objects, 0);
}

/// The archive has nothing of it to show, so the original does. Without that the window names the incident and doesn't call
/// anything damaged.
#[tokio::test]
async fn an_incident_that_is_too_large_for_the_archive_comes_from_its_original_or_is_named() {
    let revision = crowded(240, 512);
    let episode = revision.episode.id.clone();
    let (scenario, ranges) = archived(vec![revision]).await;
    assert_eq!(detail_state(&scenario, &ranges[0]), "recovery-object");

    scenario.fixture.objects.allow_payloads.store(true, Ordering::SeqCst);
    let report = window(&scenario).await;
    assert!(unread(&report).is_empty(), "{:?}", report.gaps);
    assert_eq!(report.incidents.incidents.len(), 1, "{:?}", report.gaps);
    assert_eq!(report.incidents.archive_work.recovery_objects, 1);

    scenario.fixture.objects.corrupt_originals_of(&ranges[0], TelemetryStream::OperationalSamples);
    let report = window(&scenario).await;
    assert!(report.incidents.incidents.is_empty());
    let [WarehouseWindowGap::UnreadCase { case }] = unread(&report)[..] else { panic!("{:?}", report.gaps) };
    assert_eq!(case.case_id, episode);
    let UnreadReason::Unavailable { gaps } = &case.reason else { panic!("{:?}", case.reason) };
    assert!(gaps.iter().all(|gap| gap.reason == EvidenceGapReason::TooLargeForArchive), "{gaps:?}");
}
