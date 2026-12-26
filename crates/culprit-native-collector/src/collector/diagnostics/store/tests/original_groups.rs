//! The queue and the archive each name the last incident of a recorded trouble that they know. Those can be two different
//! ones, because the archive gets a diagnosis only after the queue has it.
use super::super::original_history::{original_keys, select_original};
use super::{shared::seal, *};
use crate::capture_fixtures::diagnostic_originals::mssql_database_errors;
use crate::collector::{capture::test_capture_admission, diagnostics::analyze};
use culprit_core::telemetry::original_revision;

/// The diagnoses of three reads. The first two are of one incident, and the third is days later.
const HOURS: [&str; 3] = ["2026-10-01T03", "2026-10-01T04", "2026-10-05T03"];

struct Diagnosed {
    key: String,
    /// The incident as the diagnosis says it.
    row: DiagnosticInputRow,
    input: DiagnosticInput,
}

impl Diagnosed {
    fn episode(&self) -> &DiagnosticEpisode {
        &original_revision(&self.row.row.record).unwrap().episode
    }

    fn select(&self, selected: &mut BTreeMap<String, (DiagnosticEvidenceRef, DiagnosticEpisode)>) -> Result<()> {
        select_original(selected, &self.key, &self.row.reference, &self.row.row)
    }
}

/// In this hour the server recorded the same error once more, and it was read a little later.
fn diagnose(files: &mut Files, hour: &str) -> Diagnosed {
    let (mut source, records) = mssql_database_errors(&[10_001], &format!("{hour}:12:00Z"));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!("a snapshot") };
    (snapshot.observed_from, snapshot.observed_until) = (format!("{hour}:30:00Z"), format!("{hour}:30:01Z"));
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(snapshot.dataset),
        budget: CollectionBudget { page_bytes: 512 * 1024, total_bytes: 4 * 1024 * 1024, ..Default::default() },
    };
    let id = seal(files, request, source, records, None).observation_id;
    let read = files.diagnostic_input(&id, DIAGNOSTIC_CONTROLLER_VERSION).unwrap();
    let keys = original_keys(&read.source, &read.parent, &read.rows).unwrap();
    let [key] = &keys[..] else { panic!("one trouble") };
    let witness = files.original_history_witness().unwrap();
    let known = files.original_group_references(&keys).unwrap();
    let input = files.complete_original_history(&id, known, witness).unwrap().saved().unwrap();
    let update = analyze(&input, &ActivityPolicy::default(), &format!("{hour}:31:00Z"), None).unwrap().update;
    assert_eq!(update.revisions.len(), 1);
    files.commit_diagnostics(input.clone(), update).unwrap();
    let named = files.original_group_references(&keys).unwrap().remove(key).flatten().expect("the queue names it");
    let saved = files.diagnostic_reference_rows(&named.capture.observation_id).unwrap();
    let row = saved.rows.into_iter().find(|row| row.reference == named).unwrap();
    Diagnosed { key: key.clone(), row, input }
}

fn diagnosed(files: &mut Files) -> [Diagnosed; 3] {
    let all = HOURS.map(|hour| diagnose(files, hour));
    let [first, again, later] = all.each_ref().map(Diagnosed::episode);
    assert_eq!((&first.id, first.revision.get(), again.revision.get()), (&again.id, 1, 2));
    assert_ne!(first.id, later.id);
    assert!(all.iter().all(|one| one.key == all[0].key), "it is the same trouble");
    all
}

fn queue() -> (tempfile::TempDir, Files) {
    let root = tempfile::tempdir().unwrap();
    let files = Files::create(test_capture_admission(), &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    (root, files)
}

#[test]
fn the_later_incident_goes_on_whether_the_queue_or_the_archive_names_it() {
    let (_root, mut files) = queue();
    let [_, earlier, later] = diagnosed(&mut files);
    for (in_queue, in_archive) in [(&later, &earlier), (&earlier, &later)] {
        let named = &in_queue.row.reference;
        let change = "UPDATE diagnostic_original_groups SET observation_id=?1,row_ordinal=?2 WHERE group_key=?3";
        let changed = files
            .journal
            .test_conn()
            .execute(change, params![named.capture.observation_id, named.row_ordinal, later.key])
            .unwrap();
        assert_eq!(changed, 1);
        let archived = BTreeMap::from([(later.key.clone(), Some(in_archive.row.reference.clone()))]);
        let DiagnosticInput { source, parent, rows, .. } = &later.input;
        let known = files.original_history_episodes(source, parent, rows, Some(&archived)).unwrap();
        assert_eq!(known, [later.episode().clone()]);
    }
}

#[test]
fn the_order_of_the_captures_decides_nothing() {
    let (_root, mut files) = queue();
    let [first, again, later] = &diagnosed(&mut files);
    for order in [
        [first, again, later],
        [first, later, again],
        [again, first, later],
        [again, later, first],
        [later, first, again],
        [later, again, first],
    ] {
        let mut selected = BTreeMap::new();
        for one in order {
            one.select(&mut selected).unwrap();
        }
        assert_eq!(selected[&later.key], (later.row.reference.clone(), later.episode().clone()));
    }
    for order in [[first, again], [again, first]] {
        let mut selected = BTreeMap::new();
        for one in order {
            one.select(&mut selected).unwrap();
        }
        assert_eq!(selected[&again.key], (again.row.reference.clone(), again.episode().clone()));
    }
}

#[test]
fn two_beginnings_of_one_incident_are_refused() {
    let (_root, mut files) = queue();
    let [first, mut again, _] = diagnosed(&mut files);
    let TelemetryRecord::Operational(culprit_core::Observation {
        key,
        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
        ..
    }) = &mut again.row.row.record
    else {
        panic!("a revision")
    };
    revision.episode.first_seen_at = culprit_model::UtcInstant::parse("2026-10-01T03:29:00Z").unwrap();
    revision.id = revision.expected_id().unwrap();
    *key = revision.id.clone();
    assert!(original_revision(&again.row.row.record).is_some(), "by itself it is valid");
    let mut selected = BTreeMap::new();
    first.select(&mut selected).unwrap();
    assert!(again.select(&mut selected).is_err());
}
