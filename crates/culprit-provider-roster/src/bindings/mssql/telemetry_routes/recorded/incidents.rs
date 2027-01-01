//! What a server shows now is there, whenever it was started. So a row that opens an incident has to open it also where the
//! server hides its start from the login, and the incident stays the same one when somebody grants the role or takes it away.
use super::*;
use culprit_core::telemetry::{
    DiagnosticCheckpoint, DiagnosticObservationUpdate, DiagnosticRevision, diagnostic_original_input_qualification,
    observe_diagnostic_original,
};
use culprit_model::{identity::CaptureRevision, plan::digest};
use culprit_protocol::{DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticLifecycle, DiagnosticOriginalRow};

type Answer = (CollectionDescription, Vec<TelemetryRecord>);

/// What the collector makes of the rows after the poll before. `None` if it doesn't look for incidents in them at all.
fn watched(
    (capture, records): &Answer,
    before: Option<&DiagnosticCheckpoint>,
) -> Option<culprit_model::Result<DiagnosticObservationUpdate>> {
    diagnostic_original_input_qualification(Some(capture)).source()?;
    let number = if before.is_some() { "2" } else { "1" };
    let (outbox_id, owner_epoch) = ("a-queue".into(), "1".into());
    let revision = CaptureRevision { outbox_id, owner_epoch, sequence: number.into() };
    let id = CaptureIdentity { observation_id: format!("capture-{number}"), revision: Some(revision) };
    let manifest = digest(number.as_bytes());
    let rows: Vec<_> =
        records.iter().map(|record| ExportedRecord::new(capture, &id, record.clone()).unwrap()).collect();
    let references = rows.iter().zip(0..);
    let references: Vec<_> =
        references.map(|(row, at)| DiagnosticEvidenceRef::from_export(capture, &manifest, row, at).unwrap()).collect();
    let rows = rows.iter().zip(&references);
    let rows: Vec<_> = rows.map(|(row, reference)| DiagnosticOriginalRow { reference, record: &row.record }).collect();
    let source_scope_id = capture.captured_range().unwrap().scope_id;
    let input = DiagnosticCaptureRef { capture: id, manifest_sha256: manifest.into(), source_scope_id };
    Some(observe_diagnostic_original(capture, &input, &rows, before, &[], "2030-01-01T00:00:00Z"))
}

/// The incidents that go on or began with this answer.
fn incidents(update: &DiagnosticObservationUpdate) -> BTreeSet<&str> {
    update.revisions.iter().map(|revision| revision.episode.id.as_str()).collect()
}

#[tokio::test]
async fn a_row_opens_the_same_incident_where_the_server_hides_its_start() {
    let (mut opening, mut searched, mut wrong) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    for (read, servers) in recorded() {
        for (server, opened_by) in opened(read, &servers) {
            let Some(lacks) = server.without_the_start() else { continue };
            let on = format!("{} on {:?} for {opened_by:?}", read.id, server.product);
            let request = request(read, server).await;
            let shown = play(read, &request, (server, opened_by), None).await.answer.unwrap();
            // The test of the promises names a read whose answer nobody searches although it should open incidents.
            let Some(first) = watched(&shown, None) else { continue };
            searched.insert(read.id);
            let first = first.unwrap_or_else(|error| panic!("{on}: {error:?}"));
            let shows_a_trouble = !first.revisions.is_empty();
            if shows_a_trouble {
                opening.insert(read.id);
            }
            let hidden = match play(read, &request, (server, opened_by), Some(&lacks)).await.answer {
                Ok(hidden) => hidden,
                // The list below says why nobody misses an incident here.
                Err(error) if !shows_a_trouble && names(&error, &lacks) => continue,
                Err(error) => {
                    wrong.push(format!("{on} answers nothing without the start: {error:?}"));
                    continue;
                }
            };
            let Some(first_hidden) = watched(&hidden, None) else {
                if !shows_a_trouble && refuses_every_source(&hidden.0, &lacks) {
                    continue;
                }
                let why = diagnostic_original_input_qualification(Some(&hidden.0));
                wrong.push(format!("{on} opens no incident without the start: {why:?}"));
                continue;
            };
            let first_hidden = first_hidden.unwrap_or_else(|error| panic!("{on} without the start: {error:?}"));
            if !shows_a_trouble {
                continue;
            }
            if first_hidden.revisions.len() != first.revisions.len() {
                wrong.push(format!("{on} opens {} of {}", first_hidden.revisions.len(), first.revisions.len()));
            }
            for (before, next, change) in
                [(&first, &hidden, "the role is taken away"), (&first_hidden, &shown, "somebody grants the role")]
            {
                let after = watched(next, Some(&before.checkpoint)).unwrap();
                let after = after.unwrap_or_else(|error| panic!("{on} after {change}: {error:?}"));
                let ends = |revision: &DiagnosticRevision| revision.episode.lifecycle == DiagnosticLifecycle::Resolved;
                if after.revisions.iter().any(ends) {
                    wrong.push(format!("{on} ends an incident when {change}"));
                }
                if !incidents(&after).is_subset(&incidents(before)) {
                    wrong.push(format!("{on} opens another incident when {change}"));
                }
            }
        }
    }
    let without_a_trouble: BTreeSet<_> = searched.difference(&opening).copied().collect();
    if without_a_trouble != RECORDED_WITHOUT_A_TROUBLE.map(|(read, _)| read).into() {
        wrong.push(format!("the recordings of {without_a_trouble:?} show nothing that opens an incident on Azure"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Whether the answer has no rows, and names what the login lacks for each of its sources.
fn refuses_every_source(capture: &CollectionDescription, lacks: &Lacks) -> bool {
    let is_refused = |source: &StateSourceCoverage| {
        let names = matches!(&source.missing_right, Some(MissingRight::Named { rights }) if has(rights, lacks));
        names && source.records == 0
    };
    let sources = sources(capture);
    !sources.is_empty() && sources.iter().all(|(_, source)| source.is_some_and(is_refused))
}

/// The collector looks for incidents in the rows of these reads, also without the start, and their recordings on Azure show
/// none. Each says why the start doesn't matter for it.
const RECORDED_WITHOUT_A_TROUBLE: [(&str, &str); 3] = [
    (
        "mssql.database-native-failures",
        "Its events belong to an event session of the database, which says when it began.",
    ),
    ("mssql.pool-operational", "A pool that hides its start also refuses the read of its workers, and names the role."),
    ("mssql.query-history", "The hours of Query Store belong to the database, whichever server answers."),
];
