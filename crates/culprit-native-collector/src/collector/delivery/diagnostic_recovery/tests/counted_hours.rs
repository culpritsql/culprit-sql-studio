//! The archive opens the captures of an incident again. For the hours that a server counts itself, the scope ID of a capture
//! names only a run of the server, so the archive compares what each capture says about its server.
use super::*;
use crate::collector::counted_hours::{Servers, hour, recorded, servers};
use culprit_checks::{
    ledger::{Ledger, hours_to_follow},
    query_family::recorded::TEXT_RULES,
};
use culprit_model::{
    CaptureRevision, Digest, SharedResourceIdentity, UtcInstant,
    cause::CauseSubject,
    ledger::{Covered, HourPage, LedgerKey, LedgerMeasure, LedgerValue, UtcHour},
    workload::{family::WorkExtent, share::WorkMeasure},
};
use culprit_protocol::DiagnosticLifecycle;

struct Archive {
    root: tempfile::TempDir,
    store: ObjectRecoveryStore,
    owner: Fence,
    contract: Contract,
    newest: Option<String>,
    captures: u32,
}

/// One capture that the archive has, with its only row.
struct Read {
    source: CollectionDescription,
    input: DiagnosticCaptureRef,
    row: TelemetryRecord,
    reference: DiagnosticEvidenceRef,
    number: i64,
}

impl Archive {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let contract =
            Contract::new("pipeline".into(), "shard".into(), "file:warehouse".into(), digest(b"schema")).unwrap();
        let objects = FileObjects::at(&root.path().join("recovery"));
        let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), objects, contract.clone()).await.unwrap();
        let owner = store.acquire().await.unwrap();
        Self { root, store, owner, contract, newest: None, captures: 0 }
    }

    async fn commit(
        &mut self,
        selection: CollectionSelection,
        source: CollectionDescription,
        rows: Vec<TelemetryRecord>,
    ) -> Result<RangeManifest> {
        self.captures += 1;
        let sequence = self.captures.to_string();
        let capture = CaptureIdentity {
            observation_id: format!("capture-{sequence}"),
            revision: Some(CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "1".into(), sequence }),
        };
        let request = CollectionRequest { subject: CollectionSubject::Database, selection, budget: Default::default() };
        let range = prepared(self.root.path(), &self.contract, capture, request, None, source, rows);
        let committed = stage_and_commit(&self.store, &self.owner, self.newest.as_deref(), &range).await?;
        self.newest = Some(committed.manifest().range_id.clone());
        Ok(committed.manifest().clone())
    }

    async fn read(&mut self, servers: &Servers, server: &SharedResourceIdentity, run: &str, number: i64) -> Read {
        let (source, row) = servers.read(server, run, number);
        let selection = CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters);
        let manifest = self.commit(selection, source.clone(), vec![row.clone()]).await.unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&source.target.engine()).unwrap();
        let exported = ExportedRecord::new_in(&source, &manifest.capture, row.clone(), engine).unwrap();
        let digest = &manifest.capture_manifest_sha256;
        let reference = DiagnosticEvidenceRef::from_export(&source, digest, &exported, 0).unwrap();
        Read { source, input: capture_reference(&manifest).unwrap(), row, reference, number }
    }

    /// Save the diagnosis of this capture, with one new state of an incident.
    async fn diagnose(
        &mut self,
        read: &Read,
        before: Option<&DiagnosticEpisode>,
        next: DiagnosticEpisode,
    ) -> Result<DiagnosticEpisode> {
        let at = UtcInstant::parse("2020-01-02T00:00:00Z").unwrap();
        let revision = DiagnosticRevision::between(before, next, &at.to_string())?.expect("a new state");
        let episode = revision.episode.clone();
        let (target, step_id) = (read.source.target.clone(), digest(revision.id.as_bytes()));
        let mut checkpoint = DiagnosticCheckpointPart {
            id: String::new(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            target: target.clone(),
            input: read.input.clone(),
            part: 0,
            parts: 1,
            watches: Default::default(),
            ended: vec![],
            recorded: vec![],
            episodes: vec![episode.clone()],
        };
        checkpoint.id = checkpoint.expected_id()?;
        let source = CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target,
            source: DIAGNOSTICS_SOURCE.into(),
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::Diagnostics(DiagnosticCaptureDescription {
                refusals: Default::default(),
                controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
                parent: read.input.clone(),
                step_id: step_id.clone(),
                analyzed_at: at,
                records: 1,
                checkpoint_records: 1,
                scope_bindings: [(episode.scope.binding_key()?, episode.scope.clone())].into(),
            }),
        };
        let selection = CollectionSelection::Diagnostics {
            parent: read.input.clone(),
            controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
            step_id,
        };
        let revision = TelemetryRecord::Operational(culprit_core::Observation::sample(
            DIAGNOSTICS_SOURCE,
            revision.id.clone(),
            culprit_core::ObservationBody::DiagnosticRevision(Box::new(revision)),
        ));
        self.commit(selection, source, vec![revision, TelemetryRecord::DiagnosticCheckpoint(checkpoint)]).await?;
        Ok(episode)
    }
}

/// The statement was only busy in the first two hours.
fn ledger(until: i64) -> Ledger {
    let elapsed = LedgerMeasure::Work(WorkMeasure::Elapsed);
    let whole = LedgerKey { subject: CauseSubject::Database, by: None, measure: elapsed };
    let page = |number: i64| HourPage {
        scope: "database".into(),
        source: "counters".into(),
        hour: UtcHour(hour(0).0 + number),
        epoch: "first".into(),
        text_rules: Some(TEXT_RULES),
        read_at: UtcInstant::parse("2020-01-02T00:00:00Z").unwrap(),
        input: Digest::sha256(&number.to_le_bytes()),
        covered: Covered::whole(),
        skipped: false,
        measured: [elapsed].into(),
        entries: [(whole.clone(), LedgerValue::Sum { amount: 1_000_000.0, extent: WorkExtent::Exact })].into(),
        left_out: Default::default(),
        partly_listed: Default::default(),
        large_so_far: Default::default(),
        matching_calls: Default::default(),
        plans: Default::default(),
        followed: Default::default(),
        events: Default::default(),
    };
    Ledger::of((2..=until).map(page), hours_to_follow(hour(until)))
}

/// What the collector makes of the incident with this capture.
fn followed(read: &Read, before: Option<&DiagnosticEpisode>, server: &SharedResourceIdentity) -> DiagnosticEpisode {
    let checkpoint = before.map(|episode| DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: read.source.target.clone(),
        input: episode.latest.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode.clone()],
    });
    let recorded = recorded(server, read.number, read.number < 2);
    let rows = [DiagnosticOriginalRow { reference: &read.reference, record: &read.row }];
    let evidence = HeavyStatementEvidence::new(&read.source, &read.input, &rows, &recorded).unwrap();
    let update = evidence.observe(checkpoint.as_ref(), &ledger(read.number), "2020-01-02T00:00:00Z").unwrap();
    update.expect("a new state").revisions.remove(0).episode
}

/// The same state of the incident, only that it names the capture of the other server.
fn moved(mut episode: DiagnosticEpisode, from: &Read, to: &Read) -> DiagnosticEpisode {
    if episode.first == from.reference {
        let (scope, signal) = (episode.scope.clone(), episode.signal.clone());
        let opened = DiagnosticEpisode::start(scope, signal, episode.first_seen_at.clone(), to.reference.clone());
        let opened = opened.unwrap();
        (episode.id, episode.first) = (opened.id.clone(), opened.first.clone());
    }
    if episode.latest == from.reference {
        episode.latest = to.reference.clone();
        let Some(DiagnosticReport::OriginalObservation { observation, .. }) = &mut episode.report else {
            panic!("the row of the statement")
        };
        *observation = to.reference.clone();
    }
    if let Some(DiagnosticRecoveryProof::QuietHours { capture, .. }) = &mut episode.recovery {
        *capture = to.input.clone();
    }
    assert!(episode.is_valid(), "by itself, nothing is wrong with it");
    episode
}

#[tokio::test]
async fn the_archive_takes_an_incident_of_counters_that_goes_on_and_ends_after_a_restart() {
    for servers in servers() {
        let (own, mut archive) = (&servers.own, Archive::new().await);
        let mut last: Option<DiagnosticEpisode> = None;
        for (number, run) in [(0, "first start"), (1, "second start"), (4, "third start")] {
            let read = archive.read(&servers, own, run, number).await;
            let next = followed(&read, last.as_ref(), own);
            let saved = archive.diagnose(&read, last.as_ref(), next).await;
            last = Some(saved.unwrap_or_else(|error| panic!("{} in hour {number}: {error}", own.engine)));
        }
        let last = last.unwrap();
        assert_eq!(last.lifecycle, DiagnosticLifecycle::Resolved);
        let end = last.recovery.as_ref().unwrap().capture();
        assert_ne!(last.first.source_scope_id, end.source_scope_id);
    }
}

fn assert_rule(refused: Result<DiagnosticEpisode>, rule: &str) {
    let error = refused.expect_err("the capture of another server");
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()), Some(rule));
}

#[tokio::test]
async fn the_archive_refuses_the_capture_of_another_server_for_opening_continuing_and_ending() {
    let of_sighting = "delivery.diagnostic_recovery.participant.hour_matches_episode";
    let of_end = "delivery.staged_diagnostics.recovery_proof_matches_source";
    for servers in servers() {
        let (own, other) = (&servers.own, &servers.other);
        for (wrong, rule) in [(0, of_sighting), (1, of_sighting), (4, of_end)] {
            let mut archive = Archive::new().await;
            let mut last: Option<DiagnosticEpisode> = None;
            for number in [0, 1, 4] {
                let read = archive.read(&servers, own, "first start", number).await;
                let next = followed(&read, last.as_ref(), own);
                if number != wrong {
                    last = Some(archive.diagnose(&read, last.as_ref(), next).await.unwrap());
                    continue;
                }
                let foreign = archive.read(&servers, other, "first start", number).await;
                let forged = moved(next, &read, &foreign);
                assert_rule(archive.diagnose(&foreign, last.as_ref(), forged).await, rule);
                break;
            }
        }
    }
}

/// The capture that opened the incident isn't the one that it was seen in last.
#[tokio::test]
async fn the_archive_also_compares_the_first_capture_of_an_incident_that_goes_on() {
    for servers in servers() {
        let (own, mut archive) = (&servers.own, Archive::new().await);
        let first = archive.read(&servers, own, "first start", 0).await;
        let foreign = archive.read(&servers, &servers.other, "first start", 0).await;
        let second = archive.read(&servers, own, "first start", 1).await;
        let opened = followed(&first, None, own);
        let next = moved(followed(&second, Some(&opened), own), &first, &foreign);
        let refused = archive.diagnose(&second, Some(&moved(opened, &first, &foreign)), next).await;
        assert_rule(refused, "delivery.staged_diagnostics.reference_belongs_to_incident");
    }
}
