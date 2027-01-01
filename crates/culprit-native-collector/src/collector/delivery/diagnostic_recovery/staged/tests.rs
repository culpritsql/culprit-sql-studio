use super::*;
use crate::capture_fixtures::investigations::investigation_fixture;
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_postgres_knowledge::transaction_metadata::TransactionMetadataWait;
use culprit_protocol::MAX_DIAGNOSTIC_EPISODES;

#[test]
fn staged_refusals_distinguish_manifest_checkpoint_intent_and_transition_rules() {
    let fixture = investigation_fixture();
    let parent = fixture.episode.first.capture_ref();
    let mut description = DiagnosticCaptureDescription {
        refusals: Default::default(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        parent,
        step_id: digest(b"step"),
        analyzed_at: fixture.episode.first_seen_at.clone(),
        records: 0,
        checkpoint_records: 1,
        scope_bindings: Default::default(),
    };
    let mut source = fixture.baseline_source.clone();
    source.source = DIAGNOSTICS_SOURCE.into();
    source.observation = SourceObservation::Diagnostics(description.clone());
    let mut references = ObservationReferences::default();
    let mut seen = BTreeSet::new();
    let mut check = |error: culprit_model::Error, expected| {
        let rule = error.diagnostic().unwrap().locator_in_test().unwrap();
        assert_eq!(rule, expected);
        assert!(seen.insert(rule.to_owned()), "{rule}");
    };

    check(
        validate_checkpoint(&references, &description, &source).err().unwrap(),
        "delivery.staged_diagnostics.reference_coverage_complete",
    );
    // On the staged path, coverage rejects both failures before the defensive assembly checks.
    check(
        assemble_checkpoint(&references, &description).err().unwrap(),
        "delivery.staged_diagnostics.checkpoint_present",
    );
    let mut part = DiagnosticCheckpointPart {
        id: String::new(),
        controller_version: description.controller_version,
        target: source.target.clone(),
        input: description.parent.clone(),
        part: 0,
        parts: 1,
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![],
    };
    part.id = part.expected_id().unwrap();
    references.record(&TelemetryRecord::DiagnosticCheckpoint(part));
    assert!(validate_checkpoint(&references, &description, &source).is_ok());
    description.parent.manifest_sha256 = digest(b"other parent").into();
    check(
        assemble_checkpoint(&references, &description).err().unwrap(),
        "delivery.staged_diagnostics.checkpoint_parent_matches",
    );

    let manifests = BTreeMap::new();
    for (role, capacity, missing) in [
        (
            ManifestUse::Investigation,
            "delivery.staged_diagnostics.investigation_manifest_capacity",
            "delivery.staged_diagnostics.investigation_manifest_present",
        ),
        (
            ManifestUse::Report,
            "delivery.staged_diagnostics.report_manifest_capacity",
            "delivery.staged_diagnostics.report_manifest_present",
        ),
        (
            ManifestUse::Recovery,
            "delivery.staged_diagnostics.recovery_manifest_capacity",
            "delivery.staged_diagnostics.recovery_manifest_present",
        ),
        (
            ManifestUse::Reference,
            "delivery.staged_diagnostics.reference_manifest_capacity",
            "delivery.staged_diagnostics.reference_manifest_present",
        ),
    ] {
        assert!(role.check_capacity(MAX_DIAGNOSTIC_EPISODES - 1).is_ok());
        let full = role.check_capacity(MAX_DIAGNOSTIC_EPISODES).unwrap_err();
        assert_eq!(full.detail, DeliveryProblem::Capacity.error().detail);
        check(full, capacity);
        check(role.cached(&manifests, "absent").err().unwrap(), missing);
    }

    let before = fixture.episode;
    let mut foreign_episode = before.clone();
    foreign_episode.id = digest(b"another episode");
    check(
        validate_source_read_intent(&fixture.intent, &foreign_episode).unwrap_err(),
        "delivery.staged_diagnostics.source_read_intent_matches_episode",
    );
    check(
        validate_source_read_intent(&fixture.intent, &before).unwrap_err(),
        "delivery.staged_diagnostics.source_read_intent_focus",
    );
    let mut wrong_namespace = source.clone();
    wrong_namespace.target = culprit_model::DatabaseIdentity::server(
        source.target.engine(),
        "other_database",
        "fixture.invalid",
        1433,
        None,
    )
    .into();
    check(
        validate_foreign_parent_intent(&fixture.intent, &wrong_namespace).unwrap_err(),
        "delivery.staged_diagnostics.foreign_parent_namespace_matches",
    );
    check(
        validate_foreign_parent_intent(&fixture.intent, &source).unwrap_err(),
        "delivery.staged_diagnostics.foreign_parent_execution_matches",
    );

    let current = DiagnosticRevision {
        id: "revision".into(),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        episode: before.clone(),
        previous_revision: Some(before.revision),
        inputs: vec![before.first.clone()],
        analyzed_at: before.first_seen_at.clone(),
        investigation: None,
    };
    assert!(validate_original_transition(&before, &current).is_ok());
    for field in ["first_seen_at", "last_seen_at"] {
        let mut malformed = serde_json::to_value(&current).unwrap();
        malformed["episode"][field] = serde_json::json!("");
        assert!(serde_json::from_value::<DiagnosticRevision>(malformed).is_err());
    }
    fn earlier(instant: &culprit_model::UtcInstant) -> culprit_model::UtcInstant {
        let previous = instant.datetime().checked_sub_signed(chrono::Duration::nanoseconds(1)).unwrap();
        culprit_model::UtcInstant::from_datetime(previous).unwrap()
    }
    type ChangeRevision = fn(&mut DiagnosticRevision);
    let mutations: [(ChangeRevision, &str); 7] = [
        (
            |revision| revision.previous_revision = None,
            "delivery.staged_diagnostics.original_previous_revision_matches",
        ),
        (|revision| revision.episode.id.clear(), "delivery.staged_diagnostics.original_episode_id_matches"),
        (
            |revision| revision.episode.first.manifest_sha256 = Default::default(),
            "delivery.staged_diagnostics.original_first_reference_matches",
        ),
        (|revision| revision.episode.scope.source.clear(), "delivery.staged_diagnostics.original_scope_matches"),
        (
            |revision| {
                let key = revision.episode.signal.activity_key().unwrap().clone();
                revision.episode.signal = DiagnosticSignal::LockWait { key, head: None };
            },
            "delivery.staged_diagnostics.original_signal_matches",
        ),
        (
            |revision| revision.episode.first_seen_at = earlier(&revision.episode.first_seen_at),
            "delivery.staged_diagnostics.original_first_seen_matches",
        ),
        (
            |revision| revision.episode.last_seen_at = earlier(&revision.episode.last_seen_at),
            "delivery.staged_diagnostics.original_last_seen_advances",
        ),
    ];
    for (mutate, rule) in mutations {
        let mut changed = current.clone();
        mutate(&mut changed);
        check(validate_original_transition(&before, &changed).unwrap_err(), rule);
    }
}

fn assert_rule(error: culprit_model::Error, expected: &str) {
    assert_eq!(error.diagnostic().and_then(|diagnostic| diagnostic.locator_in_test()), Some(expected));
}

#[test]
fn original_history_lookups_report_the_missing_row_or_group() {
    let fixture = investigation_fixture();
    let row = &fixture.baseline_record.record;
    let empty = BTreeMap::new();
    assert_rule(
        current_original_revision(row).err().unwrap(),
        "delivery.staged_diagnostics.current_original_revision_present",
    );
    assert_rule(
        prior_original_episode(row).err().unwrap(),
        "delivery.staged_diagnostics.prior_original_revision_present",
    );
    assert_rule(
        current_original_for_prior_group(&empty, "absent").err().unwrap(),
        "delivery.staged_diagnostics.current_original_for_prior_group_present",
    );
    assert_rule(
        validate_original_without_baseline(&empty, "absent").unwrap_err(),
        "delivery.staged_diagnostics.current_original_for_missing_group_present",
    );
}

#[test]
fn original_history_cannot_advance_without_a_baseline_or_erase_an_enrolled_read() {
    use crate::capture_fixtures::transaction_metadata::transaction_metadata_original;

    let fixture = transaction_metadata_original(TransactionMetadataWait::Subtransaction);
    let before = fixture.episode.enroll_source_read(fixture.focus).unwrap();
    let mut revision = DiagnosticRevision {
        id: digest(b"next revision"),
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        previous_revision: Some(before.revision),
        inputs: vec![before.first.clone()],
        analyzed_at: before.last_seen_at.clone(),
        investigation: None,
        episode: before.clone(),
    };
    assert!(validate_original_transition(&before, &revision).is_ok());
    revision.episode.source_reads = SourceReadStages::new();
    assert_rule(
        validate_original_transition(&before, &revision).unwrap_err(),
        "delivery.staged_diagnostics.original_source_read_transition_valid",
    );
    let group = "original group";
    assert_rule(
        validate_original_without_baseline(&BTreeMap::from([(group.into(), &revision)]), group).unwrap_err(),
        "delivery.staged_diagnostics.original_without_baseline_has_no_previous_revision",
    );
    revision.previous_revision = None;
    assert!(validate_original_without_baseline(&BTreeMap::from([(group.into(), &revision)]), group).is_ok());
}

#[test]
fn cross_target_references_require_every_owner() {
    use crate::capture_fixtures::investigations::shared::shared_investigation_fixture;

    let fixture = shared_investigation_fixture();
    let (intent, episode) = (&fixture.investigation.intent, &fixture.investigation.episode);
    let mut other = episode.clone();
    other.id = digest(b"unrelated episode");

    let reference = intent.focus.parent().proof().unwrap();
    let episodes = BTreeSet::from([episode.id.as_str(), other.id.as_str()]);
    let mut authorized = BTreeMap::from([(episode.id.clone(), BTreeSet::from([reference.clone()]))]);
    let remote = &fixture.owner_source.target;
    let target = &fixture.investigation.baseline_source.target;
    assert_ne!(remote.telemetry_id().unwrap(), target.telemetry_id().unwrap());
    assert_rule(
        validate_reference_target(remote, target, &episodes, &authorized, &reference).unwrap_err(),
        "delivery.staged_diagnostics.reference_target_authorized",
    );
    authorized.insert(other.id.clone(), BTreeSet::from([reference.clone()]));
    assert!(validate_reference_target(remote, target, &episodes, &authorized, &reference).is_ok());
    let mut exchanged = intent.focus.parent().clone();
    exchanged.payload_sha256 = digest(b"another hidden value").into();
    assert_eq!(exchanged.key().unwrap(), intent.focus.parent().key().unwrap());
    let exchanged = exchanged.proof().unwrap();
    assert!(validate_reference_target(remote, target, &episodes, &authorized, &exchanged).is_err());
}

#[test]
fn a_row_that_the_last_diagnosis_was_checked_with_counts_only_with_the_same_content() {
    let fixture = crate::capture_fixtures::investigations::investigation_fixture();
    let episode = fixture.episode;
    let known = RevisionEvidence::episode_links(&episode).unwrap();
    let known = known.into_iter().filter_map(|link| link.record().cloned()).collect::<Vec<_>>();
    let accepted = AcceptedIncidents::of([episode.clone()]).unwrap();
    assert!(!known.is_empty());
    for row in known {
        assert!(accepted.knows(&episode.id, &row.proof().unwrap()));
        let mut exchanged = row.clone();
        exchanged.payload_sha256 = digest(b"another hidden value").into();
        assert_eq!(exchanged.key().unwrap(), row.key().unwrap());
        assert!(!accepted.knows(&episode.id, &exchanged.proof().unwrap()));
    }
}

#[tokio::test]
async fn recovery_proof_validation_returns_the_store_error_before_refusing_the_proof() {
    use super::super::tests::CapturedInvestigation;
    use crate::collector::delivery::object_store::{NativeRecovery, ObjectRecoveryStore, files::FileObjects};

    let fixture = CapturedInvestigation::new(false).await;
    let mut episode = fixture.episode.clone();
    episode.recovery =
        Some(DiagnosticRecoveryProof::CompleteScope { capture: capture_reference(&fixture.native).unwrap() });
    let checkpoint = DiagnosticCheckpoint {
        controller_version: DIAGNOSTIC_CONTROLLER_VERSION,
        target: episode.scope.target.clone(),
        input: episode.first.capture_ref(),
        watches: Default::default(),
        ended: vec![],
        recorded: vec![],
        episodes: vec![episode],
    };
    let roster = culprit_portable_roster::builtin_roster();
    let references = ObservationReferences::default();
    let mut available = StagedDiagnostics::new(&roster, &fixture.store, &fixture.native, None);
    assert_rule(
        available.authenticate_recovery_proofs(&references, &checkpoint).await.unwrap_err(),
        "delivery.staged_diagnostics.recovery_proof_matches_source",
    );

    let missing = ObjectRecoveryStore::create(
        NativeRecovery::fixture(),
        FileObjects::at(&fixture.root.path().join("missing")),
        fixture.contract.clone(),
    )
    .await
    .unwrap();
    let expected = missing.load(&fixture.native.range_id).await.err().unwrap();
    assert_eq!(expected.detail, DeliveryProblem::NotReady.error().detail);
    let mut unavailable = StagedDiagnostics::new(&roster, &missing, &fixture.native, None);
    let error = unavailable.authenticate_recovery_proofs(&references, &checkpoint).await.unwrap_err();
    assert_eq!(error.detail, expected.detail);
    assert_eq!(error.diagnostic(), expected.diagnostic());
}

#[tokio::test]
async fn original_history_validation_enforces_the_injected_host_roster() {
    use super::super::tests::CapturedInvestigation;
    use culprit_portable_roster::{builtin_subset, engine_ids};

    let fixture = CapturedInvestigation::new(false).await;
    let engine = fixture.native.source.target.engine();
    let excluded = builtin_subset(&[engine_ids::SQLITE]).unwrap();
    assert_ne!(engine, engine_ids::SQLITE);
    let refused = validate_original_history(&excluded, &fixture.store, &fixture.native, &[], false).await.unwrap_err();
    let expected = excluded.require(&engine).unwrap_err();
    assert_eq!((refused.code, refused.message), (expected.code, expected.message));

    let admitted = builtin_subset(&[engine]).unwrap();
    assert!(
        validate_original_history(&admitted, &fixture.store, &fixture.native, &[], false).await.unwrap().is_empty()
    );
}
