use crate::SnapshotDraft as Snapshot;
use crate::analysis::cleanup;
use crate::analysis::waits::snapshot_with;
use crate::{source_id, telemetry::*};
use culprit_model::Counter;
use culprit_model::MeasurementScope;
use culprit_model::SourceOutcome;
use culprit_model::SourceState;
use culprit_model::{
    NativeActivityIdentity,
    identity::NativeIdentity,
    plan::{ActivityClient, PayloadUnavailable},
};
use culprit_model::{
    cleanup_report::{CleanupMechanism, CleanupReport},
    resources::{CleanupHolder, TransactionActivity},
};
use culprit_mssql::operations::{
    persistent_versions::MssqlPersistentVersionStore,
    transactions::{MssqlCleanupHorizon, MssqlCleanupTransaction},
};
use culprit_portable_roster::engine_ids::{MSSQL, MYSQL, POSTGRES};
use culprit_postgres_knowledge::cleanup_view;
use culprit_postgres_knowledge::facts as postgres;
use culprit_postgres_knowledge::retention::RetentionCoverage;
use culprit_postgres_knowledge::retention::RetentionSnapshot;
use culprit_postgres_knowledge::retention::{
    CleanupHorizon, RetentionHorizon, RetentionObservation, RetentionQueryContext, RetentionQueryRelationship,
    RetentionSourceCoverage,
};
use serde_json::json;

fn snapshot(engine: culprit_model::EngineId) -> Snapshot {
    let mut snapshot = snapshot_with(engine);
    snapshot.sources.clear();
    snapshot.pressure = None;
    culprit_mssql::facts::scan::set_cleanups(&mut snapshot, vec![]);
    snapshot
}

fn outcome(source: &str, state: SourceState) -> SourceOutcome {
    SourceOutcome { source: culprit_model::SourceId::parse(source).unwrap(), state, reason: None }
}

fn native_read(source: &str, fact: crate::ObservationBody) -> CleanupSnapshot {
    CleanupSnapshot {
        source: source.into(),
        observed_from: "2026-11-13T10:00:00Z".into(),
        observed_until: "2026-11-13T10:00:01Z".into(),
        observations: vec![crate::Observation::sample(source, "original-native-point", fact)],
    }
}

fn persistent() -> CleanupSnapshot {
    let store: MssqlPersistentVersionStore = serde_json::from_value(json!({
        "available_columns": ["persistent_version_store_size_kb", "pvs_off_row_page_skipped_oldest_active_xdesid"],
        "off_row_kibibytes": "9007199254740993",
        "pages_skipped_for_oldest_active_transaction": "0",
        "off_row_cleanup": {},
        "aborted_cleanup": {}
    }))
    .unwrap();
    native_read(
        culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlPersistentVersionStore(Box::new(store)),
        )),
    )
}

fn transaction() -> MssqlCleanupTransaction {
    MssqlCleanupTransaction {
        session: NativeActivityIdentity { id: "42".into(), generation: "native-session-generation".into() },
        transaction: NativeActivityIdentity {
            id: "9007199254740993".into(),
            generation: "native-transaction-generation".into(),
        },
        observed_time_without_offset: "2020-01-01T08:00:00.1533333".into(),
        age_seconds: Some(Counter::new(60)),
        program: None,
        native_status: Some("sleeping".into()),
        log_record_count: Some(Counter::new(1)),
        log_bytes_used: Some(Counter::new(0)),
        begin_lsn: None,
        row_version_participant: false,
        snapshot_isolation: None,
        transaction_sequence_number: None,
        versioning_age_seconds: None,
    }
}

fn horizon(empty: bool) -> CleanupSnapshot {
    let mut read = native_read(
        source_id::OPEN_TRANSACTIONS,
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlCleanupHorizon(
            MssqlCleanupHorizon {
                oldest_confirmed: (!empty).then(|| Box::new(transaction())),
                oldest_unattributed_versioning: None,
            },
        ))),
    );
    read.observed_from = "2026-11-13T10:05:00Z".into();
    read.observed_until = "2026-11-13T10:05:01Z".into();
    read
}

fn holder(snapshot: &Snapshot, id: &str) -> RetentionObservation {
    RetentionObservation {
        source: "embedded.retainer-source".into(),
        identity: NativeIdentity::new(id),
        observed_at: snapshot.taken_at.clone(),
        scope: MeasurementScope::Database,
        holder: CleanupHolder::Session,
        name: id.into(),
        horizons: vec![RetentionHorizon {
            protects: vec![CleanupHorizon::Data, CleanupHorizon::Catalog],
            native_name: "xmin".into(),
            native_value: "1234".into(),
            transactions_behind: Some(Counter::new(9_007_199_254_740_993)),
        }],
        session: Some(NativeActivityIdentity { id: id.into(), generation: "native-backend-generation".into() }),
        unresolved_session_id: None,
        transaction: None,
        query: Some(RetentionQueryContext {
            identity: None,
            started_at: Some(snapshot.taken_at.clone()),
            relationship: RetentionQueryRelationship::PreviousStatement,
        }),
        client: Some(ActivityClient { application: Some("native-app-canary".into()), user: None, host: None }),
        activity: TransactionActivity::IdleInTransaction,
        native_state: Some("native-idle-state".into()),
        age_seconds: None,
        database: Some(snapshot.server.database.clone()),
        code_ownership: PayloadUnavailable::NotCollected,
    }
}

fn install_retention(snapshot: &mut Snapshot, holders: Vec<RetentionObservation>) {
    let source = holders[0].source.clone();
    let read = RetentionSnapshot {
        sources: vec![RetentionSourceCoverage { source: source.clone(), state: SourceState::Collected }],
        coverage: RetentionCoverage {
            native_sources: vec![source.clone()],
            qualified_horizons: vec![CleanupHorizon::Data, CleanupHorizon::Catalog],
        },
        holders,
    };
    postgres::scan::set_retention(snapshot, Some(read)).unwrap();
    snapshot.sources.push(outcome(&source, SourceState::Collected));
}

fn analyze(snapshot: Snapshot) -> crate::Report {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
}

fn retention(snapshot: &Snapshot) -> Option<&RetentionSnapshot> {
    postgres::scan::retention(snapshot)
}

fn assert_matches_pure_view(mut snapshot: Snapshot) -> CleanupReport {
    let raw: Vec<_> = culprit_mssql::facts::scan::cleanups(&snapshot).cloned().collect();
    let retained = retention(&snapshot).cloned();
    let expected = match &retained {
        Some(population) => {
            assert!(raw.is_empty(), "a scan has the rows of one engine");
            let parts = cleanup_view::explain_population(population, &snapshot.sources).unwrap();
            culprit_checks::views::cleanup::explain_parts(parts, &snapshot.sources)
        }
        None => {
            let rows = raw.iter().flat_map(|read| &read.observations).collect::<Vec<_>>();
            cleanup::explain(&rows, &snapshot.sources)
        }
    }
    .unwrap();
    let unrelated = outcome("unrelated-native-cpu", SourceState::Unavailable);
    snapshot.sources.push(unrelated.clone());
    let report = analyze(snapshot);
    let explained = report.sections.cleanup().unwrap();
    assert_eq!(serde_json::to_value(explained).unwrap(), serde_json::to_value(&expected).unwrap());
    assert!(!explained.sources.iter().any(|source| source.source == unrelated.source));
    assert_eq!(culprit_mssql::facts::scan::cleanups(&report.snapshot).cloned().collect::<Vec<_>>(), raw);
    assert_eq!(retention(&report.snapshot), retained.as_ref());
    expected
}

#[test]
fn scan_pipeline_reuses_the_pure_view_for_independent_native_points_and_tied_retention_horizons() {
    let mut sql = snapshot(MSSQL);
    let reads = vec![persistent(), horizon(false)];
    assert_ne!(
        reads[0].observed_from, reads[1].observed_from,
        "the pipeline never merges separate acquisition windows"
    );
    culprit_mssql::facts::scan::set_cleanups(&mut sql, reads);
    sql.sources = vec![
        outcome(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id, SourceState::Collected),
        outcome(source_id::OPEN_TRANSACTIONS, SourceState::Collected),
    ];
    let mysql_only = culprit_portable_roster::builtin_subset(&[MYSQL]).unwrap();
    assert_eq!(
        crate::ResolvedSnapshot::resolve(&sql, &mysql_only).err(),
        Some(culprit_model::EngineRefusal::UnknownEngine { tag: "mssql".into() }),
    );
    assert_eq!(assert_matches_pure_view(sql).entries.len(), 2);

    let mut pg = snapshot(POSTGRES);
    let holders = vec![holder(&pg, "42"), holder(&pg, "43")];
    install_retention(&mut pg, holders);
    let explained = assert_matches_pure_view(pg);
    assert_eq!(explained.entries.len(), 2);
    let data = explained.boundaries.iter().find(|boundary| boundary.horizon == CleanupHorizon::Data).unwrap();
    assert!(data.complete);
    assert_eq!(data.oldest_observed.len(), 2);
}

#[test]
fn a_full_roster_does_not_authorize_cross_engine_cleanup_on_a_single_snapshot() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut sql = snapshot(MSSQL);
    culprit_mssql::facts::scan::set_cleanups(&mut sql, vec![persistent(), horizon(false)]);
    let mut pg = snapshot(POSTGRES);
    let holders = vec![holder(&pg, "42"), holder(&pg, "43")];
    install_retention(&mut pg, holders);
    for own in [&sql, &pg] {
        assert!(crate::ResolvedSnapshot::resolve(own, &roster).is_ok(), "each engine's rows are right in its own scan");
    }

    let both = [sql.observations.as_slice(), &pg.observations].concat();
    for foreign in [sql.observations, pg.observations.clone(), both] {
        // A saved file can claim what no setter would take.
        let mut mixed = snapshot(MYSQL);
        mixed.observations = foreign;
        assert_eq!(
            crate::ResolvedSnapshot::resolve(&mixed, &roster).err(),
            Some(culprit_model::EngineRefusal::InvalidSource),
        );
    }

    let mut mysql = snapshot(MYSQL);
    let before = mysql.observations.clone();
    assert!(postgres::scan::set_retention(&mut mysql, retention(&pg).cloned()).is_err());
    assert_eq!(mysql.observations, before);
}

#[test]
fn semantic_empty_native_horizon_and_failed_canonical_sources_keep_their_original_coverage() {
    for state in [SourceState::Empty, SourceState::Collected] {
        let mut snapshot = snapshot(MSSQL);
        culprit_mssql::facts::scan::set_cleanups(&mut snapshot, vec![horizon(true)]);
        let mut unavailable =
            outcome(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id, SourceState::Unavailable);
        unavailable.reason = Some(culprit_model::LocalizedText::engine("original native permission failure"));
        snapshot.sources = vec![outcome(source_id::OPEN_TRANSACTIONS, state), unavailable.clone()];
        let original = snapshot.sources.clone();
        let report = analyze(snapshot);
        let explained = report.sections.cleanup().unwrap();
        assert_eq!(explained.sources, original);
        assert_eq!(report.snapshot.sources, original);
        assert_eq!(explained.entries.len(), 1);
        assert!(explained.entries[0].mechanisms.is_empty());
        assert!(explained.boundaries.iter().all(|boundary| !boundary.complete));
        assert!(
            !report.snapshot.notes.iter().any(|note| note.message.text() == culprit_model::t!("view.cleanup.invalid"))
        );
    }
}

#[test]
fn native_cleanup_replay_binds_each_declared_source_to_its_own_type() {
    for mut read in [persistent(), horizon(false)] {
        let declared = read.source.clone();
        let other = if declared == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id {
            source_id::OPEN_TRANSACTIONS
        } else {
            culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id
        };
        for name in [
            declared.as_str(),
            other,
            culprit_mssql::read_sources::resources::VERSION_STORE.id,
            "embedded.cleanup-source",
        ] {
            read.source = name.into();
            read.observations[0].source = name.into();
            let point = &read.observations[0];
            assert!(point.is_valid(), "the original is a structurally valid operational sample");
            let accepted = name == declared || name == "embedded.cleanup-source";
            assert_eq!(read.is_valid(), accepted, "{name} carrying {declared}");
            let report = cleanup::explain(&[point], &[outcome(name, SourceState::Collected)]);
            assert_eq!(report.is_ok(), accepted, "{name} carrying {declared}");
        }
    }
}

#[test]
fn invalid_native_wrappers_withhold_only_their_explanation_and_preserve_raw_facts() {
    for defect in ["clock", "duplicate-key", "foreign-source", "column-unavailable"] {
        let mut snapshot = snapshot(MSSQL);
        let mut invalid = persistent();
        match defect {
            "clock" => invalid.observed_until = "2026-11-13T09:59:59Z".into(),
            "duplicate-key" => invalid.observations.push(invalid.observations[0].clone()),
            "foreign-source" => invalid.observations[0].source = "different-native-source".into(),
            "column-unavailable" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlPersistentVersionStore(store),
                )) = &mut invalid.observations[0].body
                else {
                    unreachable!()
                };
                store.available_columns.retain(|column| column != "persistent_version_store_size_kb");
            }
            _ => unreachable!(),
        }
        culprit_mssql::facts::scan::set_cleanups(&mut snapshot, vec![invalid, horizon(false)]);
        snapshot.sources = vec![
            outcome(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id, SourceState::Collected),
            outcome(source_id::OPEN_TRANSACTIONS, SourceState::Collected),
        ];
        let raw: Vec<_> = culprit_mssql::facts::scan::cleanups(&snapshot).cloned().collect();
        let report = analyze(snapshot);
        let explained = report.sections.cleanup().unwrap();
        assert_eq!(explained.entries.len(), 1, "{defect}");
        assert_eq!(explained.entries[0].mechanisms, [CleanupMechanism::ConfirmedDatabaseTransaction]);
        assert_eq!(culprit_mssql::facts::scan::cleanups(&report.snapshot).cloned().collect::<Vec<_>>(), raw);
        assert_eq!(
            culprit_mssql::facts::scan::cleanups(&*report.evidence.as_ref().unwrap().input)
                .cloned()
                .collect::<Vec<_>>(),
            raw
        );
        assert!(
            report
                .snapshot
                .notes
                .iter()
                .any(|note| note.collector == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id
                    && note.message.source() == Some(&culprit_model::message!("view.cleanup.invalid")))
        );
        assert!(
            explained
                .sources
                .iter()
                .any(|source| source.source == culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id
                    && source.state == SourceState::Unavailable)
        );
    }
}

#[test]
fn unknown_retention_qualification_preserves_native_holders_without_claiming_a_complete_boundary() {
    let mut snapshot = snapshot(POSTGRES);
    let original = holder(&snapshot, "42");
    install_retention(&mut snapshot, vec![original.clone()]);
    postgres::scan::retention_mut(&mut snapshot).unwrap().coverage.native_sources.clear();
    let raw = retention(&snapshot).cloned();
    let report = analyze(snapshot);
    let explained = report.sections.cleanup().unwrap();
    assert_eq!(explained.entries.len(), 1);
    assert_eq!(explained.entries[0].reference.identity.as_ref(), Some(&original.identity));
    assert_eq!(explained.entries[0].mechanisms, [CleanupMechanism::SessionHorizon]);
    assert!(explained.boundaries.iter().all(|boundary| !boundary.complete));
    assert!(explained.limitations.iter().any(|text| text.as_str() == culprit_model::t!("view.cleanup.invalid")));
    assert_eq!(retention(&report.snapshot), raw.as_ref());
}

#[test]
fn invalid_retention_rows_do_not_erase_other_positive_holders_or_independent_pvs_facts() {
    let mut sql = snapshot(MSSQL);
    culprit_mssql::facts::scan::set_cleanups(&mut sql, vec![persistent()]);
    sql.sources
        .push(outcome(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id, SourceState::Collected));
    let independent = assert_matches_pure_view(sql);
    assert_eq!(independent.entries.len(), 1);
    assert!(independent.entries[0].mechanisms.contains(&CleanupMechanism::PersistentVersionStore));

    for (scope, database) in [
        (MeasurementScope::Database, Some("another-database")),
        (MeasurementScope::Database, None),
        (MeasurementScope::Node, Some("selected")),
        (MeasurementScope::Pool, Some("selected")),
        (MeasurementScope::Session, Some("selected")),
        (MeasurementScope::Cluster, Some("selected")),
        (MeasurementScope::File, Some("selected")),
        (MeasurementScope::Unknown, Some("selected")),
    ] {
        let mut snapshot = snapshot(POSTGRES);
        let good = holder(&snapshot, "42");
        let mut bad = holder(&snapshot, "43");
        bad.scope = scope;
        bad.database =
            database.map(|name| if name == "selected" { snapshot.server.database.clone() } else { name.into() });
        install_retention(&mut snapshot, vec![good.clone(), bad]);
        let original = retention(&snapshot).cloned();
        let report = analyze(snapshot);
        let explained = report.sections.cleanup().unwrap();
        assert_eq!(explained.entries.len(), 1);
        assert_eq!(explained.entries[0].reference.identity.as_ref(), Some(&good.identity));
        assert!(explained.boundaries.iter().all(|boundary| !boundary.complete));
        assert_eq!(retention(&report.snapshot), original.as_ref());
        assert!(
            explained
                .sources
                .iter()
                .any(|source| *source.source == *good.source && source.state == SourceState::Partial)
        );
    }
}

#[test]
fn server_scoped_slot_or_walsender_context_can_name_another_database_without_becoming_its_exclusive_owner() {
    for kind in [CleanupHolder::ReplicationSlot, CleanupHolder::Session] {
        let mut snapshot = snapshot(POSTGRES);
        let mut global = holder(&snapshot, "server-holder");
        global.scope = MeasurementScope::Server;
        global.database = Some("another-database".into());
        global.holder = kind;
        install_retention(&mut snapshot, vec![global.clone()]);
        let report = analyze(snapshot);
        let explained = report.sections.cleanup().unwrap();
        assert_eq!(explained.entries.len(), 1);
        assert_eq!(explained.entries[0].reference.identity.as_ref(), Some(&global.identity));
        assert!(
            explained.boundaries.iter().any(|boundary| boundary.horizon == CleanupHorizon::Data && boundary.complete)
        );
        assert_eq!(retention(&report.snapshot).unwrap().holders, vec![global]);
    }
}

#[test]
fn contradictory_unavailable_native_rows_keep_the_original_failure_and_other_positive_sources() {
    let mut snapshot = snapshot(MSSQL);
    culprit_mssql::facts::scan::set_cleanups(&mut snapshot, vec![persistent(), horizon(false)]);
    let mut unavailable =
        outcome(culprit_mssql::read_sources::resources::PERSISTENT_VERSION_STORE.id, SourceState::Unavailable);
    unavailable.reason = Some(culprit_model::LocalizedText::engine("original inaccessible source"));
    snapshot.sources = vec![unavailable.clone(), outcome(source_id::OPEN_TRANSACTIONS, SourceState::Collected)];
    let report = analyze(snapshot);
    let explained = report.sections.cleanup().unwrap();
    assert_eq!(explained.entries.len(), 1);
    assert_eq!(explained.entries[0].mechanisms, [CleanupMechanism::ConfirmedDatabaseTransaction]);
    assert_eq!(explained.sources.iter().find(|source| source.source == unavailable.source), Some(&unavailable));
    assert_eq!(report.snapshot.sources[0], unavailable);
}

#[test]
fn explicit_zero_row_custom_source_keeps_its_failure_but_unrelated_sources_do_not_create_a_cleanup_report() {
    let mut snapshot = snapshot(MSSQL);
    let mut source = outcome("embedded.cleanup-source", SourceState::Unavailable);
    source.reason = Some(culprit_model::LocalizedText::engine("native source not available"));
    culprit_mssql::facts::scan::set_cleanups(
        &mut snapshot,
        vec![CleanupSnapshot {
            source: source.source.to_string(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: vec![],
        }],
    );
    snapshot.sources = vec![source.clone(), outcome("unrelated-native-cpu", SourceState::Unavailable)];
    let report = analyze(snapshot.clone());
    assert_eq!(report.sections.cleanup().unwrap().sources, vec![source]);
    culprit_mssql::facts::scan::set_cleanups(&mut snapshot, vec![]);
    snapshot.sources.remove(0);
    assert!(analyze(snapshot).sections.cleanup().is_none());
}

#[test]
fn source_outcomes_and_legacy_display_values_alone_never_become_a_typed_empty_cleanup_population() {
    for state in [SourceState::Collected, SourceState::Empty, SourceState::Partial, SourceState::Unavailable] {
        let mut snapshot = snapshot(MYSQL);
        snapshot.sources = vec![
            outcome(source_id::OPEN_TRANSACTIONS, state),
            outcome(culprit_postgres_knowledge::scan_sources::CLEANUP_SLOTS.name, state),
        ];
        snapshot.pressure.get_or_insert_default().oldest_transaction =
            Some(culprit_model::resources::OpenTransaction {
                session: "legacy-display-only".into(),
                seconds: 3600.0,
                ..Default::default()
            });
        assert!(analyze(snapshot).sections.cleanup().is_none());
    }
}
