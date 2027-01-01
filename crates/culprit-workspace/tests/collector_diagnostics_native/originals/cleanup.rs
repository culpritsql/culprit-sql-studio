use super::*;
use culprit_model::Counter;
use culprit_model::DatabaseIdentity;
use culprit_model::MeasurementScope;
use culprit_model::resources::{CleanupHolder, TransactionActivity};
use culprit_model::{
    NativeActivityIdentity, coverage::StateSourceCoverage, identity::NativeIdentity, plan::PayloadUnavailable,
    resources::CLEANUP_ATTENTION_AGE_SECONDS, time::SourceContinuity,
};
use culprit_postgres_knowledge::diagnostic_incident::PostgresDiagnosticIncident;
use culprit_postgres_knowledge::retention::{
    CleanupHorizon, RetentionCoverage, RetentionHorizon, RetentionObservation, RetentionTransactionContext,
};
use culprit_protocol::{CollectionTarget, DiagnosticLifecycle, SourcePartition};

const OBSERVED: &str = "2020-01-01T12:00:00.5Z";
const NATIVE: [&str; 3] = ["pg_replication_slots", "pg_stat_activity", "pg_prepared_xacts"];

fn slot(name: &str, data: Option<u64>, catalog: Option<u64>) -> RetentionObservation {
    let horizons = [
        ("xmin", data, vec![CleanupHorizon::Data, CleanupHorizon::Catalog]),
        ("catalog_xmin", catalog, vec![CleanupHorizon::Catalog]),
    ]
    .into_iter()
    .filter_map(|(native_name, age, protects)| {
        Some(RetentionHorizon {
            protects,
            native_name: native_name.into(),
            native_value: "1234".into(),
            transactions_behind: Some(Counter::new(age?)),
        })
    })
    .collect();
    RetentionObservation {
        source: NATIVE[0].into(),
        identity: NativeIdentity::new(NATIVE[0]).qualified("native_id", name),
        observed_at: OBSERVED.into(),
        scope: MeasurementScope::Server,
        holder: CleanupHolder::ReplicationSlot,
        name: name.into(),
        horizons,
        session: None,
        unresolved_session_id: None,
        transaction: None,
        query: None,
        client: None,
        activity: TransactionActivity::SlotInactive,
        native_state: None,
        age_seconds: None,
        database: None,
        code_ownership: PayloadUnavailable::NotCollected,
    }
}

fn frame(holders: Vec<RetentionObservation>, primary: bool) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let coverage = RetentionCoverage {
        native_sources: NATIVE.map(str::to_owned).to_vec(),
        qualified_horizons: if primary { vec![CleanupHorizon::Data, CleanupHorizon::Catalog] } else { vec![] },
    };
    let mut rows = vec![TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
        RetentionCoverage::SOURCE,
        coverage.key().unwrap(),
        culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::RetentionCoverage(
            Box::new(coverage),
        )),
    ))];
    let mut sources = vec![StateSourceCoverage::collected(RetentionCoverage::SOURCE.into(), 1)];
    sources.extend(NATIVE.map(|name| {
        StateSourceCoverage::collected(name.into(), holders.iter().filter(|h| h.source == name).count() as u32)
    }));
    rows.extend(holders.into_iter().map(|h| {
        TelemetryRecord::Operational(culprit_core::Observation::engine_sample(
            h.source.clone(),
            h.key().unwrap(),
            culprit_core::facts::EngineFact::Postgres(culprit_postgres_knowledge::facts::PostgresFact::Retention(
                Box::new(h),
            )),
        ))
    }));
    (
        CollectionDescription {
            source: "postgres-cleanup".into(),
            target: CollectionTarget::Database(DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::POSTGRES,
                "shop",
                "route.invalid",
                5432,
                None,
            )),
            partition: SourcePartition::Target,
            continuity: SourceContinuity::Unverified,
            observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
                dataset: SnapshotDataset::Cleanup,
                observed_from: "2020-01-01T12:00:00Z".into(),
                observed_until: "2020-01-01T12:00:01Z".into(),
                records: rows.len() as u32,
                sources,
            }),
        },
        rows,
    )
}

#[test]
fn complete_cleanup_capture_preserves_tied_holders_and_the_separate_catalog_boundary() {
    let (source, rows) = frame(
        vec![
            slot("reader_a", Some(1_200_000), None),
            slot("reader_b", Some(1_200_000), None),
            slot("logical", Some(1_100_000), Some(1_500_000)),
            slot("recent", Some(17), None),
        ],
        true,
    );
    let update = observe(&source, &rows, None, "full-cleanup");
    assert_eq!(update.revisions.len(), 3);
    let mut pins = std::collections::BTreeSet::new();
    for revision in update.revisions {
        let episode = revision.episode;
        let DiagnosticSignal::OriginalObservation {
            condition:
                DiagnosticOriginalCondition::Provider {
                    incident:
                        ProviderIncident::Engine(EngineIncident::Postgres(
                            PostgresDiagnosticIncident::PostgresCleanupHorizon { pin },
                        )),
                },
            ..
        } = &episode.signal
        else {
            panic!("expected a vacuum horizon")
        };
        pins.insert((pin.name.clone(), pin.horizon));
        assert!(episode.is_valid());
        assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active, "each read shows who still holds it back");
        assert_eq!(rows.iter().filter(|row| episode.original_observation_matches(&source, row)).count(), 1);
    }
    assert_eq!(
        pins,
        [
            ("reader_a".into(), CleanupHorizon::Data),
            ("reader_b".into(), CleanupHorizon::Data),
            ("logical".into(), CleanupHorizon::Catalog)
        ]
        .into()
    );
}

#[test]
fn partial_visibility_unknown_order_and_below_threshold_holders_do_not_establish_a_vacuum_pin() {
    let visible = || slot("reader", Some(1_100_000), None);
    let mut unknown = slot("unranked", Some(1), None);
    unknown.horizons[0].transactions_behind = None;
    for (source, rows) in [
        frame(vec![visible()], false),
        frame(vec![visible(), unknown], true),
        frame(vec![slot("young", Some(999_999), None)], true),
    ] {
        assert!(observe(&source, &rows, None, "unqualified-cleanup").revisions.is_empty());
    }
    let (mut source, rows) = frame(vec![visible()], true);
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { unreachable!() };
    snapshot.sources[1] = StateSourceCoverage::observed(NATIVE[0].into(), 1, false);
    assert!(observe(&source, &rows, None, "partial-cleanup").revisions.is_empty());
}

fn transaction_holder(prepared: bool, age: f64) -> RetentionObservation {
    const START: &str = "2020-01-01T11:30:00Z";
    let mut h = slot("1234", Some(20), None);
    let (source, kind, clock, activity, xid_field) = if prepared {
        (
            "pg_prepared_xacts",
            CleanupHolder::PreparedTransaction,
            "prepared_at",
            TransactionActivity::Prepared,
            "transaction",
        )
    } else {
        (
            "pg_stat_activity",
            CleanupHolder::Session,
            "transaction_start",
            TransactionActivity::IdleInTransaction,
            "backend_xid",
        )
    };
    h.source = source.into();
    h.holder = kind;
    h.activity = activity;
    h.age_seconds = Some(age);
    h.scope = MeasurementScope::Database;
    h.database = Some("shop".into());
    h.identity = NativeIdentity::new(source)
        .qualified("native_id", &h.name)
        .qualified("database_oid", "17")
        .qualified(clock, START);
    if !prepared {
        h.session = Some(NativeActivityIdentity { id: h.name.clone(), generation: START.into() });
        h.identity = h.identity.qualified("backend_start", START);
    }
    h.transaction = Some(RetentionTransactionContext {
        native_id: Some(h.name.clone()),
        started_at: (!prepared).then(|| START.into()),
        prepared_at: prepared.then(|| START.into()),
    });
    h.horizons[0].native_name = xid_field.into();
    h
}

#[test]
fn vacuum_holders_require_the_native_transaction_generation_and_attention_age() {
    for prepared in [false, true] {
        let h = transaction_holder(prepared, CLEANUP_ATTENTION_AGE_SECONDS as f64);
        let (source, rows) = frame(vec![h.clone()], true);
        let first = observe(&source, &rows, None, "original-retainer");
        assert_eq!(first.revisions.len(), 1);
        assert!(first.revisions[0].episode.original_observation_matches(&source, &rows[1]));
        let mut replaced = h.clone();
        replaced.identity.qualifiers.remove(if prepared { "prepared_at" } else { "backend_start" });
        for unqualified in [replaced, transaction_holder(prepared, CLEANUP_ATTENTION_AGE_SECONDS as f64 - 1.0)] {
            let (source, rows) = frame(vec![unqualified], true);
            assert!(observe(&source, &rows, None, "unqualified-retainer").revisions.is_empty());
        }
    }
}
