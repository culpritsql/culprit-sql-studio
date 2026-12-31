use super::{CleanupCapture, CleanupHorizon, CleanupRow, PostgresCleanupPin, read};
use crate::{
    diagnostic_incident::PostgresDiagnosticIncident,
    retention::{RetentionCoverage, RetentionObservation, RetentionSnapshot},
};
use culprit_model::{
    Counter, StateSourceCoverage,
    coverage::SourcePart,
    derived_diagnosis::DerivedSessionState,
    resources::{CLEANUP_SLOT_ATTENTION_XIDS, CleanupHolder},
};
use culprit_protocol::{
    CollectionStop, StateSnapshotDescription,
    derived_diagnosis::{
        participants::DerivedActor,
        responsibility::{SeenSession, WhenItRan},
    },
    diagnostic_revision::{AfterRestart, IncidentRecovery, NativeIncident},
    text_query::Row,
};

const AT: &str = "2026-11-13T08:00:00Z";

fn slot(name: &str, distance: Option<u64>) -> RetentionObservation {
    holder(
        read::Kind::Slot,
        serde_json::json!({
            "native_id": name, "name": name, "native_scope": "server", "observed_at": AT,
            "active": false, "data_xmin": "1234", "data_xmin_age": distance.map(|age| age.to_string()),
        }),
    )
}

/// What the read makes of a row as the server sends it.
fn holder(kind: read::Kind, values: serde_json::Value) -> RetentionObservation {
    read::decode(&Row::from_fields([
        ("native_source".into(), Some(kind.source().into())),
        ("native_values".into(), Some(values.to_string())),
    ]))
    .unwrap()
}

/// A session whose transaction began at half past seven.
fn session(state: &str, query_start: &str) -> RetentionObservation {
    holder(
        read::Kind::Session,
        serde_json::json!({
            "native_id": "4711", "name": "4711", "native_scope": "database", "observed_at": AT,
            "backend_start": "2026-11-13T07:00:00.000000Z", "transaction_start": "2026-11-13T07:30:00.000000Z",
            "query_start": query_start, "database_oid": "16384", "database": "shop",
            "data_xmin": "88112", "data_xmin_age": "2000", "seconds": "1800.5",
            "program": "nightly-report", "username": "report", "user_oid": "10", "host": "192.0.2.10", "state": state,
        }),
    )
}

#[test]
fn whoever_keeps_old_rows_is_named_with_the_program_and_the_statement_that_the_server_shows() {
    let began = "2026-11-13T07:30:00.000000Z";
    let later = "2026-11-13T07:45:00.000000Z";
    let of = |state, query_start| session(state, query_start).seen_session().unwrap();
    let running = of("active", began);
    assert_eq!(running.client.as_ref().unwrap().application.as_deref(), Some("nightly-report"));
    assert_eq!((running.state, running.database.as_deref()), (Some(DerivedSessionState::Running), Some("shop")));
    assert_eq!(running.transaction_age_ms, Some(Counter::new(1_800_500)));
    let ran = |seen: &SeenSession| seen.statement.as_ref().unwrap().ran;
    assert_eq!(ran(&running), WhenItRan::WholeTransaction);
    // Another statement can have run in the transaction before this one.
    assert_eq!(ran(&of("active", later)), WhenItRan::Then);
    let idle = of("idle in transaction", later);
    assert_eq!((idle.state, ran(&idle)), (Some(DerivedSessionState::IdleInTransaction), WhenItRan::Before));

    let prepared = holder(
        read::Kind::Prepared,
        serde_json::json!({
            "native_id": "88112", "name": "88112", "native_scope": "database", "observed_at": AT, "database": "shop",
            "database_oid": "16384", "transaction_id": "88112", "transaction_id_age": "2000",
            "prepared_at": began, "seconds": "1800", "username": "billing",
        }),
    );
    let owner = prepared.seen_session().unwrap();
    assert!(matches!(owner.actor, DerivedActor::WaitOwner(ref transaction) if transaction.has_no_session()));
    assert_eq!(owner.client.unwrap().user.as_deref(), Some("billing"));
    assert_eq!(owner.statement, None);

    assert_eq!(slot("left_behind", Some(CLEANUP_SLOT_ATTENTION_XIDS)).seen_session(), None);
    let consumer = holder(
        read::Kind::Slot,
        serde_json::json!({
            "native_id": "search", "name": "search", "native_scope": "server", "observed_at": AT, "active": true,
            "active_pid": "5120", "backend_start": began, "data_xmin": "1234", "data_xmin_age": "1000000",
            "program": "search-indexer", "username": "replicator", "host": "192.0.2.11",
        }),
    );
    let reader = consumer.seen_session().unwrap();
    assert_eq!(reader.client.unwrap().application.as_deref(), Some("search-indexer"));
}

/// Otherwise the session stands in the incident twice: once as the polls saw it, and once as whoever keeps the rows.
#[test]
fn a_session_that_keeps_old_rows_has_the_key_that_the_polls_give_it() {
    let began = "2026-11-13T07:30:00.000000Z";
    let later = "2026-11-13T07:45:00.000000Z";
    let key = |state| match session(state, later).seen_session().unwrap().actor {
        DerivedActor::Activity(key) => (key.request.map(|request| request.generation), key.transaction),
        other => panic!("{other:?}"),
    };
    assert_eq!(key("active"), (Some(later.into()), None), "the statement that runs");
    assert_eq!(key("idle in transaction"), (None, Some(began.into())), "the transaction, because no statement runs");
}

fn snapshot() -> StateSnapshotDescription<()> {
    let sources = read::sources()
        .into_iter()
        .map(|source| {
            let count =
                if source == read::Kind::Slot.source() { 2 } else { u32::from(source == RetentionCoverage::SOURCE) };
            StateSourceCoverage::collected(source, count)
        })
        .collect();
    StateSnapshotDescription { dataset: (), observed_from: AT.into(), observed_until: AT.into(), records: 3, sources }
}

#[test]
fn authenticated_native_rows_preserve_ties_and_unknown_distances_veto_the_horizon() {
    let header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let first = slot("first", Some(CLEANUP_SLOT_ATTENTION_XIDS));
    let first_key = first.key().unwrap();
    let first_row = || CleanupRow::Holder { source: &first.source, key: &first_key, holder: &first };
    for age in [Some(CLEANUP_SLOT_ATTENTION_XIDS), None] {
        let second = slot("second", age);
        let second_key = second.key().unwrap();
        let second_row = || CleanupRow::Holder { source: &second.source, key: &second_key, holder: &second };
        let rows = [
            Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage }),
            Some(first_row()),
            Some(second_row()),
        ];
        let capture = || CleanupCapture::from_snapshot("shop", &header).unwrap();
        let roster = capture().qualify(rows.into_iter()).unwrap();
        if age.is_none() {
            assert!(roster.pin(first_row()).is_none());
            assert!(roster.pin(second_row()).is_none());
            continue;
        }
        let pin = roster.pin(first_row()).unwrap();
        assert_eq!(pin.session, None, "nobody reads from this slot");
        assert_eq!(pin.horizon, CleanupHorizon::Data);
        assert_eq!(pin.native_xid, "1234");
        assert_eq!(roster.pin(second_row()).unwrap().name, "second");
        assert!(capture().matches_pin(first_row(), &pin));
        assert!(!capture().matches_pin(second_row(), &pin));
    }
}

#[test]
fn saved_holders_need_the_one_row_that_says_what_the_reads_cover() {
    let header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let (first, second) = (slot("first", Some(5)), slot("second", None));
    let keys = [first.key().unwrap(), second.key().unwrap()];
    let covered =
        || Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage });
    let held = || {
        [(&first, &keys[0]), (&second, &keys[1])]
            .map(|(holder, key)| Some(CleanupRow::Holder { source: &holder.source, key, holder }))
    };
    let read = |rows: Vec<Option<CleanupRow<'_>>>| RetentionSnapshot::from_rows(&header.sources, rows, true);

    let saved = read([covered()].into_iter().chain(held()).collect()).unwrap().unwrap();
    assert_eq!(saved.holders, [first.clone(), second.clone()]);
    assert_eq!(saved.sources.len(), coverage.native_sources.len());
    assert!(read(held().into()).unwrap().is_none(), "the holders alone don't say which one is the oldest");
    assert!(read(vec![covered(), covered()]).is_err());
    assert!(read(vec![covered(), None]).is_err(), "a row of another kind");
    assert!(RetentionSnapshot::from_rows(&[], [covered()], true).is_err(), "a covered source without its outcome");
}

#[test]
fn native_xid_age_and_embedded_counter_precision_use_their_declared_ranges() {
    use crate::retention::every_distance_known;

    let measured = |holder: &RetentionObservation| every_distance_known([holder], CleanupHorizon::Data);
    assert!(measured(&slot("maximum", Some(i32::MAX as u64))));
    let mut row = slot("outside", Some(i32::MAX as u64 + 1));
    assert!(!measured(&row));
    row.source = "embedded.retainer-source".to_owned();
    row.horizons[0].transactions_behind = Some(Counter::new(u64::MAX));
    assert!(measured(&row));
    assert_eq!(row.transactions_behind(CleanupHorizon::Data), Some(u64::MAX));
    row.horizons[0].transactions_behind = None;
    assert!(!measured(&row));
}

#[test]
fn unrecognized_duplicate_and_incomplete_capture_rows_cannot_nominate_a_holder() {
    let mut header = snapshot();
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let holder = slot("slot", Some(CLEANUP_SLOT_ATTENTION_XIDS));
    let key = holder.key().unwrap();
    let row = || CleanupRow::Holder { source: &holder.source, key: &key, holder: &holder };
    for extra in [None, Some(row())] {
        let rows = [
            Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage }),
            Some(row()),
            extra,
        ];
        assert!(CleanupCapture::from_snapshot("shop", &header).unwrap().qualify(rows.into_iter()).is_none());
    }
    header.sources[0].complete_scope = false;
    assert!(CleanupCapture::from_snapshot("shop", &header).is_none());
}

/// The list has the oldest holder of each kind of cleanup, and says that it lacks others.
#[test]
fn a_list_that_ended_at_its_limit_names_the_oldest_holder() {
    let coverage = read::coverage(false);
    let coverage_key = coverage.key().unwrap();
    let slots = [slot("oldest", Some(CLEANUP_SLOT_ATTENTION_XIDS + 1)), slot("second", Some(5))];
    let keys = slots.each_ref().map(|slot| slot.key().unwrap());
    let row = |at: usize| Some(CleanupRow::Holder { source: &slots[at].source, key: &keys[at], holder: &slots[at] });
    let pin = |header: &StateSnapshotDescription<()>| {
        let covered =
            CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage };
        let roster =
            CleanupCapture::from_snapshot("shop", header)?.qualify([Some(covered), row(0), row(1)].into_iter())?;
        assert!(roster.pin(row(1).unwrap()).is_none());
        roster.pin(row(0).unwrap())
    };
    let mut header = snapshot();
    for source in &mut header.sources {
        *source = source.clone().with_part(Some(SourcePart::UnknownRest));
        assert!(!source.complete_scope && source.missing_rows_message().is_some(), "it says that there can be more");
    }
    assert_eq!(pin(&header).unwrap().name, "oldest");
    // Another end than the limit doesn't say which holders came.
    header.sources[1].stopped = Some(CollectionStop::TimedOut);
    assert!(pin(&header).is_none());
}

/// The oldest holder of the data can be much younger than what holds back only the catalogs. Both have to come.
#[test]
fn the_oldest_holders_of_the_data_and_of_the_catalogs_come_before_all_others() {
    for version in [140_000, 180_000] {
        let sql = read::capture_query(version, false, 5).unwrap();
        let (_, order) = sql.rsplit_once(" ORDER BY native_source<>").unwrap();
        assert_eq!(
            order,
            "'cleanup-horizon-coverage',least(row_number() OVER (ORDER BY of_data DESC NULLS LAST),row_number() OVER (ORDER BY of_all DESC NULLS LAST)) LIMIT 5"
        );
        for kind in read::Kind::ALL {
            let sql = read::query(kind, version, 5);
            assert!(sql.ends_with(" DESC NULLS LAST LIMIT 5") && sql.contains(" ORDER BY "), "{sql}");
        }
    }
}

#[test]
fn cleanup_recovery_requires_the_matching_holder_and_known_recent_distances() {
    let header = snapshot();
    let capture = CleanupCapture::from_snapshot("shop", &header).unwrap();
    let cleared = |distance, key: Option<&str>| {
        let holder = slot("slot", distance);
        let observed = holder.key().unwrap();
        capture.no_longer_holds(CleanupRow::Holder {
            source: &holder.source,
            key: key.unwrap_or(&observed),
            holder: &holder,
        })
    };
    assert!(cleared(Some(CLEANUP_SLOT_ATTENTION_XIDS - 1), None));
    assert!(!cleared(Some(CLEANUP_SLOT_ATTENTION_XIDS), None), "still pinned");
    assert!(!cleared(None, None), "lost visibility of the age");
    assert!(!cleared(Some(5), Some("another-slot")), "another holder's evidence");
}

#[test]
fn a_shared_snapshot_rejects_an_out_of_database_holder_before_removing_context() {
    use culprit_model::MeasurementScope;
    let header = snapshot();
    let coverage = read::coverage(false);
    let mut local = slot("local", Some(5));
    local.scope = MeasurementScope::Database;
    local.database = Some("shop".into());
    let global = slot("global", Some(10));
    let coverage_key = coverage.key().unwrap();
    let local_key = local.key().unwrap();
    let global_key = global.key().unwrap();
    let rows = [
        Some(CleanupRow::Coverage { source: RetentionCoverage::SOURCE, key: &coverage_key, coverage: &coverage }),
        Some(CleanupRow::Holder { source: &local.source, key: &local_key, holder: &local }),
        Some(CleanupRow::Holder { source: &global.source, key: &global_key, holder: &global }),
    ];
    let mut read = RetentionSnapshot::from_rows(&header.sources, rows, true).unwrap().unwrap();
    assert!(read.is_valid());
    let original = read.clone();
    assert!(read.share_for_database("elsewhere").is_err());
    assert_eq!(read, original);
    read.share_for_database("shop").unwrap();
    assert!(read.is_valid());
}

#[test]
fn a_pin_needs_a_transaction_and_only_that_of_a_session_ends_with_the_server() {
    let pin = |holder, native_xid: &str| {
        let pin = PostgresCleanupPin {
            holder,
            name: "orders".into(),
            horizon: CleanupHorizon::Data,
            native_xid: native_xid.into(),
            session: None,
        };
        PostgresDiagnosticIncident::PostgresCleanupHorizon { pin: Box::new(pin) }
    };
    for (holder, over) in [
        (CleanupHolder::Session, AfterRestart::Over),
        (CleanupHolder::PreparedTransaction, AfterRestart::GoesOn),
        (CleanupHolder::ReplicationSlot, AfterRestart::GoesOn),
    ] {
        assert!(pin(holder, "1234").is_valid());
        assert_eq!(pin(holder, "1234").recovery_policy(), IncidentRecovery::Listed(over), "{holder:?}");
        assert!(!pin(holder, "2").is_valid(), "{holder:?} with a number that no transaction gets");
    }
}
