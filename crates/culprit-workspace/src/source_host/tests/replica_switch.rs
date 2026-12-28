//! What a running collector makes of the first answers after a replica switch. One process reads everything here, as in
//! service: through its schedule, the built-in profile and the guard that holds the approval.
use crate::{NewConnection, ProviderReadContext, ProviderRegistration, Workspace};
use culprit_auth::{DatabaseCredential, DatabaseTokenProvider, DatabaseTokenRequest};
use culprit_core::telemetry::{FleetInventory, FleetSchedule, FleetTarget, ScheduledCollection, SnapshotDataset};
use culprit_model::error::{ExpectedValue, FoundValue, ReadStep, RefusedAnswer};
use culprit_model::{AuthKind, coverage::StateSourceCoverage, error::ErrorCode, error_detail::CollectionStop};
use culprit_mssql::replication::reads::{authority::fixture as layout_fixture, azure_state};
use culprit_mssql::row::{NativeRow, Val};
use culprit_mssql_provider::native_test_support::scripted::{
    self, replace,
    replication::{AFTER, BEFORE, FINAL, LOCAL, authority, geo, pressure, recheck},
};
use culprit_native_collector::collector::{
    fleet::{FleetJournal, FleetRunner},
    outbox::Outbox,
};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, FleetCollectionEvent, OutboxLimits,
    connection::ConnectionSpec,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;

/// The replica that takes over.
const OTHER: &str = "55555555-5555-5555-5555-555555555555";
const FRAME: [&str; 4] = ["selected_database_id", "observer_replica_id", "updateability", "observed_at"];
const LOCAL_STATE: &str = "azure-local-database-replica-state";

fn local() -> NativeRow {
    azure_state::fixture::row()
}

/// The local row with NULL in every column but these.
fn only_with(kept: &[&str]) -> NativeRow {
    let row = local();
    NativeRow::new(row.columns().map(|(name, value)| {
        let kept = FRAME.contains(&name) || kept.contains(&name);
        (name, if kept { value.clone() } else { Val::Null })
    }))
}

/// One whole read of a database that has no topology to ask for: nine statements, the sixth for its own state.
fn read(replica: &str, state: Vec<NativeRow>) -> Vec<Vec<NativeRow>> {
    let layout = |at| {
        let edition = [("database_edition", Val::Text("General Purpose".into()))];
        Ok(vec![replace(&layout_fixture::metadata(at, true), &edition)])
    };
    let mut replies = authority(5, BEFORE);
    replies.extend([Ok(vec![pressure()]), Ok(vec![geo()]), layout("2020-01-01T06:01:59Z"), Ok(state)]);
    replies.extend(recheck(5, AFTER));
    replies.extend(recheck(5, FINAL));
    replies.push(layout("2020-01-01T06:02:03Z"));
    let own = |row: NativeRow| {
        let named = [("observer_replica_id", Val::Text(replica.into())), ("replica_id", Val::Text(replica.into()))];
        let named = &named[..if row.str("replica_id").is_some() { 2 } else { 1 }];
        replace(&row, named)
    };
    replies.into_iter().map(|rows| rows.unwrap_or_default().into_iter().map(own).collect()).collect()
}

/// A collector signs in without anybody at the keyboard.
struct Unattended;

#[async_trait::async_trait]
impl DatabaseTokenProvider for Unattended {
    fn auth_kind(&self) -> AuthKind {
        AuthKind::ENTRA
    }
    async fn database_token(&self, _: DatabaseTokenRequest<'_>) -> culprit_model::Result<DatabaseCredential> {
        Ok(DatabaseCredential { token: "synthetic-test-credential".into(), username: None })
    }
}

type Scripts = Arc<Mutex<BTreeMap<String, VecDeque<Vec<NativeRow>>>>>;

/// The installed reader with its own recipes and safety rules. Only the rows of the two databases are made up.
fn installed(scripts: &Scripts) -> ProviderRegistration {
    let scripts = scripts.clone();
    let factory = move |connection: &ConnectionSpec, _: ProviderReadContext| {
        let (scripts, database) = (scripts.clone(), connection.database.clone().unwrap());
        let answer: scripted::ScanHandler = Arc::new(move |sql, _, _| {
            let next = scripts.lock().unwrap().get_mut(&database).unwrap().pop_front();
            (Ok(next.unwrap_or_else(|| panic!("nobody expected {sql}"))), None)
        });
        Ok(culprit_provider_roster::mssql::test_support::bind(scripted::scan_provider(
            "fixture.invalid",
            1433,
            answer,
        )?))
    };
    ProviderRegistration::declared_with(culprit_provider_roster::mssql::declaration(), Arc::new(factory)).unwrap()
}

/// Every event of the switched database, until it was read `times` times. Its neighbour in the same pool has a good
/// answer for each of its own reads.
async fn collect(switched: Vec<Vec<NativeRow>>, times: usize) -> Vec<FleetCollectionEvent> {
    let root = tempfile::tempdir().unwrap();
    let quiet = (0..200).flat_map(|_| read(LOCAL, vec![local()])).collect();
    let scripts = Scripts::default();
    scripts.lock().unwrap().extend([("switched".into(), switched.into()), ("neighbour".into(), quiet)]);
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    let workspace = Workspace::open_in(root.path().join("workspace"), roster)
        .with_provider(engine_ids::MSSQL, installed(&scripts))
        .unwrap()
        .with_database_tokens(Arc::new(Unattended))
        .unwrap();
    let target = |name: &str| {
        let connection = NewConnection {
            name: name.into(),
            input: format!("mssql://reader@fixture.invalid:1433/{name}").into(),
            engine: Some(engine_ids::MSSQL),
            auth: Some(AuthKind::ENTRA),
            ..Default::default()
        };
        workspace.connections().add(connection).unwrap();
        FleetTarget {
            id: name.into(),
            subject: CollectionSubject::Database,
            connection: name.into(),
            shard: "one".into(),
            admission_group: "pool".into(),
            schedules: vec![FleetSchedule {
                id: "replication".into(),
                every_seconds: 300,
                jitter_seconds: 0,
                collection: ScheduledCollection::Snapshot { dataset: SnapshotDataset::Replication },
                budget: CollectionBudget { page_rows: 2, ..Default::default() },
            }],
        }
    };
    let inventory = FleetInventory { targets: ["switched", "neighbour"].map(target).into() };
    let roster = crate::capture_fixture_roster();
    let mut outbox = Outbox::create(roster, &root.path().join("outbox"), OutboxLimits::default()).unwrap();
    outbox.recover().await.unwrap();
    let journal = FleetJournal::open(&root.path().join("fleet"), &inventory, "one").await.unwrap();
    let mut runner = FleetRunner::new(&workspace, &inventory, "one", &journal, &mut outbox).unwrap();
    let (cancellation, mut events) = (CancellationToken::new(), Vec::new());
    let report = |event: &FleetCollectionEvent| {
        if event.connection == "switched" {
            events.push(event.clone());
            if events.len() == times {
                cancellation.cancel();
            }
        } else {
            assert_eq!(event.status, CollectionStatus::Complete, "the neighbour goes on");
        }
        Ok(())
    };
    runner.run(&cancellation, None, report).await.unwrap();
    assert!(scripts.lock().unwrap()["switched"].is_empty(), "every statement was asked");
    events
}

/// The three results that an operator has to tell apart. Whatever a read ended with, the next good one is accepted by
/// the same process, and its frame has the rows of one owner only.
#[tokio::test(start_paused = true)]
async fn each_first_answer_after_a_switch_has_its_own_result_and_the_next_read_recovers() {
    culprit_admission::durable_fs::skip_the_disk();
    let good = |replica| read(replica, vec![local()]);
    // Nobody asks for the layout again if nothing depends on it.
    let without_layout = |state| {
        let mut replies = read(OTHER, state);
        replies.pop();
        replies
    };
    // The owner before the rows and the one after them differ.
    let mut in_between = good(LOCAL);
    in_between.truncate(6);
    in_between.push(good(OTHER).remove(6));
    let nothing_yet = only_with(&["database_id", "replica_id", "is_local", "state_present"]);
    let missing = replace(&only_with(&["state_present"]), &[("state_present", Val::Int(0))]);
    let malformed = replace(&local(), &[("is_local", Val::Null)]);
    let negative = replace(&local(), &[("low_water_mark_for_ghosts", Val::Int(-1))]);
    let refused = |answer: RefusedAnswer| Some((ErrorCode::QueryFailed, Some(answer)));
    let changed = Some(CollectionStop::SourceChanged);
    let shapes = [
        ("a switch during the read", in_between, changed, None),
        ("a new observer", good(OTHER), None, None),
        ("no local row", without_layout(vec![missing]), None, Some((ErrorCode::NotFound, None))),
        (
            "ambiguous rows",
            without_layout(vec![local(), local()]),
            None,
            refused(RefusedAnswer::Rows { expected: 1, found: 2 }),
        ),
        (
            "a malformed row",
            without_layout(vec![malformed]),
            None,
            refused(RefusedAnswer::column("is_local", ExpectedValue::Flag, FoundValue::Null)),
        ),
        ("empty progress fields", read(OTHER, vec![nothing_yet]), None, None),
        ("a negative number", read(OTHER, vec![negative]), None, None),
    ];
    let mut script = good(LOCAL);
    for (_, replies, ..) in &shapes {
        script.extend(replies.iter().cloned().chain(good(OTHER)));
    }
    let events = collect(script, 1 + 2 * shapes.len()).await;
    let recovered = |event: &FleetCollectionEvent| {
        assert_eq!(event.status, CollectionStatus::Complete);
        assert!(event.unavailable_sources.is_empty() && event.diagnostic.is_none());
    };
    recovered(&events[0]);
    for ((name, _, stop, unavailable), pair) in shapes.into_iter().zip(events[1..].chunks(2)) {
        let [event, next] = pair else { panic!("{name}") };
        assert_eq!(event.status, stop.map_or(CollectionStatus::Complete, CollectionStatus::Incomplete), "{name}");
        let expected = unavailable.map(|(code, refused)| StateSourceCoverage {
            stopped: refused.is_some().then_some(CollectionStop::InvalidPage),
            refused,
            ..StateSourceCoverage::unavailable(LOCAL_STATE.into(), code, None)
        });
        assert_eq!(event.unavailable_sources, Vec::from_iter(expected), "{name}");
        // Only the change of owner ends the read, and it says in which part. Nothing in an answer was wrong.
        let stopped = event.diagnostic.as_ref().map(|diagnostic| diagnostic.stopped_read.as_ref().unwrap());
        let account = stopped.map(|read| (read.step, read.refused.clone()));
        assert_eq!(account, stop.map(|_| (Some(ReadStep::Recheck), None)), "{name}");
        recovered(next);
    }
}
