//! The scripted server of the incident tests answers as the documentation says. Here a real server is asked the same
//! statements, and each column and each field of the scripted rows has to exist there with the same type.
use super::{owned_fixture, spec, subscription};
use crate::postgres::{PostgresBinding, fixtures, recipes};
use chrono::{TimeDelta, Utc};
use culprit_core::{ObservationBody, telemetry::*};
use culprit_pgwire::{
    rows::tagged,
    scripted_server::{Reply, Server},
};
use culprit_pgwire_host::scripted_rows::{Fields, all_differences, one, rows_of};
use culprit_postgres_host::native::recipes::Route;
use culprit_postgres_knowledge::{
    replication_errors::PostgresSubscriptionConflict, source_question::PostgresPrerequisite,
    subscription_writers::StoppedSubscription, transaction_metadata::TransactionMetadataWait,
};
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_postgres_provider::native_test_support::{inspection::held_connector, troubles::troubles};
use culprit_protocol::{ActivityWaitClass, CollectionBudget, CollectionSubject, connection::ConnectionSpec};
use culprit_read::scripted_trouble::{Moment, Trouble};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use tokio_postgres::Client;
use tokio_util::sync::CancellationToken;

const JOBS: &str = "postgres.timescale-jobs";
/// The database of the scripted server. The real one has another number.
const SCRIPTED_DATABASE: &str = "16384";

/// The releases that the scripted servers play. dev/smoke-providers.py starts a real server of each.
const SCRIPTED_RELEASES: [u32; 2] = [16, 18];
/// They have no rows to compare. dev/postgres_log_rotation.py takes the log of a real server.
const ONLY_IN_THE_LOG: [&str; 1] = ["LoggedFailure"];

type Statements = BTreeMap<String, Reply>;

/// Runs each read that shows a trouble at the scripted server. Gives the statements with the scripted rows, by the release
/// that the server says it is.
async fn scripted(is_wanted: impl Fn(&Trouble) -> bool) -> BTreeMap<u32, Statements> {
    let mut all = BTreeMap::<_, Statements>::new();
    let read_of = |trouble: &Trouble| recipes::declarations().into_iter().find(|recipe| recipe.id == trouble.shown_by);
    let (logged, in_rows): (Vec<_>, Vec<_>) = troubles().into_iter().partition(|trouble| trouble.log.is_some());
    assert_eq!(logged.iter().map(|trouble| trouble.kind).collect::<Vec<_>>(), ONLY_IN_THE_LOG);
    assert!(logged.iter().all(|trouble| read_of(trouble).is_none()), "a read shows it too, so it has rows");
    for trouble in in_rows.into_iter().filter(is_wanted) {
        let recipe = read_of(&trouble).unwrap_or_else(|| panic!("neither a read nor a log shows {}", trouble.kind));
        let lasts_from = Utc::now() - TimeDelta::seconds(200);
        let moment = move || Moment { now: Utc::now(), lasts_from, over_from: lasts_from + TimeDelta::hours(1) };
        let running = (trouble.start)(Arc::new(moment)).await;
        let server = ConnectionSpec {
            port: Some(running.port),
            user: Some("culprit".into()),
            database: Some("shop".into()),
            options: trouble.options.into_iter().map(|(name, value)| (name.into(), value)).collect(),
            ..spec()
        };
        let selection = match recipe.selector {
            RecipeSelector::Collection(TelemetryCollection::Activity) => CollectionSelection::plain_activity(),
            RecipeSelector::Collection(TelemetryCollection::Snapshot(set)) => CollectionSelection::plain_snapshot(set),
            other => panic!("{other:?} shows {}", trouble.kind),
        };
        let request = CollectionRequest { subject: trouble.subject, selection, budget: recipe.budget };
        // A question names the row that it starts from, and only a capture of a collector has a name that lasts.
        let shown = owned_fixture::capture_parent(&server, request, &CancellationToken::new()).await;
        for asked in trouble.asks {
            let question = match *asked {
                "postgres.transaction-metadata" => about_the_first_wait(&shown),
                "postgres.blocking" => about_the_longest_request(&shown),
                "postgres.subscription-writers" => about_the_stopped_subscription(&shown),
                other => panic!("nobody compares the answer to {other}"),
            };
            owned_fixture::capture(&server, question, &CancellationToken::new()).await;
        }
        assert!(running.unknown.all().is_empty(), "{}: {:?}", trouble.kind, running.unknown.all());
        let answered = running.server.downcast::<Server>().unwrap().answered();
        all.entry(release_of(answered.values())).or_default().extend(answered);
    }
    all
}

/// Each session asks for it first.
fn release_of<'a>(mut answered: impl Iterator<Item = &'a Reply>) -> u32 {
    let version = answered.find_map(|reply| {
        let Reply::Rows(names, rows) = reply else { return None };
        names.contains(&"build").then_some(())?;
        rows.first()?[names.iter().position(|name| *name == "version")?].as_deref()
    });
    major(version.expect("the server says its version"))
}

fn major(version: &str) -> u32 {
    version.parse::<u32>().unwrap() / 10_000
}

fn sessions_of(poll: &owned_fixture::Captured) -> impl Iterator<Item = &ActivityObservation> {
    poll.records.iter().filter_map(|row| match &row.record {
        TelemetryRecord::Activity(session) => Some(session.as_ref()),
        _ => None,
    })
}

fn about_the_longest_request(poll: &owned_fixture::Captured) -> CollectionRequest {
    let requests = sessions_of(poll).filter(|session| session.key.request.is_some());
    let longest = requests.max_by_key(|session| session.elapsed_ms).expect("somebody works").clone();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::focused_blocking(fixtures::focus_from(poll.source(), longest)),
        budget: Route::Blocking.bounded(&CollectionBudget::default()),
    }
}

fn about_the_first_wait(poll: &owned_fixture::Captured) -> CollectionRequest {
    let source = poll.source();
    let sessions = sessions_of(poll);
    let class = |session: &ActivityObservation| session.wait.as_ref().and_then(|wait| wait.class);
    let mut waiting = sessions.filter(|session| class(session) == Some(ActivityWaitClass::SubtransactionMetadata));
    let session = waiting.next().expect("somebody waits").clone();
    let focus = SourceReadFocus {
        basis: Box::new(fixtures::focus_from(source, session.clone()).parent),
        target: source.target.clone(),
        question: SourceReadQuestion::Postgres(PostgresQuestion::TransactionMetadata),
        prerequisite: SourceReadPrerequisite::Postgres(PostgresPrerequisite::ObservedTransactionMetadataWait {
            key: session.key,
            statement_identity: session.statement_identity.unwrap(),
            mechanism: TransactionMetadataWait::Subtransaction,
        }),
    };
    let context = source.activity_read_context().unwrap();
    let execution = SourceReadExecutionScope::from_context(focus.question, &context).unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::SourceRead { focus: Box::new(focus), execution: Box::new(execution) },
        budget: Route::TransactionMetadata.bounded(&CollectionBudget::default()),
    }
}

/// One look can't show that the errors rose, so this takes the subscription as it is.
fn about_the_stopped_subscription(shown: &owned_fixture::Captured) -> CollectionRequest {
    let counted_at = shown.source().source_read_context().unwrap().observed_until;
    let mut stopped = shown.records.iter().enumerate().filter_map(|(index, row)| {
        let TelemetryRecord::Operational(point) = &row.record else { return None };
        let ObservationBody::CounterSet(set) = &point.body else { return None };
        let id = set.identity.qualifiers.get("subid")?.clone();
        let name = set.properties.get("subname")?.clone();
        let conflicts = vec![PostgresSubscriptionConflict::InsertExists];
        Some((index, StoppedSubscription { id, name, conflicts, counted_at: counted_at.clone() }))
    });
    let (index, stopped) = stopped.next().expect("a subscription counts its errors");
    subscription::about(stopped, shown.reference(index), shown)
}

async fn client() -> Client {
    let provider = PostgresBinding::new(&spec()).unwrap();
    held_connector(&provider.0).connect_unconfigured().await.unwrap().into_fixture_client()
}

/// The statement for the real database. The one that lists the views of TimescaleDB gets its moment and its database as
/// parameters, and the one about a subscription gets that and a moment. A simple query has no parameters.
fn as_asked(sql: &str, database: &str) -> String {
    let sql = sql.replace(SCRIPTED_DATABASE, database);
    let bound = if sql.contains("AS window_from") {
        format!("'2020-01-01T06:00:00Z','{database}'")
    } else if sql.contains("pg_catalog.pg_subscription_rel") {
        "(SELECT oid::text FROM pg_catalog.pg_subscription WHERE subname='culprit_scripted_rows'),'2020-01-01T06:00:00Z'"
            .into()
    } else {
        return sql;
    };
    sql.replace("$1::text[]", &format!("ARRAY[{bound}]::text[]"))
}

/// What is wrong with the scripted rows, compared with this database.
async fn compared(client: &Client, statements: Statements) -> Vec<String> {
    let database = one(client, "SELECT oid::text FROM pg_catalog.pg_database WHERE datname=current_database()").await;
    let database = database.unwrap();
    let statements = statements.into_iter().map(|(sql, reply)| (as_asked(&sql, &database), reply));
    all_differences(client, statements).await
}

/// A session that keeps old rows and has more subtransactions than its process can list, a slot and a subscription.
/// Without them the server has no row to compare. The subscription never connects, so nobody else gives it a table.
const HOLDS: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ;
CREATE TEMP TABLE culprit_scripted_rows(id integer) ON COMMIT DROP;
DO $$ BEGIN FOR number IN 1..70 LOOP
    BEGIN INSERT INTO culprit_scripted_rows VALUES (number); EXCEPTION WHEN division_by_zero THEN NULL; END;
END LOOP; END $$";
const CREATES: [&str; 3] = [
    "SELECT pg_catalog.pg_create_physical_replication_slot('culprit_scripted_rows',true)",
    "CREATE SUBSCRIPTION culprit_scripted_rows CONNECTION 'dbname=culprit_nowhere' PUBLICATION culprit_nothing
        WITH (connect=false, enabled=false, create_slot=false, slot_name=NONE)",
    "INSERT INTO pg_catalog.pg_subscription_rel(srsubid,srrelid,srsubstate)
        SELECT oid,'pg_catalog.pg_class'::regclass,'r' FROM pg_catalog.pg_subscription
        WHERE subname='culprit_scripted_rows'",
];
const DROPS: [&str; 2] =
    ["DROP SUBSCRIPTION culprit_scripted_rows", "SELECT pg_catalog.pg_drop_replication_slot('culprit_scripted_rows')"];

/// Another release has other columns, so each server is only asked what the scripted one of its release answers.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn a_server_of_the_scripted_version_has_its_columns_and_fields() {
    let mut scripted = scripted(|trouble| trouble.shown_by != JOBS).await;
    assert_eq!(scripted.keys().copied().collect::<Vec<_>>(), SCRIPTED_RELEASES);
    let (real, holder) = (client().await, client().await);
    let version = one(&real, "SELECT current_setting('server_version_num')").await.unwrap();
    let statements = scripted.remove(&major(&version)).expect("a release that a scripted server plays");
    for sql in CREATES {
        real.batch_execute(&tagged(sql)).await.unwrap();
    }
    holder.batch_execute(&tagged(HOLDS)).await.unwrap();
    let wrong = compared(&real, statements).await;
    // The next test gets the server as it was, also after a difference.
    holder.batch_execute("ROLLBACK").await.unwrap();
    for sql in DROPS {
        real.batch_execute(&tagged(sql)).await.unwrap();
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// The read asks its views first which columns they have, so these are compared one by one.
#[tokio::test]
#[ignore = "requires the owned loopback PostgreSQL provider fixture"]
async fn timescaledb_has_the_scripted_columns_of_its_jobs() {
    let statements: Statements = scripted(|trouble| trouble.shown_by == JOBS).await.into_values().flatten().collect();
    let real = client().await;
    let (sql, views) = statements.iter().find(|(sql, _)| sql.contains("AS window_from")).unwrap();
    let Reply::Rows(names, rows) = views else { panic!("no views") };
    let of_a_view = |row: &Fields| {
        let columns: Vec<Value> = serde_json::from_str(row["columns"].as_ref().unwrap()).unwrap();
        let columns = columns.iter().map(|column| (column["name"].to_string(), column["oid"].to_string()));
        (row["view_name"].clone(), columns.collect::<BTreeSet<_>>())
    };
    let named =
        |row: &Vec<Option<String>>| -> Fields { names.iter().map(ToString::to_string).zip(row.clone()).collect() };
    let scripted: BTreeMap<_, _> = rows.iter().map(named).map(|row| of_a_view(&row)).collect();
    let database = one(&real, "SELECT oid::text FROM pg_catalog.pg_database WHERE datname=current_database()").await;
    let sql = as_asked(sql, &database.unwrap());
    let found: BTreeMap<_, _> = rows_of(&real, &sql).await.unwrap().iter().map(of_a_view).collect();
    assert_eq!(scripted, found);
    let wrong = compared(&real, statements).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
