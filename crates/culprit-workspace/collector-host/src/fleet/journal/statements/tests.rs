use super::*;
use crate::fleet::{
    admission_state::IntentIdentity,
    scheduler::{FleetInventory, FleetSchedule, FleetTarget, ScheduledCollection},
};
use culprit_model::{DatabaseIdentity, EngineId, UtcInstant, plan::DefinitionPayload, workload::StatementOrigin};
use culprit_protocol::{CollectionBudget, CollectionSubject, collector_fleet::ActivityPolicy};

struct NoQuestions;
impl ScheduleDomain for NoQuestions {
    type Intent = ();
    type Checkpoint = ();
    const MAX_FOCUSED_STAGES_PER_EPISODE: usize = 1;
    fn identity(_: &()) -> Result<IntentIdentity<'_>> {
        Err(state_failed())
    }
}

async fn open(directory: &std::path::Path) -> ScheduleJournal<NoQuestions> {
    let collection = ScheduledCollection::<String>::Activity { policy: ActivityPolicy::default() };
    let budget = CollectionBudget::default();
    let schedule = FleetSchedule { id: "live".into(), every_seconds: 600, jitter_seconds: 0, collection, budget };
    let target = FleetTarget {
        id: "shop".into(),
        connection: "shop".into(),
        subject: CollectionSubject::Database,
        shard: "one".into(),
        admission_group: "shop".into(),
        schedules: vec![schedule],
    };
    ScheduleJournal::open(directory, &FleetInventory { targets: vec![target] }, "one").await.unwrap()
}

fn database(name: &str) -> CollectionTarget {
    let engine = EngineId::from_static("postgres");
    CollectionTarget::Database(DatabaseIdentity::server(engine, name, "fixture.invalid", 5432, None))
}

fn seen(query_id: &str, sql: &str) -> SeenStatement {
    SeenStatement {
        query_id: query_id.into(),
        user_id: "10".into(),
        seen_at: UtcInstant::parse("2026-01-17T10:00:00Z").unwrap(),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        source_text_bytes: None,
        sql: DefinitionPayload::from_redacted_text(sql.into()),
    }
}

fn ids(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

#[tokio::test]
async fn a_statement_is_known_after_a_restart_and_only_in_its_own_database() {
    let directory = tempfile::tempdir().unwrap();
    let (shop, other) = (database("shop"), database("archive"));
    let store = open(directory.path()).await.seen_statements();
    store.keep(&shop, vec![seen("5", "SELECT 1"), seen("-7", "SELECT 2")]).await.unwrap();
    store.keep(&shop, vec![seen("5", "SELECT 3")]).await.unwrap();
    drop(store);

    let store = open(directory.path()).await.seen_statements();
    let known = store.known(&shop, &ids(&["9", "5", "-7"])).await.unwrap();
    assert_eq!(known, [None, Some(seen("5", "SELECT 3")), Some(seen("-7", "SELECT 2"))], "the later answer counts");
    assert_eq!(store.known(&other, &ids(&["5"])).await.unwrap(), [None], "the same ID there is another statement");
    let unnamed = SeenStatement { query_id: String::new(), ..seen("5", "SELECT 4") };
    assert!(store.keep(&shop, vec![unnamed]).await.is_err());
}

#[test]
fn a_database_keeps_the_statements_that_somebody_asked_for_last() {
    let mut connection = Connection::open_in_memory().unwrap();
    super::super::definitions::install(&connection).unwrap();
    keep(&mut connection, "other", &[seen("1", "SELECT 1")], 3).unwrap();
    keep(&mut connection, "shop", &["1", "2", "3"].map(|id| seen(id, "SELECT 1")), 3).unwrap();
    let age = |seconds: u32| {
        let sql = "UPDATE definition_cache SET last_used=unixepoch()-?1";
        connection.execute(sql, [seconds]).unwrap();
        known(&connection, "shop", &ids(&["1"])).unwrap();
        let sql = "SELECT last_used>unixepoch()-60 FROM definition_cache WHERE scope='shop' AND revision='1'";
        connection.query_row(sql, [], |row| row.get::<_, bool>(0)).unwrap()
    };
    assert!(!age(3_000), "asking again within the hour writes nothing");
    assert!(age(4_000));
    keep(&mut connection, "shop", &[seen("4", "SELECT 1")], 3).unwrap();
    let kept = known(&connection, "shop", &ids(&["1", "2", "3", "4"])).unwrap();
    assert_eq!(kept.iter().map(Option::is_some).collect::<Vec<_>>(), [true, false, true, true]);
    assert!(known(&connection, "other", &ids(&["1"])).unwrap()[0].is_some(), "each database has its own limit");
}

#[test]
fn a_damaged_entry_is_no_answer() {
    let mut connection = Connection::open_in_memory().unwrap();
    super::super::definitions::install(&connection).unwrap();
    keep(&mut connection, "shop", &["1", "2"].map(|id| seen(id, "SELECT 1")), 3).unwrap();
    connection.execute("UPDATE definition_cache SET checksum='wrong' WHERE revision='1'", []).unwrap();
    // The body of another statement doesn't answer for this one.
    connection
        .execute("UPDATE definition_cache SET body=(SELECT body FROM definition_cache WHERE revision='1') WHERE revision='2'", [])
        .unwrap();
    assert_eq!(known(&connection, "shop", &ids(&["1", "2"])).unwrap(), [None, None]);
    let left: u32 = connection.query_row("SELECT COUNT(*) FROM definition_cache", [], |row| row.get(0)).unwrap();
    assert_eq!(left, 0);
}
