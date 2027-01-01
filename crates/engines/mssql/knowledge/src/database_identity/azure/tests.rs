use super::*;
use crate::activity::reads::held::database_context::fixture::epoch_fields;
use crate::activity::reads::held::fixture::{authority, metadata};
use crate::query_store::reads::window_sql::fixture::azure_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;

const UNTIL: &str = "2020-01-01T06:00:00Z";
const OTHER: &str = "91487244-730d-4b83-8e49-d482241c7289";

fn text(value: &str) -> Val {
    Val::Text(value.into())
}

/// The first question to every database of Azure.
fn named(role: Val) -> NativeRow {
    let names = [
        ("database_name", text("shop")),
        ("incarnation", text("logical-guid")),
        ("physical_incarnation", text("physical-guid")),
        ("updateability", role),
    ];
    replace(&azure_row(), &names)
}

/// The second one, which only a readable copy gets.
fn copy(changes: &[(&'static str, Val)]) -> NativeRow {
    let row = replace(&authority(&metadata(0)), &[("updateability", text("READ_ONLY"))]);
    replace(&row, changes)
}

async fn read(rows: Vec<NativeRow>) -> (Result<AzureDatabase>, FakeRead) {
    let mut io = FakeRead::new(rows.into_iter().map(|row| Ok(vec![row])).collect()).before_it_connects();
    (AzureDatabase::read(&mut io, "fixture.invalid", 1433).await, io)
}

async fn copied(changes: &[(&'static str, Val)]) -> AzureDatabase {
    read(vec![named(text("READ_ONLY")), copy(changes)]).await.0.unwrap()
}

#[tokio::test]
async fn the_primary_is_the_database_and_a_copy_says_which_server_it_is() {
    let (primary, io) = read(vec![named(text("READ_WRITE"))]).await;
    let primary = primary.unwrap();
    assert_eq!(io.calls.len(), 1, "nobody asks the primary who it is");
    let copy = copied(&[]).await;
    assert_eq!((primary.is_writable(), copy.is_writable()), (true, false));
    assert_eq!(primary.database(), copy.database());
    assert_eq!(primary.physical().unwrap(), copy.physical().unwrap());

    let [of_primary, of_copy] = [&primary, &copy].map(|owner| owner.read_context(UNTIL, UNTIL).unwrap());
    assert_eq!((of_primary.partition, of_primary.database_writable), (SourcePartition::Target, Some(true)));
    assert_eq!(of_copy.database_writable, Some(false));
    assert!(of_copy.partition.is_qualified(), "{:?}", of_copy.partition);
    assert!(copy.server_started_at().is_some() && primary.server_started_at().is_none());
    assert!(primary != copy);
}

/// Nobody has seen yet whether a named replica has the ID of its primary or one of its own. Its name is enough.
#[tokio::test]
async fn a_named_replica_is_a_database_of_its_own() {
    let primary = read(vec![named(text("READ_WRITE"))]).await.0.unwrap();
    for incarnation in ["logical-guid", "an-id-of-its-own"] {
        let own_name = [("database_name", text("shop_named")), ("incarnation", text(incarnation))];
        let first = replace(&named(text("READ_ONLY")), &own_name);
        let second = replace(&copy(&own_name), &[("catalog_database_name", text("shop_named"))]);
        let replica = read(vec![first, second]).await.0.unwrap();
        assert_ne!(replica.database(), primary.database(), "{incarnation}");
        assert_eq!(replica.database().database, "shop_named");
        assert!(
            !replica.is_writable() && replica.partition().unwrap().is_qualified(),
            "it still says which copy it is"
        );
    }
}

#[tokio::test]
async fn two_copies_and_two_starts_of_one_copy_are_three_servers() {
    let first = copied(&[]).await;
    let other = copied(&[("replica_id", text(OTHER))]).await;
    let restarted = copied(&[("local_started_ticks", Val::Int(200))]).await;
    let [a, b, c] = [&first, &other, &restarted].map(|owner| owner.partition().unwrap());
    assert!(a != b && a != c && b != c);
    assert!(!a.same_member(&b) && a.same_member(&c), "the start says it is the same copy again");
    assert!(first != other && first != restarted);
}

#[tokio::test]
async fn a_copy_that_hides_its_start_still_answers_and_one_without_a_name_does_not() {
    let hidden = copied(&epoch_fields(false)).await;
    assert!(matches!(hidden.partition().unwrap(), SourcePartition::InstanceLocal { member: Some(_), epoch: None }));
    assert!(!hidden.is_writable());
    let context = hidden.read_context(UNTIL, UNTIL).unwrap();
    assert_eq!((context.partition, context.database_writable), (hidden.partition().unwrap(), Some(false)));
    assert_eq!(hidden.unplaced().unwrap().right.as_deref(), Some("##MS_ServerStateReader##"));
    assert_eq!(copied(&[]).await.unplaced(), None);

    let nameless = read(vec![named(text("READ_ONLY")), copy(&[("replica_id", Val::Null)])]).await.0;
    let refused = nameless.err().expect("its rows could be of any copy");
    assert!(refused.message.contains("ReplicaID"), "{refused:?}");

    let (unknown, io) = read(vec![named(Val::Null)]).await;
    let refused = unknown.err().expect("nobody knows whether it is a copy");
    assert!(refused.message.contains("Updateability"), "{refused:?}");
    assert_eq!(io.calls.len(), 1);
}

#[tokio::test]
async fn both_answers_have_to_come_from_the_same_copy() {
    for changed in [
        ("updateability", text("READ_WRITE")),
        ("incarnation", text("another-database")),
        ("physical_incarnation", text("moved")),
    ] {
        let name = changed.0;
        let read = read(vec![named(text("READ_ONLY")), copy(&[changed])]).await.0;
        assert_eq!(CollectionStop::from_error(&read.err().unwrap()), CollectionStop::SourceChanged, "{name}");
    }
    let answers = vec![Ok(vec![named(text("READ_ONLY"))]), Ok(vec![copy(&[])])];
    let mut io = FakeRead::new(answers).change_generation_at(2);
    let read = AzureDatabase::read(&mut io, "fixture.invalid", 1433).await;
    assert!(read.is_err(), "the second question got a new connection");
}

#[tokio::test]
async fn a_copy_is_confirmed_by_the_same_server_at_a_later_moment() {
    let later = "2020-01-01T06:00:05Z";
    for (change, same) in [
        (vec![], true),
        (vec![("replica_id", text(OTHER))], false),
        (vec![("local_started_ticks", Val::Int(200))], false),
        (vec![("updateability", text("READ_WRITE"))], false),
    ] {
        let after = replace(&copy(&change), &[("observed_at", text(later))]);
        let rows = [named(text("READ_ONLY")), copy(&[]), after];
        let mut io = FakeRead::new(rows.map(|row| Ok(vec![row])).into());
        let before = AzureDatabase::read(&mut io, "fixture.invalid", 1433).await.unwrap();
        let after = before.recheck(&mut io, "fixture.invalid", 1433).await;
        assert_eq!(after.as_ref().is_ok_and(|after| before.is_confirmed_by(after, UNTIL)), same, "{change:?}");
        if let (true, Ok(after)) = (same, after) {
            assert!(!before.is_confirmed_by(&after, "2020-01-01T06:00:06Z"), "the rows are newer than the proof");
        }
    }
    let copy = copied(&[]).await;
    assert!(copy.accepts_observation_bounds(UNTIL, later));
    assert!(!copy.accepts_observation_bounds("2020-01-01T05:59:59Z", later), "rows from before the proof");
}
