//! The same on a real copy that can only be read: the secondary of an availability group. Every other test of a copy plays
//! one from the recordings of a primary.
use super::*;
use culprit_mssql::{
    activity::reads::IdentityDetail,
    local_source::{self, Detail},
};
use culprit_mssql_provider::native_test_support::on_one_connection;
use culprit_protocol::CollectionTarget;

/// What the case has for them to find. A copy has sessions, locks and requests of its own.
const FINDS_ROWS_THERE: [&str; 2] = ["mssql.activity", "mssql.blocking"];

/// The case asks as an administrator, so what a source doesn't have is missing on the copy and not a right.
#[tokio::test]
#[ignore = "requires the readable secondary of the owned availability group"]
async fn every_read_answers_on_a_readable_secondary_as_it_declares() {
    let cancellation = CancellationToken::new();
    let fixture = OwnedSourceFixture::open("culprit-every-read-there").await.expect("the owned readable secondary");
    let [release, _] = release_and_database(&fixture.provider()).await.unwrap();
    let (answered, unplayed) = answered_on(release).await;
    let started = tokio::time::Instant::now();
    let (expired, mut asked) = finish_case(started + FOR_THE_READS, &cancellation, async {
        let row = HeldRow::on_a_copy(&fixture).await.unwrap();
        let asked = Box::pin(ask_each(&fixture, (release, &answered), &row, &cancellation)).await;
        row.end().await;
        asked
    })
    .await;
    asked.wrong.extend(unplayed);
    println!("the copy answered {} reads in {:.1} s", asked.reads, started.elapsed().as_secs_f32());
    assert!(asked.reads > 0 && asked.wrong.is_empty(), "{} failed:\n\n{}", asked.wrong.len(), asked.wrong.join("\n\n"));
    assert!(!expired, "the live jobs have no more time for it");
}

#[tokio::test]
#[ignore = "requires the readable secondary of the owned availability group"]
async fn two_small_statements_say_the_same_about_a_copy_as_the_one_before() {
    let fixture = OwnedSourceFixture::open("culprit-same-row-there").await.expect("the owned readable secondary");
    let found = same_row::differences("the copy", &fixture.provider()).await;
    assert!(found.is_empty(), "{}", found.join("\n"));
    let database = local_source::query(IdentityDetail::Endpoint, Detail::Authority);
    let row = on_one_connection(&fixture.provider(), &[database]).await.unwrap().remove(0);
    assert_eq!(culprit_mssql::row::text(&row, "updateability").unwrap(), "READ_ONLY", "this has to be the copy");
}

async fn ask_each(
    fixture: &OwnedSourceFixture,
    (release, answered): (i64, &BTreeSet<&'static str>),
    row: &HeldRow,
    cancellation: &CancellationToken,
) -> Asked {
    let mut asked = Asked::default();
    let server = Box::pin(this_server(|| fixture.provider())).await.unwrap();
    let mut administrator = Administrator::of(fixture);
    for (recipe, polled) in after_each_poll().filter(|(recipe, _)| answered.contains(recipe.id.as_str())) {
        let (id, told) = (recipe.id.as_str(), told(&recipe, polled));
        if id == ASKED_LAST {
            row.has_waited(MssqlRequestExecution::KEEPS_PLAN_HANDLE_AFTER_MS).await;
        }
        let declared = DECLARED.iter().find(|read| read.id == id).unwrap().on_standby;
        let about = (&server, release, Some(declared));
        let found = Box::pin(asked.ask_all(&mut administrator, (&recipe, polled), about, cancellation)).await;
        let Some((_, whole)) = found else { continue };
        let whole = whole.source().unwrap();
        let said: Vec<_> = sources(whole).into_iter().filter_map(|(_, coverage)| coverage).collect();
        println!(
            "the copy: {told} has {:?} after {:.1} s",
            said.iter().map(|source| (&source.source, source.records)).collect::<Vec<_>>(),
            asked.seconds
        );
        if FINDS_ROWS_THERE.contains(&id) && said.iter().all(|source| source.records == 0) {
            asked.wrong.push(format!("{told} finds nothing, although this case has something for it"));
        }
        // A poll of the whole server is about databases that can be written and others that can't.
        let of_a_database =
            whole.observation.activity().filter(|_| matches!(whole.target, CollectionTarget::Database(_)));
        let on_a_copy = of_a_database.map(|poll| poll.database_writable);
        if on_a_copy.is_some_and(|writable| writable != Some(false)) {
            asked.wrong.push(format!("{id} doesn't say that this is a copy: {on_a_copy:?}"));
        }
    }
    asked
}
