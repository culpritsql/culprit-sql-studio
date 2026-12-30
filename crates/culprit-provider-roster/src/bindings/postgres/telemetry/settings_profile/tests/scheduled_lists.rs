//! The short lists, the sequences and the jobs of TimescaleDB, from their first statement to the proof that one server
//! answered all of them, under the policy that a collector in Standard uses.
use super::*;
use crate::{postgres::captures::bind_postgres_jobs, searched::is_searched_for_incidents};
use culprit_model::error::SourceRefusal;
use culprit_postgres_host::native::capture::JobReader;
use culprit_postgres_knowledge::{
    instance::decode_instance,
    retention::{RetentionCoverage, read::coverage},
};
use culprit_postgres_provider::{
    native_test_support::job_rows,
    recipes::{DECLARED_READS, REGISTRATIONS},
};
use culprit_protocol::RecipePurpose;
use std::collections::BTreeSet;

const LISTS: [PageRead; 7] = [
    PageRead::Operational,
    PageRead::InstanceOperational,
    PageRead::Tables,
    PageRead::Indexes,
    PageRead::Replication,
    PageRead::Sequences,
    PageRead::Cleanup,
];

type Replies = VecDeque<Result<Vec<Row>>>;

fn metadata_of(major: u32, at: &str) -> Result<Vec<Row>> {
    Ok(vec![test_support::metadata_at(major * 10_000, "f", START, true, at)])
}
fn member(at: &str) -> Result<Vec<Row>> {
    Ok(vec![test_support::member_at("127.0.0.1", at)])
}

/// Which numbers the statements of a list bind. Only the sequences are asked for by those that the list before has shown.
fn numbers(list: PageRead) -> VecDeque<Vec<i64>> {
    match list {
        PageRead::Sequences => [vec![], vec![17_301]].into(),
        PageRead::Tables | PageRead::Indexes => [vec![], vec![]].into(),
        _ => [vec![]].into(),
    }
}

/// What a server with one table, one index, one sequence, no replica and no holder answers.
fn answers(list: PageRead, major: u32) -> Replies {
    let covered = serde_json::to_string(&coverage(false)).unwrap();
    let places = (major < 18).then_some("6400");
    let (body, own_right): (Vec<_>, _) = match list {
        PageRead::Cleanup => (
            vec![vec![test_support::row(&[
                ("native_source", Some(RetentionCoverage::SOURCE)),
                ("native_values", Some(&covered)),
            ])]],
            None,
        ),
        PageRead::Sequences => (
            vec![
                vec![test_support::row(&[
                    ("sequence_oid", Some("17301")),
                    ("database_oid", Some("16384")),
                    ("name", Some("public.orders_id_seq")),
                    ("step", Some("1")),
                    ("min_value", Some("1")),
                    ("max_value", Some("2147483647")),
                    ("cycle", Some("f")),
                    ("all_rows", Some("1")),
                    ("free_places", places),
                    ("shows_locks", Some("true")),
                ])],
                vec![test_support::row(&[
                    ("sequence_oid", Some("17301")),
                    ("current_value", Some("7")),
                    ("free_places", places),
                ])],
            ],
            Some(test_support::row(&["tables", "filtered", "sequences"].map(|kind| (kind, Some("f"))))),
        ),
        PageRead::InstanceOperational => (vec![vec![]], Some(test_support::row(&[("can_read", Some("t"))]))),
        // Which ones there are, and then their rows.
        PageRead::Tables | PageRead::Indexes => {
            let table = if list == PageRead::Tables { "relation_id" } else { "table_oid" };
            let row = test_support::row(&[
                (table, Some("17201")),
                ("index_oid", Some("17202")),
                ("schema_name", Some("public")),
                ("table_name", Some("orders")),
                ("index_name", Some("by_day")),
                ("has_predicate", Some("f")),
                ("native_stats", Some("{\"seq_scan\":1}")),
                ("all_rows", Some("1")),
            ]);
            (vec![vec![test_support::row(&[("table_oid", Some("17201"))])], vec![row]], None)
        }
        _ => (vec![vec![]], None),
    };
    let own_right = || own_right.clone().map(|row| Ok(vec![row]));
    let asks_twice = list == PageRead::InstanceOperational;
    let mut replies = Replies::from([metadata_of(major, FROM), member(INITIAL_MEMBER)]);
    replies.extend(own_right().filter(|_| asks_twice));
    replies.extend(body.into_iter().map(Ok));
    replies.push_back(metadata_of(major, FINAL_METADATA));
    if asks_twice {
        replies.push_back(member(UNTIL));
        replies.extend(own_right());
    } else {
        replies.extend(own_right());
        replies.push_back(member(UNTIL));
    }
    replies
}

/// The request of the standard schedule.
fn scheduled(read: &str) -> CollectionRequest {
    let recipe = declarations().into_iter().find(|recipe| recipe.id == read).unwrap();
    let RecipeSelector::Collection(collection) = recipe.selector else { panic!("{read} is no question") };
    let TelemetryCollection::Snapshot(dataset) = collection else { panic!("{read} is no list") };
    let subject = match recipe.subjects[..] {
        [culprit_protocol::recipes::RecipeSubject::Shared(_)] => {
            let row = test_support::member_at("127.0.0.1", INITIAL_MEMBER);
            CollectionSubject::Shared { resource: decode_instance(&row).unwrap().identity }
        }
        _ => CollectionSubject::Database,
    };
    CollectionRequest {
        subject,
        selection: CollectionSelection::plain_snapshot(dataset),
        budget: CollectionBudget::default().intersection(&recipe.budget),
    }
}

fn io(
    numbers: VecDeque<Vec<i64>>,
    replies: Replies,
    request: &CollectionRequest,
    profile: &culprit_read::NativeProfileGuard,
) -> Read {
    let query_limit = Some(request.budget.max_queries.saturating_sub(1) as usize);
    Read {
        original: test_support::Reader { replies, query_limit, ..Default::default() },
        profile: profile.clone(),
        active: Arc::new(AtomicBool::new(true)),
        retire_after: None,
        change_after: None,
        generation: 1,
        setup_charged: false,
        batches: VecDeque::new(),
        numbers,
        page_rows: request.budget.page_rows as usize,
        late_failure: false,
        hold_batch: false,
    }
}

fn assert_names_the_release(read: &str, major: u32, approved: &[u32], refused: &Error) {
    let approved: Vec<_> = approved.iter().map(|major| format!("PostgreSQL {major}")).collect();
    let approved: Vec<_> = approved.iter().map(String::as_str).collect();
    let refusal = SourceRefusal::unapproved_release(&format!("PostgreSQL {major}"), &approved);
    assert_eq!(refused.diagnostic().unwrap().refusal, Some(refusal), "{read}");
    assert!(refused.message.contains(&format!("PostgreSQL {major}")), "{read}: {}", refused.message);
}

#[tokio::test]
async fn every_release_that_a_scheduled_list_is_approved_for_completes_it_and_another_one_is_named() {
    let mut searched = BTreeSet::new();
    for list in LISTS {
        let read = Route::Snapshot(list).declared();
        assert_eq!(read.approved, [14, 15, 16, 17, 18], "{}", read.id);
        let request = scheduled(read.id);
        for major in 13..=19 {
            let profile = builtin_profile(read.id, &request);
            let replies = answers(list, major);
            let sends = replies.len();
            let (io, subject) = (io(numbers(list), replies, &request, &profile), request.subject.clone());
            let reader = PostgresSnapshotReader::from_fixture(io, list, subject, request.budget.clone(), Some(profile));
            let mut source = bound_source(reader, &request).unwrap();
            if !read.approved.contains(&major) {
                assert_names_the_release(read.id, major, read.approved, &source.describe().await.unwrap_err());
                assert_eq!(
                    source.reader().fixture_io().original.calls.len(),
                    1,
                    "{} asks only for the release",
                    read.id
                );
                continue;
            }
            let label = format!("{} on {major}", read.id);
            let initial = source.describe().await.unwrap_or_else(|error| panic!("{label}: {error:?}"));
            let mut rows = 0;
            for stream in initial.observation.snapshot_dataset().unwrap().streams() {
                let read = read_stream(&mut source, *stream).await;
                rows += read.unwrap_or_else(|error| panic!("{label}: {error:?}")).len();
            }
            if let PageRead::Tables | PageRead::Indexes | PageRead::Sequences = list {
                assert_eq!(rows, 1, "{label} saves the one that there is");
            }
            assert!(source.reader().fixture_io().numbers.is_empty(), "{label} sends every statement of the list");
            let end = source.finish().await.unwrap_or_else(|error| panic!("{label}: {error:?}"));
            let whole = initial.completed(end).unwrap().unwrap();
            assert!(whole.partition_is_consistent() && whole.observation.covers_request(), "{label}");
            match is_searched_for_incidents(&DECLARED_READS.questions, read.id, &whole) {
                Some(true) => drop(searched.insert(read.id)),
                Some(false) => panic!("{label}: nobody looks for incidents in it"),
                None => {}
            }
            let sources = &whole.observation.snapshot().unwrap().sources;
            assert!(sources.iter().all(|source| source.failure().is_none()), "{label}: {sources:?}");
            assert_eq!(source.reader().fixture_io().original.calls.len(), sends, "{label}");
            assert_eq!(source.close().await, SourceShutdown::Quiescent);
        }
    }
    let with_incidents = [
        PageRead::Operational,
        PageRead::InstanceOperational,
        PageRead::Replication,
        PageRead::Sequences,
        PageRead::Cleanup,
    ];
    let with_incidents = with_incidents.map(|list| Route::Snapshot(list).declared().id);
    assert_eq!(searched, with_incidents.into(), "the lists that show an incident first");
}

#[tokio::test]
async fn the_jobs_of_timescale_complete_on_every_release_that_they_are_approved_for_and_another_one_is_named() {
    let read = Route::Jobs.declared();
    assert_eq!(read.approved, [14, 15, 16, 17, 18]);
    let request = scheduled(read.id);
    for major in 13..=19 {
        let mut replies = job_rows::reader().replies;
        for at in [0, 5] {
            replies[at] = metadata_of(major, job_rows::AT);
        }
        let sends = replies.len();
        let profile = builtin_profile(read.id, &request);
        let reader = JobReader::from_fixture(io([].into(), replies, &request, &profile), request.budget.clone());
        let reader = reader.approved_for(profile, read.approved);
        let mut source = culprit_read::FrozenSource::bind(Box::new(reader), bind_postgres_jobs, &request).unwrap();
        if !read.approved.contains(&major) {
            assert_names_the_release(read.id, major, read.approved, &source.describe().await.unwrap_err());
            assert_eq!(source.query_count(), 2, "it asks only for the release");
            continue;
        }
        let initial = source.describe().await.unwrap_or_else(|error| panic!("{major}: {error:?}"));
        let shown = read_stream(&mut source, TelemetryStream::OperationalSamples).await.unwrap();
        assert_eq!(shown.len(), 2, "one job and its run on {major}");
        let end = source.finish().await.unwrap_or_else(|error| panic!("{major}: {error:?}"));
        assert!(initial.completed(end).unwrap().is_some());
        assert_eq!(
            source.query_count() as usize,
            sends + 1,
            "every answer of {major} is used, and the setup counts too"
        );
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

/// A read that somebody approves later needs such a test as well.
#[test]
fn every_approved_baseline_has_a_test_that_plays_it_to_its_end() {
    let approved = REGISTRATIONS.iter().filter(|read| read.is_guarded() && read.purpose == RecipePurpose::Baseline);
    let approved: BTreeSet<_> = approved.map(|read| read.id).collect();
    let here = LISTS.map(|list| Route::Snapshot(list).declared().id);
    let elsewhere = ["postgres.activity", "postgres.settings", "postgres.statement-counters"];
    let played = here.into_iter().chain([Route::Jobs.declared().id]).chain(elsewhere);
    assert_eq!(approved, played.collect());
}
