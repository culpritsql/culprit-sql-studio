//! The ten catalogs as the collector opens them: the registration admits the built-in profile, discovery binds the
//! approval to one connection and role, and only then does the reader send a data query.

use super::*;
use crate::registry::mssql::{
    outbox_capture::{self, SingleSource},
    telemetry_routes::builtin_admission,
};
use culprit_admission::SourceGate;
use culprit_model::{Error, error_detail::CollectionStop};
use culprit_native_collector::collector::capture::collect_once;
use culprit_portable_roster::engine_ids;
use culprit_protocol::CollectionStatus;
use futures_util::future::join_all;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio_util::sync::CancellationToken;

const READS: [CatalogRead; 10] = [
    CatalogRead::Tables,
    CatalogRead::Columns,
    CatalogRead::Indexes,
    CatalogRead::IndexOperations,
    CatalogRead::Partitions,
    CatalogRead::Objects,
    CatalogRead::Triggers,
    CatalogRead::ForeignKeys,
    CatalogRead::CheckConstraints,
    CatalogRead::Statistics,
];

/// Discovery binds something different on each: in Azure a logical database, on a boxed server and a Managed Instance a
/// member and its process.
pub(in crate::registry::mssql) const EDITIONS: [i64; 3] = [5, 3, 8];

fn catalogs() -> impl Iterator<Item = (CatalogRead, i64)> {
    READS.into_iter().flat_map(|read| EDITIONS.map(|edition| (read, edition)))
}

pub(in crate::registry::mssql) fn script(read: CatalogRead, edition: i64, rows: Vec<NativeRow>) -> StreamScript {
    let replies = match edition {
        5 => azure_replies(read, true, true),
        _ => native_owner::replies(
            read,
            edition,
            native_owner::authority(edition, true, native_owner::FROM),
            native_owner::authority(edition, true, native_owner::UNTIL),
        ),
    };
    let batches = vec![Ok(ReadBatch { rows, complete: true })];
    StreamScript { replies, batches, generation: Some(1), ..Default::default() }
}

/// The catalog's own row for as many objects.
fn rows(read: CatalogRead, count: i64) -> Vec<NativeRow> {
    let first = native::row(read);
    let object = culprit_mssql::row::integer(&first, "object_id").unwrap() as i64;
    let named = |name: &str| first.columns().any(|(column, _)| column == name);
    let ids = ["object_id", "full_text_object_id"].into_iter().filter(|name| named(name)).collect::<Vec<_>>();
    (object..object + count)
        .map(|object| replace(&first, &ids.iter().map(|name| (*name, Val::Int(object))).collect::<Vec<_>>()))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Describe,
    Read,
    Finish,
}

struct Scheduled {
    read: CatalogRead,
    request: CollectionRequest,
    source: Box<TelemetrySource>,
    trace: Arc<ReadTrace>,
    approved: Arc<AtomicBool>,
}

struct Answer {
    records: usize,
    pages: usize,
    description: CollectionDescription,
}

impl Scheduled {
    fn new(read: CatalogRead, script: StreamScript, limit: impl Fn(&mut CollectionBudget)) -> Self {
        Self::of(read, CollectionSelection::plain_snapshot(catalog_dataset(read)), script, limit)
    }

    fn of(
        read: CatalogRead,
        selection: CollectionSelection,
        script: StreamScript,
        limit: impl Fn(&mut CollectionBudget),
    ) -> Self {
        let registration = crate::registry::registration(engine_ids::MSSQL).unwrap();
        let mut request =
            CollectionRequest { subject: CollectionSubject::Database, selection, budget: CollectionBudget::default() };
        let recipe = registration.telemetry_recipes().iter().find(|recipe| recipe.accepts(&request)).unwrap();
        request.budget = recipe.budget.clone();
        limit(&mut request.budget);
        let approved = Arc::new(AtomicBool::new(true));
        let approval = approved.clone();
        let profile = builtin_admission(&request, move || approval.load(Ordering::Acquire));
        let (driver, trace) = script.provider("fixture.invalid", 1433).unwrap();
        let source = registration.profile_source(&MssqlBinding(driver), &request, &profile).unwrap();
        Self { read, request, source, trace, approved }
    }

    /// Read the catalog to its end as the collector does. `before` sees each step ahead of its first statement.
    async fn answer(&mut self, before: impl Fn(Step, &ReadTrace, &AtomicBool)) -> Result<Answer, (Step, Error)> {
        let failed = |step| move |error| (step, error);
        before(Step::Describe, &self.trace, &self.approved);
        let description = self.source.describe().await.map_err(failed(Step::Describe))?;
        description.matches_request(&self.request).unwrap();
        assert_eq!(self.trace.stream_count(), 0, "the approval is bound before the first data query");
        before(Step::Read, &self.trace, &self.approved);
        let (mut cursor, mut pages, mut records) = (None, 0, 0);
        let stream = catalog_dataset(self.read).stream();
        loop {
            let page = self.source.read_page(stream, cursor.as_deref()).await.map_err(failed(Step::Read))?;
            let CollectionRead::Page { records: page, next_cursor } = page else { panic!("a stopped page") };
            (cursor, pages, records) = (next_cursor, pages + 1, records + page.len());
            if cursor.is_none() {
                break;
            }
        }
        before(Step::Finish, &self.trace, &self.approved);
        let completion = self.source.finish().await.map_err(failed(Step::Finish))?;
        let completed = description.completed(completion).map_err(failed(Step::Finish))?;
        let changed = || (Step::Finish, CollectionStop::SourceChanged.error());
        Ok(Answer { records, pages, description: completed.ok_or_else(changed)? })
    }
}

#[tokio::test]
async fn every_scheduled_catalog_answers_over_the_connection_and_role_that_discovery_bound() {
    let mut wrong = Vec::new();
    for ((read, edition), count) in catalogs().flat_map(|catalog| [0, 1, 2].map(|count| (catalog, count))) {
        let mut catalog = Scheduled::new(read, script(read, edition, rows(read, count)), |budget| budget.page_rows = 1);
        match catalog.answer(|_, _, _| {}).await {
            Ok(Answer { records, pages, description }) => {
                assert_eq!((records, pages), (count as usize, count.max(1) as usize), "{read:?} on {edition}");
                assert_eq!(description.observation.snapshot().unwrap().records as i64, count);
                assert_eq!(catalog.trace.stream_count(), 1, "one statement reads all these rows");
            }
            Err((step, error)) => wrong.push(format!(
                "{read:?} on edition {edition}, {count} rows: {step:?} failed after {} statements and {} data queries: {error:?}",
                catalog.trace.calls().len(),
                catalog.trace.stream_count(),
            )),
        }
        assert_eq!(catalog.source.close().await, SourceShutdown::Quiescent);
        assert_eq!(catalog.trace.close_count(), 1);
    }
    assert!(wrong.is_empty(), "{} refused:\n{}", wrong.len(), wrong.join("\n"));
}

/// Change this column in the first of these answers that has it.
fn answers_differently(replies: &mut [std::result::Result<Vec<NativeRow>, ScriptError>], column: &str, value: Val) {
    let row = replies
        .iter_mut()
        .filter_map(|reply| reply.as_mut().ok())
        .flatten()
        .find(|row| row.columns().any(|(name, _)| name == column))
        .unwrap();
    *row = replace(row, &[(column, value)]);
}

#[tokio::test]
async fn a_withdrawn_approval_or_a_replaced_connection_stops_every_catalog_before_its_next_statement() {
    for (read, edition) in catalogs() {
        for (step, streams) in [(Step::Describe, 0), (Step::Read, 0), (Step::Finish, 1)] {
            let whole = script(read, edition, rows(read, 1));
            let mut withdrawn = Scheduled::new(read, whole, |_| {});
            let sent = std::cell::Cell::new(0);
            let stopped = withdrawn
                .answer(|now, trace, approved| {
                    if now == step {
                        sent.set(trace.calls().len());
                        approved.store(false, Ordering::Release);
                    }
                })
                .await;
            let (at, error) = stopped.err().expect("a withdrawn approval");
            assert_eq!((at, CollectionStop::from_error(&error)), (step, CollectionStop::SourceChanged), "{read:?}");
            assert_eq!(withdrawn.trace.calls().len(), sent.get(), "{read:?} {step:?} sent another statement");
            assert_eq!(withdrawn.trace.stream_count(), streams);
            assert_eq!(withdrawn.source.close().await, SourceShutdown::Quiescent);
        }
        for (step, streams) in [(Step::Read, 0), (Step::Finish, 1)] {
            let mut replaced = Scheduled::new(read, script(read, edition, rows(read, 1)), |_| {});
            let stopped = replaced
                .answer(|now, trace, _| {
                    if now == step {
                        trace.change_generation_at(trace.calls().len() as u32);
                    }
                })
                .await;
            let (at, error) = stopped.err().expect("a replaced connection");
            assert_eq!((at, CollectionStop::from_error(&error)), (step, CollectionStop::SourceChanged), "{read:?}");
            assert_eq!(replaced.trace.stream_count(), streams, "{read:?} on {edition}");
            assert_eq!(replaced.source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn another_role_or_database_behind_the_rows_never_completes_a_catalog() {
    for (read, edition) in catalogs() {
        let database = if edition == 5 { "incarnation" } else { "database_guid" };
        for (column, other) in [("updateability", "READ_ONLY"), (database, "another-database")] {
            let mut script = script(read, edition, rows(read, 1));
            let middle = script.replies.len() / 2;
            answers_differently(&mut script.replies[middle..], column, Val::Text(other.into()));
            let mut changed = Scheduled::new(read, script, |_| {});
            let (at, _) = changed.answer(|_, _, _| {}).await.err().expect("another owner");
            assert_eq!(at, Step::Finish, "{read:?} on {edition} with another {column}");
            assert_eq!(changed.trace.stream_count(), 1);
            assert_eq!(changed.source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn a_busy_server_gets_no_data_query_from_a_scheduled_catalog() {
    for (read, edition) in catalogs() {
        let (column, value) =
            if edition == 5 { ("max_worker_percent", Val::Float(95.0)) } else { ("process_physical_low", Val::Int(1)) };
        for step in [Step::Describe, Step::Read] {
            let mut script = script(read, edition, rows(read, 1));
            let first = script
                .replies
                .iter()
                .position(|reply| reply.as_ref().is_ok_and(|rows| rows[0].columns().any(|(name, _)| name == column)));
            let from = if step == Step::Describe { 0 } else { first.unwrap() + 1 };
            answers_differently(&mut script.replies[from..], column, value.clone());
            let mut busy = Scheduled::new(read, script, |_| {});
            let (at, error) = busy.answer(|_, _, _| {}).await.err().expect("a busy server");
            assert_eq!((at, CollectionStop::from_error(&error)), (step, CollectionStop::Pressure), "{read:?}");
            assert_eq!(busy.trace.stream_count(), 0, "{read:?} on {edition}");
            assert_eq!(busy.source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn a_data_query_over_its_time_limit_ends_the_capture_and_is_not_sent_again() {
    join_all(catalogs().map(async |(read, edition)| {
        let script = StreamScript { pause_batches: true, ..script(read, edition, vec![]) };
        let mut slow = Scheduled::new(read, script, |budget| budget.statement_timeout_ms = 500);
        let (at, error) = slow.answer(|_, _, _| {}).await.err().expect("a slow server");
        assert_eq!((at, CollectionStop::from_error(&error)), (Step::Read, CollectionStop::TimedOut), "{read:?}");
        let sent = slow.trace.calls().len();
        assert!(slow.source.read_page(catalog_dataset(read).stream(), None).await.is_err());
        assert!(slow.source.finish().await.is_err());
        assert_eq!((slow.trace.calls().len(), slow.trace.stream_count()), (sent, 1));
        assert_eq!(slow.source.close().await, SourceShutdown::Quiescent);
    }))
    .await;
}

#[tokio::test]
async fn a_cancelled_catalog_closes_its_connection_and_publishes_nothing_as_complete() {
    for (read, edition) in catalogs() {
        let script = StreamScript { pause_batches: true, ..script(read, edition, vec![]) };
        let Scheduled { request, source, trace, .. } = Scheduled::new(read, script, |_| {});
        let root = tempfile::tempdir().unwrap();
        let (gate, cancellation) = (SourceGate::default(), CancellationToken::new());
        let (factory, output) = (SingleSource::new(request.clone(), source), root.path().join("capture"));
        let (manifest, ()) = tokio::join!(collect_once(&gate, &factory, request, &output, &cancellation), async {
            while trace.stream_count() == 0 && trace.close_count() == 0 {
                tokio::task::yield_now().await;
            }
            cancellation.cancel();
        });
        let manifest = manifest.unwrap();
        assert_ne!(manifest.status, CollectionStatus::Complete, "{read:?} on {edition}");
        assert_eq!((trace.stream_count(), trace.close_count()), (1, 1));
    }
}

/// The first statement of a paged catalog asks for 50 rows, and each later one starts behind the last row.
#[tokio::test]
async fn a_catalog_with_more_rows_than_one_statement_asks_for_sends_as_many_data_queries_as_it_needs() {
    for read in [CatalogRead::Tables, CatalogRead::Columns, CatalogRead::Indexes, CatalogRead::Statistics] {
        for edition in EDITIONS {
            let mut all = rows(read, 51);
            let last = all.pop().unwrap();
            let mut script = script(read, edition, all);
            script.batches.push(batch(last, true));
            let column = if edition == 5 { "max_worker_percent" } else { "process_physical_low" };
            let pressed = |reply: &std::result::Result<Vec<NativeRow>, ScriptError>| {
                reply.as_ref().is_ok_and(|rows| rows[0].columns().any(|(name, _)| name == column))
            };
            let position = script.replies.iter().rposition(pressed).unwrap();
            let load = script.replies[position].as_ref().unwrap().clone();
            script.replies.insert(position, Ok(load));
            let mut catalog = Scheduled::new(read, script, |_| {});
            let answer = catalog.answer(|_, _, _| {}).await.unwrap_or_else(|error| panic!("{read:?}: {error:?}"));
            assert_eq!(answer.records, 51);
            assert_eq!(catalog.trace.stream_count(), 2, "{read:?} on {edition}");
            assert_eq!(catalog.source.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn every_scheduled_catalog_is_published_with_its_rows_even_when_it_has_none() {
    for ((read, edition), count) in catalogs().flat_map(|catalog| [0, 2].map(|count| (catalog, count))) {
        let Scheduled { request, source, trace, .. } =
            Scheduled::new(read, script(read, edition, rows(read, count)), |_| {});
        let (_directory, mut outbox, manifest, output) =
            outbox_capture::capture("scheduled-catalog", request, source).await;
        assert_eq!(manifest.status, CollectionStatus::Complete, "{read:?} on {edition}");
        assert_eq!(manifest.source_queries as usize, trace.calls().len());
        assert_eq!((trace.stream_count(), trace.close_count()), (1, 1));
        let snapshot = manifest.description.as_ref().unwrap().observation.snapshot().unwrap().clone();
        assert_eq!(snapshot.records as i64, count);
        assert_eq!(outbox.verify(&manifest.capture.observation_id).await.unwrap().status, CollectionStatus::Complete);
        let published = std::fs::read_to_string(output.join(catalog_dataset(read).stream().file_name())).unwrap();
        assert_eq!(published.lines().count() as i64, count, "{read:?} on {edition}");
    }
}

/// A catalog over the row limit goes on in the next capture, which needs the same approval.
#[tokio::test]
async fn the_next_part_of_a_scheduled_catalog_passes_its_guard_too() {
    let mut parts = 0;
    for (read, edition) in catalogs().filter(|(read, _)| catalog_dataset(*read).is_read_in_parts()) {
        let one = |budget: &mut CollectionBudget| (budget.page_rows, budget.max_snapshot_rows) = (1, 1);
        let mut both = rows(read, 2);
        let last = both.split_off(1);
        let part = async |mut catalog: Scheduled| {
            let answer = catalog.answer(|_, _, _| {}).await;
            let answer = answer.unwrap_or_else(|error| panic!("{read:?} on {edition}: {error:?}"));
            assert_eq!(answer.records, 1, "{read:?} on {edition}");
            answer.description.observation.snapshot().unwrap().sources[0].part.clone().unwrap()
        };
        both.extend(last.clone());
        let first = part(Scheduled::new(read, script(read, edition, both), one)).await;
        let position = first.through.clone().expect("there is more to read");
        let selection = CollectionSelection::continued_snapshot(catalog_dataset(read), position);
        let rest = part(Scheduled::of(read, selection, script(read, edition, last), one)).await;
        assert_eq!((rest.after, rest.through), (first.through, None), "{read:?} on {edition}");
        parts += 1;
    }
    assert_eq!(parts, 9 * EDITIONS.len());
}
