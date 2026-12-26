//! A capture of the plan cache goes from list to list, and ends with what it has.
use super::declared::{admitted, in_this_database};
use super::*;
use crate::telemetry::held::tests::{
    owner,
    server::{Answer, HOST, PORT, Server},
};
use crate::telemetry::streamed::cache_script as rows;
use culprit_mssql_knowledge::{
    plan_cache::reads::{
        cached_definitions::{fixture, listed::STATEMENTS_PER_LIST},
        capture::{
            CacheCapture,
            cached_definitions::{BY_RANK, ByRank, SELECTED},
        },
    },
    plan_cache::runtime::CachedStatementLocator,
    plan_capture::cache::{CacheFocus, CacheRead, CacheRow, CacheSelection},
};
use culprit_protocol::{LocalResourceReadScope, SnapshotScope};
use std::collections::BTreeSet;

const STATEMENTS: usize = 20;

fn busy() -> Rec {
    replace(&pressure(), &[("avg_data_io_percent", Val::Float(99.0))])
}

/// The load is checked before the ranking and before each of the two lists.
fn capture(loads: [Rec; 2]) -> StreamReader<StreamingRead, CacheCapture<ByRank>> {
    let row = rows::frame(CacheRead::Definitions, Some(true));
    let ranked = |at: usize| {
        let statement = replace(&row, &[("plan_handle", Val::Text(format!("0x{:04x}", at + 1)))]);
        fixture::ranked(&statement, STATEMENTS as i64)
    };
    let [first, second] = loads;
    let native = FakeRead::new(vec![
        Ok(vec![rows::grant_platform()]),
        Ok(vec![rows::grant_authority("2020-01-01T06:02:00Z")]),
        Ok(vec![pressure()]),
        Ok((0..STATEMENTS).map(ranked).collect()),
        Ok(vec![first]),
        Ok(vec![second]),
        Ok(vec![rows::grant_authority("2020-01-01T06:02:01Z")]),
    ]);
    let batches = [STATEMENTS_PER_LIST, STATEMENTS - STATEMENTS_PER_LIST]
        .map(|statements| Ok(ReadBatch { rows: vec![row.clone(); statements], complete: true }));
    let io = StreamingRead { native, batches: batches.into(), starts: 0, pause_batches: false };
    let budget = CollectionBudget::default();
    StreamReader::bind(io, CacheCapture::new(BY_RANK, budget, None, "fixture.invalid".into(), 1433))
}

#[tokio::test]
async fn a_list_follows_the_one_before_until_the_server_comes_under_load() {
    for (load, lists, rows, expected) in [(pressure(), 2, STATEMENTS, None), (busy(), 1, 16, Some((16, 20)))] {
        let mut source = capture([pressure(), load]);
        source.describe().await.unwrap();
        source.begin().await.unwrap();
        let (mut read, mut names) = (0, BTreeSet::new());
        loop {
            let batch = source.next_batch().await.unwrap();
            read += batch.rows.len();
            names.extend(batch.rows.iter().map(|row| match row {
                CacheRow::Definition(read) => read.definition.context.identity.key().unwrap(),
                _ => panic!("only definitions"),
            }));
            if batch.complete {
                break;
            }
        }
        assert_eq!((read, source.io.starts), (rows, lists));
        assert_eq!(names.len(), rows, "a range with two rows of one name is refused, and these look all the same");
        let recheck = source.recheck().await.unwrap();
        let [SnapshotScope::Available { part, .. }] = recheck.scopes.as_slice() else { panic!("one readable source") };
        let part = part.as_ref().map(|part| match part {
            culprit_model::coverage::SourcePart::Costliest(part) => (part.read, part.of),
            other => panic!("the costliest statements come first: {other:?}"),
        });
        assert_eq!(part, expected);
        assert_eq!(source.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn a_capture_that_has_nothing_yet_is_refused_under_load() {
    let mut source = capture([busy(), pressure()]);
    source.describe().await.unwrap();
    let refused = source.begin().await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::Pressure);
    assert_eq!(source.io.starts, 0);
}

/// Another database would answer that it doesn't have the statement, and that would be wrong.
#[tokio::test]
async fn a_question_about_a_statement_of_another_database_is_refused_before_the_cache_is_read() {
    let server = Server::Boxed(16);
    let row = in_this_database(&rows::frame(CacheRead::StatementDefinitions, Some(true)));
    let context = owner(server).await;
    let own = CachedStatementLocator::from(&rows::statement_context(row.clone()));
    for (database_id, read) in [(own.database_id, true), (own.database_id + 1, false)] {
        let mut answers = admitted();
        answers
            .extend::<[Answer; 2]>([(&["@plans xml"], vec![rows::binding_row(row.clone())]), (&[], vec![row.clone()])]);
        let focus = CacheFocus {
            selected: CacheSelection::Statements(vec![CachedStatementLocator { database_id, ..own.clone() }]),
            owner: LocalResourceReadScope::from_context(&context.completed(&context).unwrap()).unwrap(),
        };
        let capture = CacheCapture::new(SELECTED, CollectionBudget::default(), Some(focus), HOST.into(), PORT);
        let mut source = StreamReader::bind(server.answering(answers), capture);
        let opened = async {
            source.describe().await?;
            source.begin().await
        };
        assert_eq!(opened.await.is_ok(), read);
        assert_eq!(source.io.sent.iter().any(|sent| sent.contains("sys.dm_exec_query_stats")), read);
    }
}
