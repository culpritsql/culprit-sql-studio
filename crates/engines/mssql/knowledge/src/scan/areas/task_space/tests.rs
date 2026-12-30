use super::*;
use crate::activity::reads::held::memory::fixture::{closed, set_shutdown};
use crate::activity::reads::held::telemetry::{HeldCapture, resources::TaskSpaceRequest};
use crate::activity::reads::held::tempdb::fixture::{context, reader, replies, task};
use crate::activity::reads::held::{IdentityDetail, ReadOptions, database_context};
use crate::instance::fixture::{epoch, metadata_of};
use crate::row::{NativeRow, Val, replace};
use crate::session::scripted::FakeRead;
use culprit_model::SourceState;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn opt_in_spec_successful_native_task_rows_remain_provisional_until_confirmed_close() {
    for shutdown in [SourceShutdown::Quiescent, SourceShutdown::Unconfirmed] {
        let mut reader = reader(replies(vec![task(0)]));
        set_shutdown(&mut reader, shutdown);
        let (snapshot, coverage) = collect_from(&mut reader).await;
        assert_eq!(coverage.outcomes()[0].source, sources::TASK_SPACE.name);
        assert_eq!(closed(&reader), 1);
        assert_eq!(snapshot.is_some(), shutdown == SourceShutdown::Quiescent);
        assert_eq!(
            coverage.outcomes()[0].state,
            if shutdown == SourceShutdown::Quiescent { SourceState::Collected } else { SourceState::Unavailable }
        );
    }
}

#[tokio::test]
async fn tasks_shown_without_the_documented_right_are_a_part() {
    for (right, state) in [(1, SourceState::Collected), (0, SourceState::Partial)] {
        let mut answered = replies(vec![task(0)]);
        answered[0] = Ok(vec![replace(&context(), &[("task_space_permission", Val::Int(right))])]);
        let (snapshot, coverage) = collect_from(&mut reader(answered)).await;
        assert_eq!(snapshot.unwrap().observations.len(), 1);
        assert_eq!(coverage.outcomes()[0].state, state);
    }
}

/// The collector also proves which server answers, before the tasks, after them and once more when the capture is written.
/// A server of its own needs three statements for that, and Azure SQL Database one after its first look at the edition.
#[tokio::test]
async fn a_regular_read_sends_as_many_statements_as_its_limit_counts() {
    for (edition, major, most) in [(5, 12, AZURE_QUERIES), (3, 16, BOXED_QUERIES)] {
        let of_here = |row: &NativeRow| replace(row, &[("edition", Val::Int(edition)), ("major", Val::Int(major))]);
        let platform = || Ok(vec![of_here(&metadata_of(edition))]);
        let authority = || {
            let row = database_context::fixture::row(edition);
            let columns = row.columns().map(|(name, value)| (name, value.clone()));
            Ok(vec![NativeRow::of(&columns.chain([("task_space_permission", Val::Int(1))]).collect::<Vec<_>>())])
        };
        let server = || match edition {
            5 => vec![authority()],
            _ => vec![platform(), Ok(vec![epoch(100)]), authority()],
        };
        let mut asked = replies(vec![of_here(&task(0))]);
        let tasks: Vec<_> = asked.drain(1..5).collect();
        let first_look = (edition == 5).then(platform);
        let answers = first_look.into_iter().chain(server()).chain(tasks).chain(server()).chain(server());
        let reader = ActivityReader::new(
            FakeRead::new(answers.collect()).with_generation(1),
            ReadOptions { budget: bounded_budget(&CollectionBudget::default()), identity: IdentityDetail::Endpoint },
            "fixture.invalid".into(),
            1433,
        );
        let mut capture = HeldCapture::new(reader, TaskSpaceRequest(None));
        assert_eq!(capture.observe().await.unwrap().snapshot.observations.len(), 1);
        assert!(capture.verify().await.unwrap());
        assert_eq!(capture.session().queries(), most, "{edition}");
    }
}
