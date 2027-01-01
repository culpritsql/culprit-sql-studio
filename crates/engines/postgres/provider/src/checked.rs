//! The reads whose rows a check looks at, one after the other. Each has the reader of a capture, with a session of its own.
use crate::{
    connect::Connector,
    read::ApplicationReadScope,
    telemetry::paged::{LastStatements, PostgresSnapshotReader},
};
use culprit_model::{Result, StateSourceCoverage};
use culprit_postgres_knowledge::{
    paged_capture::PageHeader,
    reads::{
        OwnPageRow, PageRead, PostgresDataset,
        checked::{CheckedAnswers, TOGETHER, own_record},
    },
};
use culprit_protocol::{CollectionBudget, CollectionSubject, confirm_shutdown, declared_reads::CheckedRows};
use culprit_read::{NativePagedCapture, WholeRead, read_whole};
use tokio::time::Instant;

pub(crate) async fn collect(
    connector: &Connector,
    scope: ApplicationReadScope,
    reads: impl Iterator<Item = (PageRead, CheckedRows)>,
) -> CheckedAnswers {
    let until = Instant::now() + TOGETHER;
    let mut answers = CheckedAnswers::default();
    for (read, rows) in reads {
        let answer = match answers.budget(read, until.saturating_duration_since(Instant::now())) {
            Ok(budget) => ask(connector, scope.clone(), read, budget).await,
            Err(error) => Err(error),
        };
        answers.add(rows, answer);
    }
    answers
}

async fn ask(
    connector: &Connector,
    scope: ApplicationReadScope,
    read: PageRead,
    budget: CollectionBudget,
) -> Result<(Vec<OwnPageRow>, Vec<StateSourceCoverage>)> {
    let (subject, last) = (CollectionSubject::Database, LastStatements::default());
    let reader = PostgresSnapshotReader::new(connector.clone(), read, subject, budget.clone(), None, None, last);
    let mut reader = reader.under_scope(scope);
    let answer = read_whole(&mut reader, &budget, PageHeader::snapshot::<PostgresDataset>, own_record).await;
    confirm_shutdown(reader.close().await, answer).map(|WholeRead { rows, sources }| (rows, sources))
}
