use super::super::{MssqlReport, page_task_holders, page_wait_writers};
use crate::test_support::{
    page_waits::{self, SOURCE},
    saved::{Fact, Read, Row, Source, admitted, capture},
};
use culprit_model::{NativeIdentity, Result, SourceState};
use culprit_mssql_portable::capture::MssqlDataset;

/// Only one unqualified answer to the declared question belongs to a focused follow-up.
fn focused_answer(source: &Source, row: Row, explain: impl Fn(&Read<'_>) -> Result<MssqlReport>) -> MssqlReport {
    let capture = capture("follow-up");
    let rows = [row];
    let read = source.read(&capture, &rows);
    let answered = explain(&read).unwrap();

    let mut repeated = read.clone();
    repeated.rows.push(read.rows[0].clone());
    assert!(explain(&repeated).is_err());

    let mut another_execution = read.clone();
    another_execution.execution = Some(&read.context);
    assert!(explain(&another_execution).is_err());

    let mut incomplete = source.clone();
    incomplete.snapshot.records = 0;
    let mut missing_scope = read.clone();
    missing_scope.description = Some(&incomplete);
    assert!(explain(&missing_scope).is_err());

    let extra_identity = NativeIdentity::new("other-request");
    let mut qualified = read;
    qualified.rows[0].sample.identity = Some(&extra_identity);
    assert!(explain(&qualified).is_err());
    answered
}

#[test]
fn the_writer_report_keeps_its_page_and_caps_the_cli_limitations() {
    let (focus, context, writer) = page_waits::writer();
    let original = focus.page.clone();
    let scope = Fact::PageWaitWritersScope { focus: Box::new(focus), database_writable: context.database_writable };
    let source = Source::new(context, MssqlDataset::PageWaitWriters, SOURCE, 1).scoped(scope);
    let row = source.row(writer.key().unwrap(), Fact::PageWaitWriters(Box::new(writer)));
    let report = focused_answer(&source, row, |read| page_wait_writers::saved(read, &admitted()));
    let MssqlReport::PageWaitWriters(mut report) = report else { panic!("expected page writers") };
    assert_eq!(report.original_page, original);
    assert_eq!(report.source_state, Some(SourceState::Collected));
    assert_eq!(report.entries.len(), 1);
    report.limitations = (1..=9).map(|n| format!("Writer caveat {n}").into()).collect();
    let text = page_wait_writers::text(&report);
    assert!(text.contains("Writer caveat 8") && !text.contains("Writer caveat 9"));
}

#[test]
fn the_holder_report_keeps_its_page_and_caps_the_cli_limitations() {
    let (focus, context, holder) = page_waits::holder();
    let original = focus.page.clone();
    let scope = Fact::PageTaskHoldersScope { focus: Box::new(focus), database_writable: context.database_writable };
    let source = Source::new(context, MssqlDataset::PageTaskHolders, SOURCE, 1).scoped(scope);
    let row = source.row(holder.key().unwrap(), Fact::PageTaskHolders(Box::new(holder)));
    let report = focused_answer(&source, row, |read| page_task_holders::saved(read, &admitted()));
    let MssqlReport::PageTaskHolders(mut report) = report else { panic!("expected page task holders") };
    assert_eq!(report.original_page, original);
    assert_eq!(report.source_state, Some(SourceState::Partial));
    assert_eq!(report.entries.len(), 2);
    report.limitations = (1..=9).map(|n| format!("Holder caveat {n}").into()).collect();
    let text = page_task_holders::text(&report);
    assert!(text.contains("Holder caveat 8") && !text.contains("Holder caveat 9"));
}
