use super::*;
use culprit_model::error::{StoppedStatement, TimeLimit};

const fn ms(time: u64) -> Duration {
    Duration::from_millis(time)
}

async fn part(steps: &mut Steps, step: ReadStep, took: u64) {
    steps.begin(step);
    tokio::time::advance(ms(took)).await;
}

fn times(read: &StoppedRead) -> Vec<(ReadStep, u64)> {
    read.steps.iter().map(|time| (time.step, time.elapsed_ms.round() as u64)).collect()
}

#[tokio::test(start_paused = true)]
async fn pages_are_added_up_and_the_last_one_begun_is_named() {
    let mut steps = Steps::default();
    part(&mut steps, ReadStep::Describe, 100).await;
    steps.complete();
    for took in [200, 300] {
        part(&mut steps, ReadStep::Page, took).await;
        steps.complete();
    }
    // The pause between two pages belongs to neither.
    tokio::time::advance(ms(5_000)).await;
    part(&mut steps, ReadStep::Page, 1_000).await;
    assert!(steps.ended::<()>(Err(culprit_mssql_knowledge::row::invalid_data())).is_err());
    // Storing the failure and closing the session come after it.
    tokio::time::advance(ms(9_000)).await;
    steps.stop();
    let read = steps.stopped_read(SessionEnd::default());
    assert_eq!((read.step, read.page), (Some(ReadStep::Page), Some(3)));
    assert_eq!(times(&read), [(ReadStep::Describe, 100), (ReadStep::Page, 1_500)]);
}

#[tokio::test(start_paused = true)]
async fn a_page_that_says_why_its_stream_stopped_is_where_the_read_stopped() {
    type Page = CollectionReadFields<(), String>;
    let after = |page: Page| {
        let mut steps = Steps::default();
        steps.begin(ReadStep::Page);
        steps.settled_page(Ok(page)).unwrap();
        steps.stopped_read(SessionEnd::default()).step
    };
    assert_eq!(after(Page::Stopped(culprit_protocol::CollectionStop::ByteLimit)), Some(ReadStep::Page));
    assert_eq!(after(Page::Page { records: vec![], next_cursor: None }), None);
}

#[tokio::test(start_paused = true)]
async fn a_read_that_reached_its_end_stopped_in_no_part() {
    let mut steps = Steps::default();
    for (step, took) in [(ReadStep::Describe, 100), (ReadStep::Page, 200), (ReadStep::Recheck, 50)] {
        part(&mut steps, step, took).await;
        steps.ended(Ok(())).unwrap();
        steps.complete();
    }
    steps.stop();
    let read = steps.stopped_read(SessionEnd::default());
    assert_eq!((read.step, read.page), (None, None));
    assert_eq!(times(&read), [(ReadStep::Describe, 100), (ReadStep::Page, 200), (ReadStep::Recheck, 50)]);
}

#[tokio::test(start_paused = true)]
async fn the_connection_is_a_part_of_its_own() {
    let mut steps = Steps::default();
    part(&mut steps, ReadStep::Describe, 1_500).await;
    steps.stop();
    let statement =
        StoppedStatement { template_id: "sample".into(), elapsed_ms: 1_000.0, first_row_ms: None, round_trip_ms: None };
    let connected = SessionEnd {
        statement: Some(statement.clone()),
        limit: Some(TimeLimit::Statement),
        connecting: Some(ms(400)),
        connected: true,
        ..Default::default()
    };
    let read = steps.stopped_read(connected);
    assert_eq!(
        (read.step, read.statement, read.limit),
        (Some(ReadStep::Describe), Some(statement), Some(TimeLimit::Statement))
    );
    assert_eq!(
        times(&steps.stopped_read(SessionEnd { connecting: Some(ms(400)), connected: true, ..Default::default() })),
        [(ReadStep::Connect, 400), (ReadStep::Describe, 1_100)]
    );

    // Nothing was described before there was a connection. Closing the session took the rest of its time.
    let refused = SessionEnd { connecting: Some(ms(4_000)), connected: false, ..Default::default() };
    let read = steps.stopped_read(refused);
    assert_eq!((read.step, read.page), (Some(ReadStep::Connect), None));
    assert_eq!(times(&read), [(ReadStep::Connect, 1_500)]);
}

#[tokio::test(start_paused = true)]
async fn a_connection_that_failed_is_named_even_when_no_part_had_begun() {
    let refused = || SessionEnd { connecting: Some(ms(4_000)), connected: false, ..Default::default() };
    let read = Steps::default().stopped_read(refused());
    assert_eq!((read.step, times(&read)), (Some(ReadStep::Connect), vec![(ReadStep::Connect, 4_000)]));
}

#[tokio::test(start_paused = true)]
async fn a_refused_answer_names_the_statement_that_gave_it() {
    let refused = || {
        use culprit_model::error::{ExpectedValue, FoundValue};
        culprit_mssql_knowledge::row::refused("sample_column", ExpectedValue::Flag, FoundValue::Null)
    };
    let statement = |id: &str| {
        let template_id = id.into();
        Some(StoppedStatement { template_id, elapsed_ms: 20.0, first_row_ms: Some(20.0), round_trip_ms: None })
    };
    let named = |error, session| {
        let mut steps = Steps::default();
        steps.begin(ReadStep::Page);
        assert!(steps.ended::<()>(Err(error)).is_err());
        steps.stopped_read(session).statement.map(|statement| statement.template_id)
    };
    let answered = || SessionEnd { answered: statement("answered"), ..Default::default() };
    assert_eq!(named(refused(), answered()).as_deref(), Some("answered"));
    // Any other end has nothing to do with the statement before it.
    assert_eq!(named(culprit_protocol::CollectionStop::TimedOut.error(), answered()), None);
    let failed = SessionEnd { statement: statement("failed"), ..Default::default() };
    assert_eq!(named(refused(), failed).as_deref(), Some("failed"));
}

#[tokio::test(start_paused = true)]
async fn a_read_of_one_frame_names_the_part_in_which_its_declaration_was() {
    use culprit_mssql_knowledge::session::scripted::FakeRead;
    let uses = culprit_protocol::recipes::ReadUse { workers: false, ..culprit_protocol::recipes::ReadUse::EVERYTHING };
    let session = FakeRead::new(vec![Ok(vec![]), Ok(vec![])]).with_generation(3).declaring(uses).going_anyway();
    let mut io = Stepped::new(session);
    assert_eq!(io.when_busy(), culprit_protocol::recipes::WhenBusy::GoesAnyway);
    assert_eq!((io.stopped_read().step, io.connection_generation()), (None, Some(3)));
    let load = culprit_model::MeasuredLoad {
        scope: culprit_model::MeasurementScope::Pool,
        resource: culprit_model::LimitedResource::Cpu,
    };
    io.measured_loads(culprit_protocol::read_metrics::ReadLoads::passed(vec![load]));
    assert_eq!((io.declared_use(), io.session.measured_loads.passed.as_slice()), (uses, [load].as_slice()));
    for (step, took) in [(ReadStep::Describe, 100), (ReadStep::Page, 200)] {
        io.begin_step(step);
        tokio::time::advance(ms(took)).await;
        io.query("SELECT 1", vec![], 1).await.unwrap();
    }
    assert_eq!(io.queries(), 2);
    // Its caller dropped it, so only closing it ends the part.
    assert_eq!(io.close().await, SourceShutdown::Quiescent);
    tokio::time::advance(ms(9_000)).await;
    let read = io.stopped_read();
    assert_eq!((read.step, read.page), (Some(ReadStep::Page), Some(1)));
    assert_eq!(times(&read), [(ReadStep::Describe, 100), (ReadStep::Page, 200)]);

    io.begin_step(ReadStep::Recheck);
    assert_eq!(io.ended(Ok(7)).unwrap(), 7);
    tokio::time::advance(ms(9_000)).await;
    assert_eq!(times(&io.stopped_read())[2], (ReadStep::Recheck, 0));
}
