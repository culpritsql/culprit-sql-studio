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
