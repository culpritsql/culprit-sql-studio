use super::{super::Target, *};
use crate::{
    node_work::{
        NODE_WORK_SOURCE, NodeWork,
        tests::{answer, answered, slow_storage},
    },
    plan_capture::YugabytePlan,
    reads::{
        fixture_owner,
        lists::{columns::Columns, indexes::Indexes, tables::Tables},
        recorded::{NODE, probe as probe_row},
    },
};
use culprit_model::{Environment, SourceOutcome, SourceState, StateSourceCoverage};
use culprit_protocol::{
    CollectionStop,
    declared_reads::CheckedRow,
    text_query::{ArrayParameter, QueryRead, Row},
};
use std::{future::Future, sync::Mutex, time::Instant};

const SOURCE: &culprit_model::Source = &culprit_model::Source {
    name: NODE_WORK_SOURCE,
    reads: culprit_model::Source::BY_NAME,
    delivers: &[],
    needs: crate::family::rights::OPEN,
};

impl CheckedRow for NodeWork {
    const SOURCE: &'static culprit_model::Source = SOURCE;
    fn subject_key(&self) -> String {
        self.request.node.clone()
    }
}

/// The connection of the scan. It's gone after a statement with this text.
#[derive(Default)]
struct Session {
    lost_after: Option<&'static str>,
    ended: bool,
    sent: Vec<String>,
}

#[async_trait::async_trait]
impl QueryRead for Session {
    fn connection_ended(&self) -> bool {
        self.ended
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.sent.push(sql.into());
        self.ended = self.lost_after == Some(sql);
        if self.ended { Err(CollectionStop::SourceUnavailable.error()) } else { Ok(Vec::new()) }
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}

impl NoticeRead for Session {
    fn notices(&self) -> u64 {
        0
    }
}

/// What a list does that isn't simply read.
#[derive(Clone, Copy, PartialEq)]
enum Does {
    Hang,
    Refuse,
}

/// It has the clock of the test. Each list has one row, and its name is its statement.
struct Driver {
    one: Option<(&'static str, Does)>,
    asked: Mutex<Vec<&'static str>>,
}

impl ScanDriver for Driver {
    type Elapsed = tokio::time::error::Elapsed;
    fn target(&self) -> Target<'_> {
        Target { owner: fixture_owner(), host: "fixture.invalid", port: 5433, environment: Environment::default() }
    }
    fn plan_deadline(&self) -> Instant {
        unreachable!("no plan is read here")
    }
    fn deadline_in(&self, time: Duration) -> Instant {
        (tokio::time::Instant::now() + time).into_std()
    }
    async fn estimate(&self, _: &str) -> Result<YugabytePlan> {
        unreachable!("no plan is read here")
    }
    async fn until<T: Send>(
        &self,
        deadline: Instant,
        work: impl Future<Output = T> + Send,
    ) -> std::result::Result<T, Self::Elapsed> {
        tokio::time::timeout_at(deadline.into(), work).await
    }
    async fn observe_substep<T: Send>(&self, work: impl Future<Output = Result<T>> + Send) -> Result<T> {
        work.await
    }
    async fn read_list(
        &self,
        session: &mut impl NoticeRead,
        list: PageRead,
    ) -> Result<(Vec<OwnRow>, StateSourceCoverage)> {
        let name = list.source();
        self.asked.lock().unwrap().push(name);
        session.query(name, 1).await?;
        match self.one.filter(|(one, _)| *one == name) {
            Some((_, Does::Hang)) => std::future::pending().await,
            Some((_, Does::Refuse)) => Err(CollectionStop::InvalidPage.error()),
            None => {
                let row = answer(slow_storage(NODE), &[answered("import", "7", "90", "100", false)]);
                Ok((vec![row.into()], StateSourceCoverage::collected(NODE_WORK_SOURCE.into(), 1)))
            }
        }
    }
}

struct Ended {
    rows: Vec<ObservedFact<OwnRow>>,
    asked: Vec<&'static str>,
    sources: Vec<SourceOutcome>,
    sent: Vec<String>,
    took: Duration,
}

/// Asks three lists, one after the other: the tables, the indexes and the columns. Their rows all have the same source.
async fn three_lists(one: Option<(&'static str, Does)>, mut connection: Session) -> Ended {
    let lists = [PageRead::of::<Tables>(), PageRead::of::<Indexes>(), PageRead::of::<Columns>()];
    let probe = crate::probe::decode_probe(&probe_row(&[]), Some(NODE.into())).unwrap();
    let driver = Driver { one, asked: Mutex::default() };
    let mut coverage = Coverage::default();
    let began = tokio::time::Instant::now();
    let asked = lists.map(|list| (list, CheckedRows::of::<NodeWork>())).to_vec();
    let rows = read(&driver, &mut OneNode::new(&mut connection, &probe), asked, &mut coverage).await;
    let asked = driver.asked.into_inner().unwrap();
    Ended { rows, asked, sources: coverage.outcomes(), sent: connection.sent, took: began.elapsed() }
}

fn name<Read: crate::reads::Listed>() -> &'static str {
    PageRead::of::<Read>().source()
}

#[tokio::test(start_paused = true)]
async fn every_row_has_its_place_in_the_scan() {
    let scan = three_lists(None, Session::default()).await;
    assert_eq!(scan.asked, [name::<Tables>(), name::<Indexes>(), name::<Columns>()]);
    assert_eq!(scan.rows.len(), 3);
    for row in &scan.rows {
        assert_eq!((row.source, row.scope), (NODE_WORK_SOURCE, culprit_model::MeasurementScope::Node));
    }
    assert!(scan.sources.iter().all(|source| source.state == SourceState::Collected), "{:?}", scan.sources);
}

/// Its end can take as long as a server has to confirm a stop. That is part of the time of all lists together.
#[tokio::test(start_paused = true)]
async fn a_list_that_hangs_leaves_enough_of_the_ten_seconds_for_its_end() {
    let scan = three_lists(Some((name::<Indexes>(), Does::Hang)), Session::default()).await;
    assert!(scan.took + STOP_CONFIRMATION_TIMEOUT <= Duration::from_secs(10), "{:?}", scan.took);
    // Nobody logs in again for the last one.
    assert_eq!(scan.asked, [name::<Tables>(), name::<Indexes>()]);
    assert_eq!(scan.sent, scan.asked);
    assert_eq!(scan.rows.len(), 1, "what was read before stays");
    assert_eq!(scan.sources.last().unwrap().state, SourceState::Partial);
}

#[tokio::test(start_paused = true)]
async fn a_list_that_fails_costs_only_itself() {
    let scan = three_lists(Some((name::<Indexes>(), Does::Refuse)), Session::default()).await;
    assert_eq!(scan.asked.len(), 3);
    assert_eq!(scan.rows.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn after_a_lost_connection_no_list_is_asked() {
    let connection = Session { lost_after: Some(name::<Tables>()), ..Default::default() };
    let scan = three_lists(None, connection).await;
    assert_eq!(scan.sent, [name::<Tables>()]);
    assert!(scan.rows.is_empty());
    assert_eq!(scan.sources.last().unwrap().state, SourceState::Unavailable);
}

/// The scan that stopped a statement before would log in again for nothing.
#[tokio::test(start_paused = true)]
async fn a_scan_without_such_a_list_sends_nothing() {
    let probe = crate::probe::decode_probe(&probe_row(&[]), Some(NODE.into())).unwrap();
    let mut connection = Session { ended: true, ..Default::default() };
    let driver = Driver { one: None, asked: Mutex::default() };
    let mut coverage = Coverage::default();
    assert!(read(&driver, &mut OneNode::new(&mut connection, &probe), vec![], &mut coverage).await.is_empty());
    assert!(connection.sent.is_empty() && coverage.outcomes().is_empty());
}
