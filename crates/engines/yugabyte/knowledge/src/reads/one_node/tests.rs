use super::super::{
    ScanDriver, Target,
    fixture::{NODE, probe as probe_row, row},
    fixture_owner, observe,
};
use super::*;
use crate::{paged_capture::PageRead, plan_capture::YugabytePlan, reads::OwnRow};
use culprit_model::{Environment, SourceOutcome, SourceState, StateSourceCoverage, snapshot_options::SnapshotOptions};
use std::{
    future::Future,
    time::{Duration, Instant},
};

const STARTED: &str = "2020-01-01T05:00:00Z";

fn stop() -> Error {
    CollectionStop::TimedOut.error()
}

/// A server whose statement number `stopped` runs out of time. The connection goes with it.
#[derive(Default)]
struct Server {
    global_views: bool,
    stopped: Option<usize>,
    /// The start of the server that the next connection reaches.
    next: Option<&'static str>,
    ended: bool,
    calls: Vec<String>,
}

#[async_trait::async_trait]
impl QueryRead for Server {
    fn connection_ended(&self) -> bool {
        self.ended
    }
    async fn query(&mut self, sql: &str, _: usize) -> Result<Vec<Row>> {
        self.calls.push(sql.into());
        self.ended = self.stopped == Some(self.calls.len());
        if self.ended {
            return Err(stop());
        }
        if sql == crate::probe::started_sql() {
            return Ok(vec![row(&[("started", self.next)])]);
        }
        let views = Some(if self.global_views { "t" } else { "f" });
        Ok(match self.calls.len() {
            1 => vec![probe_row(&[
                ("started", Some(STARTED)),
                ("global_views", views),
                ("statement_schema", Some("public")),
            ])],
            2 => vec![row(&[("node", Some(NODE))])],
            _ => Vec::new(),
        })
    }
    async fn query_array_rows(&mut self, sql: &str, _: ArrayParameter, limit: usize) -> Result<Vec<Row>> {
        self.query(sql, limit).await
    }
}

impl NoticeRead for Server {
    fn notices(&self) -> u64 {
        0
    }
}

struct Driver;

impl ScanDriver for Driver {
    type Elapsed = ();
    fn target(&self) -> Target<'_> {
        Target { owner: fixture_owner(), host: "fixture.invalid", port: 5433, environment: Environment::default() }
    }
    fn plan_deadline(&self) -> Instant {
        Instant::now()
    }
    fn deadline_in(&self, _: Duration) -> Instant {
        Instant::now()
    }
    async fn estimate(&self, _: &str) -> Result<YugabytePlan> {
        unreachable!("no statement was read")
    }
    /// No list has rows here, and each is one statement.
    async fn read_list(
        &self,
        session: &mut impl NoticeRead,
        list: PageRead,
    ) -> Result<(Vec<OwnRow>, StateSourceCoverage)> {
        session.query(list.source(), 1).await?;
        Ok((Vec::new(), StateSourceCoverage::collected(list.source().into(), 0)))
    }
    async fn until<T: Send>(
        &self,
        _: Instant,
        work: impl Future<Output = T> + Send,
    ) -> std::result::Result<T, Self::Elapsed> {
        Ok(work.await)
    }
    async fn observe_substep<T: Send>(&self, work: impl Future<Output = Result<T>> + Send) -> Result<T> {
        work.await
    }
}

async fn scan(mut server: Server) -> (Vec<SourceOutcome>, Vec<String>) {
    let scan = observe(&Driver, "shop", &SnapshotOptions::default(), &mut server).await.unwrap();
    (scan.base().fields().sources.clone(), server.calls)
}

#[tokio::test]
async fn a_stopped_read_costs_a_scan_only_its_own_answer() {
    for global_views in [false, true] {
        let (expected, calls) = scan(Server { global_views, ..Default::default() }).await;
        assert!(calls.len() > 12, "{calls:#?}");
        for stopped in 3..=calls.len() {
            let server = Server { global_views, stopped: Some(stopped), next: Some(STARTED), ..Default::default() };
            let (sources, _) = scan(server).await;
            let changed: Vec<_> = expected
                .iter()
                .filter(|source| {
                    let now =
                        sources.iter().find(|outcome| outcome.source == source.source).expect("each source is told");
                    now.state != source.state || now.reason_text() != source.reason_text()
                })
                .map(|source| source.source.to_string())
                .collect();
            let read = &calls[stopped - 1];
            // The start of the counters is told by itself, and with the statements that it belongs to.
            let own = if changed.iter().any(|name| name == "counter-epochs") { 2 } else { 1 };
            assert!((1..=own).contains(&changed.len()), "{changed:?} after {read}");
        }
    }
}

#[tokio::test]
async fn a_scan_never_goes_on_with_another_node() {
    for next in [None, Some("2020-01-01T05:00:00.000001Z")] {
        let (sources, calls) = scan(Server { stopped: Some(4), next, ..Default::default() }).await;
        let tables = sources.iter().find(|outcome| outcome.source == *crate::scan_sources::TABLES.name).unwrap();
        assert_eq!(tables.state, SourceState::Empty, "read before the stop");
        assert_eq!(calls.len(), 5, "nothing but the start was asked: {calls:#?}");
        let columns = sources.iter().find(|outcome| outcome.source == *crate::scan_sources::COLUMNS.name).unwrap();
        assert!(columns.reason_text().unwrap().contains("another node"), "{columns:?}");
    }
}

fn session(server: &mut Server) -> OneNode<'_, Server> {
    let started = Some(STARTED.to_owned());
    OneNode { reader: server, started, unanswered: false, under_deadline: false, refusal: None, moved: false }
}

#[tokio::test]
async fn under_a_deadline_the_session_logs_in_again_only_before_the_next_group() {
    let mut server = Server { stopped: Some(1), next: Some(STARTED), ..Default::default() };
    let mut reader = session(&mut server);
    reader.before_deadline().await;
    reader.query("slow", 1).await.unwrap_err();
    let refused = reader.query("the same group", 1).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&refused), CollectionStop::SourceChanged);
    reader.before_deadline().await;
    reader.query("next group", 1).await.unwrap();
    assert_eq!(server.calls, ["slow", &crate::probe::started_sql(), "next group"]);
}

#[tokio::test]
async fn a_read_whose_caller_gave_up_is_followed_by_a_look_at_the_node() {
    let mut server = Server { next: Some(STARTED), ..Default::default() };
    let mut reader = session(&mut server);
    // The caller drops a read before its answer.
    reader.unanswered = true;
    reader.query("next", 1).await.unwrap();
    reader.query("after it", 1).await.unwrap();
    assert_eq!(server.calls, [&crate::probe::started_sql(), "next", "after it"]);
}
