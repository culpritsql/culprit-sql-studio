use super::*;
use crate::probe::{decode_probe, statements_relation};
use culprit_protocol::text_query::{Row, scripted::Reader};
use std::sync::{Mutex, PoisonError};

const SCAN: &str =
    r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Schema":"public","Plan Rows":10,"Total Cost":100}}]"#;

fn statement(n: usize, query: &str) -> Row {
    let fields = [
        ("id", format!("{n}/10/9/true/2026-01-01T10:00:00Z/2026-01-01T00:00:00Z")),
        ("queryid", n.to_string()),
        ("userid", "10".into()),
        ("dbid", "9".into()),
        ("toplevel", "true".into()),
        ("stats_since", "2026-01-01T10:00:00Z".into()),
        ("postmaster_started_at", "2026-01-01T00:00:00Z".into()),
        ("query", query.into()),
        ("calls", "4".into()),
        ("total_ms", "20".into()),
    ];
    Row::from_fields(fields.map(|(key, value)| (key.into(), Some(value))))
}

/// Plans every statement with the same answer, and keeps what it was asked to plan.
struct Planned(Result<&'static str>, Mutex<Vec<String>>);

impl Planned {
    fn new(answer: Result<&'static str>) -> Self {
        Self(answer, Mutex::default())
    }
    fn asked(&self) -> usize {
        self.1.lock().unwrap_or_else(PoisonError::into_inner).len()
    }
}

#[async_trait::async_trait]
impl WorkloadPlanner for Planned {
    async fn plan<R: QueryRead>(&self, _: &mut R, statement: &str, _: u32, _: bool) -> Result<String> {
        self.1.lock().unwrap_or_else(PoisonError::into_inner).push(statement.to_owned());
        self.0.clone().map(str::to_owned)
    }
}

async fn scan(planner: &Planned, statements: usize, plans: u32, sizes: &Result<Vec<Row>>) -> Result<CollectedWorkload> {
    let owner = crate::reads::fixture_owner();
    let mut probe = decode_probe(&Row::from_fields([]), "db.example.com", owner).probe;
    probe.version_num = 160_000;
    probe.statements = StatementsAccess::Usable {
        relation: statements_relation("public", owner.spec()).unwrap(),
        info: Ok(None),
        parallel_workers: false,
    };
    let statement = |n| statement(n, "SELECT count(*) FROM orders");
    let mut replies = vec![Ok(vec![]), Ok(vec![]), Ok((1..=statements).map(statement).collect())];
    if planner.0.is_ok() {
        replies.extend(vec![sizes.clone(); statements.min(plans as usize)]);
    }
    replies.push(Ok(vec![]));
    let mut reader = Reader { replies: replies.into(), ..Reader::default() };
    let options = SnapshotOptions { plans, ..SnapshotOptions::default() };
    collect_workload(planner, &mut reader, &probe, &options).await.map(Option::unwrap)
}

/// One locked table must cost its statement the plan, not the scan its workload.
#[tokio::test]
async fn statements_whose_planning_runs_out_of_time_leave_the_rest_of_the_scan() {
    let none = Ok(vec![]);
    for (statements, plans, asked) in [(1, 25, 1), (3, 25, 3), (9, 25, 3), (9, 2, 2)] {
        let planner = Planned::new(Err(CollectionStop::TimedOut.error()));
        let read = scan(&planner, statements, plans, &none).await.unwrap();
        assert_eq!(planner.asked(), asked, "{statements} statements, {plans} plans");
        assert_eq!(read.workload.queries.len(), statements);
        assert!(read.workload.queries.iter().all(|query| query.plan.is_none()));
        let expected = knowledge::PlanCounts { slow: asked as u32, ..Default::default() };
        assert_eq!(read.plan_note.map(|note| note.render()), expected.message().map(|note| note.render()));
        assert!(read.plans_withheld.is_none() && read.families.is_ok());
    }
    for stop in [CollectionStop::Cancelled, CollectionStop::CancellationUnconfirmed] {
        let planner = Planned::new(Err(stop.error()));
        let error = scan(&planner, 9, 25, &none).await.err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), stop);
        assert_eq!(planner.asked(), 1);
    }
}

#[tokio::test]
async fn a_plan_says_that_its_table_sizes_could_not_be_read() {
    let size = Row::from_fields(
        [("schema", "public"), ("name", "orders"), ("rows", "2000000"), ("partition", "f"), ("pages", "5")]
            .map(|(key, value)| (key.into(), Some(value.into()))),
    );
    for (sizes, rows, unread) in [
        (Ok(vec![size]), Some(2_000_000.0), 0),
        (Ok(vec![]), None, 0),
        (Err(CollectionStop::TimedOut.error()), None, 2),
    ] {
        let read = scan(&Planned::new(Ok(SCAN)), 2, 25, &sizes).await.unwrap();
        for query in &read.workload.queries {
            let scan = &query.plan.as_ref().unwrap().root;
            assert_eq!(scan.table_rows, rows);
            assert_eq!(scan.props.contains_key(crate::plan_tables::TABLE_SIZE), unread > 0);
        }
        let expected = knowledge::PlanCounts { without_table_sizes: unread, ..Default::default() };
        assert_eq!(read.plan_note.map(|note| note.render()), expected.message().map(|note| note.render()));
    }
}

/// What a login with every right plans of these statements, none of which it ran itself.
#[tokio::test]
async fn an_elevated_login_counts_the_statements_of_others_that_it_could_have_planned() {
    let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
    (probe.version_num, probe.elevated) = (160_000, true);
    let texts = ["SELECT 1", "UPDATE orders SET paid = true", "VACUUM orders"];
    let mut queries: Vec<_> =
        texts.iter().enumerate().map(|(n, text)| knowledge::query_stat(&statement(n + 1, text)).unwrap()).collect();
    let mut reader = Reader { replies: [Ok(vec![])].into(), ..Reader::default() };
    let planner = Planned::new(Ok(SCAN));
    let note = attach_plans(&planner, &mut reader, &mut queries, &Default::default(), &probe, 25).await.unwrap();
    let expected = knowledge::PlanCounts { others: 2, ..Default::default() };
    assert_eq!(note.map(|note| note.render()), expected.message().map(|note| note.render()));
    assert_eq!(planner.asked(), 0);
}

/// The first text can't be planned, and the second one, with its types, ends like this.
struct Rewritten(CollectionStop);

#[async_trait::async_trait]
impl WorkloadPlanner for Rewritten {
    async fn plan<R: QueryRead>(&self, _: &mut R, statement: &str, _: u32, _: bool) -> Result<String> {
        if statement.contains("::interval") { Err(self.0.error()) } else { Err(Error::new(ErrorCode::QueryFailed, "")) }
    }
}

#[tokio::test]
async fn a_rewritten_statement_that_ran_out_of_time_or_stopped_the_scan_says_so() {
    let mut probe = decode_probe(&Row::from_fields([]), "", crate::reads::fixture_owner()).probe;
    probe.version_num = 160_000;
    let statement = "SELECT 1 FROM orders WHERE paid_at > now() - interval $1";
    for (stop, told) in [
        (CollectionStop::TimedOut, true),
        (CollectionStop::Cancelled, true),
        (CollectionStop::CancellationUnconfirmed, true),
        (CollectionStop::RowLimit, false),
    ] {
        let read = generic_plan_json(&Rewritten(stop), &mut Reader::default(), statement, &probe).await;
        assert_eq!(read.err().map(|error| CollectionStop::from_error(&error)), told.then_some(stop));
    }
}
