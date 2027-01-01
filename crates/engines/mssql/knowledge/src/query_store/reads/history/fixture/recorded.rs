//! What Query Store answers, for each column that a statement can have and each number of definitions.
use crate::{
    query_store::{
        definitions::OBJECT_NAME,
        intervals,
        reads::{
            catalog_sql,
            fixture::history::{
                definition_row, extend, identified_runtime, identified_wait, lengths, options, plan_definition,
                replica_row,
            },
        },
    },
    reads::{Answers, CUSTOMER_VALUE, ONE_ROW_A_PAGE},
    row::{NativeRow, Val, replace},
};

/// Whether it knows replicas, which optional columns it has, and whether it names the family of a query.
#[derive(Clone, Copy, Default)]
struct Store {
    partitioned: bool,
    tempdb: bool,
    log_bytes: bool,
    page_servers: i64,
    families: bool,
}

pub fn stores() -> Vec<Answers> {
    // One, a few, more and most of the definitions that one statement can ask for.
    let counts = [1, 2, 17, 65].into_iter().flat_map(|plans| {
        [false, true].map(|families| Store { families, ..Default::default() }.with_plans((1..=plans).collect()))
    });
    let optional = [false, true].into_iter().flat_map(|log_bytes| {
        [false, true]
            .into_iter()
            .flat_map(move |tempdb| [false, true].map(|partitioned| (partitioned, tempdb, log_bytes)))
    });
    let layouts = (0..4).flat_map(|page_servers| optional.clone().map(move |columns| (page_servers, columns)));
    let layouts = layouts.map(|(page_servers, (partitioned, tempdb, log_bytes))| {
        let store = Store { partitioned, tempdb, log_bytes, page_servers, families: false };
        let mut answers = store.with_plans(vec![4, 5]);
        answers.push((&[ONE_ROW_A_PAGE], vec![]));
        answers
    });
    counts.chain(layouts).collect()
}

impl Store {
    /// The second page starts at the last plan of the first one.
    fn with_plans(self, plans: Vec<i64>) -> Answers {
        let last = plans[plans.len() - 1];
        let mut answers = self.description();
        for (row, parts) in [(identified_runtime(7, 1_000), RUNTIME), (identified_wait(7, 1), WAITS)] {
            answers.extend([
                (parts[1], vec![self.of(&row, last)]),
                (parts[0], plans.iter().map(|&plan| self.of(&row, plan)).collect()),
            ]);
        }
        answers.extend(definitions(&plans));
        answers
    }

    fn description(self) -> Answers {
        let flags = [
            ("tempdb", i64::from(self.tempdb)),
            ("log_bytes", i64::from(self.log_bytes)),
            ("page_server_read_availability", self.page_servers),
            ("variants", i64::from(self.families)),
        ];
        let options = replace(&options(5, self.partitioned), &flags.map(|(name, on)| (name, Val::Int(on))));
        let [oldest, older, read] = [(1, 3), (2, 4), (3, 5)].map(|(id, hour)| {
            NativeRow::of(&[
                ("id", Val::Int(id)),
                ("starts", Val::Text(format!("2020-01-01T0{hour}:00:00Z"))),
                ("ends", Val::Text(format!("2020-01-01T0{}:00:00Z", hour + 1))),
                ("has_older", Val::Int(1)),
                ("has_newer", Val::Int(1)),
            ])
        });
        let clock = NativeRow::of(&[("observed_at", Val::Null), ("metadata_from", Val::Null)]);
        vec![
            (&["query_capture_mode_desc"], vec![options]),
            (&["start_time=CONVERT(datetimeoffset,@P2,127)"], vec![read]),
            (&[catalog_sql::REPLICAS], vec![replica_row(7, 1, None)]),
            (&[catalog_sql::MAX_PLAN], vec![NativeRow::of(&[("plan_id", Val::Int(9_000_000))])]),
            (&[intervals::CLOCK], vec![clock]),
            (&["runtime_stats_interval_id>@P6"], vec![older.clone()]),
            (&["end_time>CONVERT(datetimeoffset,@P2,127)"], vec![oldest, older]),
        ]
    }

    fn of(self, row: &NativeRow, plan: i64) -> NativeRow {
        let group = if self.partitioned { Val::Int(7) } else { Val::Null };
        let at = |second: i64| Val::Text(format!("2020-01-01T05:30:0{second}Z"));
        replace(
            row,
            &[
                ("plan_id", Val::Int(plan)),
                ("definition_plan_id", Val::Int(plan)),
                ("query_id", Val::Int(plan)),
                ("object_id", Val::Int(PROCEDURE)),
                ("replica_group_id", group),
                ("page_server_read_availability", Val::Int(self.page_servers)),
                ("first_execution_at", at(0)),
                ("last_execution_at", at(1)),
            ],
        )
    }
}

/// The first page of each relation, and the next one.
type Pages = [&'static [&'static str]; 2];
const RUNTIME: Pages = [&["FROM culprit_runtime r"], &["FROM culprit_runtime r", "r.plan_id>=@P3"]];
const WAITS: Pages = [&["FROM culprit_waits r"], &["FROM culprit_waits r", "r.plan_id>=@P3"]];

/// All queries belong to it. A login without the definitions sees this number and not the name.
const PROCEDURE: i64 = 245_575_913;

fn definitions(ids: &[i64]) -> Answers {
    let of = |row: NativeRow, own: &[&'static str]| -> Vec<_> {
        ids.iter().map(|&id| replace(&row, &own.iter().map(|&name| (name, Val::Int(id))).collect::<Vec<_>>())).collect()
    };
    let sql = format!("SELECT '{CUSTOMER_VALUE}'");
    let xml = format!(
        "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText=\"{sql}\"/></Statements></Batch></BatchSequence></ShowPlanXML>"
    );
    let bytes = Val::Int(xml.encode_utf16().count() as i64 * 2);
    let procedure = ("object_id", Val::Int(PROCEDURE));
    let plan = replace(&plan_definition(), &[procedure.clone(), ("source_bytes", bytes), ("payload", Val::Text(xml))]);
    let in_it = [procedure, (OBJECT_NAME, Val::Text("dbo.add_order".into()))];
    let queries = of(extend(&definition_row(&sql), &in_it), &["id", "query_id"]);
    let plans = of(plan, &["id", "query_id", "plan_id", "definition_plan_id"]);
    vec![
        (&["ids.id, DATALENGTH(t.query_sql_text)"], queries.iter().map(lengths).collect()),
        (&["ids.id, DATALENGTH(p.query_plan)"], plans.iter().map(lengths).collect()),
        (&["p.engine_version", "FROM (VALUES"], plans),
        (&["q.query_text_id", "FROM (VALUES"], queries),
    ]
}
