//! The plans that a node keeps of its statements. They leave its cache on their own, and the counters of the statements
//! know nothing of that.
#[cfg(any(test, feature = "native-test-support"))]
use crate::{
    family::scripted::{Answers, row},
    reads::recorded,
};
use crate::{
    family::{declared::Recipe, rights::ALL_STATS},
    own_scans::NodeAnalysis,
    paged_capture::{PLAN_CACHE, RetainedPlanRow},
    plan_capture::{decode_retained_plan, retained_plans_sql},
    reads::{
        NOT_MEASURED,
        declaration::{Asked, DeclaredRecipe, ListRead, PAGES, Whose, WithoutRows},
        history,
    },
};
use culprit_model::{Result, derived_diagnosis::EvidenceUse};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
    saved_scan::ScanUse,
    text_query::{ArrayParameter, Row},
};

pub struct RetainedPlans;

impl DeclaredRecipe for RetainedPlans {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("yugabyte.retained-plans"),
        version: 2,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet(NOT_MEASURED),
        on_standby: OnStandby::Answers,
        sources: &[PLAN_CACHE],
        limit: PAGES,
        rights: ALL_STATS,
    };
    const READ_BY: ScanUse<NodeAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::OtherCaptures);

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<Answers> {
        let text = format!(
            r#"[{{"Plan": {{"Node Type": "Seq Scan", "Relation Name": "orders", "Plan Rows": 100, "Filter": "(note = '{}'::text)"}}}}]"#,
            culprit_protocol::declared_reads::test_support::CUSTOMER_VALUE
        );
        let bytes = text.len().to_string();
        let plan = |id| {
            row(&[
                ("userid", Some("10")),
                ("dbid", Some(recorded::DATABASE)),
                ("queryid", Some("-42")),
                ("planid", Some(id)),
                ("calls", Some("9")),
                ("mean_ms", Some("2.0")),
                ("max_ms", Some("5")),
                ("first_used", Some("2020-01-01T05:10:00Z")),
                ("last_used", Some("2020-01-01T05:50:00Z")),
                ("plan_bytes", Some(&bytes)),
                ("plan", Some(&text)),
            ])
        };
        vec![Answers::default().to(["AS first_used"], [plan("11"), plan("12")])]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({"first_used": "2020-01-01T05:10:00Z", "last_used": "2020-01-01T05:50:00Z"})
    }
}

impl ListRead for RetainedPlans {
    type Row = RetainedPlanRow;
    const WHOSE: Whose = Whose::Node;
    const WITHOUT_ROWS: WithoutRows = WithoutRows::MaybeNotKept(history::KEPT);
    const ALL_ROWS: Option<fn(&Row) -> Result<u64>> = None;

    /// The server doesn't hide safely what other logins ran, so a login that sees only its own work is refused here.
    fn sql(asked: &Asked<'_>) -> Result<String> {
        let (server, plan_bytes) = (asked.server, asked.budget.max_plan_bytes as usize);
        retained_plans_sql(server.oid, server.statement_role.is_some(), asked.rows, plan_bytes)
    }

    fn parameter() -> Option<ArrayParameter> {
        None
    }

    fn decode(row: &Row, asked: &Asked<'_>) -> Result<RetainedPlanRow> {
        decode_retained_plan(row, asked.node(), asked.server.oid, asked.budget.max_plan_bytes as usize)
    }
}
