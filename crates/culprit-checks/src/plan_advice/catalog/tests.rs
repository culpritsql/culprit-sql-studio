//! When a plan's request becomes a change to an index, and what is said when it can't.
use super::*;
use crate::indexes::catalog::{KeyLayout, SearchIndex};
use crate::tests::plan_registrations;
use culprit_check_kit::{
    engine_policy::{EngineAnalysisPolicy, StatisticsMaintenance},
    index_remedy::IndexFix,
    plan_rule_labels::InsightRule,
    test_support::{ScanFixture, plan_of, profile::PROFILE, step},
};
use culprit_model::{
    AdviceSql, PlanRuleId, Profile, SqlIdent, SuggestedSql,
    catalog::IndexStat,
    catalog_key,
    engine_access::PlanView,
    i18n::ReportText,
    plan::{NoNativePlanFacts, NodeKind, PlanContributions, PlanIndexHint, PlanWire},
    profile::PlanProfile,
    t,
};

const REQUEST: PlanRuleId = PlanRuleId::from_static("fixture-request");
const LOOKUP: PlanRuleId = PlanRuleId::from_static("fixture-lookup");
static RULES: PlanAnalysisPolicy = PlanAnalysisPolicy {
    synthetic_column_prefixes: &["Expr"],
    insight_rules: &[
        InsightRule::new(
            REQUEST,
            catalog_key!("insight.scan_filter.rule"),
            InsightRole::Cause(FindingCause::IndexRequest),
        ),
        InsightRule::new(LOOKUP, catalog_key!("insight.scan_filter.rule"), InsightRole::KeyLookup),
    ],
    ..PlanAnalysisPolicy::DEFAULT
};
/// An engine whose plan does real work from a cost of 100.
static WEIGHS_PLANS: Profile =
    Profile { plan: &PlanProfile { plan_work_threshold: |_| Some(100.0), ..*PROFILE.plan }, ..PROFILE };
static POLICY: EngineAnalysisPolicy =
    EngineAnalysisPolicy { plan: &RULES, ..EngineAnalysisPolicy::default_for(PROFILE.id) };

fn sql() -> AdviceSql {
    let mut statement = AdviceSql::builder();
    statement.number(7);
    statement.build()
}

fn change(summary: &str) -> Fix {
    Fix { summary: summary.into(), sql: Some(SuggestedSql::advice(sql())), cost: None }
}

struct Rows(Vec<IndexStat>);

impl ScanCatalog for Rows {
    fn database(&self) -> &str {
        "orders"
    }
    fn table_rows(&self, _: &str, _: &str) -> Option<f64> {
        None
    }
    fn indexes(&self) -> impl Iterator<Item = SearchIndex<'_>> {
        self.0.iter().map(|row| SearchIndex::from_catalog(row, KeyLayout::Ordered))
    }
}

/// What the scan's catalog answers.
#[derive(Clone, Copy, Default)]
struct Answers {
    unavailable: bool,
    gone: bool,
    /// The fix has no statement, and it is about an index that is there already.
    no_statement: bool,
    matches: bool,
    /// An index that is there already has this filter, and the change says so in words of the catalog.
    filter: Option<&'static str>,
}

/// What a change says about the index that is there already.
fn beside(index: &str, filter: &str) -> String {
    t!(
        "check.missing_index.fix.lacks_range",
        index = index,
        seeks = "state",
        filtered = "yes",
        filter = filter,
        missing = "total"
    )
}

impl IndexChanges for Answers {
    fn definitions_unavailable(&self, _: EngineAccess) -> bool {
        self.unavailable
    }
    fn omit_large(&self, _: &str, _: &str, _: &mut Vec<String>) -> Option<Message> {
        self.filter.map(|_| message!("view.plan_advice.lookup.unknown_columns"))
    }
    fn table_gone(&self, _: &str) -> bool {
        self.gone
    }
    fn fix(&self, shape: IndexShape<'_>, _: EngineAccess) -> IndexFix {
        let keys = [shape.equality, shape.inequality].concat().join(",");
        let mut fix = change(&format!("{}.{}({keys}) with {}.", shape.schema, shape.table, shape.include.join(",")));
        if self.no_statement {
            fix.sql = None;
        }
        if let Some(filter) = self.filter {
            fix.summary = beside("orders_by_state", filter);
        }
        IndexFix { fix, widens: self.matches.then(|| "orders_by_state".into()), rebuilt_row: None }
    }
    fn widen(&self, definition: &IndexStat, include: &[String], _: EngineAccess) -> Option<Fix> {
        let said = format!("Widen {} with {}.", definition.name, include.join(","));
        Some(change(&self.filter.map_or(said, |filter| beside(&definition.name, filter))))
    }
}

fn insight(rule: PlanRuleId, nodes: &[u32]) -> PlanInsight {
    let said = || ReportText::display_only("Said.");
    PlanInsight {
        rule,
        area: InsightArea::Index,
        severity: Severity::High,
        impact: 1.0,
        fixed_weight: false,
        nodes: nodes.to_vec(),
        title: ReportText::display_only("Title"),
        detail: said(),
        fix: said(),
        fix_sql: Some(sql()),
        verify: said(),
        index_hint: None,
        scan_context: None,
    }
}

struct Case {
    answers: Answers,
    material: bool,
    access: bool,
    columns: Vec<&'static str>,
    statement: &'static str,
    hooks: Option<&'static PlanContributions<NoNativePlanFacts>>,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            answers: Answers::default(),
            material: true,
            access: true,
            columns: vec!["state", "total", "note"],
            statement: "SELECT total FROM app.orders WHERE state = 7",
            hooks: None,
        }
    }
}

type Advice<'a> = CatalogAdvice<'a, Rows, Answers, NoNativePlanFacts, EngineId>;

impl Case {
    fn qualify(&self, plan: PortablePlan, mut insight: PlanInsight) -> PlanInsight {
        self.read(plan, &POLICY, |advice| advice.qualify(&mut insight));
        insight
    }

    fn read<R>(
        &self,
        plan: PortablePlan,
        policy: &'static EngineAnalysisPolicy,
        read: impl FnOnce(Advice<'_>) -> R,
    ) -> R {
        let mut fixture = ScanFixture::of(&WEIGHS_PLANS).index("orders", "orders_by_state", &["state"], |_| ()).column(
            "lines",
            "elsewhere",
            "integer",
        );
        for column in &self.columns {
            fixture = fixture.column("orders", column, "integer");
        }
        let scan = fixture.admit().with_policies(AnalysisPolicies::new([policy]).unwrap());
        let fields = scan.base().fields();
        let plan: PlanWire<NoNativePlanFacts> = PlanWire::new(plan).unwrap();
        let registrations = &plan_registrations(scan.engine(), self.hooks);
        read(CatalogAdvice {
            catalog: Rows(fields.indexes.clone()),
            changes: self.answers,
            columns: &fields.columns,
            statement: ("q1", self.statement),
            material: self.material,
            access: self.access.then(|| EngineAccess::admitted(scan.engine())),
            input: PlanInput::from_view(PlanView::open(&plan, scan.engine().plan_policy()).unwrap()),
            registrations,
            policies: scan.policies(),
        })
    }
}

fn scan(filter: &str) -> PortablePlan {
    let mut node = step(NodeKind::Scan, 10.0);
    node.predicate = Some(filter.into());
    plan_of(PROFILE.id.clone(), node, "app", "orders")
}

fn scanned(case: &Case, filter: &str) -> PlanInsight {
    case.qualify(scan(filter), insight(PortablePlanRule::ScanFilter.id(), &[1]))
}

#[test]
fn a_scans_filter_becomes_the_keys_of_an_index() {
    let told = scanned(&Case::default(), "state = 7");
    assert_eq!((told.fix.as_str(), told.fix_sql.is_some()), ("app.orders(state) with .", true));
    assert_eq!((told.severity, told.title.as_str(), told.scan_context), (Severity::High, "Title", Some(true)));
    // A range alone is a key too. A condition no index can serve gives none.
    assert_eq!(scanned(&Case::default(), "total > 7").fix.as_str(), "app.orders(total) with .");
    let unserved = scanned(&Case::default(), "total + 1 = note");
    assert!(unserved.fix_sql.is_none() && unserved.fix.contains("do not establish a safe choice"), "{}", unserved.fix);
}

#[test]
fn a_change_waits_for_a_catalog_that_can_support_it() {
    let refused = |answers: Answers| {
        let told = scanned(&Case { answers, ..Case::default() }, "state = 7");
        assert_eq!((told.severity, told.fix_sql.is_some()), (Severity::Low, false));
        told.fix.to_string()
    };
    assert!(refused(Answers { unavailable: true, ..Answers::default() }).contains("definitions were unavailable"));
    assert!(refused(Answers { gone: true, ..Answers::default() }).contains("absent from this scan's catalog"));
    // Without an engine to write for, the plan's own advice stays as it was.
    let as_told = scanned(&Case { access: false, ..Case::default() }, "state = 7");
    assert_eq!((as_told.fix.as_str(), as_told.severity), ("Said.", Severity::High));
}

/// Only an index that serves the request as it is makes it an old one.
#[test]
fn a_request_that_an_index_already_serves_is_history() {
    let told = |no_statement, matches| {
        let answers = Answers { no_statement, matches, ..Answers::default() };
        let told = scanned(&Case { answers, ..Case::default() }, "state = 7");
        (told.severity, told.title.to_string())
    };
    let (severity, title) = told(true, true);
    assert_eq!(severity, Severity::Low);
    assert!(title.contains("captured scan on app.orders"), "{title}");
    assert_eq!(told(false, true), (Severity::High, "Title".into()), "it still has to be widened");
    assert_eq!(told(true, false), (Severity::High, "Title".into()));

    let answers = Answers { no_statement: true, matches: true, ..Answers::default() };
    let title = requested(&Case { answers, ..Case::default() }, 1).title;
    assert!(title.contains("captured request on app.orders"), "{title}");
}

/// The optimizer's own request for an index on `state` that carries `include` more columns.
fn requested(case: &Case, include: usize) -> PlanInsight {
    let ident = |name: String| SqlIdent::new(name).unwrap();
    let plan = scan("state = 7");
    let mut request = insight(REQUEST, &[1]);
    request.index_hint = Some(PlanIndexHint {
        target: plan.root.names.relation.clone(),
        equality: vec![ident("state".into())],
        inequality: Vec::new(),
        include: (0..include).map(|at| ident(format!("c{at}"))).collect(),
        impact_pct: 50.0,
    });
    case.qualify(plan, request)
}

#[test]
fn a_wide_request_keeps_only_its_keys() {
    let narrow = requested(&Case::default(), MAX_INCLUDE);
    assert_eq!(narrow.fix.as_str(), "app.orders(state) with c0,c1,c2,c3,c4,c5.");
    let wide = requested(&Case::default(), MAX_INCLUDE + 1);
    assert!(wide.fix.starts_with("app.orders(state) with .") && wide.fix.contains("INCLUDE list is omitted"));
}

/// The rest of each row, fetched for every one that `orders_by_state` found.
fn fetched(columns: &[&str]) -> PortablePlan {
    let table = |kind, id| {
        let mut node = plan_of(PROFILE.id.clone(), step(kind, 10.0), "app", "orders").root;
        node.id = id;
        node
    };
    let mut seek = table(NodeKind::Seek, 2);
    seek.names.index = Some(SqlIdent::new("orders_by_state").unwrap());
    let mut lookup = table(NodeKind::Lookup, 3);
    lookup.facts_mut().output_columns = Some(columns.iter().map(|column| (*column).to_owned()).collect());
    let mut join = step(NodeKind::Join, 10.0);
    join.children = vec![seek, lookup];
    let mut plan = plan_of(PROFILE.id.clone(), join, "app", "orders");
    (plan.root.object, plan.root.names) = Default::default();
    plan
}

fn covered(case: &Case, columns: &[&str]) -> PlanInsight {
    case.qualify(fetched(columns), insight(LOOKUP, &[3, 2]))
}

#[test]
fn a_lookup_is_covered_by_the_few_columns_it_fetches() {
    let widens = |told: &PlanInsight| (told.fix_sql.is_some(), told.fix.contains("Widen orders_by_state with total."));
    assert_eq!(widens(&covered(&Case::default(), &["total", "Expr1003"])), (true, true));
    assert_eq!(widens(&covered(&Case { material: false, ..Case::default() }, &["total"])), (false, false));
    assert_eq!(widens(&covered(&Case::default(), &[])), (false, false));
    for column in ["missing", "elsewhere"] {
        let unknown = covered(&Case::default(), &["total", column]);
        assert!(unknown.fix_sql.is_none() && unknown.fix.contains("Confirm the projection"), "{}", unknown.fix);
    }

    let names = ["c0", "c1", "c2", "c3", "c4", "c5", "c6"];
    let case = Case { columns: names.to_vec(), ..Case::default() };
    assert!(covered(&case, &names[..MAX_INCLUDE]).fix_sql.is_some());
    let wide = covered(&case, &names);
    assert!(wide.fix_sql.is_none() && wide.fix.contains("projection is also wide"), "{}", wide.fix);
}

/// Someone without access to the statements reads the whole advice, but not the value in an index's filter.
#[test]
fn advice_from_the_catalog_can_be_shared() {
    let case = Case { answers: Answers { filter: Some("region = 'lost'"), ..Answers::default() }, ..Case::default() };
    let shared = |told: &PlanInsight| told.fix.message().shared(PROFILE.grammar).unwrap().render();
    let omitted = t!("view.plan_advice.lookup.unknown_columns");
    let wide = t!("view.plan_advice.index.wide_include");

    let told = scanned(&case, "state = 7");
    assert_eq!(told.fix.as_str(), [beside("orders_by_state", "region = 'lost'"), omitted.clone()].join(" "));
    assert_eq!(shared(&told), [beside("orders_by_state", "region = '?'"), omitted.clone()].join(" "));
    let told = requested(&case, MAX_INCLUDE + 1);
    assert_eq!(shared(&told), [beside("orders_by_state", "region = '?'"), omitted.clone(), wide].join(" "));

    let told = covered(&case, &["total"]);
    let hint = t!("view.plan_advice.lookup.fix");
    assert_eq!(
        told.fix.as_str(),
        [hint.clone(), omitted.clone(), beside("orders_by_state", "region = 'lost'")].join(" ")
    );
    assert_eq!(shared(&told), [hint, omitted, beside("orders_by_state", "region = '?'")].join(" "));
}

/// Two lookups and a request, as an engine finds them in a plan.
static FOUND: PlanContributions<NoNativePlanFacts> = PlanContributions {
    runtime_inputs: None,
    project_type_schema: None,
    insights: |_, _, found| {
        found.extend([insight(LOOKUP, &[2]), insight(REQUEST, &[3]), insight(LOOKUP, &[3])]);
        Ok(())
    },
    view: |_, _, _| Ok(()),
};

/// The advice about a heavy statement is the one for the step that does its work, not for the plan's first lookup. A
/// statement that keeps statistics up to date gets none.
#[test]
fn a_working_step_is_matched_to_its_own_lookup() {
    static LOOKUPS: PlanAnalysisPolicy = PlanAnalysisPolicy {
        insight_rules: &[InsightRule::new(LOOKUP, catalog_key!("insight.scan_filter.rule"), InsightRole::KeyLookup)],
        statistics_maintenance: |statement| {
            statement
                .starts_with("REFRESH")
                .then_some(StatisticsMaintenance { operation: "Refresh", target: "app.orders".into() })
        },
        ..PlanAnalysisPolicy::DEFAULT
    };
    static LOOKS_UP: EngineAnalysisPolicy =
        EngineAnalysisPolicy { plan: &LOOKUPS, ..EngineAnalysisPolicy::default_for(PROFILE.id) };
    let read = |statement, policy, cost: f64| {
        let mut plan = fetched(&["total"]);
        plan.root.children[1].self_cost = cost;
        plan.total_cost = cost;
        let case = Case { statement, hooks: Some(&FOUND), ..Case::default() };
        case.read(plan, policy, |advice| {
            (advice.working_lookup().map(|lookup| (lookup.rule, lookup.nodes)), advice.with_shares().is_empty())
        })
    };
    const READ: &str = "SELECT total FROM app.orders WHERE state = 7";
    assert_eq!(read(READ, &LOOKS_UP, 500.0), (Some((LOOKUP, vec![3])), false));
    assert_eq!(read(READ, &LOOKS_UP, 50.0).0, None, "nothing in a plan this cheap does real work");
    assert_eq!(read("REFRESH STATISTICS", &LOOKS_UP, 500.0), (None, true));
    static NO_RULES: EngineAnalysisPolicy = EngineAnalysisPolicy::default_for(PROFILE.id);
    assert_eq!(read(READ, &NO_RULES, 500.0).0, None);
}
