use super::*;
use crate::blocking::made_up_engine::{receipt, request};
use culprit_check_kit::recorded_statement::{RecordedPlan, StatementIdentity};
use culprit_model::{
    NativeIdentity, NativePlanIdentity, NativeQueryIdentity, NativeValue, UtcInstant,
    derived_diagnosis::DerivedParticipantRole as Role,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::{StatementOrigin, family::RecordedQuery},
};
use culprit_protocol::{
    DiagnosticCaptureRef,
    derived_diagnosis::participants::{DerivedParticipantStatement as Statement, DerivedSighting, DerivedWhen},
    query_definitions::PlanDefinition,
};
use std::collections::BTreeMap;

const SEEN_AT: &str = "2030-05-06T11:00:00Z";
const LABEL: &str = "label";

/// It finds the queries that have the label of the running statement, and the one that has its number too.
struct Labels;

impl RecordedStatements for Labels {
    fn identify<'q>(&self, _: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        None
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries {
        assert_eq!((seen.at, seen.database), (&UtcInstant::parse(SEEN_AT).unwrap(), "shop"));
        let number = seen.code.map(|code| code.id.as_str());
        let has_label = |one: &RecordedName<'_>| one.context.get(LABEL).and_then(NativeValue::shown) == seen.query_hash;
        let labelled: Vec<_> = (0..recorded.len()).filter(|&place| has_label(&recorded[place])).collect();
        let own = labelled.iter().find(|&&place| Some(recorded[place].query.query_id.as_str()) == number);
        match (own, labelled.is_empty(), seen.history_name) {
            (Some(&own), ..) => FoundQueries::Exact(own),
            (None, false, Some(_)) => FoundQueries::Several(labelled),
            (None, false, None) => FoundQueries::Family(labelled),
            (None, true, _) if complete => FoundQueries::NoMatch,
            (None, true, _) => FoundQueries::Unknown,
        }
    }

    fn plan_of<'p>(&self, seen: &SeenRunning<'_>, plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        let kept = |name: &str| plan.qualifiers.get(name).map(String::as_str);
        let ran = seen.history_name.is_some_and(|name| name.id == plan.plan_id);
        let link = if ran { DerivedPlanLink::Running } else { DerivedPlanLink::Historical };
        Some(RecordedPlan { link, hash: kept("hash"), compiled_at: Some(kept("compiled")?) })
    }
}

/// Somebody whom a poll saw at eleven while this query was running.
fn participant(number: &str, plan: Option<&str>, label: &str) -> DerivedParticipant {
    let mut entry = DerivedParticipant::new(None, DerivedWhen::Unknown, [Role::Holder]);
    let statement = DerivedStatement {
        identity: Some(DerivedStatementIdentity::Native(NativeIdentity::new(number))),
        history_name: plan.map(NativeIdentity::new),
        query_hash: Some(label.into()),
        observed_at: Some(SEEN_AT.into()),
        ..DerivedStatement::new(unread())
    };
    entry.statements.push(Statement::Suffered { statement });
    let sighting = DerivedSighting::new(SEEN_AT, Some(false), row(0));
    entry.sightings.push(DerivedSighting { database: Some("shop".into()), ..sighting });
    entry
}

fn unread() -> DefinitionPayload {
    DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected }
}

fn query(id: &str) -> NativeQueryIdentity {
    NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() }
}

fn definition(id: &str, label: &str) -> QueryDefinition {
    QueryDefinition {
        id: digest(id.as_bytes()),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity: query(id),
        variant_family: None,
        context: [(LABEL.to_owned(), label.into())].into(),
        context_available: true,
        source_text_bytes: None,
        sql: unread(),
    }
}

fn plan(id: &str, of: &str, compiled: Option<&str>) -> PlanDefinition {
    let compiled = compiled.map(|at| ("compiled".to_owned(), at.to_owned()));
    PlanDefinition {
        id: digest(id.as_bytes()),
        identity: NativePlanIdentity {
            plan_id: id.into(),
            query: query(of),
            qualifiers: compiled.into_iter().chain([("hash".to_owned(), format!("hash of {id}"))]).collect(),
        },
        query_definition_id: None,
        engine_version: None,
        native_properties: BTreeMap::new(),
        source_text_bytes: None,
        plan: unread(),
    }
}

fn row(number: usize) -> DiagnosticEvidenceRef {
    receipt(&request(&number.to_string()))
}

fn capture() -> DiagnosticCaptureRef {
    row(0).capture_ref()
}

fn look_up(
    seen: &DerivedParticipant,
    database: &str,
    queries: &[QueryDefinition],
    plans: &[PlanDefinition],
    complete: bool,
) -> Option<History> {
    Some(found(seen, database, queries, plans, complete)?.history)
}

fn found(
    seen: &DerivedParticipant,
    database: &str,
    queries: &[QueryDefinition],
    plans: &[PlanDefinition],
    complete: bool,
) -> Option<FoundStatement> {
    let queries: Vec<_> = queries.iter().zip(1..).map(|(query, number)| (query, row(number))).collect();
    let plans: Vec<_> = plans.iter().zip(100..).map(|(plan, number)| (plan, row(number))).collect();
    let recorded = RecordedDefinitions { database, capture: &capture(), queries: &queries, plans: &plans, complete };
    find_in_history(&Labels, seen, seen.statements[0].statement(), &recorded)
}

#[test]
fn a_statement_finds_its_query_and_the_plan_that_ran_comes_first() {
    let queries = [definition("42", "other"), definition("41", "own")];
    let plans = [
        plan("7", "41", Some("10:10")),
        plan("8", "41", Some("10:20")),
        plan("9", "41", Some("10:00")),
        plan("9", "42", Some("10:00")),
        plan("5", "41", None),
    ];
    let found = look_up(&participant("41", Some("9"), "own"), "shop", &queries, &plans, false);
    let Some(History::Exact { query: found, plans, evidence }) = found else { panic!("{found:?}") };
    assert_eq!(found, query("41"));
    let shown: Vec<_> = plans.iter().map(|plan| (plan.identity.plan_id.as_str(), plan.link)).collect();
    use DerivedPlanLink::{Historical, Running};
    assert_eq!(shown, [("9", Running), ("8", Historical), ("7", Historical)], "nothing says that plan 5 ever ran");
    assert_eq!(plans[0].plan_hash.as_deref(), Some("hash of 9"));
    assert_eq!(evidence, [row(2), row(102), row(101), row(100)]);
}

#[test]
fn of_many_queries_and_plans_a_few_are_listed_and_the_other_queries_are_counted() {
    let queries: Vec<_> = (40..50).map(|id| definition(&id.to_string(), "own")).collect();
    let found = look_up(&participant("1", None, "own"), "shop", &queries, &[], false);
    let Some(History::Family { queries: shown, omitted_queries, evidence }) = found else { panic!("{found:?}") };
    assert_eq!((shown.len(), omitted_queries, evidence.len()), (8, 2, 8));
    let found = look_up(&participant("1", Some("9"), "own"), "shop", &queries, &[], false);
    let Some(History::Ambiguous { queries: shown, omitted_queries, .. }) = found else { panic!("{found:?}") };
    assert_eq!((shown.len(), omitted_queries), (8, 2));

    let plans: Vec<_> = (10..20).map(|id| plan(&id.to_string(), "41", Some(&format!("10:{id}")))).collect();
    let found = look_up(&participant("41", None, "own"), "shop", &queries, &plans, false);
    let Some(History::Exact { plans, evidence, .. }) = found else { panic!("{found:?}") };
    assert_eq!((plans.len(), evidence.len()), (8, 9));
    assert_eq!(plans[0].identity.plan_id, "19");
}

#[test]
fn only_the_whole_history_of_the_database_it_ran_in_can_lack_a_statement() {
    let seen = participant("41", None, "own");
    let own = [definition("41", "own")];
    assert_eq!(look_up(&seen, "shop", &[], &[], false), None);
    let nothing = Some(History::NoMatch { captures: vec![capture()] });
    assert_eq!(look_up(&seen, "shop", &[], &[], true), nothing);
    assert_eq!(look_up(&seen, "archive", &own, &[], true), None);
    let mut elsewhere = seen.clone();
    elsewhere.sightings[0].database = None;
    assert_eq!(look_up(&elsewhere, "shop", &own, &[], true), None, "nobody knows where it ran");
    let mut unseen = seen;
    unseen.sightings.clear();
    assert_eq!(look_up(&unseen, "shop", &own, &[], true), None);
}

/// Statements with one hash can differ in the types of their parameters. That doesn't make their text another one.
#[test]
fn the_queries_that_a_statement_can_be_give_it_their_text_if_they_all_have_the_same() {
    let with = |id: &str, sql: &str| QueryDefinition {
        sql: DefinitionPayload::from_redacted_text(sql.into()),
        ..definition(id, "own")
    };
    let text = |seen: &DerivedParticipant, queries: &[QueryDefinition]| {
        let text = found(seen, "shop", queries, &[], false).unwrap().text?;
        Some(text.whole_text().unwrap().to_owned())
    };
    let (known, unknown) = (participant("41", None, "own"), participant("40", None, "own"));
    let declared = with("41", "(@name nvarchar(4))DELETE FROM orders");
    let same = with("42", "(@name nvarchar(9))DELETE FROM orders");
    assert_eq!(text(&known, &[declared.clone(), same.clone()]).as_deref(), Some("DELETE FROM orders"));
    assert_eq!(text(&unknown, &[declared.clone(), same.clone()]).as_deref(), Some("DELETE FROM orders"));
    assert_eq!(text(&unknown, &[declared.clone(), with("42", "DELETE FROM items")]), None);
    assert_eq!(text(&unknown, &[declared.clone(), definition("42", "own")]), None, "nobody read the other one");
    let mut cut = declared;
    cut.sql = cut.sql.with_cut(true);
    assert_eq!(text(&known, &[cut]), None);
    let none = found(&participant("40", None, "nobody"), "shop", &[same], &[], true).unwrap();
    assert_eq!((none.history, none.text), (History::NoMatch { captures: vec![capture()] }, None));
}
