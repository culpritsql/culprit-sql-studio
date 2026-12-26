use super::*;
use crate::{
    EarlierTotals, ObservedSourceId, SourcePartition, StatementCounter, StatementCounterBlock, StatementsSince,
    UnlistedStatements, query_definitions::QueryDefinition,
};
use culprit_model::{
    DatabaseIdentity, EngineId, MeasurementScope, NativeIdentity, NativePlanIdentity, NativeQueryIdentity, ResetMarker,
    SharedResourceIdentity, SharedResourceKind, UtcInstant,
    plan::DefinitionPayload,
    runtime_measurement::{MeasurementValue, RuntimeMetricKey, RuntimeMetricUnit},
    workload::{QueryVariantFamily, StatementOrigin},
};

const BEFORE: &str = "2026-10-11T12:00:00Z";
const AT: &str = "2026-10-11T12:05:00Z";

fn calls(value: u64) -> Vec<StatementCounter> {
    let (key, unit) = (RuntimeMetricKey::Executions, RuntimeMetricUnit::Count);
    vec![StatementCounter { key, unit, total: MeasurementValue::count(value) }]
}

fn sample(id: &str) -> StatementCounterSample {
    StatementCounterSample {
        member: None,
        identity: NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() },
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(AT).unwrap(),
        reset: ResetMarker::Unknown,
        totals: calls(5),
        distributions: vec![],
    }
}

fn context() -> NativeReadContext {
    let engine = EngineId::from_static("fixture-first");
    let member = SharedResourceIdentity {
        engine: engine.clone(),
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("installation"),
        native: NativeIdentity::new("primary"),
    };
    NativeReadContext {
        target: DatabaseIdentity::server(engine, "orders", "db.example", 1000, None).into(),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("1".into()) },
        observed_from: AT.into(),
        observed_until: AT.into(),
        database_writable: Some(true),
    }
}

/// Whether a read with two of this many statements lists all, and whether it accounts for the work of all. `compared` says
/// whether the statements and the population name an earlier read. None if the read is refused.
fn covers(statements: u32, compared: [bool; 2]) -> Option<[bool; 2]> {
    let earlier = compared[0].then(|| vec![EarlierTotals::Absent, EarlierTotals::NotListed]);
    let block = StatementCounterBlock { samples: vec![sample("1"), sample("2")], earlier };
    let population = StatementPopulation {
        scope: MeasurementScope::Database,
        observed_at: UtcInstant::parse(AT).unwrap(),
        reset: ResetMarker::Unknown,
        removals: None,
        statements,
        totals: calls(10),
        since: compared[1].then(|| StatementsSince {
            observed_at: UtcInstant::parse(BEFORE).unwrap(),
            removals: None,
            totals: calls(8),
            unchanged: 0,
            unlisted: UnlistedStatements::none(),
            nested: UnlistedStatements::none(),
        }),
    };
    let context = context();
    let source = ObservedSourceId::new("statements");
    let key = block.key().unwrap();
    let points = block.points(ObservedSample::plain(&source, &key, MeasurementScope::Database)).unwrap();
    let coverage = StateSourceCoverage::collected("statements".into(), 2);
    let records = [Some(CountedStatements::Listed(points)), Some(CountedStatements::All(&population))];
    let context = Some(Cow::Borrowed(&context));
    let read = StatementCounterRead::admit("statements", context, &coverage, records.into_iter(), true).ok()?;
    let earlier: Vec<_> = read.points().iter().map(|point| point.earlier().cloned()).collect();
    assert_eq!(earlier, [EarlierTotals::Absent, EarlierTotals::NotListed].map(|one| compared[0].then_some(one)));
    Some([read.lists_all(), read.covers_all_work()])
}

#[test]
fn a_read_lists_all_statements_only_if_the_server_had_no_others() {
    for compared in [false, true] {
        assert_eq!(covers(2, [compared; 2]), Some([true, true]));
        assert_eq!(covers(3, [compared; 2]), Some([false, compared]), "only a compared read has the sum of the others");
    }
}

#[test]
fn a_read_compares_all_of_its_statements_with_the_same_earlier_one_or_none() {
    assert_eq!(covers(2, [true, false]), None);
    assert_eq!(covers(2, [false, true]), None);
}

fn shown(ids: &[&str]) -> ShownStatements {
    let definition = |id: &&str| QueryDefinition {
        id: "0".repeat(64),
        origin: StatementOrigin::Application,
        monitoring_template_id: None,
        identity: NativeQueryIdentity { query_id: (*id).into(), qualifiers: Default::default() },
        variant_family: None,
        context: Default::default(),
        context_available: false,
        source_text_bytes: None,
        sql: DefinitionPayload::from_redacted_text("SELECT 1".into()),
    };
    ShownStatements { scope: MeasurementScope::Database, definitions: ids.iter().map(definition).collect() }
}

#[test]
fn the_sql_that_comes_with_a_read_belongs_to_its_own_statements() {
    let block = StatementCounterBlock { samples: vec![sample("1"), sample("2")], earlier: None };
    let (source, key, context) = (ObservedSourceId::new("statements"), block.key().unwrap(), context());
    let admitted = |records: &[ShownStatements]| {
        let points = block.points(ObservedSample::plain(&source, &key, MeasurementScope::Database)).unwrap();
        let coverage = StateSourceCoverage::collected("statements".into(), 1 + records.len() as u32);
        let records =
            std::iter::once(CountedStatements::Listed(points)).chain(records.iter().map(CountedStatements::Shown));
        let records = records.map(Some).collect::<Vec<_>>().into_iter();
        let read =
            StatementCounterRead::admit("statements", Some(Cow::Borrowed(&context)), &coverage, records, true).ok()?;
        assert_eq!(read.points().len(), 2, "it adds no statement");
        Some(read.shown().map(|(record, shown)| (record, shown.definitions.len())))
    };
    assert_eq!(admitted(&[]), Some(None));
    assert_eq!(admitted(&[shown(&["2"])]), Some(Some((1, 1))));
    assert_eq!(admitted(&[shown(&["2", "1"])]), Some(Some((1, 2))));
    assert_eq!(admitted(&[shown(&["3"])]), None, "the read doesn't list it");
    assert_eq!(admitted(&[shown(&["2", "2"])]), None);
    assert_eq!(admitted(&[shown(&["1"]), shown(&["2"])]), None, "a read has one of these records");
}

#[test]
fn each_shown_statement_has_a_valid_definition_without_a_family() {
    let valid = |change: fn(&mut ShownStatements)| {
        let mut shown = shown(&["1", "2"]);
        change(&mut shown);
        shown.is_valid()
    };
    assert!(valid(|_| {}));
    assert!(!valid(|shown| shown.definitions.clear()));
    assert!(valid(|shown| shown.definitions = vec![shown.definitions[0].clone(); 200]));
    assert!(!valid(|shown| shown.definitions = vec![shown.definitions[0].clone(); 201]));
    assert!(!valid(|shown| shown.definitions[1].id = "1".into()));
    assert!(!valid(|shown| {
        let parent = shown.definitions[0].identity.clone();
        let definition = &mut shown.definitions[1];
        let dispatcher =
            NativePlanIdentity { query: parent.clone(), plan_id: "7".into(), qualifiers: Default::default() };
        let family = QueryVariantFamily { variant: definition.identity.clone(), parent, dispatcher };
        definition.variant_family = Some(family);
        assert!(definition.is_valid(), "a session doesn't show it");
    }));
}
