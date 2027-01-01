use super::*;
use crate::reads::{
    lists::{columns::Columns, retained_plans::RetainedPlans, statistics::Statistics},
    statements::{StatementCounters, StatementDefinitions},
};
use crate::statements::{counter_member, local_identity, node_member};
use crate::{family::statements::StatementIdentity, plan_capture::decode_retained_plan};
use culprit_model::{MeasurementScope, NativeQueryIdentity, ResetMarker, UtcInstant};
use culprit_protocol::{SourcePartition, StatementCounterSample, text_query::Row};
const NODE: &str = "0123456789abcdef0123456789abcdef";
const DATABASE: u32 = 16384;
const BUDGET: usize = 512;

fn plan_row(bytes: Option<&str>, text: Option<&str>) -> Row {
    Row::from_fields(
        [
            ("queryid", Some("-42")),
            ("userid", Some("10")),
            ("dbid", Some("16384")),
            ("planid", Some("11")),
            ("calls", Some("9")),
            ("mean_ms", Some("2.0")),
            ("max_ms", Some("5")),
            ("first_used", Some("2026-01-02T03:04:05Z")),
            ("last_used", Some("2026-01-02T03:04:06Z")),
            ("plan_bytes", bytes),
            ("plan", text),
        ]
        .into_iter()
        .map(|(name, value)| (name.into(), value.map(str::to_owned))),
    )
}

#[test]
fn the_plan_cache_projection_requires_consistent_presence_and_native_byte_limits() {
    let decode = |length, text| decode_retained_plan(&plan_row(length, text), NODE, DATABASE, BUDGET);
    assert!(matches!(decode(Some("2"), Some("{}")).unwrap().body, PlanBody::Observed(_)));
    assert!(matches!(decode(Some("513"), None).unwrap().body, PlanBody::Unavailable(PayloadUnavailable::Oversized)));
    assert!(matches!(decode(None, None).unwrap().body, PlanBody::Unavailable(PayloadUnavailable::Missing)));
    assert!(decode(Some("513"), Some("{}")).is_err());
    assert!(decode(None, Some("{}")).is_err());
    assert!(decode(Some("2"), None).is_err());
    assert!(decode(Some("512"), Some(&"x".repeat(BUDGET + 1))).is_err());
}

#[test]
fn plan_cache_identity_requires_the_same_qualified_node_as_a_statement_read() {
    let row = plan_row(None, None);
    assert!(decode_retained_plan(&row, NODE, DATABASE, BUDGET).is_ok());
    assert!(decode_retained_plan(&row, "", DATABASE, BUDGET).is_err());
    assert!(decode_retained_plan(&row, "00000000000000000000000000000000", DATABASE, BUDGET).is_err());
    assert!(decode_retained_plan(&row, NODE, DATABASE + 1, BUDGET).is_err());
}

pub(crate) struct Capture;
impl culprit_protocol::query_definitions::DefinitionSource for Capture {
    fn scoped_definition(
        &self,
        domain: &'static str,
        identity: &impl serde::Serialize,
    ) -> culprit_model::Result<String> {
        culprit_protocol::capture_digest(&(domain, identity))
    }
}

fn header(read: PageRead) -> PageHeader {
    PageHeader {
        read,
        owner: crate::reads::fixture_owner(),
        target: DatabaseIdentity::server(culprit_yugabyte_portable::ID, "shop", "test.invalid", 5433, None),
        execution: None,
        node: NODE.into(),
        database_oid: DATABASE,
        version: "2025.2.0.0".into(),
        observed_from: "2026-01-02T03:04:07Z".into(),
        max_sql_bytes: BUDGET,
    }
}

/// No other place is accepted for a page of a dataset that only one engine has, so a new list would never be captured.
#[test]
fn a_list_that_only_yugabyte_has_names_its_node_in_its_source() {
    let node = NativeReadContext {
        target: header(PageRead::of::<RetainedPlans>()).target.into(),
        partition: SourcePartition::InstanceLocal { member: node_member(NODE), epoch: Some("started".into()) },
        observed_from: "2026-01-02T03:04:07Z".into(),
        observed_until: "2026-01-02T03:04:08Z".into(),
        database_writable: None,
    };
    let of_every_engine = PageRead::of::<RetainedPlans>();
    let own = PageRead { dataset: DatasetFields::Native(YugabyteCaptureDataset::NodeWork), ..of_every_engine };
    for (read, partition) in [(of_every_engine, &node.partition), (own, &SourcePartition::Target)] {
        let page = PageHeader { execution: Some(node.clone()), ..header(read) };
        assert_eq!(page.partition(), partition);
        assert!(page.source().ends_with(NODE) && page.execution() == Some(&node));
    }
}

#[test]
fn the_plan_receipt_owns_its_node_database_and_independent_counters_even_when_oversized() {
    use culprit_model::plan::DefinitionPayload;
    let read = header(PageRead::of::<RetainedPlans>());
    let decode = |node, db| {
        let row = plan_row(Some("513"), None);
        decode_retained_plan(&row, node, db, BUDGET).unwrap()
    };
    let plan = read.retained(decode(NODE, DATABASE), &Capture).unwrap();
    assert!(plan.is_valid());
    assert_eq!(plan.counters.identity.id, plan.definition.id);
    assert_eq!(plan.counters.identity.qualifiers["node"], NODE);
    assert_eq!(plan.counters.properties["cache-lifetime"], "independent");
    assert_eq!(plan.definition.source_text_bytes.as_deref(), Some("513"));
    assert!(matches!(plan.definition.plan, DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }));
    assert!(read.retained(decode("11111111111111111111111111111111", DATABASE), &Capture).is_err());
    let mut another = header(PageRead::of::<RetainedPlans>());
    another.database_oid += 1;
    assert!(another.retained(decode(NODE, DATABASE), &Capture).is_err());
    assert!(header(PageRead::of::<StatementDefinitions>()).retained(decode(NODE, DATABASE), &Capture).is_err());
}

#[test]
fn the_statement_identity_cannot_borrow_a_different_user_node_or_page_declaration() {
    use crate::family::statements::StatementDefinition;
    let read = header(PageRead::of::<StatementDefinitions>());
    let original = StatementDefinition {
        identity: StatementIdentity { database_oid: DATABASE, user_oid: 10, query_id: -42, top_level: Some(false) },
        text: None,
        text_bytes: None,
    };
    let id = local_identity(original.identity, DATABASE, NODE).unwrap();
    let bind =
        |identity| original.clone().capture("database_oid", identity).and_then(|row| read.statement(row, &Capture));
    let definition = bind(id.clone()).unwrap();
    assert!(definition.is_valid() && definition.matches_source(&Capture).unwrap());
    assert_eq!(definition.identity, id);
    for (field, foreign) in
        [("userid", "11"), ("node", "11111111111111111111111111111111"), ("database_oid", "1"), ("toplevel", "true")]
    {
        let mut changed = id.clone();
        changed.qualifiers.insert(field.into(), foreign.into());
        assert!(bind(changed).is_err(), "{field}");
    }
    let mut extended = id.clone();
    extended.qualifiers.insert("unrelated".into(), "qualifier".into());
    assert!(bind(extended).is_err());
    assert!(
        header(PageRead::of::<StatementCounters>())
            .statement(original.capture("database_oid", id).unwrap(), &Capture)
            .is_err()
    );
}

const OTHER_NODE: &str = "11111111111111111111111111111111";

fn counters_of(identity: NativeQueryIdentity) -> StatementCounterSample {
    StatementCounterSample {
        member: counter_member(&identity),
        identity,
        scope: MeasurementScope::Node,
        observed_at: UtcInstant::parse("2026-01-02T03:04:05Z").unwrap(),
        reset: ResetMarker::Unknown,
        totals: vec![],
        distributions: vec![],
    }
}

/// Each node counts for itself. Without its node, a number would look like the one of the whole cluster.
#[test]
fn counters_belong_to_the_node_that_was_read() {
    let statement = StatementIdentity { database_oid: DATABASE, user_oid: 10, query_id: -42, top_level: Some(false) };
    let on = |node| local_identity(statement, DATABASE, node).unwrap();
    let accepts = |read, sample| {
        let block = StatementCounterBlock { samples: vec![counters_of(on(NODE)), sample], earlier: None };
        header(read).counters(Box::new(block)).is_ok()
    };
    assert!(accepts(PageRead::of::<StatementCounters>(), counters_of(on(NODE))));
    assert!(!accepts(PageRead::of::<StatementDefinitions>(), counters_of(on(NODE))), "another read");
    let mut nameless = on(NODE);
    nameless.qualifiers.remove("userid");
    let other_member = counters_of(on(OTHER_NODE)).member;
    for (why, sample) in [
        ("another node", counters_of(on(OTHER_NODE))),
        ("of the database", StatementCounterSample { scope: MeasurementScope::Database, ..counters_of(on(NODE)) }),
        ("no user, so no node either", counters_of(nameless)),
        (
            "the statement of one node, the member of another",
            StatementCounterSample { member: other_member, ..counters_of(on(NODE)) },
        ),
    ] {
        assert!(!accepts(PageRead::of::<StatementCounters>(), sample), "{why}");
    }
}

#[test]
fn the_sums_of_all_statements_belong_to_a_node_too() {
    let accepts = |read, scope| {
        let all = StatementPopulation {
            scope,
            observed_at: UtcInstant::parse("2026-01-02T03:04:05Z").unwrap(),
            reset: ResetMarker::Unknown,
            removals: None,
            statements: 3,
            totals: vec![],
            since: None,
        };
        header(read).population(Box::new(all)).is_ok()
    };
    assert!(accepts(PageRead::of::<StatementCounters>(), MeasurementScope::Node));
    assert!(!accepts(PageRead::of::<StatementCounters>(), MeasurementScope::Database));
    assert!(!accepts(PageRead::of::<StatementDefinitions>(), MeasurementScope::Node));
}

#[test]
fn only_statistics_have_a_node_counter_envelope_among_catalog_definitions() {
    use culprit_model::catalog::CatalogEvidence;
    let catalog = |read, kind| {
        let read = header(read);
        let row = CatalogRow {
            native_id: "141".into(),
            properties: [("relation_oid".into(), "17".into())].into(),
            digests: Default::default(),
            definition: None,
            has_definition: false,
        };
        read.catalog(PageRow::Catalog(kind, row)).unwrap()
    };
    assert!(matches!(
        catalog(PageRead::of::<Columns>(), CatalogDefinitionKind::Columns),
        CatalogEvidence::Definition(_)
    ));
    let CatalogEvidence::Counters(statistics) =
        catalog(PageRead::of::<Statistics>(), CatalogDefinitionKind::Statistics)
    else {
        panic!("statistics need their scope")
    };
    assert_eq!(statistics.counters.scope, MeasurementScope::Node);
    assert_eq!(statistics.counters.identity.qualifiers["node"], NODE);
    assert!(statistics.counters.counters.is_empty());
}
