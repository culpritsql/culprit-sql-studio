use super::fixture::{decode, module_row, row};
use super::*;
use crate::plan_cache::definitions::MAX_MSSQL_RELATIONAL_INPUT_BINDINGS;
use crate::plan_capture::PlanInputOrigin;
use crate::row::{NativeRow, Val, replace};
use culprit_model::plan::{DefinitionPayload, PayloadUnavailable};
use culprit_model::{DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition};

pub(crate) fn joined_parameter_row(count: usize) -> NativeRow {
    let mut sql = "SELECT p0.id FROM @Rows p0".to_owned();
    for at in 1..count {
        sql.push_str(&format!(" CROSS JOIN @Rows p{at}"));
    }
    let mut operators = (0..count)
        .map(|at| {
            let id = u32::MAX - u32::try_from(at).unwrap();
            format!(
                r#"<RelOp NodeId="{id}" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="1" EstimatedTotalSubtreeCost="1"><TableScan><Object Table="[@Rows]" Alias="[p{at}]" /></TableScan></RelOp>"#
            )
        })
        .collect::<Vec<_>>();
    let mut join_id = 0;
    while operators.len() > 1 {
        operators = operators
            .chunks(2)
            .map(|children| {
                if children.len() == 1 {
                    return children[0].clone();
                }
                let id = join_id;
                join_id += 1;
                format!(
                    r#"<RelOp NodeId="{id}" PhysicalOp="Nested Loops" LogicalOp="Inner Join" EstimateRows="1" EstimatedTotalSubtreeCost="1"><NestedLoops>{}{}</NestedLoops></RelOp>"#,
                    children[0], children[1]
                )
            })
            .collect();
    }
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="{sql}" QueryHash="0x0123456789ABCDEF" StatementSubTreeCost="1"><QueryPlan>{}</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
        operators.pop().unwrap()
    );
    module_row(&sql, &xml)
}

#[test]
fn the_native_binding_limit_retains_payloads_when_optional_classification_exceeds_its_envelope() {
    let target = CollectionTarget::Database(DatabaseIdentity::server(
        crate::ID,
        "shop",
        "controlled-fixture.invalid",
        1433,
        None,
    ));
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Instance,
            namespace: NativeIdentity::new("controlled-test"),
            native: NativeIdentity::new("instance"),
        }),
        epoch: Some("controlled-native-epoch".into()),
    };
    let origin = || PlanInputOrigin::OriginalCapture { target: &target, partition: &partition };
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    for count in [MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_BINDINGS + 1] {
        let row = joined_parameter_row(count);
        let read = original(&row, &limits, Some(origin()), crate::test_support::engine()).unwrap();
        assert!(read.definition.statement.payload.is_available());
        assert!(read.definition.estimated_plan.payload.is_available());
        assert!(read.definition.module_parameters.is_some());
        if count == MAX_MSSQL_RELATIONAL_INPUT_BINDINGS {
            let bindings = read
                .evidence
                .as_ref()
                .and_then(|evidence| evidence.relational_inputs.as_ref())
                .expect("the largest supported native roster");
            assert_eq!(bindings.len(), count);
        } else {
            assert!(
                read.evidence.as_ref().and_then(|evidence| evidence.relational_inputs.as_ref()).is_none(),
                "unavailable proof must not discard native bodies"
            );
        }
        assert_eq!(read.definition, decode(&row, &limits, None).unwrap());
        assert!(
            original(
                &replace(&row, &[("plan_bytes", Val::Int(2))]),
                &limits,
                Some(origin()),
                crate::test_support::engine()
            )
            .is_err()
        );
    }
}

#[test]
fn cache_definitions_retain_native_identity_and_literal_changes_without_exporting_raw_literals() {
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let first = decode(&row(), &limits, None).unwrap();
    let encoded = serde_json::to_string(&first).unwrap();
    assert!(!encoded.contains("private-value"));
    assert!(first.statement.native_sha256.is_some());
    assert!(first.estimated_plan.payload.is_available());
    let sql = "SELECT 'another-value' AS canary";
    let changed = replace(
        &row(),
        &[("statement_bytes", Val::Int(sql.len() as i64 * 2)), ("statement_text", Val::Text(sql.into()))],
    );
    let second = decode(&changed, &limits, None).unwrap();
    assert_eq!(
        first.context.identity.row_name().unwrap().into_text(),
        second.context.identity.row_name().unwrap().into_text()
    );
    assert_ne!(first.statement.native_sha256, second.statement.native_sha256);
}
#[test]
fn a_single_record_fits_the_page_policy_and_unavailable_bodies_are_not_truncated() {
    let budget = CollectionBudget::default();
    let limits = Limits::from_budget(&budget).unwrap();
    assert!(
        (limits.sql + limits.plan) * JSON_BYTES_PER_UTF16_BYTE + RECORD_METADATA_BYTES <= budget.page_bytes as usize
    );
    let oversized = decode(
        &replace(&row(), &[("statement_bytes", Val::Int((limits.sql + 1) as i64)), ("statement_text", Val::Null)]),
        &limits,
        None,
    )
    .unwrap();
    assert!(matches!(
        oversized.statement.payload,
        DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized }
    ));
    assert!(decode(&replace(&row(), &[("statement_bytes", Val::Int(2))]), &limits, None).is_err());
    assert!(Limits::from_budget(&CollectionBudget { page_bytes: 1024, ..budget }).is_err());
}

#[test]
fn a_change_of_an_object_costs_the_text_and_the_plan_that_wait_for_it() {
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let read = |changes: &[(&str, Val)]| decode(&replace(&row(), changes), &limits, None).unwrap();
    let reason = |payload: &DefinitionPayload| match payload {
        DefinitionPayload::Unavailable { reason } => Some(*reason),
        DefinitionPayload::Available { .. } => None,
    };
    let changing = |text, plan| {
        let mut row = vec![("text_changing", Val::Int(text)), ("plan_changing", Val::Int(plan))];
        let lost = [(text, ["statement_bytes", "statement_text"]), (plan, ["plan_bytes", "query_plan"])];
        row.extend(
            lost.into_iter().filter(|(lost, _)| *lost == 1).flat_map(|(_, names)| names).map(|name| (name, Val::Null)),
        );
        let read = read(&row);
        assert_eq!(read.context.query_hash.as_deref(), Some("0x0123456789ABCDEF"));
        (reason(&read.statement.payload), reason(&read.estimated_plan.payload))
    };
    let being_changed = Some(PayloadUnavailable::BeingChanged);
    assert_eq!(changing(0, 0), (None, None));
    assert_eq!(changing(0, 1), (None, being_changed), "a table is being changed");
    assert_eq!(changing(1, 1), (being_changed, being_changed), "the procedure is being changed");
    assert_eq!(changing(1, 0), (being_changed, being_changed), "without its text, nobody knows if it's encrypted");
}

#[test]
fn a_plan_that_belongs_to_another_text_costs_only_what_was_read_from_both() {
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let row = module_row("SELECT r.id FROM @Rows r", super::fixture::XML);
    assert!(decode(&row, &limits, None).unwrap().module_parameters.is_some());
    for other in [Val::Text(crate::row::hex(&[3; 64])), Val::Null] {
        let read = decode(&replace(&row, &[("plan_sql_handle", other)]), &limits, None).unwrap();
        assert!(read.statement.payload.is_available());
        let DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected } = read.estimated_plan.payload
        else {
            panic!("the plan isn't shown with a text that it doesn't belong to")
        };
        assert!(read.module_parameters.is_none() && !read.is_complete_scope());
    }
}

#[test]
fn original_cache_observation_validates_the_native_plan_hash_before_host_binding() {
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let row = replace(&row(), &[("query_plan_hash", Val::Text("bad-hash".into()))]);
    let result = original(&row, &limits, None, crate::test_support::engine());
    assert!(matches!(result,Err(error) if CollectionStop::from_error(&error)==CollectionStop::InvalidPage));
}
