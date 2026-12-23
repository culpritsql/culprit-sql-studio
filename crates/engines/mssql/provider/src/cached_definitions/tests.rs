use super::*;
use crate::{cached_statements, value::Rec};
use crate::{resources::test_support::replace, value::Val};
use culprit_model::Result;
use culprit_model::{
    DatabaseIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_mssql_knowledge::{
    plan_cache::definitions::{MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MssqlCachedDefinition},
    plan_capture::PlanInputOrigin,
};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition};
pub(crate) fn decode(row: &Rec, limits: &Limits, origin: Option<PlanInputOrigin<'_>>) -> Result<MssqlCachedDefinition> {
    Ok(original(row, limits, origin, crate::conn::standalone_owner())?.definition)
}
pub(crate) use culprit_mssql_knowledge::plan_cache::reads::cached_definitions::fixture::row;

pub(crate) use super::fixture::module_row;

pub(crate) fn joined_parameter_row(count: usize) -> Rec {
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
        culprit_mssql_knowledge::ID,
        "shop",
        "controlled-fixture.invalid",
        1433,
        None,
    ));
    let partition = SourcePartition::InstanceLocal {
        member: Some(SharedResourceIdentity {
            engine: culprit_mssql_knowledge::ID,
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
        let read = original(&row, &limits, Some(origin()), crate::conn::standalone_owner()).unwrap();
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
                crate::conn::standalone_owner()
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
    assert_eq!(first.context.identity.key().unwrap(), second.context.identity.key().unwrap());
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
    assert!(select_sql(&limits).contains(cached_statements::DATABASE_PREDICATE));
}

#[test]
fn original_cache_observation_validates_the_native_plan_hash_before_host_binding() {
    let limits = Limits::from_budget(&CollectionBudget::default()).unwrap();
    let row = replace(&row(), &[("query_plan_hash", Val::Text("bad-hash".into()))]);
    let result = original(&row, &limits, None, crate::conn::standalone_owner());
    assert!(matches!(result,Err(error) if CollectionStop::from_error(&error)==CollectionStop::InvalidPage));
}
