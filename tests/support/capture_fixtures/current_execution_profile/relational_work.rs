//! A single consistent Activity→Work→selected-profile corpus; only canonical readers produce authenticated handles.
#[cfg(test)]
use super::ExportedRecord;
use super::{
    ActivityWait, CollectionDescription, ExecutionProfileCase, ExecutionProfileFixture, SourceReadExecutionScope,
    SourceReadFocus, TelemetryRecord, basis_with_exchange_wait, current_execution_profile_result, fixture_from_basis,
};
use culprit_model::plan::facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
use culprit_model::plan::{DefinitionPayload, NodeKind, PayloadUnavailable, digest};
use culprit_model::{ActivityKey, ActivityScopeBasis, Counter, NativeActivityIdentity};
use culprit_mssql::request_work::{
    execution_profile::{
        MssqlExecutionOperator, MssqlExecutionOperators, MssqlExecutionOperatorsUnavailable, MssqlExecutionProfiles,
    },
    original::MssqlCurrentRequestPlan,
};
use culprit_mssql::{
    plan_cache::definitions::{MssqlModuleParameters, MssqlRelationalInputBinding},
    request_work::{
        MssqlCurrentPlanUnavailable, execution_profile::MssqlExecutionRelationalInputs,
        mssql_request_statement_identity,
    },
};
use culprit_protocol::ActivityWaitOwner;
const SQL: &str = "SELECT r.id FROM @Rows r";
const HEADER: &str = "CREATE PROC dbo.consume @Rows dbo.RowsType READONLY AS ";
const DECLARE: &str = "DECLARE @Rows TABLE(id int); ";
#[derive(Clone, Copy, Debug)]
pub enum ExecutionRelationalCase {
    TableValuedParameter,
    LocalTableVariable,
    Healthy,
    UnknownKind,
    RepeatedScan,
    Parallel,
    MissingCounts,
    Limited,
    Spill,
    Ended,
    ReusedPlan,
    MissingBody,
    Lightweight,
    LightweightRepeated,
    LightweightUnknownKind,
    LightweightLimited,
}
impl ExecutionRelationalCase {
    pub const ALL: [Self; 16] = [
        Self::TableValuedParameter,
        Self::LocalTableVariable,
        Self::Healthy,
        Self::UnknownKind,
        Self::RepeatedScan,
        Self::Parallel,
        Self::MissingCounts,
        Self::Limited,
        Self::Spill,
        Self::Ended,
        Self::ReusedPlan,
        Self::MissingBody,
        Self::Lightweight,
        Self::LightweightRepeated,
        Self::LightweightUnknownKind,
        Self::LightweightLimited,
    ];
    fn prefix(self) -> &'static str {
        match self {
            Self::LocalTableVariable => DECLARE,
            Self::UnknownKind | Self::LightweightUnknownKind => "",
            _ => HEADER,
        }
    }
}
/// The poll, whose one request has read all rows of its parameter.
fn poll(case: ExecutionRelationalCase) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let (source, mut rows) = basis_with_exchange_wait(None);
    let TelemetryRecord::Activity(original) = &mut rows[0] else { panic!() };
    original.statement = DefinitionPayload::sql_with_grammar(
        SQL,
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar(),
    );
    original.statement_identity = Some(
        mssql_request_statement_identity("AABB", (case.prefix().encode_utf16().count() * 2).try_into().unwrap(), -1, 7)
            .unwrap(),
    );
    (source, rows)
}
pub fn current_execution_profile_relational_fixture(case: ExecutionRelationalCase) -> ExecutionProfileFixture {
    fixture_from_basis(poll(case), |focus, execution| {
        current_execution_profile_relational_result(focus, execution, case)
    })
}
/// The request also waits for a lock of this session, which has an open transaction and runs nothing.
pub fn behind_an_open_transaction(case: ExecutionRelationalCase) -> (ExecutionProfileFixture, TelemetryRecord) {
    let (source, mut rows) = poll(case);
    let TelemetryRecord::Activity(waiter) = &mut rows[0] else { panic!() };
    let mut idle = waiter.clone();
    idle.key = ActivityKey {
        session: NativeActivityIdentity { id: "61".into(), generation: "2020-01-01T10:00:00".into() },
        request: None,
        transaction: Some("2020-01-01T11:57:00".into()),
    };
    (idle.idle, idle.state) = (true, "sleeping".into());
    idle.scope = ActivityScopeBasis::TransactionDatabase;
    (idle.open_transactions, idle.transaction_age_ms) = (Some(1), Some(Counter::new(180_000)));
    (idle.elapsed_ms, idle.request_counters, idle.command) = (None, None, None);
    (idle.query_hash, idle.statement_identity, idle.session_context) = (None, None, None);
    idle.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected };
    (idle.wait, idle.waiting_on_lock) = (None, Some(false));
    assert!(idle.is_valid());
    waiter.waiting_on_lock = Some(true);
    waiter.wait = Some(ActivityWait {
        class: None,
        identified_resources: vec![],
        native_type: Some("LCK_M_S".into()),
        elapsed_ms: Some(Counter::new(3_000)),
        owners: vec![ActivityWaitOwner::Session {
            id: idle.key.session.id.clone(),
            generation: Some(idle.key.session.generation.clone()),
        }],
        resources: None,
    });
    assert!(waiter.is_valid());
    let fixture = fixture_from_basis((source, rows), |focus, execution| {
        current_execution_profile_relational_result(focus, execution, case)
    });
    (fixture, TelemetryRecord::Activity(idle))
}
pub fn current_execution_profile_relational_result(
    focus: &SourceReadFocus,
    execution: &SourceReadExecutionScope,
    case: ExecutionRelationalCase,
) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let original = if matches!(case, ExecutionRelationalCase::Ended) {
        ExecutionProfileCase::ChangedRequest
    } else {
        ExecutionProfileCase::Observed
    };
    let (source, mut rows) = current_execution_profile_result(focus, execution, original);
    if matches!(case, ExecutionRelationalCase::Ended) {
        return (source, rows);
    }
    let TelemetryRecord::Operational(row) = &mut rows[0] else { panic!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
        crate::capture_fixtures::MssqlFact::MssqlCurrentExecutionProfile(point),
    )) = &mut row.body
    else {
        panic!()
    };
    assert_eq!(
        point.statement,
        DefinitionPayload::sql_with_grammar(
            SQL,
            roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().grammar()
        )
    );
    let local = matches!(case, ExecutionRelationalCase::LocalTableVariable);
    let unknown =
        matches!(case, ExecutionRelationalCase::UnknownKind | ExecutionRelationalCase::LightweightUnknownKind);
    let lightweight = matches!(
        case,
        ExecutionRelationalCase::Lightweight
            | ExecutionRelationalCase::LightweightRepeated
            | ExecutionRelationalCase::LightweightUnknownKind
            | ExecutionRelationalCase::LightweightLimited
    );
    let parallel = matches!(case, ExecutionRelationalCase::Parallel);
    let declaration = if local { r#"<StmtSimple StatementText="DECLARE @Rows TABLE(id int)"/>"# } else { "" };
    let xml = format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements>{declaration}<StmtSimple StatementText="SELECT r.id FROM @Rows r" QueryHash="0x0123456789ABCDEF"><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" LogicalOp="Table Scan" Parallel="{parallel}" EstimateRows="1" EstimatedTotalSubtreeCost="1"><TableScan><Object Table="[@Rows]" Alias="[r]"/></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    );
    let work = point.work.as_mut().unwrap();
    let MssqlCurrentRequestPlan::Observed { context, plan, .. } = &mut work.current_plan else { panic!() };
    context.source_text_bytes =
        Some(Counter::new((case.prefix().encode_utf16().count() + SQL.encode_utf16().count()) as u64 * 2));
    context.source_text_complete = true;
    *plan = culprit_plans::redact::plan_in(
        &xml,
        roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap().plan_policy(),
    );
    let DefinitionPayload::Available { sha256, .. } = plan else { panic!() };
    let input = RelationalInput {
        kind: if unknown {
            RelationalInputKind::Unknown
        } else if local {
            RelationalInputKind::LocalTableVariable
        } else {
            RelationalInputKind::TableValuedParameter
        },
        provenance: if unknown {
            RelationalInputProvenance::Unresolved
        } else if local {
            RelationalInputProvenance::NativeDeclaration
        } else {
            RelationalInputProvenance::NativeParameterMetadata
        },
    };
    let MssqlExecutionProfiles::Observed { rows: profiles, operators, limited, .. } = &mut point.profiles else {
        panic!()
    };
    profiles.truncate(1);
    let profile = &mut profiles[0];
    profile.counters.rows_returned = Some(
        if lightweight {
            "512"
        } else if matches!(case, ExecutionRelationalCase::Healthy) {
            "0"
        } else {
            "10000"
        }
        .into(),
    );
    profile.counters.rows_read = profile.counters.rows_returned.clone();
    profile.counters.estimated_rows = Some("1".into());
    profile.counters.end_of_scans = Some("1".into());
    profile.counters.scans = Some(if matches!(case, ExecutionRelationalCase::RepeatedScan) { "2" } else { "1" }.into());
    profile.counters.rebinds = Some("0".into());
    profile.counters.rewinds = Some("0".into());
    profile.counters.spill_write_pages =
        Some(if matches!(case, ExecutionRelationalCase::Spill) { "16" } else { "0" }.into());
    if matches!(case, ExecutionRelationalCase::MissingCounts) {
        profile.counters.estimated_rows = None;
    }
    profile.open_ticks = Some("100".into());
    profile.close_ticks = Some("120".into());
    if lightweight {
        profile.counters.scans = None;
        profile.counters.rebinds = Some("1".into());
        profile.counters.rows_read = None;
        profile.open_ticks = Some("0".into());
        profile.close_ticks = Some("0".into());
        if matches!(case, ExecutionRelationalCase::LightweightRepeated) {
            profile.counters.scans = Some("2".into());
            profile.counters.rebinds = Some("2".into());
        }
    }
    *limited = matches!(case, ExecutionRelationalCase::Limited | ExecutionRelationalCase::LightweightLimited);
    *operators = MssqlExecutionOperators::Observed {
        context: Some(context.clone()),
        plan_sha256: sha256.as_str().to_owned(),
        nodes: vec![MssqlExecutionOperator {
            node_id: 0,
            parent_node_id: None,
            kind: NodeKind::Scan,
            parallel: Some(parallel),
            inner_join: None,
            hash_build_input: None,
            relational_input: Some(input),
            native_operator: "Table Scan".into(),
            object: Some("@Rows".into()),
            index: None,
            predicate: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            seek_predicate: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        }],
    };
    let mut capsule = MssqlExecutionRelationalInputs {
        context: context.clone(),
        module_parameters: (!local && !unknown).then(|| MssqlModuleParameters {
            database_id: 7,
            object_id: 1001,
            module_number: 1,
            sql_handle: "0xAABB".into(),
            table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
        }),
        statement_utf16_bytes: (SQL.encode_utf16().count() * 2).to_string(),
        statement_native_sha256: digest(SQL.as_bytes()).into(),
        plan_utf16_bytes: (xml.encode_utf16().count() * 2).to_string(),
        plan_native_sha256: digest(xml.as_bytes()).into(),
        proof: None,
    };
    if !unknown {
        capsule.proof = Some(Box::new(
            culprit_mssql::request_work::execution_profile::bind_execution_relational_inputs(
                point,
                &capsule,
                vec![MssqlRelationalInputBinding { node_id: 0, input }],
            )
            .unwrap(),
        ));
    }
    point.relational_inputs = Some(Box::new(capsule));
    if matches!(case, ExecutionRelationalCase::ReusedPlan | ExecutionRelationalCase::MissingBody) {
        point.relational_inputs = None;
        let MssqlExecutionProfiles::Observed { operators, .. } = &mut point.profiles else { panic!() };
        *operators =
            MssqlExecutionOperators::Unavailable { reason: MssqlExecutionOperatorsUnavailable::PlanUnavailable };
        let work = point.work.as_mut().unwrap();
        if matches!(case, ExecutionRelationalCase::ReusedPlan) {
            work.current_plan =
                MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::ChangedDuringRead };
        } else {
            point.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
            let MssqlCurrentRequestPlan::Observed { plan, .. } = &mut work.current_plan else { panic!() };
            *plan = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
        }
    }
    row.key = point.key().unwrap();
    crate::capture_fixtures::assert_saves(&source, &rows[0]);
    (source, rows)
}

#[cfg(test)]
mod tests {
    use super::{
        ExecutionRelationalCase, ExportedRecord, TelemetryRecord, current_execution_profile_relational_fixture,
    };
    use culprit_model::plan::facts::RelationalInputKind;
    use culprit_mssql::request_work::execution_profile::CurrentExecutionProfileEvidence;

    #[test]
    fn consistent_originals_preserve_serial_kind_runtime_counts_and_every_explicit_missing_boundary() {
        for case in ExecutionRelationalCase::ALL {
            let fixture = current_execution_profile_relational_fixture(case);
            assert!(fixture.episode.is_valid());
            assert!(fixture.answer.is_valid());
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        crate::capture_fixtures::MssqlFact::MssqlCurrentExecutionProfile(point),
                    )),
                ..
            }) = &fixture.row.record
            else {
                panic!()
            };
            assert_eq!(CurrentExecutionProfileEvidence::from_point(point).unwrap(), fixture.answer.evidence);
            let read: ExportedRecord = serde_json::from_slice(&serde_json::to_vec(&fixture.row).unwrap()).unwrap();
            assert_eq!(read, fixture.row);
            if matches!(
                case,
                ExecutionRelationalCase::Ended
                    | ExecutionRelationalCase::ReusedPlan
                    | ExecutionRelationalCase::MissingBody
            ) {
                assert!(!fixture.answer.evidence.has_relational_input_context());
                assert!(fixture.answer.evidence.nodes.iter().all(|node| node.input_rows.is_none()));
            } else {
                let node = &fixture.answer.evidence.nodes[0];
                let input = node.operator.as_ref().unwrap().relational_input.unwrap();
                if matches!(
                    case,
                    ExecutionRelationalCase::UnknownKind | ExecutionRelationalCase::LightweightUnknownKind
                ) {
                    assert_eq!(input.qualified_kind(), RelationalInputKind::Unknown);
                    assert!(point.relational_inputs.as_ref().unwrap().proof.is_none());
                } else {
                    let inputs = point.relational_inputs.as_ref().unwrap();
                    assert!(culprit_mssql::request_work::execution_profile::execution_relational_inputs_match(
                        inputs.proof.as_ref().unwrap(),
                        point,
                        inputs
                    ));
                }
            }
        }
    }
}
