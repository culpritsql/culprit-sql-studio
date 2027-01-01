use crate::telemetry::NativeDataset;
use crate::telemetry::{CollectionDescription, SnapshotDataset};
use crate::telemetry::{
    ObjectDefinitionFact, ObjectDefinitionRecord, PagedSnapshotDescription, SourceObservation,
    StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::Counter;
use culprit_model::SharedResourceKind;
use culprit_model::plan::facts::{RelationalInput, RelationalInputKind, RelationalInputProvenance};
use culprit_model::{NativeIdentity, SharedResourceIdentity, SourceContinuity, StateSourceCoverage};
use culprit_model::{
    error_detail::DeliveryProblem,
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    workload::StatementOrigin,
};
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::plan_cache::definitions::scope::{
    bind_cached_relational_inputs, bind_retained_relational_inputs, cached_plan_proofs_match,
    cached_relational_inputs_match, retained_relational_inputs_match, source_supports_parameter_context,
    source_supports_relational_inputs,
};
use culprit_mssql::plan_cache::definitions::{
    MAX_MSSQL_RELATIONAL_INPUT_BINDINGS, MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES, MssqlRelationalInputBinding,
    MssqlRelationalInputProof,
};
use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
use culprit_mssql::plan_cache::definitions::{MssqlCachedPayload, MssqlModuleParameters};
use culprit_mssql::plan_cache::runtime::CachedStatementContext;
use culprit_mssql_portable::plan::MssqlCurrentTypeSchema;
use culprit_mssql_portable::plan::MssqlCurrentTypeSchemaStatus;
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;
use culprit_protocol::{CollectionTarget, SourcePartition};

fn source(dataset: SnapshotDataset) -> CollectionDescription {
    CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "private-db",
            "private-endpoint",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("controlled-source"),
                native: NativeIdentity::new("member-a"),
            }),
            epoch: Some("native-generation-a".into()),
        },
        source: "native-definitions".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset,
            observed_from: "2026-11-14T12:00:00Z".into(),
            observed_until: "2026-11-14T12:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::observed("native-cache".into(), 1, true)],
        }),
    }
}
fn payload(raw: &str, redact: impl FnOnce(&str) -> DefinitionPayload) -> MssqlCachedPayload {
    MssqlCachedPayload {
        source_utf16_bytes: Some(Counter::new(raw.encode_utf16().count() as u64 * 2)),
        native_sha256: Some(digest(raw.as_bytes()).into()),
        payload: redact(raw),
    }
}
fn cached(roster: &culprit_model::Roster) -> MssqlCachedDefinition {
    let owner = crate::test_support::engine(roster, &culprit_portable_roster::engine_ids::MSSQL);
    let sql = "SELECT value FROM @Rows WHERE value=9264";
    MssqlCachedDefinition {
        context: CachedStatementContext {
            identity: CachedStatementIdentity {
                twin: 0,
                plan_handle: "0x0102".into(),
                sql_handle: "0x0304".into(),
                statement_start_bytes: 0,
                statement_end_bytes: -1,
                created_without_offset: "2026-11-14T12:00:00.003".into(),
                plan_generation: "2".into(),
            },
            database_id: 7,
            query_hash: None,
            origin: StatementOrigin::Application,
            monitoring_template_id: None,
            source_text_bytes: Some(Counter::new(sql.len() as u64 * 2)),
            source_text_complete: true,
        },
        query_plan_hash: None,
        statement: payload(sql, |sql| DefinitionPayload::sql_with_grammar(sql, owner.grammar())),
        estimated_plan: payload(
            r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT value FROM @Rows WHERE value=9264"><QueryPlan><RelOp NodeId="1" PhysicalOp="Table Scan"><TableScan><Object Table="[@Rows]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#,
            |raw| crate::telemetry::plan_in(raw, owner.plan_policy()),
        ),
        module_parameters: Some(MssqlModuleParameters {
            database_id: 7,
            object_id: 1001,
            module_number: 1,
            sql_handle: "0x0304".into(),
            table_parameters: [("@Rows".into(), vec!["dbo".into(), "RowsType".into()])].into(),
        }),
        current_type_schema: None,
        relational_input_proof: None,
    }
}
fn binding(id: u32) -> MssqlRelationalInputBinding {
    MssqlRelationalInputBinding {
        node_id: id,
        input: RelationalInput {
            kind: RelationalInputKind::TableValuedParameter,
            provenance: RelationalInputProvenance::NativeParameterMetadata,
        },
    }
}

#[test]
fn current_catalog_clock_is_checked_independently_without_changing_original_kind_proof() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let mut definition = cached(&culprit_portable_roster::builtin_roster());
    let proof = bind_cached_relational_inputs(&source, &definition, vec![binding(1)]).unwrap();
    definition.relational_input_proof = Some(proof.clone());
    definition.current_type_schema = Some(MssqlCurrentTypeSchema::unavailable(
        "2026-11-14T12:00:00.500Z".into(),
        MssqlCurrentTypeSchemaStatus::Restricted,
    ));
    assert!(definition.is_valid());
    assert!(
        cached_relational_inputs_match(&proof, &source, &definition),
        "current context cannot replace original inputs"
    );
    assert!(cached_plan_proofs_match(&definition, &source));
    for clock in ["2026-11-14T11:59:59Z", "2026-11-14T12:00:02Z"] {
        definition.current_type_schema.as_mut().unwrap().observed_at = clock.into();
        assert!(cached_relational_inputs_match(&proof, &source, &definition));
        assert!(!cached_plan_proofs_match(&definition, &source), "outside collection: {clock}");
        let row = ObjectDefinitionRecord::new(
            "native-cache".into(),
            ObjectDefinitionFact::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlCachedDefinition(Box::new(definition.clone())),
            )),
        )
        .unwrap();
        let error = TelemetryRecord::ObjectDefinition(row)
            .into_export(&source, crate::test_support::engine(&roster, &source.target.engine()).spec())
            .err()
            .unwrap();
        assert_eq!(
            error.diagnostic().unwrap().locator_in_test(),
            Some("telemetry.export.object_native_plan_proofs_match")
        );
    }
}

#[test]
fn paged_current_metadata_requires_its_initial_clock_then_the_completed_capture_upper_bound() {
    let original = source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let mut definition = cached(&culprit_portable_roster::builtin_roster());
    definition.current_type_schema = Some(MssqlCurrentTypeSchema::unavailable(
        "2026-11-14T12:00:02Z".into(),
        MssqlCurrentTypeSchemaStatus::NotCollected,
    ));
    let mut paged = original.clone();
    paged.observation = SourceObservation::paged(PagedSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        observed_from: "2026-11-14T12:00:00Z".into(),
        sources: vec!["native-cache".into()],
    });
    assert!(cached_plan_proofs_match(&definition, &paged));
    assert!(!cached_plan_proofs_match(&definition, &original), "final replay has a tighter upper bound");
    definition.current_type_schema.as_mut().unwrap().observed_at = "2026-11-14T11:59:59Z".into();
    assert!(!cached_plan_proofs_match(&definition, &paged));
    definition.current_type_schema.as_mut().unwrap().observed_at = "2026-11-14T12:00:00Z".into();
    paged.partition = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert!(!cached_plan_proofs_match(&definition, &paged));
}

#[test]
fn proof_scope_survives_paging_counts_and_final_read_bounds_but_not_source_or_owner_changes() {
    let original = source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let definition = cached(&culprit_portable_roster::builtin_roster());
    let proof = bind_cached_relational_inputs(&original, &definition, vec![binding(1)]).unwrap();
    let mut paged = original.clone();
    paged.observation = SourceObservation::paged(PagedSnapshotDescription {
        dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)),
        observed_from: "2026-11-14T11:59:00Z".into(),
        sources: vec!["native-cache".into()],
    });
    assert!(cached_relational_inputs_match(&proof, &paged, &definition));
    let mut completed = original.clone();
    let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut completed.observation else {
        panic!()
    };
    snapshot.observed_until = "2026-11-14T12:01:00Z".into();
    snapshot.records = 2;
    snapshot.sources = vec![StateSourceCoverage::observed("native-cache".into(), 2, true)];
    assert!(cached_relational_inputs_match(&proof, &completed, &definition));
    for change in ["source", "target", "member", "epoch", "dataset", "unknown-member", "unknown-epoch", "target-scope"]
    {
        let mut changed = original.clone();
        match change {
            "source" => changed.source = "another-source".into(),
            "target" => {
                let CollectionTarget::Database(database) = &mut changed.target else { panic!() };
                database.database = "another-db".into();
            }
            "dataset" => {
                let SourceObservation::Snapshot { snapshot, header: None, scope: None } = &mut changed.observation
                else {
                    panic!()
                };
                snapshot.dataset = SnapshotDataset::RetainedPlans;
            }
            "target-scope" => changed.partition = SourcePartition::Target,
            _ => {
                let SourcePartition::InstanceLocal { member, epoch } = &mut changed.partition else { panic!() };
                match change {
                    "member" => member.as_mut().unwrap().native = NativeIdentity::new("member-b"),
                    "epoch" => *epoch = Some("native-generation-b".into()),
                    "unknown-member" => *member = None,
                    _ => *epoch = None,
                }
            }
        }
        assert!(!cached_relational_inputs_match(&proof, &changed, &definition), "{change}");
    }
}

#[test]
fn every_native_and_redacted_payload_header_and_original_module_is_bound_without_copying_private_text() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mssql = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
    let source = source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let mut original = cached(&culprit_portable_roster::builtin_roster());
    original.relational_input_proof =
        Some(bind_cached_relational_inputs(&source, &original, vec![binding(1)]).unwrap());
    assert!(original.is_valid());
    for change in [
        "plan-handle",
        "sql-handle",
        "generation",
        "created",
        "database",
        "module",
        "native-sql",
        "native-plan",
        "redacted-sql",
        "redacted-plan",
        "bytes",
        "binding",
    ] {
        let mut changed = original.clone();
        match change {
            "plan-handle" => changed.context.identity.plan_handle = "0x0103".into(),
            "sql-handle" => {
                changed.context.identity.sql_handle = "0x0305".into();
                changed.module_parameters.as_mut().unwrap().sql_handle = "0x0305".into();
            }
            "generation" => changed.context.identity.plan_generation = "3".into(),
            "created" => changed.context.identity.created_without_offset = "2026-11-14T12:00:00.007".into(),
            "database" => {
                changed.context.database_id = 8;
                changed.module_parameters.as_mut().unwrap().database_id = 8;
            }
            "module" => changed.module_parameters.as_mut().unwrap().object_id = 1002,
            "native-sql" => changed.statement.native_sha256 = Some(digest(b"another original native statement").into()),
            "native-plan" => changed.estimated_plan.native_sha256 = Some(digest(b"another original plan").into()),
            "redacted-sql" => {
                changed.statement.payload = culprit_model::plan::DefinitionPayload::sql_with_grammar(
                    "SELECT value FROM @Other",
                    mssql.grammar(),
                )
            }
            "redacted-plan" => {
                changed.estimated_plan.payload = crate::telemetry::plan_in("<ShowPlanXML />", mssql.plan_policy())
            }
            "bytes" => changed.estimated_plan.source_utf16_bytes = Some(Counter::new(10_000)),
            _ => changed.relational_input_proof.as_mut().unwrap().bindings[0].node_id = 2,
        }
        assert!(!changed.is_valid(), "{change}");
    }
    let encoded = serde_json::to_string(original.relational_input_proof.as_ref().unwrap()).unwrap();
    for private in ["private-db", "private-endpoint", "SELECT", "RowsType", "9264", "member-a"] {
        assert!(!encoded.contains(private), "{private}");
    }
    let before = original.clone();
    let mut masked = crate::facts::MssqlFact::MssqlCachedDefinition(Box::new(original));
    masked.redact_definition(culprit_mssql_portable::PROFILE.grammar()).unwrap();
    assert_eq!(masked, crate::facts::MssqlFact::MssqlCachedDefinition(Box::new(before)));
    assert!(masked.is_valid_definition());
}

#[test]
fn bindings_are_positive_unique_bounded_and_not_reinterpreted_as_complete_input_measurements() {
    let source = source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let definition = cached(&culprit_portable_roster::builtin_roster());
    assert!(bind_cached_relational_inputs(&source, &definition, vec![]).is_err());
    assert!(bind_cached_relational_inputs(&source, &definition, vec![binding(1), binding(1)]).is_err());
    let mut unsupported = binding(1);
    unsupported.input =
        RelationalInput { kind: RelationalInputKind::Unknown, provenance: RelationalInputProvenance::Unresolved };
    assert!(bind_cached_relational_inputs(&source, &definition, vec![unsupported]).is_err());
    let maximum = (0..MAX_MSSQL_RELATIONAL_INPUT_BINDINGS as u32).map(|at| binding(u32::MAX - at)).collect();
    let proof = bind_cached_relational_inputs(&source, &definition, maximum).unwrap();
    assert!(proof.is_valid());
    let bytes = serde_json::to_vec(&proof).unwrap().len();
    assert_eq!(bytes, 6_962, "largest supported kinds and ten-digit native NodeIds fit the proof envelope");
    assert!(bytes <= MAX_MSSQL_RELATIONAL_INPUT_PROOF_BYTES);
    let mut encoded = serde_json::to_value(&proof).unwrap();
    encoded["bindings"].as_array_mut().unwrap().push(serde_json::to_value(binding(1000)).unwrap());
    assert!(serde_json::from_value::<MssqlRelationalInputProof>(encoded).is_err());
}

#[test]
fn retained_and_cached_proofs_are_distinct_and_missing_payloads_never_reuse_positive_tvp_authority() {
    let cached = cached(&culprit_portable_roster::builtin_roster());
    let mut retained = MssqlRetainedPlanDefinition {
        context: cached.context.clone(),
        statement: cached.statement.clone(),
        module_parameters: cached.module_parameters.clone(),
        current_type_schema: None,
        relational_input_proof: None,
        parameter_context_proof: None,
        statement_executions: Some(Counter::new(9_007_199_254_740_993)),
        last_start_without_offset: None,
        database_last_query_plan_stats: None,
        batch_plan: cached.estimated_plan.clone(),
    };
    let source = source(SnapshotDataset::RetainedPlans);
    let proof = bind_retained_relational_inputs(&source, &retained, vec![binding(1)]).unwrap();
    assert!(!proof.matches_cached_contents(&cached));
    retained.relational_input_proof = Some(proof.clone());
    assert!(retained.is_valid());
    let wrong_dataset = self::source(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)));
    let refused = crate::facts::mssql::plan_capture::parse_retained_definition(&retained, &wrong_dataset).unwrap_err();
    assert_eq!(refused.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
    retained.statement_executions = Some(Counter::new(9_007_199_254_740_994));
    assert!(
        retained_relational_inputs_match(&proof, &source, &retained),
        "classification does not authenticate an execution population"
    );
    retained.statement.payload = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Restricted };
    assert!(!retained.is_valid());
    retained.relational_input_proof = None;
    assert!(retained.is_valid());
}

#[test]
fn only_native_definition_datasets_can_offer_an_original_statement_namespace() {
    for (dataset, relational, parameters) in [
        (SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedDefinitions)), true, false),
        (SnapshotDataset::RetainedPlans, true, true),
        (SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)), false, false),
        (SnapshotDataset::Operational, false, false),
    ] {
        let source = source(dataset);
        assert!(source.partition.is_qualified_for(&source.target));
        assert_eq!(source_supports_relational_inputs(&source), relational, "{dataset:?}");
        assert_eq!(source_supports_parameter_context(&source), parameters, "{dataset:?}");
    }
}
