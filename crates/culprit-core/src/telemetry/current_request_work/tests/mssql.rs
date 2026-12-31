use super::{
    ActivityKey, ActivityRequestFocus, ActivityScopeBasis, CurrentRequestWorkSnapshot, DatabaseIdentity,
    NativeActivityIdentity, SourcePartition, StateSourceCoverage, TelemetryRecord, focus, snapshot, source,
};
use crate::telemetry::RequestFocusPolicy;
use culprit_model::Counter;
use culprit_model::workload::StatementOrigin;
use culprit_mssql::request_work::original::MssqlCurrentRequestWorkObservation;
use culprit_mssql::{
    plan_cache::runtime::CachedStatementContext,
    request_work::{
        MssqlCurrentPlanUnavailable, mssql_request_statement_identity,
        original::{MssqlCurrentRequestPlan, MssqlCurrentRequestWork},
    },
};
use culprit_mssql_portable::reports::statements::CachedStatementIdentity;

fn mssql_row(input: &CurrentRequestWorkSnapshot) -> &MssqlCurrentRequestWorkObservation {
    match &input.observations[0].body {
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::CurrentRequestWork(point),
        )) => point,
        _ => panic!(),
    }
}

fn edit_mssql_row(input: &mut CurrentRequestWorkSnapshot, f: impl FnOnce(&mut MssqlCurrentRequestWorkObservation)) {
    let row = &mut input.observations[0];
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::CurrentRequestWork(
        point,
    ))) = &mut row.body
    else {
        panic!()
    };
    f(point);
    if let Ok(key) = point.key() {
        row.key = key;
    }
}

pub(in crate::telemetry) fn input() -> CurrentRequestWorkSnapshot {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut input = snapshot();
    input.source = culprit_mssql::read_sources::activity::MSSQL_CURRENT_REQUEST_WORK.id.into();
    input.context.target =
        DatabaseIdentity::server(culprit_portable_roster::engine_ids::MSSQL, "sample", "owned.invalid", 1433, None)
            .into();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut input.context.partition else { panic!() };
    member.engine = culprit_portable_roster::engine_ids::MSSQL;
    input.coverage = StateSourceCoverage::collected(input.source.clone(), 1);
    let point = MssqlCurrentRequestWorkObservation {
        observed_at: "2020-01-01T12:00:00.5Z".into(),
        actor: ActivityKey {
            session: NativeActivityIdentity { id: "42".into(), generation: "2020-01-01T10:00:00.0030000".into() },
            request: Some(NativeActivityIdentity { id: "0".into(), generation: "2020-01-01T11:59:00.0030000".into() }),
            transaction: None,
        },
        database: "sample".into(),
        scope: ActivityScopeBasis::RequestDatabase,
        statement_identity: mssql_request_statement_identity("AABB", 0, -1, 7).unwrap(),
        statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(
            "SELECT value FROM sample.items",
            crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).grammar(),
        ),
        work: Box::new(MssqlCurrentRequestWork {
            native_database_id: 7,
            database_writable: None,
            checked_until: "2020-01-01T12:00:00.9Z".into(),
            elapsed_ms: Some(-1),
            cpu_ms: Some(3),
            reads: Some(Counter::new(9_007_199_254_740_993)),
            writes: Some(Counter::new(0)),
            logical_reads: None,
            rows_returned: Some(Counter::new(42)),
            request_plan: None,
            current_plan: MssqlCurrentRequestPlan::Unavailable { reason: MssqlCurrentPlanUnavailable::NotObserved },
        }),
    };
    input.observations = vec![
        crate::Observation::checked_engine_sample(
            input.source.clone(),
            point.key().unwrap(),
            crate::facts::MssqlFact::CurrentRequestWork(Box::new(point)),
        )
        .unwrap(),
    ];
    input
}

#[test]
fn request_native_identity_and_signed_time_preserve_independent_unknowns_without_cache_totals() {
    let input = input();
    assert!(input.is_valid());
    let point = mssql_row(&input);
    let native = serde_json::to_value(&point.work).unwrap();
    assert_eq!(native["elapsed_ms"], -1);
    assert_eq!(native["reads"], "9007199254740993");
    assert!(native["logical_reads"].is_null());
    let source = source(&input);
    assert!(input.observations[0].fits_request_read(&source));
    let record = TelemetryRecord::Operational(input.observations[0].clone());
    assert_eq!(record.definition_payloads().count(), 1);
}

#[test]
fn malformed_or_foreign_mssql_statement_and_request_identity_cannot_fit_a_current_work_source() {
    for defect in ["database", "offset", "handle", "request", "clock", "counter-width", "source"] {
        let mut input = input();
        match defect {
            "database" => edit_mssql_row(&mut input, |row| {
                row.statement_identity.qualifiers.insert("database_id".into(), "8".into());
            }),
            "offset" => edit_mssql_row(&mut input, |row| {
                row.statement_identity.qualifiers.insert("statement_start_offset".into(), "01".into());
            }),
            "handle" => edit_mssql_row(&mut input, |row| row.statement_identity.id = "0000".into()),
            "request" => edit_mssql_row(&mut input, |row| row.actor.request.as_mut().unwrap().generation = "0".into()),
            "clock" => edit_mssql_row(&mut input, |row| row.work.checked_until = "2020-01-01T12:00:02Z".into()),
            "counter-width" => {
                edit_mssql_row(&mut input, |row| row.work.reads = Some(Counter::new(9_223_372_036_854_775_808)));
            }
            _ => {
                input.source = "mysql-current-request-work".into();
                input.coverage.source.clone_from(&input.source);
                input.observations[0].source = input.source.as_str().into();
            }
        }
        assert!(!input.is_valid(), "{defect}");
    }
}

#[test]
fn native_request_work_profile_accepts_only_original_request_database_locators_without_global_incarnation() {
    let input = input();
    let focus = focus(&input, input.context.partition.clone());
    assert!(focus.is_current_request_work_focus());
    assert!(focus.target.database().unwrap().incarnation.is_none());
    let restored: ActivityRequestFocus = serde_json::from_slice(&serde_json::to_vec(&focus).unwrap()).unwrap();
    assert!(restored.is_current_request_work_focus());
    let mut invalid = restored;
    invalid.original.key.request.as_mut().unwrap().id = "01".into();
    assert!(!invalid.is_current_request_work_focus());
    let mut unknown = focus.clone();
    unknown.original.scope = ActivityScopeBasis::SessionDatabase;
    assert!(!unknown.is_current_request_work_focus());
    for (start, end, db) in [(1, -1, 7), (0, 1, 7), (0, -1, 0), (0, -1, 32768)] {
        assert!(mssql_request_statement_identity("AB", start, end, db).is_none());
    }
}

#[test]
fn selected_cache_payload_keeps_both_payload_owners_and_requires_ordered_request_cache_endpoints() {
    let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
    let mut input = input();
    edit_mssql_row(&mut input, |row| {
        row.work.request_plan =
            Some(culprit_mssql_portable::Handle::from("CCDD").identity("sys.dm_exec_requests.plan_handle"));
        row.work.current_plan = MssqlCurrentRequestPlan::Observed {
            observed_from: "2020-01-01T12:00:00.6Z".into(),
            observed_until: "2020-01-01T12:00:00.8Z".into(),
            context: Box::new(CachedStatementContext {
                identity: CachedStatementIdentity {
                    twin: 0,
                    plan_handle: "0xCCDD".into(),
                    sql_handle: "0xAABB".into(),
                    statement_start_bytes: 0,
                    statement_end_bytes: -1,
                    created_without_offset: "2020-01-01T11:59:00.003".into(),
                    plan_generation: "9007199254740993".into(),
                },
                database_id: 7,
                query_hash: None,
                origin: StatementOrigin::Application,
                monitoring_template_id: None,
                source_text_bytes: None,
                source_text_complete: false,
            }),
            plan: crate::telemetry::plan_in(
                r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT 1"/></Statements></Batch></BatchSequence></ShowPlanXML>"#,
                crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL).plan_policy(),
            ),
        };
    });
    assert!(input.is_valid());
    let record = TelemetryRecord::Operational(input.observations[0].clone());
    let fields = record.definition_payloads().collect::<Vec<_>>();
    assert_eq!(fields.len(), 2);
    let json = serde_json::json!({ "record": record });
    for field in fields {
        assert_eq!(json.pointer(field.pointer.as_ref()).unwrap(), &serde_json::to_value(field.payload).unwrap());
    }
    for (from, until) in [
        ("2020-01-01T11:59:59Z", "2020-01-01T12:00:00.6Z"),
        ("2020-01-01T12:00:00.6Z", "2020-01-01T12:00:00.3Z"),
        ("2020-01-01T12:00:00.6Z", "2020-01-01T12:00:00.95Z"),
    ] {
        let mut edited = input.clone();
        edit_mssql_row(&mut edited, |row| {
            let MssqlCurrentRequestPlan::Observed { observed_from, observed_until, .. } = &mut row.work.current_plan
            else {
                panic!()
            };
            *observed_from = from.into();
            *observed_until = until.into();
        });
        assert!(!edited.is_valid());
    }
}
