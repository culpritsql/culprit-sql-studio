//! A request that holds or waits for query memory.
use crate::request_work::{
    memory::{ExecutionGrantObservation, ExecutionGrantQueue, ExecutionGrantState, RequestGrantAssociation},
    participant::RequestObservation,
};
use culprit_model::{
    MeasurementScope, NativeIdentity, Roster, SharedResourceIdentity, SharedResourceKind, SourceOutcome, SourceState,
    engine_access::EngineAccess,
};
use culprit_mssql_portable::{PROFILE, reports::admission::GrantStatementRelationship};
use culprit_protocol::{NativeReadContext, SourcePartition};
use serde::de::DeserializeOwned;
use serde_json::json;

/// A grant of the captured server without a request.
pub fn observation<R: RequestObservation + DeserializeOwned>(
    id: &str,
    state: ExecutionGrantState,
) -> ExecutionGrantObservation<R> {
    let row = serde_json::from_value(json!({
        "source":"current request memory",
        "identity":{"id":id,"qualifiers":{"requested_without_offset":"2020-01-01T10:00:00.003"}},
        "observed_at":"2020-01-01T08:01:00Z", "state":state,
        "request_association":"missing-request", "statement_relationship":"unresolved",
        "requested_without_offset":"2020-01-01T10:00:00.003",
        "granted_without_offset":(state==ExecutionGrantState::Granted).then_some("2020-01-01T10:00:00.006"),
        "requested_kibibytes":"9007199254740993", "granted_kibibytes":"1024", "used_kibibytes":"0",
        "resource_observation":null, "workload_group_tempdb":null, "queue":ExecutionGrantQueue::default(), "native_properties":{}, "available_columns":[], "native_null_columns":[]
    }))
    .unwrap();
    assert!(ExecutionGrantObservation::<R>::is_valid(&row));
    row
}

/// Give the grant the request that asked for it, with the statement it runs.
pub fn associated<R: RequestObservation + DeserializeOwned>(row: &mut ExecutionGrantObservation<R>) {
    row.request_association = RequestGrantAssociation::GenerationChecked;
    row.statement_relationship = GrantStatementRelationship::ObservedCurrentStatement;
    row.scope = Some(MeasurementScope::Database);
    let statement = culprit_model::plan::DefinitionPayload::sql_with_grammar(
        "SELECT payload FROM dbo.orders WHERE customer_id=9264",
        PROFILE.grammar(),
    );
    row.request = Some(serde_json::from_value(json!({
        "key":{"session":{"id":row.identity.id,"generation":"2020-01-01T07:00:00.1533333"},"request":{"id":"0","generation":"request-1"}},
        "blocking_status":"known","idle":false,"scope":"request-database", "state":"running", "database":"db",
        "open_transactions":0,"session_counters":{},"request_counters":{},
        "statement_identity":NativeIdentity::new(format!("statement-{}",row.identity.id)),
        "statement":statement
    })).unwrap());
    assert!(row.is_valid());
}

/// The read of one member of a logical server, in one epoch.
pub fn context() -> NativeReadContext {
    NativeReadContext {
        target: culprit_model::identity::DatabaseIdentity::server(crate::ID, "db", "fixture.invalid", 1433, None)
            .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Node,
                namespace: NativeIdentity::new("synthetic-logical-db"),
                native: NativeIdentity::new("synthetic-native-member"),
            }),
            epoch: Some("synthetic-native-epoch".into()),
        },
        observed_from: "2020-01-01T08:01:00Z".into(),
        observed_until: "2020-01-01T08:01:00Z".into(),
        database_writable: Some(true),
    }
}

/// What the read of the grants said about itself.
pub fn coverage(state: SourceState) -> SourceOutcome {
    SourceOutcome {
        source: culprit_model::SourceId::parse("current request memory").expect("a valid source identifier"),
        state,
        reason: None,
    }
}

/// The same read of a whole instance, whose resources all of its requests share.
pub fn instance_context() -> NativeReadContext {
    let mut context = context();
    let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else { unreachable!() };
    member.kind = SharedResourceKind::Instance;
    context
}

/// SQL Server as the owner of a report.
pub fn access() -> EngineAccess {
    EngineAccess::admitted(Roster::new([&PROFILE], &[]).unwrap().require(&crate::ID).unwrap())
}
