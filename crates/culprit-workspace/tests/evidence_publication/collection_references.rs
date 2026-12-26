use culprit_model::{
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, PayloadUnavailable, digest},
    runtime_measurement::{NativeDefinitionReference, NativeMeasurementKey, StatementReferences},
    workload::StatementOrigin,
};
use culprit_protocol::query_definitions::{PlanDefinition, QueryDefinition};
mod memory;

use culprit_core::telemetry::*;
fn query(id: &str) -> QueryDefinition {
    QueryDefinition {
        variant_family: None,
        id: digest(id.as_bytes()),
        origin: StatementOrigin::Unknown,
        monitoring_template_id: None,
        identity: NativeQueryIdentity { query_id: id.into(), qualifiers: Default::default() },
        context: Default::default(),
        context_available: false,
        source_text_bytes: None,
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    }
}
fn reference(query: &QueryDefinition) -> NativeDefinitionReference {
    NativeDefinitionReference { native: query.identity.native(), definition_id: Some(query.id.clone()) }
}
fn measurement(query: &QueryDefinition, plan: Option<NativeDefinitionReference>) -> TelemetryRecord {
    TelemetryRecord::QueryRuntime(RuntimeMeasurement {
        key: NativeMeasurementKey {
            cohort: None,
            native: NativeIdentity::new("row"),
            references: StatementReferences { query: Some(reference(query)), plan },
        },
        executions: culprit_model::Counter::new(1),
        metrics: vec![],
        page_server_reads: None,
        is_forced: None,
        first_execution_at: None,
        last_execution_at: None,
    })
}
#[test]
fn query_only_measurements_require_the_exact_query_definition() {
    let mut references = ObservationReferences::default();
    let query = query("opaque-query");
    references.record(&measurement(&query, None));
    assert!(!references.coverage(true, None).complete);
    references.record(&TelemetryRecord::QueryDefinition(query));
    let coverage = references.coverage(true, None);
    assert!(coverage.complete);
    assert_eq!(coverage.queries.required, 1);
    assert_eq!(coverage.plans.required, 0);
}
#[test]
fn an_unlinked_native_plan_cannot_close_a_runtime_reference() {
    let query = query("native-query");
    let plan = PlanDefinition {
        id: digest(b"independent-cache-plan"),
        identity: NativePlanIdentity {
            plan_id: "plan".into(),
            query: query.identity.clone(),
            qualifiers: Default::default(),
        },
        query_definition_id: None,
        engine_version: None,
        native_properties: Default::default(),
        source_text_bytes: None,
        plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    };
    let required = NativeDefinitionReference { native: plan.identity.native(), definition_id: Some(plan.id.clone()) };
    let mut references = ObservationReferences::default();
    for record in [
        measurement(&query, Some(required)),
        TelemetryRecord::QueryDefinition(query),
        TelemetryRecord::PlanDefinition(plan),
    ] {
        references.record(&record);
    }
    assert_eq!(references.coverage(true, None).plans.unresolved, 1);
}
#[test]
fn an_unrelated_query_definition_cannot_close_a_plan_reference() {
    let expected = query("expected");
    let other = query("other");
    let plan = PlanDefinition {
        id: digest(b"plan"),
        identity: NativePlanIdentity {
            plan_id: "plan".into(),
            query: other.identity.clone(),
            qualifiers: Default::default(),
        },
        query_definition_id: Some(other.id.clone()),
        engine_version: None,
        native_properties: Default::default(),
        source_text_bytes: None,
        plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    };
    let required = NativeDefinitionReference { native: plan.identity.native(), definition_id: Some(plan.id.clone()) };
    let row = measurement(&expected, Some(required.clone()));
    let mut references = ObservationReferences::default();
    assert!(references.accepts_page(std::slice::from_ref(&row)));
    for record in [
        row,
        TelemetryRecord::QueryDefinition(expected),
        TelemetryRecord::QueryDefinition(other.clone()),
        TelemetryRecord::PlanDefinition(plan),
    ] {
        references.record(&record);
    }
    let coverage = references.coverage(true, None);
    assert!(coverage.queries.complete());
    assert_eq!(coverage.plans.unresolved, 1);
    assert!(!coverage.complete);
    let changed = measurement(&other, Some(required));
    assert!(!references.accepts_page(&[changed]), "a native plan cannot change its parent during a capture");
}

#[test]
fn explicit_unresolved_native_references_preserve_integrity_without_semantic_closure() {
    let mut row = measurement(&query("original"), None);
    let TelemetryRecord::QueryRuntime(runtime) = &mut row else { unreachable!() };
    runtime.key.references = StatementReferences {
        query: Some(NativeDefinitionReference {
            native: NativeIdentity::new("known-native-query"),
            definition_id: None,
        }),
        plan: Some(NativeDefinitionReference { native: NativeIdentity::new("known-native-plan"), definition_id: None }),
    };
    let mut references = ObservationReferences::default();
    references.record(&row);
    let coverage = references.coverage(true, None);
    assert!(coverage.is_valid());
    assert!(coverage.integrity_complete);
    assert!(!coverage.complete);
    assert_eq!(coverage.queries.unresolved, 1);
    assert_eq!(coverage.plans.unresolved, 1);
    assert!(!references.coverage(false, None).integrity_complete);
}

#[test]
fn an_informational_row_cannot_cover_a_dangling_declared_definition() {
    let required = query("required");
    let mut unidentified = measurement(&query("unidentified"), None);
    let TelemetryRecord::QueryRuntime(runtime) = &mut unidentified else { unreachable!() };
    runtime.key.native = NativeIdentity::new("another-native-runtime");
    runtime.key.references = StatementReferences::default();
    let mut references = ObservationReferences::default();
    references.record(&unidentified);
    references.record(&measurement(&required, None));
    assert!(!references.coverage(true, None).integrity_complete);
    references.record(&TelemetryRecord::QueryDefinition(required));
    let coverage = references.coverage(true, None);
    assert!(coverage.integrity_complete);
    assert!(!coverage.complete);
}

#[test]
fn a_plan_definition_cannot_claim_an_absent_query_even_without_runtime() {
    let query = query("absent-query");
    let mut references = ObservationReferences::default();
    references.record(&TelemetryRecord::PlanDefinition(PlanDefinition {
        id: digest(b"plan-with-dangling-query"),
        identity: NativePlanIdentity { plan_id: "plan".into(), query: query.identity, qualifiers: Default::default() },
        query_definition_id: Some(query.id),
        engine_version: None,
        native_properties: Default::default(),
        source_text_bytes: None,
        plan: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
    }));
    assert!(!references.coverage(true, None).integrity_complete);
}
