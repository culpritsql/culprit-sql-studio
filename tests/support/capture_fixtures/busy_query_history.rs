//! One busy hour of Query Store. Its rows take more than a restored diagnostic input may.
use super::{CollectionDescription, SourceObservation, TelemetryRecord, diagnostic_originals};
use culprit_model::{
    identity::{NativeIdentity, NativePlanIdentity, NativeQueryIdentity},
    plan::{DefinitionPayload, digest},
    runtime_measurement::{
        MeasurementValue, NativeDefinitionReference, NativeMeasurementKey, RuntimeMeasurement, RuntimeMetricUnit,
        StatementReferences, WaitMeasurement,
    },
};
use culprit_protocol::query_definitions::{NativeDefinitionIdentity, PlanDefinition, QueryDefinition};
use culprit_protocol::wait_semantics::WaitCaptureState;
use diagnostic_originals::{DiagnosticOriginalCase, diagnostic_original_evidence};

pub const RUNTIME_ROWS: usize = 532;
pub const WAIT_ROWS: usize = 244;
pub const STATEMENTS: usize = 526;
pub const PLANS: usize = 532;

/// The runtime rows, waits, statements and plans of the hour, in four batches of about 10.2 MB together. One query
/// failed, so the hour opens one incident.
pub fn busy_query_history() -> (CollectionDescription, Vec<TelemetryRecord>) {
    busy_query_history_with(PLANS, 8 * 1024)
}

/// The same hour with this many plans, and with statements and plans of about this many bytes each.
pub fn busy_query_history_with(plans: usize, definition_bytes: usize) -> (CollectionDescription, Vec<TelemetryRecord>) {
    let (mut source, original) = diagnostic_original_evidence(DiagnosticOriginalCase::HistoryException);
    let SourceObservation::QueryHistory(history) = &mut source.observation else { unreachable!() };
    history.waits = Some(super::queries::wait_semantics(WaitCaptureState::Enabled));
    let (mut failed, mut statement, mut plan) = (None, None, None);
    for record in original {
        match record {
            TelemetryRecord::QueryRuntime(row) => failed = Some(row),
            TelemetryRecord::QueryDefinition(row) => statement = Some(row),
            TelemetryRecord::PlanDefinition(row) => plan = Some(row),
            _ => unreachable!(),
        }
    }
    let (failed, statement, plan) = (failed.unwrap(), statement.unwrap(), plan.unwrap());
    let roster = culprit_portable_roster::builtin_roster();
    let engine = roster.require(&source.target.engine()).unwrap();
    let sql = DefinitionPayload::sql_with_grammar(&sql(definition_bytes), engine.grammar());
    let showplan = culprit_plans::redact::plan_in(&showplan(definition_bytes), engine.plan_policy());
    assert!(matches!(&showplan, DefinitionPayload::Available { .. }));

    let queries: Vec<QueryDefinition> = (0..plans.min(STATEMENTS))
        .map(|index| {
            let mut query = QueryDefinition { sql: sql.clone(), ..statement.clone() };
            if index > 0 {
                query.identity.query_id = (10_000 + index).to_string();
                query.identity.qualifiers.insert("query_hash".into(), format!("{index:016X}"));
                query.id = query.identity.definition_id(&source).unwrap();
            }
            query
        })
        .collect();
    let mut rows = Vec::new();
    let mut captured = Vec::new();
    for index in 0..plans {
        // The last plans are second plans of the first queries.
        let query = &queries[index % queries.len()];
        let mut plan = PlanDefinition { plan: showplan.clone(), ..plan.clone() };
        let mut runtime = failed.clone();
        if index > 0 {
            plan.identity = plan_identity(&plan.identity, &query.identity, index);
            plan.id = plan.identity.definition_id(&source).unwrap();
            plan.query_definition_id = Some(query.id.clone());
            regular(&mut runtime, query, &plan, index);
        }
        if index < WAIT_ROWS {
            rows.push(TelemetryRecord::QueryWaits(wait(&runtime.key, index)));
        }
        rows.push(TelemetryRecord::QueryRuntime(runtime));
        captured.push(TelemetryRecord::PlanDefinition(plan));
    }
    rows.extend(queries.into_iter().map(TelemetryRecord::QueryDefinition));
    rows.extend(captured);
    assert!(rows.iter().all(TelemetryRecord::is_valid));
    (source, rows)
}

fn plan_identity(original: &NativePlanIdentity, query: &NativeQueryIdentity, index: usize) -> NativePlanIdentity {
    NativePlanIdentity { plan_id: (20_000 + index).to_string(), query: query.clone(), ..original.clone() }
}

/// The query of this row ran without an error.
fn regular<P>(runtime: &mut RuntimeMeasurement<P>, query: &QueryDefinition, plan: &PlanDefinition, index: usize) {
    let key = &mut runtime.key;
    key.native.id = (30_000 + index).to_string();
    key.native.qualifiers.insert("plan_id".into(), plan.identity.plan_id.clone());
    key.native.qualifiers.insert("execution_type".into(), "0".into());
    key.cohort.as_mut().unwrap().qualifiers.insert("execution_type".into(), "0".into());
    key.references = StatementReferences {
        query: Some(NativeDefinitionReference {
            native: query.identity.native(),
            definition_id: Some(query.id.clone()),
        }),
        plan: Some(NativeDefinitionReference { native: plan.identity.native(), definition_id: Some(plan.id.clone()) }),
    };
}

fn wait(measured: &NativeMeasurementKey, index: usize) -> WaitMeasurement {
    let native = NativeIdentity { id: (40_000 + index).to_string(), ..measured.native.clone() };
    WaitMeasurement {
        key: NativeMeasurementKey { native, ..measured.clone() },
        category: "native-page-io".into(),
        unit: RuntimeMetricUnit::Milliseconds,
        total: Some(MeasurementValue::count(1_000 + index as u64)),
        average: Some(1.25),
        minimum: None,
        maximum: None,
        last: None,
        standard_deviation: None,
        category_description: None,
        outcome_description: None,
    }
}

/// Inert text that nobody runs.
fn sql(bytes: usize) -> String {
    let columns = (0..bytes / 80).map(|column| format!("[column_{column}_{}]", "c".repeat(60)));
    format!("SELECT {} FROM [dbo].[orders]", std::iter::once("1".into()).chain(columns).collect::<Vec<_>>().join(","))
}

fn showplan(bytes: usize) -> String {
    let columns: String = (0..bytes / 100)
        .map(|column| {
            format!(r#"<ColumnReference Table="[orders]" Column="column_{column}_{}" />"#, &digest(b"c")[..40])
        })
        .collect();
    format!(
        r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple StatementText="SELECT value FROM [dbo].[orders]" QueryHash="0x0123456789ABCDEF" StatementType="SELECT"><QueryPlan><RelOp NodeId="1" PhysicalOp="Table Scan" LogicalOp="Table Scan" EstimateRows="100"><OutputList>{columns}</OutputList><TableScan><Object Table="[orders]" /></TableScan></RelOp></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::TelemetryStream;

    #[test]
    fn the_busy_hour_has_the_size_that_was_seen_in_production() {
        let (source, rows) = busy_query_history();
        assert!(source.captured_range().is_ok());
        let of = |stream| rows.iter().filter(|row| row.stream() == stream).count();
        assert_eq!(of(TelemetryStream::QueryRuntime), RUNTIME_ROWS);
        assert_eq!(of(TelemetryStream::QueryWaits), WAIT_ROWS);
        assert_eq!(of(TelemetryStream::QueryDefinitions), STATEMENTS);
        assert_eq!(of(TelemetryStream::PlanDefinitions), PLANS);
        let bytes = serde_json::to_vec(&rows).unwrap().len();
        assert!((9_700_000..10_700_000).contains(&bytes), "{bytes}");
    }
}
