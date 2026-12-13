//! Session counters measure different lifetimes from request counters. A missing
//! request, wait or client leaves its own columns absent.
use super::cell;
use crate::telemetry::ActivityObservation;
use culprit_evidence::analytical::schema::{ProjectedRow, activity::Activity};
use culprit_model::Result;
use serde_json::Value;

/// The complete facts object carries the prepared statement reference. Serializing
/// the original observation here would copy unbounded SQL into the destination.
pub(super) fn project(row: &ActivityObservation, facts: Value, output: &mut ProjectedRow) -> Result<()> {
    let request = row.key.request.as_ref();
    let counters = row.request_counters.as_ref();
    let wait = row.wait.as_ref();
    let client = row.client.as_ref();
    Activity {
        activity_facts: facts,
        blocking_status: cell(&row.blocking_status)?,
        waiting_on_lock: cell(&row.waiting_on_lock)?,
        session_id: cell(&row.key.session.id)?,
        session_generation: cell(&row.key.session.generation)?,
        request_id: cell(&request.map(|key| &key.id))?,
        request_generation: cell(&request.map(|key| &key.generation))?,
        transaction_id: cell(&row.key.transaction)?,
        idle: cell(&row.idle)?,
        scope_basis: cell(&row.scope)?,
        native_state: cell(&row.state)?,
        native_database: cell(&row.database)?,
        command: cell(&row.command)?,
        last_request_age_ms: cell(&row.last_request_age_ms)?,
        open_transactions: cell(&row.open_transactions)?,
        elapsed_ms: cell(&row.elapsed_ms)?,
        transaction_age_ms: cell(&row.transaction_age_ms)?,
        session_cpu_ms: cell(&row.session_counters.cpu_ms)?,
        session_logical_reads: cell(&row.session_counters.logical_reads)?,
        session_physical_reads: cell(&row.session_counters.physical_reads)?,
        session_writes: cell(&row.session_counters.writes)?,
        request_cpu_ms: cell(&counters.and_then(|sample| sample.cpu_ms.as_deref()))?,
        request_logical_reads: cell(&counters.and_then(|sample| sample.logical_reads.as_deref()))?,
        request_physical_reads: cell(&counters.and_then(|sample| sample.physical_reads.as_deref()))?,
        request_writes: cell(&counters.and_then(|sample| sample.writes.as_deref()))?,
        wait_type: cell(&wait.and_then(|sample| sample.native_type.as_deref()))?,
        wait_elapsed_ms: cell(&wait.and_then(|sample| sample.elapsed_ms.as_deref()))?,
        wait_resources: cell(&wait.map(|sample| &sample.identified_resources))?,
        wait_owners: cell(&wait.map(|sample| &sample.owners))?,
        query_hash: cell(&row.query_hash)?,
        statement_identity: cell(&row.statement_identity)?,
        client_application: cell(&client.and_then(|client| client.application.as_deref()))?,
        client_user: cell(&client.and_then(|client| client.user.as_deref()))?,
        client_host: cell(&client.and_then(|client| client.host.as_deref()))?,
    }
    .append_to(output)
}

#[cfg(test)]
mod tests {
    use super::{Activity, ProjectedRow, Value, cell, project};
    use crate::telemetry::{ActivityWait, TelemetryRecord, activity::tests::request};
    use culprit_evidence::analytical::schema::activity;
    use serde_json::json;

    fn column<'a>(output: &'a ProjectedRow, name: &str) -> &'a Value {
        Activity::FIELDS.iter().find(|field| field.name == name).unwrap().value(output).unwrap()
    }

    #[test]
    fn activity_keeps_request_and_session_lifetimes_and_the_prepared_statement_reference() {
        let mut row = request("41");
        row.session_counters.cpu_ms = Some("9007199254740993".into());
        let record = TelemetryRecord::from(row.clone());
        let mut reference = cell(&row.statement).unwrap();
        reference["pointer"] = cell(&record.definition_payloads().next().unwrap().pointer).unwrap();
        let mut facts = cell(&row).unwrap();
        facts["statement"] = reference.clone();
        let mut output = ProjectedRow::default();
        project(&row, facts, &mut output).unwrap();
        activity::observations(&[]).unwrap().project(&output).unwrap();
        assert_eq!(column(&output, "SessionCpuMs"), "9007199254740993");
        assert_eq!(column(&output, "RequestCpuMs"), "0");
        assert_eq!(column(&output, "ActivityFacts")["statement"], reference);
        assert_eq!(column(&output, "WaitOwners"), &Value::Null);
        assert_eq!(column(&output, "WaitingOnLock"), &Value::Null);
    }

    #[test]
    fn empty_wait_details_differ_from_an_absent_wait_and_absent_request_counters() {
        let mut row = request("42");
        row.request_counters = None;
        row.waiting_on_lock = Some(false);
        row.wait = Some(ActivityWait {
            class: None,
            identified_resources: vec![],
            native_type: Some("IO".into()),
            elapsed_ms: Some("0".into()),
            owners: vec![],
            resources: None,
        });
        let mut output = ProjectedRow::default();
        project(&row, cell(&row).unwrap(), &mut output).unwrap();
        assert_eq!(column(&output, "WaitResources"), &json!([]));
        assert_eq!(column(&output, "WaitOwners"), &json!([]));
        assert_eq!(column(&output, "WaitingOnLock"), &Value::Bool(false));
        assert_eq!(column(&output, "WaitElapsedMs"), "0");
        assert_eq!(column(&output, "RequestCpuMs"), &Value::Null);
    }
}
