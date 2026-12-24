//! Session and request counters describe different lifetimes. Absent waits and clients stay absent.
use super::Activity;
use crate::analytical::{
    payloads::{PayloadInventory, PreparedPayloads},
    schema::{ProjectedRow, cell},
};
use culprit_model::{Result, error_detail::DeliveryProblem, locate_error, plan::ActivityClient};
use culprit_protocol::{DecodedProjection as Decoded, activity::ActivityPoint};
use serde::{Serialize, de::DeserializeOwned};

impl Activity {
    /// The complete facts object carries the prepared statement reference. Serializing
    /// the original observation here would copy unbounded SQL into the destination.
    pub fn project<Session, Lock>(
        row: &ActivityPoint<Session, Lock>,
        payloads: &PreparedPayloads,
        output: &mut ProjectedRow,
    ) -> Result<()>
    where
        ActivityPoint<Session, Lock>: Serialize,
    {
        let request = row.key.request.as_ref();
        let counters = row.request_counters.as_ref();
        let wait = row.wait.as_ref();
        // The facts keep a stored name as it is. People query these columns, so a password in it is left out.
        let client = row.client.as_ref().map(ActivityClient::shown).unwrap_or_default();
        Self {
            activity_facts: payloads.activity_facts(row)?,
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
            request_cpu_ms: cell(&counters.and_then(|sample| sample.cpu_ms))?,
            request_logical_reads: cell(&counters.and_then(|sample| sample.logical_reads))?,
            request_physical_reads: cell(&counters.and_then(|sample| sample.physical_reads))?,
            request_writes: cell(&counters.and_then(|sample| sample.writes))?,
            wait_type: cell(&wait.and_then(|sample| sample.native_type.as_deref()))?,
            wait_elapsed_ms: cell(&wait.and_then(|sample| sample.elapsed_ms))?,
            wait_resources: cell(&wait.map(|sample| &sample.identified_resources))?,
            wait_owners: cell(&wait.map(|sample| &sample.owners))?,
            query_hash: cell(&row.query_hash)?,
            statement_identity: cell(&row.statement_identity)?,
            client_application: cell(&client.application.as_deref())?,
            client_user: cell(&client.user.as_deref())?,
            client_host: cell(&client.host.as_deref())?,
        }
        .append_to(output)
    }

    pub fn decode<Session, Lock>(payloads: &PayloadInventory<'_>) -> Result<Decoded<ActivityPoint<Session, Lock>>>
    where
        ActivityPoint<Session, Lock>: DeserializeOwned,
    {
        let facts = match payloads.activity_facts()? {
            Decoded::Record(facts) => *facts,
            Decoded::Unavailable(reason) => return Ok(Decoded::Unavailable(reason)),
        };
        let row = serde_json::from_value(facts).map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
        Ok(Decoded::Record(Box::new(row)))
    }
}
