//! Incident wording from the owner's authenticated native rows.
use crate::evidence::{ClickHouseIncident, ClickHouseObservation};
use culprit_model::t;

pub struct IncidentWords {
    pub title: String,
    pub mechanism: String,
    pub action: String,
    pub verify: String,
}

/// Render one incident for scan findings and the original's archived explanation.
pub(super) fn words(point: &ClickHouseObservation, incident: ClickHouseIncident) -> IncidentWords {
    let identity = point.identity();
    let node = identity.qualifiers.get("node").map(String::as_str).unwrap_or_default();
    IncidentWords {
        title: incident.title(),
        mechanism: point.summary(),
        action: incident.followup(),
        verify: t!("provider.clickhouse.verify", node = node),
    }
}

pub fn explain(point: &ClickHouseObservation) -> Option<IncidentWords> {
    Some(words(point, point.incident()?))
}

pub fn context_label(point: &ClickHouseObservation, context: &ClickHouseObservation) -> Option<String> {
    if let Some(summary) = point.resource_context(context) {
        return Some(summary);
    }
    if let (ClickHouseObservation::Failure(failure), ClickHouseObservation::QueryFamily(family)) = (point, context) {
        return (failure.family == family.family).then(|| {
            t!(
                "provider.clickhouse.context_family",
                family = &family.family,
                runs = culprit_model::format::count(family.executions as f64),
                from = &family.from,
                until = &family.until
            )
        });
    }
    if let ClickHouseObservation::Failure(failure) = point {
        match context {
            ClickHouseObservation::ViewEvent(view)
                if view.initial_query_id == failure.query_id
                    && (failure.started_us..=failure.ended_us).contains(&view.ended_us) =>
            {
                return Some(context.summary());
            }
            ClickHouseObservation::WorkerExecution(worker) if worker.belongs_to(&failure.request()) => {
                return Some(t!(
                    "provider.clickhouse.worker_summary",
                    node = &worker.node,
                    request = &worker.query_id,
                    duration = culprit_model::format::duration(worker.query_duration_ms as f64)
                ));
            }
            ClickHouseObservation::AsyncInsert(row)
                if row.status == "FlushError"
                    && (row.query_id == failure.query_id || row.flush_query_id.as_ref() == Some(&failure.query_id))
                    && row.queued_us <= failure.ended_us
                    && row.flushed_us.is_some_and(|at| at >= failure.started_us) =>
            {
                return Some(t!("provider.clickhouse.flush_context", request = &row.query_id, table = &row.table));
            }
            _ => {}
        }
    }
    let context_id = context.identity();
    let table = context_id.qualifiers.get("table")?;
    let shares_table = match point {
        ClickHouseObservation::Failure(failure) => failure.tables.contains(&format!("{}.{}", failure.database, table)),
        _ => point.identity().qualifiers.get("table") == Some(table),
    };
    if !shares_table {
        return None;
    }
    // Co-occurrence on a table does not identify the query or actor responsible for a failure.
    let record = match context {
        ClickHouseObservation::ReplicationTask(task)
            if matches!(point, ClickHouseObservation::Replica(replica) if replica.replica_name == task.replica_name)
                && task.num_postponed >= 2 =>
        {
            task.postponement_summary()
        }
        ClickHouseObservation::PartsMinute(row) if point.preceding_parts(row) => row.summary(),
        ClickHouseObservation::Parts(row) => t!(
            "provider.clickhouse.context_parts",
            partition = &row.partition_id,
            parts = culprit_model::format::count(row.active_parts as f64)
        ),
        ClickHouseObservation::Merge(row) => t!("provider.clickhouse.context_merge", part = &row.result_part_name),
        ClickHouseObservation::Replica(row) => t!(
            "provider.clickhouse.context_replica",
            replica = &row.replica_name,
            tasks = culprit_model::format::count(row.queue_size as f64)
        ),
        ClickHouseObservation::Mutation(row) => t!(
            "provider.clickhouse.context_mutation",
            mutation = &row.mutation_id,
            parts = culprit_model::format::count(row.parts_to_do as f64)
        ),
        _ => return None,
    };
    Some(t!("provider.clickhouse.context_table", table = table, observation = record))
}
