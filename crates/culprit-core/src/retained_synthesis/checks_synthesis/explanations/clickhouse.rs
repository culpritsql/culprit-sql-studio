//! Resolve only original rows from the same bounded node/database capture.
use super::*;
use crate::evidence::NativeProjection;
use crate::t;
use culprit_model::locate_error;

const MAX_CONTEXT_REFERENCES: usize = 6;

fn observation(record: &TelemetryRecord) -> Option<&ClickHouseObservation> {
    let TelemetryRecord::Operational(crate::Observation {
        body:
            crate::ObservationBody::Engine(crate::facts::EngineFact::Clickhouse(crate::facts::ClickhouseFact::Observation(
                point,
            ))),
        ..
    }) = record
    else {
        return None;
    };
    Some(point)
}

fn context_label(point: &ClickHouseObservation, context: &ClickHouseObservation) -> Option<String> {
    if let Some(summary) = point.resource_context(context) {
        return Some(summary);
    }
    if let (ClickHouseObservation::Failure(failure), ClickHouseObservation::QueryFamily(family)) = (point, context) {
        return (failure.family == family.family).then(|| {
            t!(
                "provider.clickhouse.context_family",
                family = &family.family,
                runs = crate::format::count(family.executions as f64),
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
                    duration = crate::format::duration(worker.query_duration_ms as f64)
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
            parts = crate::format::count(row.active_parts as f64)
        ),
        ClickHouseObservation::Merge(row) => t!("provider.clickhouse.context_merge", part = &row.result_part_name),
        ClickHouseObservation::Replica(row) => t!(
            "provider.clickhouse.context_replica",
            replica = &row.replica_name,
            tasks = crate::format::count(row.queue_size as f64)
        ),
        ClickHouseObservation::Mutation(row) => t!(
            "provider.clickhouse.context_mutation",
            mutation = &row.mutation_id,
            parts = crate::format::count(row.parts_to_do as f64)
        ),
        _ => return None,
    };
    Some(t!("provider.clickhouse.context_table", table = table, observation = record))
}

pub(super) trait RetainedOperationalCondition {
    fn explain_retained_original(
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
    ) -> Result<Explanation>;
    fn accepts_retained_observation(source: &CollectionDescription, record: &TelemetryRecord) -> bool;
}

impl RetainedOperationalCondition for ClickHouseObservation {
    fn explain_retained_original(
        original: &dyn OriginalProjection<NativeProjection>,
        position: usize,
    ) -> Result<Explanation> {
        let record = &original.records().get(position).ok_or_else(|| locate_error!(invalid()))?.row().record;
        let Some(DiagnosticOriginalCondition::ClickHouse { incident, .. }) =
            DiagnosticOriginalCondition::from_record(original.source(), record)
        else {
            return Err(locate_error!(invalid()));
        };
        let point = observation(record).ok_or_else(|| locate_error!(invalid()))?;
        let identity = point.identity();
        let node = identity.qualifiers.get("node").ok_or_else(|| locate_error!(invalid()))?;
        let mut words =
            Explanation::words(&point.summary(), &incident.followup(), &t!("provider.clickhouse.verify", node = node));
        words.victim_summary = Some(incident.title());
        for (sibling, row) in original.records().iter().enumerate() {
            let Some(context) = observation(&row.row().record) else {
                continue;
            };
            if position == sibling || !context.fits_source(original.source()) || !context.is_valid() {
                continue;
            }
            if let Some(label) = context_label(point, context) {
                let reference = original.reference(sibling)?;
                words.context_evidence.push(IncidentHistoryEvidence {
                    label,
                    capture: reference.capture_ref(),
                    reference: Some(reference),
                    availability: t!("view.incident_history.evidence.referenced"),
                });
                if words.context_evidence.len() == MAX_CONTEXT_REFERENCES {
                    break;
                }
            }
        }
        Ok(words)
    }

    fn accepts_retained_observation(source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        observation(record).is_some_and(|point| point.fits_source(source) && point.is_valid())
    }
}
