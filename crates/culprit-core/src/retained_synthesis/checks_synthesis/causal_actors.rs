//! Project existing native causal roles. A relationship proves neither exclusive cause nor acquiring SQL.
use super::{
    ActivityObservation, BlockingReport, DerivedCaller, DerivedIncidentQuery, DerivedQueryIdentity,
    MemoryParticipantExplanation, MemoryParticipantMechanism, OriginalProjection, Result, TelemetryRecord, invalid,
    queries,
};
use crate::evidence::NativeProjection;
use culprit_model::locate_error;
use culprit_model::{
    derived_diagnosis::{DerivedCausalRole, DerivedCausalRoleKind},
    plan::{DefinitionPayload, PayloadUnavailable},
};
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::synthesis_output_budget::incident_queries::deduplicate;
mod metadata_queue;
mod mssql;
use culprit_mssql::request_work::page_waits::report::holders::{PageTaskHolderExplanation, PageTaskHolderReport};
pub(super) use mssql::holder;

#[derive(Default)]
pub(super) struct Actors {
    pub culprits: Vec<DerivedIncidentQuery>,
    pub candidates: Vec<DerivedIncidentQuery>,
}

pub(super) fn blocking(
    original: &dyn OriginalProjection<NativeProjection>,
    report: &BlockingReport,
    result: &crate::telemetry::ActivityBlockingFocusResult,
) -> Result<Actors> {
    let waiter = &result.focus.original.key;
    let mut actors = metadata_queue::blocking(original, report, waiter)?;
    if !result.observed_locally(&report.context) {
        return Ok(actors);
    }
    let Some(position) = original
        .records()
        .iter()
        .position(|row| matches!(&row.row().record, TelemetryRecord::Activity(point) if point.key == *waiter))
    else {
        return Err(locate_error!(invalid()));
    };
    for owner in report.relationships.iter().filter_map(|edge| edge.identified_owner_of(waiter)) {
        if metadata_queue::already_qualified_gate(&actors, owner) {
            continue;
        }
        let mut caller = None;
        if let Some(session) = owner.session() {
            let owner_rows = original
                .records()
                .iter()
                .enumerate()
                .filter_map(|(position, row)| match &row.row().record {
                    TelemetryRecord::Activity(point) if point.key.session == session => {
                        Some((position, point.as_ref()))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>();
            if let [(position, point)] = owner_rows.as_slice() {
                caller = DerivedCaller::from_activity(point, &original.reference(*position)?)?;
                if let Some(current) = queries::from_record(original, *position)?
                    && current.sql.is_available()
                    && point.key.request.is_some()
                {
                    actors.candidates.push(current);
                }
            }
        }
        actors.culprits.push(actor(
            original,
            position,
            DerivedQueryIdentity::NativeWaitOwner(owner.clone()),
            DerivedCausalRoleKind::NativeBlockingOwner,
            caller,
        )?);
    }
    deduplicate(&mut actors.culprits)?;
    deduplicate(&mut actors.candidates)?;
    Ok(actors)
}

pub(super) fn reservation(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    entry: &MemoryParticipantExplanation,
    request: &ActivityObservation,
) -> Result<Option<DerivedIncidentQuery>> {
    // Caller already selected the canonical same-resource roster containing the affected waiter.
    if entry.mechanism != Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)
        || entry.qualified_request.as_ref() != Some(&request.key)
    {
        return Ok(None);
    }
    actor(
        original,
        position,
        DerivedQueryIdentity::Activity { actor: request.key.clone(), statement: None },
        DerivedCausalRoleKind::AdmissionReservationContributor,
        queries::qualified_caller(request, &original.reference(position)?),
    )
    .map(Some)
}

fn actor(
    original: &dyn OriginalProjection<NativeProjection>,
    position: usize,
    identity: DerivedQueryIdentity,
    kind: DerivedCausalRoleKind,
    caller: Option<DerivedCaller>,
) -> Result<DerivedIncidentQuery> {
    let query = DerivedIncidentQuery {
        causal_role: Some(DerivedCausalRole::new(kind)),
        identity: Some(identity),
        sql: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
        caller,
        evidence: vec![original.reference(position)?],
    };
    query.is_valid().then_some(query).ok_or_else(|| locate_error!(invalid()))
}
