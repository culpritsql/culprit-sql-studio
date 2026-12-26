//! Replay the exact operational capture with the owner facts it recorded.
use super::{
    CapturedOperationalRead, CollectionDescription, DiagnosticOriginalCondition, EngineCondition, TelemetryRecord,
    validation::{check_header, check_record, checked_rows, qualify_captured_observations},
};
use crate::SnapshotDraft as Snapshot;
use crate::{
    Finding,
    evidence::{EvidenceCapture, NativeProjection},
    retained_synthesis::{
        checks_synthesis::explanations::Explanation,
        collected_evidence::native_operations::{
            CaptureRegistration, OperationalProjection, QualifiedWindowProjection, ReadProjection,
        },
    },
};
use culprit_clickhouse_knowledge::evidence::ClickHouseObservation;
use culprit_clickhouse_knowledge::health::original as meaning;
use culprit_clickhouse_knowledge::health::original::WindowClickHouseCapture;
use culprit_clickhouse_knowledge::own_conditions::ClickhouseCondition;
use culprit_clickhouse_knowledge::reads::{DeclaredRead, WorkloadLog};
use culprit_model::error_detail::CollectionStop;
use culprit_model::message;
use culprit_model::{Roster, derived_diagnosis::DerivedClaimKind, error_detail::DeliveryProblem};
use culprit_model::{error::Result, locate_error};
use culprit_protocol::DiagnosticCaptureRef;
use culprit_protocol::{derived_diagnosis::DefinedQuery, reports::incident_history_report::IncidentHistoryEvidence};

pub(crate) const REGISTRATION: CaptureRegistration = CaptureRegistration {
    claims: meaning::owns_operational_meaning,
    meaning: ReadProjection::Operational(&Projection),
    check_description: check_header,
    check_record,
    plain_records: false,
};

pub(crate) struct Projection;

impl OperationalProjection for Projection {
    fn populate(&self, read: &CapturedOperationalRead, snapshot: &mut Snapshot, roster: &Roster) -> Result<()> {
        let observations = checked_rows(&read.description, &read.observations, read.read_complete, roster)?;
        let (workload, native) =
            super::split_workload(ClickHouseObservation::project_captured_workload(&observations)?)?;
        snapshot.set_portable_workload(workload, native)?;
        if snapshot.workload.is_some() {
            snapshot.server.capabilities.extend(WorkloadLog::READ.source.delivers.iter().copied());
        }
        crate::facts::clickhouse::set_observations(snapshot, observations);
        Ok(())
    }

    fn includes(&self, row: &TelemetryRecord, finding: &Finding) -> bool {
        row.clickhouse_observation().is_some_and(|point| meaning::supports_finding(point, &finding.check, &finding.id))
    }

    /// A representative belongs to a single recorded family and its own capture interval.
    fn representative(&self, original: &NativeProjection<'_>, finding: &Finding) -> Result<Option<DefinedQuery>> {
        let rows = original.records().iter().enumerate().filter_map(|(position, row)| {
            let point = row.row().record.clickhouse_observation()?;
            Some((position, point))
        });
        meaning::representative(&finding.queries, rows)
            .map(|witness| {
                Ok(DefinedQuery {
                    identity: witness.identity,
                    reference: original.reference(witness.position)?,
                    sql: witness.sql.clone(),
                })
            })
            .transpose()
    }

    fn accepts_original(&self, source: &CollectionDescription, record: &TelemetryRecord) -> bool {
        checked(source, record).is_some()
    }

    fn explain_original(&self, original: &NativeProjection<'_>, position: usize) -> Result<Option<Explanation>> {
        let source = original.source();
        let invalid = || locate_error!(DeliveryProblem::Integrity.error());
        let record = &original.records().get(position).ok_or_else(invalid)?.row().record;
        if !matches!(
            DiagnosticOriginalCondition::from_record(source, record),
            Some(DiagnosticOriginalCondition::Engine(EngineCondition::Clickhouse(ClickhouseCondition::Recorded(_))))
        ) {
            return Err(invalid());
        }
        let point = record.clickhouse_observation().ok_or_else(invalid)?;
        let contexts = original.records().iter().enumerate().filter_map(|(sibling, row)| {
            if sibling == position {
                return None;
            }
            Some((sibling, checked(source, &row.row().record)?))
        });
        let incident = meaning::explain_original(point, contexts).ok_or_else(invalid)?;
        let context_evidence = incident
            .context
            .into_iter()
            .map(|context| {
                let reference = original.reference(context.position)?;
                Ok(IncidentHistoryEvidence {
                    label: context.label,
                    capture: reference.capture_ref(),
                    reference: Some(reference),
                    availability: message!("view.incident_history.evidence.referenced").into(),
                })
            })
            .collect::<Result<_>>()?;
        Ok(Some(Explanation {
            victim_summary: Some(incident.words.title),
            claims: vec![(DerivedClaimKind::Observed, incident.words.mechanism)],
            action: Some(incident.words.action),
            verify: Some(incident.words.verify),
            context_evidence,
            ..Default::default()
        }))
    }

    fn qualify_window(
        &self,
        capture: &EvidenceCapture,
        original: DiagnosticCaptureRef,
    ) -> Result<Option<QualifiedWindowProjection>> {
        let source = capture.source();
        let header = source.observation.snapshot().ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
        let read_complete = capture.is_read_complete();
        let observations = qualify_captured_observations(
            source,
            capture.records().iter().map(|record| &record.row().record),
            read_complete,
        )
        .map_err(|error| {
            if CollectionStop::from_error(&error) == CollectionStop::InvalidPage {
                culprit_evidence::original_projection::remap_integrity(&error, |error| locate_error!(error))
            } else {
                error
            }
        })?;
        let observed_from = header.observed_from.clone();
        let observed_until = header.observed_until.clone();
        let sources = header.sources.clone();
        Ok(Some(Box::new(move |window| {
            window.clickhouse.push(WindowClickHouseCapture {
                original,
                observed_from,
                observed_until,
                sources,
                read_complete,
                observations,
            });
        })))
    }
}

fn checked<'a>(source: &CollectionDescription, record: &'a TelemetryRecord) -> Option<&'a ClickHouseObservation> {
    Some(source.qualified_columnar_point(record.operational()?).ok()?.point())
}
