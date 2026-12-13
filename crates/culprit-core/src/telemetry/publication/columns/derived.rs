//! Keep the complete redacted diagnosis DTO and its digest alongside independently
//! queryable columns. A derived record never supplies a native payload reference.
use super::cell;
use crate::telemetry::{
    CollectionDescription, DerivedChange, DerivedFinding, DerivedIncident, SourceObservationEnvelope, TelemetryRecord,
};
use culprit_evidence::analytical::schema::{
    ProjectedRow,
    derived::{Change, Diagnosis, Finding, Incident},
};
use culprit_model::{Result, error_detail::DeliveryProblem, i18n, locate_error, plan::digest};
use culprit_protocol::derived_diagnosis::MAX_DERIVED_RECORD_BYTES;
use serde_json::Value;

pub(super) fn project(
    record: &TelemetryRecord,
    source: &CollectionDescription,
    output: &mut ProjectedRow,
) -> Result<()> {
    let SourceObservationEnvelope::DerivedDiagnosis(description) = source.observation.envelope() else {
        return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_preparation.derived_context"));
    };
    let (analysis_id, database, display, details) = match record {
        TelemetryRecord::DerivedIncident(row) => {
            incident(row)?.append_to(output)?;
            (&row.analysis_id, &row.database, &row.display, cell(row)?)
        }
        TelemetryRecord::DerivedFinding(row) => {
            finding(row)?.append_to(output)?;
            (&row.analysis_id, &row.database, &row.display, cell(row)?)
        }
        TelemetryRecord::DerivedChange(row) => {
            change(row)?.append_to(output)?;
            (&row.analysis_id, &row.database, &row.display, cell(row)?)
        }
        _ => return Err(locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_preparation.derived_record")),
    };
    Diagnosis {
        change_evaluations: cell(&description.change_evaluations)?,
        finding_evaluations: cell(&description.finding_evaluations)?,
        context_issues: cell(&description.context_issues)?,
        output_coverage: cell(&description.output_coverage)?,
        output_limitations: cell(&i18n::scope("en", || description.limitations()))?,
        analysis_id: cell(analysis_id)?,
        analyzer: cell(&description.analyzer)?,
        rules_version: cell(&description.rules_version)?,
        language: cell(&description.language)?,
        analysis_origin: cell(&description.origin)?,
        input_read_complete: cell(&description.input_read_complete)?,
        input_references: cell(&description.inputs)?,
        original_observed_from: cell(&description.observed_from)?,
        original_observed_until: cell(&description.observed_until)?,
        recorded_at: cell(&description.recorded_at)?,
        database_selector: cell(database)?,
        connection_alias: cell(&display.connection_alias)?,
        environment: cell(&display.environment)?,
        database_name: cell(&display.database_name)?,
        detail_state: Value::String("retained".into()),
        detail_sha256: detail_digest(&details)?,
        details,
    }
    .append_to(output)
}

/// Digest the same canonical JSON value the warehouse receives, including all
/// retained fields. The smaller inline native-detail limit does not apply here.
fn detail_digest(details: &Value) -> Result<Value> {
    let bytes = serde_json::to_vec(details).map_err(|_| {
        locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_preparation.derived_detail_serialize")
    })?;
    if bytes.len() > MAX_DERIVED_RECORD_BYTES {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    Ok(Value::String(digest(&bytes)))
}

fn incident(row: &DerivedIncident) -> Result<Incident> {
    let entry = &row.entry;
    let interval = row.original_interval.as_ref();
    Ok(Incident {
        episode_id: cell(&entry.episode_id)?,
        controller_version: cell(&entry.controller_version)?,
        revision_id: cell(&entry.revision_id)?,
        revision: cell(&entry.revision)?,
        previous_revision: cell(&entry.previous_revision)?,
        target_id: cell(&entry.target_id)?,
        target_scope: cell(&entry.target_scope)?,
        original_scope_id: cell(&entry.scope_id)?,
        original_scope: cell(&entry.scope)?,
        original_source: cell(&entry.source)?,
        title: cell(&entry.title)?,
        phase: cell(&entry.phase)?,
        lifecycle: cell(&entry.lifecycle)?,
        enrichment_status: cell(&entry.analysis)?,
        original_recorded_at: cell(&entry.recorded_at)?,
        native_first_seen_at: cell(&entry.first_seen_at)?,
        native_last_seen_at: cell(&entry.last_seen_at)?,
        original_interval_id: cell(&interval.map(|window| &window.native_id))?,
        original_interval_from: cell(&interval.map(|window| &window.from))?,
        original_interval_until: cell(&interval.map(|window| &window.until))?,
        original_reference: cell(&row.revision_reference)?,
        victim_summary: cell(&row.victim_summary)?,
        affected_queries: cell(&row.affected_queries)?,
        culprit_queries: cell(&row.culprit_queries)?,
        candidate_queries: cell(&row.candidate_queries)?,
        attribution_status: cell(&row.attribution_status)?,
        mechanism: cell(&row.mechanism)?,
        developer_action: cell(&row.developer_action)?,
        verification: cell(&row.verification)?,
        caller: cell(&row.caller)?,
    })
}

fn finding(row: &DerivedFinding) -> Result<Finding> {
    let finding = &row.finding;
    Ok(Finding {
        finding_id: cell(&finding.id)?,
        check_id: cell(&finding.check)?,
        category: cell(&finding.category)?,
        severity: cell(&finding.severity)?,
        actionability: cell(&finding.actionability)?,
        confidence: cell(&finding.confidence)?,
        title: cell(&finding.title)?,
        summary: cell(&finding.summary)?,
        subject: cell(&finding.subject)?,
        impact: cell(&finding.impact)?,
        metrics: cell(&finding.metrics)?,
        affected_queries: cell(&finding.queries)?,
        original_query: cell(&row.query)?,
        established_cause: cell(&row.cause)?,
        developer_action: cell(&finding.fix)?,
        verification: cell(&finding.verify)?,
        caveats: cell(&finding.caveats)?,
        inactive: cell(&finding.inactive)?,
        guidance: cell(&row.guidance)?,
        original_references: cell(&row.inputs)?,
    })
}

fn change(row: &DerivedChange) -> Result<Change> {
    let change = &row.change;
    Ok(Change {
        change_id: cell(&change.id)?,
        change_kind: cell(&change.kind)?,
        original_source: cell(&change.source)?,
        action: cell(&change.action)?,
        changed_at: cell(&change.at)?,
        changed_after: cell(&change.after)?,
        changed_until: cell(&change.until)?,
        title: cell(&change.title.text())?,
        detail: cell(&change.detail.as_ref().map(|detail| detail.text()))?,
        table_name: cell(&change.table)?,
        object_name: cell(&change.object)?,
        original_references: cell(&row.inputs)?,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        CollectionDescription, MAX_DERIVED_RECORD_BYTES, ProjectedRow, TelemetryRecord, Value, detail_digest, digest,
        project,
    };
    use crate::{
        derived_diagnosis::tests::{description, incident as incident_record},
        telemetry::{SourceObservation, activity_frame},
    };
    use culprit_evidence::analytical::schema::derived;
    use culprit_model::{identity::DatabaseIdentity, time::SourceContinuity};
    use culprit_protocol::{SourcePartition, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE};
    use serde_json::json;

    #[test]
    fn activity_context_cannot_supply_a_diagnosis() {
        let record = TelemetryRecord::DerivedIncident(Box::new(incident_record()));
        let mut output = ProjectedRow::default();
        assert!(project(&record, &activity_frame::tests::source(1), &mut output).is_err());
        assert_eq!(output, ProjectedRow::default());
    }

    #[test]
    fn complete_incident_and_digest_match_the_retained_dto() {
        let mut header = description();
        header.counts.incidents = 1;
        let source = CollectionDescription {
            target: DatabaseIdentity::server(
                culprit_portable_roster::engine_ids::MSSQL,
                "app",
                "fixture.invalid",
                1433,
                None,
            )
            .into(),
            partition: SourcePartition::Target,
            source: DERIVED_DIAGNOSIS_SOURCE.into(),
            observation: SourceObservation::DerivedDiagnosis(Box::new(header)),
            continuity: SourceContinuity::Unverified,
        };
        let row = incident_record();
        let details = serde_json::to_value(&row).unwrap();
        let sha256 = digest(&serde_json::to_vec(&details).unwrap());
        let mut output = ProjectedRow::default();
        project(&TelemetryRecord::DerivedIncident(Box::new(row)), &source, &mut output).unwrap();
        let schema = derived::incidents(&[]).unwrap();
        schema.project(&output).unwrap();
        let value = |name| schema.fields().iter().find(|field| field.name == name).unwrap().value(&output).unwrap();
        assert_eq!(value("Details"), &details);
        assert_eq!(value("DetailSha256"), &Value::String(sha256));
        assert_eq!(value("DetailState"), "retained");
        assert_eq!(value("Revision"), "2");
        assert_eq!(value("OriginalIntervalFrom"), &Value::Null);
    }

    #[test]
    fn full_detail_limit_counts_serialized_bytes_including_the_container() {
        let overhead = serde_json::to_vec(&json!({"summary": ""})).unwrap().len();
        let summary = "x".repeat(MAX_DERIVED_RECORD_BYTES - overhead);
        assert!(detail_digest(&json!({"summary": summary})).is_ok());
        assert!(detail_digest(&json!({"summary": format!("{summary}x")})).is_err());
    }
}
