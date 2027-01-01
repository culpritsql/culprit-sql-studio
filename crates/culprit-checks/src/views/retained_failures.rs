//! Coverage and reporting shared by retained native log families.
use culprit_check_kit::sections::{
    SectionTitle,
    failures::{NativeFailureBuffer, RecordedFailure},
};
use culprit_model::{
    Engine, Error, Result, SourceOutcome, SourceState, derived_diagnosis::DerivedClaimKind, format, locate_error,
    message, plan::DefinitionPayload, t,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedParticipant, DerivedParticipants, DerivedStatement, DerivedWhen},
    },
};
use culprit_protocol::{DiagnosticInputQualification, reports::retained_failure_report::RetainedFailureReport};

pub const REPORT_TITLE: SectionTitle = SectionTitle::new(culprit_model::catalog_key!("view.native_failures.title"));

pub fn explain<Source>(
    evidence: &dyn NativeFailureBuffer<'_>,
    source: Option<&SourceOutcome>,
    input: DiagnosticInputQualification<Source>,
) -> Result<RetainedFailureReport<Source>> {
    let buffer = evidence.source();
    if !evidence.is_valid() || !buffer.accepts(source) {
        return Err(locate_error!(Error::invalid(t!("view.native_failures.invalid_capture"))));
    }
    let limitations = buffer.limitations(
        vec![
            message!("view.native_failures.limit.coverage").into(),
            message!("view.native_failures.limit.attribution").into(),
            message!("view.native_failures.limit.messages").into(),
        ],
        evidence.limitations(),
        source,
    );
    let count = format::count(buffer.count as f64);
    let summary = if buffer.count == 0 {
        t!("view.native_failures.summary.empty")
    } else if source.is_some_and(|source| source.state == SourceState::Partial) {
        t!("view.native_failures.summary.part", n = buffer.count, count = count)
    } else {
        t!("view.native_failures.summary.retained", n = buffer.count, count = count)
    };
    Ok(RetainedFailureReport::new(input, source, REPORT_TITLE.display(), summary, limitations, evidence.entries()))
}

/// What the incident of one failure says. Its position selects the explanation, even when delivery reordered the rows.
pub fn incident<Source>(
    failed: &RecordedFailure<'_>,
    report: RetainedFailureReport<Source>,
    owner: Engine,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation> {
    let Some(entry) = report.entries.iter().find(|entry| entry.position == failed.position) else {
        return Ok(IncidentExplanation::default());
    };
    let mut explanation =
        IncidentExplanation::words(DerivedClaimKind::Observed, &entry.explanation, &entry.investigation, &entry.verify)
            .with_victim(&entry.title);
    explanation.add_limits(report.limitations);
    if let Some(graph) = &failed.deadlock {
        explanation.participants = crate::deadlocks::taking_part([graph], owner, receipt)?;
    }
    if let Some(failed) = who_failed(failed, receipt) {
        add_failed(&mut explanation.participants, failed)?;
    }
    Ok(explanation)
}

/// `None` if the log says neither what failed nor whose client it was.
fn who_failed(failed: &RecordedFailure<'_>, receipt: &DiagnosticEvidenceRef) -> Option<DerivedParticipant> {
    let client = failed.client.filter(|client| {
        [&client.application, &client.user, &client.host].into_iter().flatten().any(|value| !value.trim().is_empty())
    });
    let sql = failed.statement?;
    let has_sql = matches!(sql, DefinitionPayload::Available { text, .. } if !text.trim().is_empty());
    (has_sql || client.is_some()).then(|| {
        let statement = DerivedStatement::new(sql.clone());
        DerivedParticipant::without_session(statement, DerivedWhen::Unknown, client.cloned(), receipt.clone())
    })
}

/// The one that failed is the victim of the deadlock, if the graph names a single one. The graph has its session.
fn add_failed(taken: &mut DerivedParticipants, failed: DerivedParticipant) -> Result<()> {
    let mut victims = taken.entries.iter_mut().filter(|entry| entry.is_victim());
    let (Some(victim), None) = (victims.next(), victims.next()) else { return taken.add(failed).map(drop) };
    if victim.client.is_none() {
        victim.client = failed.client;
    }
    if victim.statements.is_empty() {
        victim.statements = failed.statements;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
