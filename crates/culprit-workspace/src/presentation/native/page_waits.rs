//! A recorded incident is independent of current rows and retains only its authenticated original context.
use super::{SourceQualification, Summary, blocking::line, render_summary, request_labels, statement};
use crate::reports::mssql::{PageWaitExplanation, PageWaitRecordedIncident, PageWaitReport};
use culprit_checks::blocking::code_note;
use culprit_model::{
    plan::{ActivityClient, DefinitionPayload},
    request_code::{CodePhase, RequestCode},
    t,
};

pub fn page_waits(report: &PageWaitReport) -> String {
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |text| {
            if let Some(incident) = &report.recorded_incident {
                recorded_incident(text, incident);
            }
            for entry in report.entries.iter().take(crate::presentation::text::BRIEF_FINDING_LIMIT) {
                append_entry(text, entry);
            }
        },
    )
}

fn recorded_incident(text: &mut String, incident: &PageWaitRecordedIncident) {
    line(text, &t!("view.page_waits.recorded.title"));
    line(
        text,
        &t!(
            "view.page_waits.recorded.context",
            at = statement::preview(&incident.observed_at),
            session = statement::preview(&incident.request.session.id),
            request = request_labels::optional(incident.request.request.as_ref().map(|request| request.id.as_str())),
            resource = statement::preview(&incident.resource.native.id)
        ),
    );
    append_statement_context(text, &incident.sql, incident.code.as_ref(), incident.client.as_ref());
    line(text, &t!("view.page_waits.recorded.qualification"));
}

fn append_entry(text: &mut String, entry: &PageWaitExplanation) {
    let title = t!(
        "evidence.cli.page_wait_entry",
        title = entry.title.as_str(),
        session = entry.request_key.session.id.as_str(),
        resource = entry.resource.native.id.as_str()
    );
    let Some(request) = &entry.recorded_request else {
        crate::presentation::text::append_brief_titles(text, std::iter::once(title.as_str()));
        return;
    };
    let mut detail = statement::preview(&title);
    line(&mut detail, &t!("view.page_waits.recorded_request.title"));
    line(
        &mut detail,
        &t!(
            "view.page_waits.recorded_request.context",
            at = statement::preview(&request.observed_at),
            session = statement::preview(&request.request.session.id),
            request = request_labels::optional(request.request.request.as_ref().map(|request| request.id.as_str()))
        ),
    );
    // Qualify the earlier context before any optional client text can reach the common output ceiling.
    line(&mut detail, &t!("view.page_waits.recorded_request.qualification"));
    append_statement_context(&mut detail, &request.sql, request.code.as_ref(), request.client.as_ref());
    crate::presentation::text::append_brief_details(
        text,
        std::iter::once(detail.as_str()),
        super::OBSERVATION_DETAIL_CHARS,
    );
}

fn append_statement_context(
    text: &mut String,
    sql: &DefinitionPayload,
    code: Option<&RequestCode>,
    client: Option<&ActivityClient>,
) {
    if let Some(code) = code {
        line(text, &code_note(code).render());
    }
    if code.is_none_or(|code| code.batch().is_some() || code.phase == CodePhase::Running) {
        line(text, &statement::sql(Some(code.and_then(RequestCode::batch).unwrap_or(sql))));
    }
    if client.is_some() {
        line(text, &request_labels::client(client));
    }
}

#[cfg(test)]
mod tests;
