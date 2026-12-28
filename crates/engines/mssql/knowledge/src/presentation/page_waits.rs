//! A recorded incident is independent of current rows and retains only its authenticated original context.

use super::{PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest, PageWaitReport, line};
use culprit_check_kit::presentation::{
    request_labels, statement, text,
    work_summary::{OBSERVATION_DETAIL_CHARS, SourceQualification, Summary, render_summary},
};
use culprit_model::{
    i18n::Message,
    plan::{ActivityClient, DefinitionPayload},
    request_code::{CodePhase, RequestCode},
    t,
};

pub fn page_waits(report: &PageWaitReport, code_note: fn(&RequestCode) -> Message) -> String {
    render_summary(
        Summary {
            title: &report.title,
            summary: &report.summary,
            source: SourceQualification::Single { state: report.source_state, reason: report.source_reason.as_deref() },
            limitations: &report.limitations,
        },
        |out| {
            if let Some(incident) = &report.recorded_incident {
                recorded_incident(out, incident, code_note);
            }
            for entry in report.entries.iter().take(text::BRIEF_FINDING_LIMIT) {
                append_entry(out, entry, code_note);
            }
        },
    )
}

fn recorded_incident(out: &mut String, incident: &PageWaitRecordedIncident, code_note: fn(&RequestCode) -> Message) {
    line(out, &t!("view.page_waits.recorded.title"));
    line(
        out,
        &t!(
            "view.page_waits.recorded.context",
            at = statement::preview(&incident.observed_at),
            session = statement::preview(&incident.request.session.id),
            request = request_labels::optional(incident.request.request.as_ref().map(|request| request.id.as_str())),
            resource = statement::preview(&incident.resource.native.id)
        ),
    );
    append_statement_context(out, &incident.sql, incident.code.as_ref(), incident.client.as_ref(), code_note);
    line(out, &t!("view.page_waits.recorded.qualification"));
}

fn append_entry(out: &mut String, entry: &PageWaitExplanation, code_note: fn(&RequestCode) -> Message) {
    let title = t!(
        "evidence.cli.page_wait_entry",
        title = entry.title.as_str(),
        session = entry.request_key.session.id.as_str(),
        resource = entry.resource.native.id.as_str()
    );
    let Some(request) = &entry.recorded_request else {
        text::append_brief_titles(out, std::iter::once(title.as_str()));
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
    append_statement_context(&mut detail, &request.sql, request.code.as_ref(), request.client.as_ref(), code_note);
    text::append_brief_details(out, std::iter::once(detail.as_str()), OBSERVATION_DETAIL_CHARS);
}

fn append_statement_context(
    out: &mut String,
    sql: &DefinitionPayload,
    code: Option<&RequestCode>,
    client: Option<&ActivityClient>,
    code_note: fn(&RequestCode) -> Message,
) {
    if let Some(code) = code {
        line(out, &code_note(code).render());
    }
    if code.is_none_or(|code| code.batch().is_some() || code.phase == CodePhase::Running) {
        line(out, &statement::sql(Some(code.and_then(RequestCode::batch).unwrap_or(sql))));
    }
    if client.is_some() {
        line(out, &request_labels::client(client));
    }
}

pub mod wire {
    use super::{PageWaitExplanation, PageWaitRecordedIncident, PageWaitRecordedRequest};
    use culprit_check_kit::presentation::{
        activity::mask_activity_key,
        statement::{code_json, public_json_with as statement_json},
    };
    use culprit_model::{
        ActivityKey,
        disclosure::SqlDisclosure,
        hide_secrets,
        plan::{ActivityClient, DefinitionPayload},
        redact::redact_native_identity,
        request_code::RequestCode,
        t, without_secrets,
    };
    use serde_json::{Value, json};

    pub fn recorded_incident(incident: &PageWaitRecordedIncident, policy: SqlDisclosure) -> Value {
        let what = (&incident.sql, incident.code.as_ref());
        let mut context =
            recorded_context(&incident.observed_at, &incident.request, what, incident.client.as_ref(), policy);
        context["qualification"] = json!(t!("view.page_waits.recorded.qualification"));
        let mut resource = incident.resource.clone();
        redact_native_identity(&mut resource.native);
        context["resource"] = json!(resource);
        context
    }

    pub fn entry(entry: &PageWaitExplanation, policy: SqlDisclosure) -> Value {
        let mut resource = entry.resource.clone();
        redact_native_identity(&mut resource.native);
        let mut blocking = entry.blocking.clone();
        if !policy.allows_original() {
            blocking.basis = None;
            for context in &mut blocking.contexts {
                context.reference.evidence = None;
            }
        }
        let mut value = json!({
            "observation_key": without_secrets(&entry.observation_key).into_owned(),
            "request_key": mask_activity_key(&entry.request_key),
            "resource": resource,
            "blocking": blocking,
            "title": entry.title,
            "explanation": entry.explanation,
            "investigation": entry.investigation,
            "verify": entry.verify,
            "recorded_request": entry.recorded_request.as_ref().map(|request| recorded_request(request, policy)),
        });
        if let Some(task) = &entry.task {
            let mut task = task.clone();
            if !policy.allows_original() {
                hide_secrets([&mut task.task_address]);
            }
            value["task"] = json!(task);
        }
        value
    }

    fn recorded_request(request: &PageWaitRecordedRequest, policy: SqlDisclosure) -> Value {
        let what = (&request.sql, request.code.as_ref());
        let mut context =
            recorded_context(&request.observed_at, &request.request, what, request.client.as_ref(), policy);
        context["qualification"] = json!(t!("view.page_waits.recorded_request.qualification"));
        context
    }

    fn recorded_context(
        at: &str,
        request: &ActivityKey,
        (sql, code): (&DefinitionPayload, Option<&RequestCode>),
        client: Option<&ActivityClient>,
        policy: SqlDisclosure,
    ) -> Value {
        json!({
            "historical_context": true,
            "observed_at": at,
            "request": mask_activity_key(request),
            "statement": statement_json(sql, policy),
            "client": client.map(ActivityClient::shown),
            "code": code.map(|code| code_json(code, Some(policy))),
        })
    }
}
