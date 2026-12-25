//! What a case says, for an incident and for a finding alike.

use super::*;
use culprit_checks::{blocking::code_note, case::words};
use culprit_model::{EngineId, i18n::Message, plan::DefinitionPayload, t};
use culprit_protocol::derived_diagnosis::{
    DerivedCase,
    participants::{DerivedParticipant, DerivedStatement},
};

pub(super) fn case(engine: &EngineId, answer: &DerivedCase) -> String {
    let mut output = String::new();
    append_case(&mut output, engine, answer);
    output.trim_start().to_owned()
}

/// Who took part with what, who waited for whom, and what else is responsible.
pub(super) fn append_case(output: &mut String, engine: &EngineId, answer: &DerivedCase) {
    let case = &answer.participants;
    append(output, sentences(&words::confidence(&answer.confidence)));
    let impact = words::impact(&answer.impact);
    if !impact.is_empty() {
        append(output, sentences(&impact));
    }
    for part in &case.parts {
        append(output, sentences(&words::responsible_part(part, case)));
    }
    for participant in &case.entries {
        append_participant(output, engine, participant);
    }
    for edge in &case.edges {
        append(output, sentences(&words::wait(edge, case)));
    }
    for wait in &case.shared_waits {
        append(output, sentences(&[words::shared_wait(wait)]));
    }
    for claim in &answer.claims {
        append(output, sentences(&[words::claim(claim)]));
    }
}

pub(super) fn append_participant(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let who = [words::who(participant)];
    let part = words::part_in_case(participant);
    append(output, t!("incident.cli.participant", who = sentences(&who), part = sentences(&part)));
    // What only the query history knows ran in many sessions, so there is no single client to name.
    if participant.actor.is_some() {
        append_client(output, engine, participant);
    }
    for seen in &participant.sightings {
        append_detail(output, sentences(&words::sighting(seen)));
    }
    for known in &participant.statements {
        append_detail(output, sentences(&words::statement(known)));
        append_statement(output, known.statement());
    }
    for narrowing in &participant.narrowed {
        append_detail(output, sentences(&[words::narrowed(narrowing)]));
        for statement in &narrowing.statements {
            append_statement(output, statement);
        }
    }
    if let Some(reason) = &participant.unproven {
        append_detail(output, sentences(&[words::unproven(reason)]));
    }
}

fn append_client(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let (library, process) = (participant.client_library.as_deref(), participant.client_process_id.as_deref());
    if participant.client.is_none() && library.is_none() && process.is_none() {
        append_detail(output, t!("incident.cli.caller_unavailable"));
        return;
    }
    append_detail(output, request_labels::client(participant.client.as_ref()));
    let step = |client| culprit_core::telemetry::SessionNativeContext::reported_agent_step(engine, client);
    if let Some(step) = participant.client.as_ref().and_then(step) {
        append_detail(
            output,
            t!("incident.cli.caller_agent_step", job = preview(&step.job_id), step = preview(&step.step_id)),
        );
    }
    append_detail(
        output,
        t!(
            "incident.cli.caller_session",
            library = request_labels::optional(library),
            process = request_labels::optional(process)
        ),
    );
}

fn append_statement(output: &mut String, known: &DerivedStatement) {
    if let Some(found) = &known.history {
        append_detail(output, sentences(&words::in_history(found)));
    }
    match &known.code {
        // The label says that the text isn't one statement.
        Some(code) if !known.sql.is_available() => {
            append_detail(output, preview(&code_note(code).render()));
            if let Some(batch) = code.batch() {
                append_sql(output, batch);
            }
        }
        _ => append_sql(output, &known.sql),
    }
}

/// The stored text has no values any more. A long one is cut at its end and not left out, because it is what a reader
/// looks for.
fn append_sql(output: &mut String, sql: &DefinitionPayload) {
    let shown = match sql {
        DefinitionPayload::Available { text, .. } => {
            let text = format::text_excerpt(&format::terminal_text(text), OBSERVATION_DETAIL_CHARS);
            t!("evidence.cli.page_holders.sql", sql = text)
        }
        DefinitionPayload::Unavailable { .. } => statement::sql(Some(sql)),
    };
    append_detail(output, shown);
}

pub(super) fn append(output: &mut String, line: String) {
    output.push('\n');
    output.push_str(&line);
}

/// A line about the participant above it.
fn append_detail(output: &mut String, line: String) {
    output.push_str("\n  ");
    output.push_str(&line);
}

fn sentences(messages: &[Message]) -> String {
    messages.iter().map(|message| preview(&message.render())).collect::<Vec<_>>().join(" ")
}

pub(super) fn preview(text: &str) -> String {
    culprit_model::format::escaped_preview(text, OBSERVATION_DETAIL_CHARS).text
}
