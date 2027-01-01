//! What a case says, for an incident and for a finding alike.

use super::*;
use culprit_checks::{blocking::code_note, case::words};
use culprit_model::{EngineId, i18n::Message, plan::DefinitionPayload, t};
use culprit_protocol::{
    activity::CodePhase,
    blocking::LiveShortage,
    derived_diagnosis::{
        DerivedCase,
        participants::{DerivedParticipant, DerivedStatement},
    },
};

pub(super) fn case(engine: &EngineId, answer: &DerivedCase) -> String {
    let mut output = String::new();
    append_case(&mut output, engine, answer);
    output.trim_start().to_owned()
}

/// Something that sessions wait for right now because there isn't enough of it, and who has it.
pub fn live_shortage(engine: &EngineId, shortage: &LiveShortage) -> String {
    let mut output = preview(&shortage.headline);
    if let Some(headline) = &shortage.case.headline {
        append(&mut output, sentences(&[headline.message()]));
    }
    append_case(&mut output, engine, &shortage.case);
    for said in shortage.notes.iter().chain(&shortage.advice) {
        append(&mut output, preview(said));
    }
    output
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
    for said in answer.machines.iter().flat_map(|machines| &machines.said) {
        append(output, preview(said));
    }
    for claim in &answer.claims {
        append(output, sentences(&[words::claim(claim)]));
    }
}

pub(super) fn append_participant(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let who = [words::who(participant)];
    let part = words::part_in_case(participant);
    append(output, t!("incident.cli.participant", who = sentences(&who), part = sentences(&part)));
    // What only the query history knows ran in many sessions, so there is no single client to name. The log of a server can
    // have the one run that this happened to, and then it says who asked for it.
    if participant.actor.is_some() || participant.client.is_some() {
        append_client(output, engine, participant);
    }
    for seen in &participant.sightings {
        append_detail(output, sentences(&words::sighting(seen)));
    }
    for known in &participant.statements {
        append_detail(output, sentences(&words::statement(known, participant)));
        append_statement(output, known.statement());
    }
    for narrowing in &participant.narrowed {
        append_detail(output, sentences(&words::narrowing(narrowing)));
        for statement in &narrowing.statements {
            append_statement(output, statement);
        }
    }
    for gap in words::gaps(participant) {
        append_detail(output, sentences(&gap));
    }
}

fn append_client(output: &mut String, engine: &EngineId, participant: &DerivedParticipant) {
    let (library, process) = (participant.client_library.as_deref(), participant.client_process_id.as_deref());
    if participant.client.is_none() && library.is_none() && process.is_none() {
        append_detail(output, t!("incident.cli.caller_unavailable"));
        return;
    }
    append_detail(output, request_labels::client(participant.client.as_ref()));
    let step = |client| culprit_core::own_policies(engine).jobs.and_then(|jobs| (jobs.reported_client_step)?(client));
    if let Some((job_id, step_id)) = participant.client.as_ref().and_then(step) {
        append_detail(output, t!("incident.cli.caller_agent_step", job = preview(&job_id), step = preview(&step_id)));
    }
    // Only a session can say these two.
    if participant.actor.is_none() {
        return;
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
    let (around, instead) = match &known.code {
        Some(code) if code.phase == CodePhase::Running => (Some(code), None),
        code => (None, code.as_ref().filter(|_| !known.sql.is_available())),
    };
    // The label names the procedure around the statement, or says that the text isn't one statement.
    if let Some(code) = around.or(instead) {
        append_detail(output, preview(&code_note(code).render()));
    }
    match instead {
        Some(code) => code.batch().into_iter().for_each(|batch| append_sql(output, batch)),
        None => append_sql(output, &known.sql),
    }
}

/// The stored text has no values any more. A long one is cut at its end and not left out, because it is what a reader
/// looks for.
fn append_sql(output: &mut String, sql: &DefinitionPayload) {
    let shown = match sql.shown_text() {
        Some(text) => {
            t!("evidence.cli.page_holders.sql", sql = lines(&text))
        }
        None => statement::sql(Some(sql)),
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

pub(super) fn sentences(messages: &[Message]) -> String {
    messages.iter().map(|message| preview(&message.render())).collect::<Vec<_>>().join(" ")
}

/// SQL, or advice in paragraphs: its line breaks stay.
pub(super) fn lines(text: &str) -> String {
    format::terminal_excerpt(text, OBSERVATION_DETAIL_CHARS).text
}

pub(super) fn preview(text: &str) -> String {
    culprit_model::format::escaped_preview(text, OBSERVATION_DETAIL_CHARS).text
}
