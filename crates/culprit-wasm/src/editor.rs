//! Offline editor operations use the same registered grammars as the native plan readers.
use super::{PLAN_REGISTRATIONS, PlanPolicy, Result, decode, encode};
use culprit_model::{EngineRefusal, sql};
use wasm_bindgen::prelude::*;

fn editor_policy(engine: &str) -> Result<&'static PlanPolicy> {
    PLAN_REGISTRATIONS
        .iter()
        .find(|registration| registration.id.as_str() == engine)
        .map(|registration| registration.policy)
        .ok_or_else(|| EngineRefusal::unknown(engine).into())
}

/// The offline viewer never executes SQL. The host's write preference affects only the editor affordance.
#[wasm_bindgen(js_name = prepareEditorSqlJson)]
pub fn prepare_editor_sql(engine: &str, text: &str, show_writes: bool) -> std::result::Result<String, String> {
    encode(editor_policy(engine).map(|policy| {
        sql::prepare_editor_sql(text, policy.grammar, |statement| {
            show_writes || is_read_shape(statement, policy.grammar)
        })
    }))
}

fn is_read_shape(statement: &str, grammar: &culprit_model::GrammarProfile) -> bool {
    let verb =
        sql::main_statement(statement, grammar).split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or_default();
    ["select", "values", "explain"].iter().any(|read| verb.eq_ignore_ascii_case(read))
}

#[wasm_bindgen(js_name = prepareCapturedQueryJson)]
pub fn prepare_captured_query(
    engine: &str,
    text: &str,
    parameters: Option<String>,
    compiled: Option<String>,
) -> std::result::Result<String, String> {
    encode(
        editor_policy(engine)
            .map(|policy| sql::prepare_captured_query(policy, text, parameters.as_deref(), compiled.as_deref())),
    )
}

#[wasm_bindgen(js_name = editorPreviewJson)]
pub fn editor_preview(engine: &str, options_json: &str) -> std::result::Result<String, String> {
    encode(editor_policy(engine).and_then(|policy| {
        let options = decode(options_json)?;
        Ok(sql::unfiltered_editor_preview(policy.grammar, &options))
    }))
}

#[cfg(test)]
mod tests;
