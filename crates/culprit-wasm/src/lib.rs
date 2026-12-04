//! Pure operations over the existing models. JSON is the transport, never a second parser or DTO.
use culprit_core::{EngineId, Error, NativeLogLimits, Plan, Result};
use culprit_plans::{
    CompareContext, PortablePlan,
    admission::{BUILTIN_PLAN_FORMATS, PlanReadError, PlanReadStep, PlanRoster},
};
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::*;

/// The optional supplied engine selects the existing strict native parser; it is not source authority.
#[wasm_bindgen(js_name = parsePlanJson)]
pub fn parse_plan(input: &str, engine_json: &str) -> std::result::Result<String, String> {
    let roster = culprit_portable_roster::builtin_roster();
    let plans = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
    encode(parse_with_roster(input, engine_json, &plans, |_, _| {}).map_err(PlanReadError::into_error))
}

fn parse_with_roster(
    input: &str,
    engine_json: &str,
    plans: &PlanRoster<'_>,
    observe: impl FnMut(PlanReadStep, culprit_core::PlanPolicy),
) -> std::result::Result<Plan, PlanReadError> {
    let hint = decode::<Option<EngineId>>(engine_json)?;
    plans.parse(input, hint, observe)
}

#[wasm_bindgen(js_name = diffPlansJson)]
pub fn diff_plans(
    a_json: &str,
    name_a: &str,
    b_json: &str,
    name_b: &str,
    context_json: &str,
) -> std::result::Result<String, String> {
    encode(diff_with_roster(a_json, name_a, b_json, name_b, context_json, &culprit_portable_roster::builtin_roster()))
}

fn diff_with_roster(
    a_json: &str,
    name_a: &str,
    b_json: &str,
    name_b: &str,
    context_json: &str,
    roster: &culprit_core::Roster,
) -> Result<culprit_plans::PlanDiff> {
    let plans = PlanRoster::new(roster, BUILTIN_PLAN_FORMATS);
    let a = PortablePlan::from_wire(a_json).map_err(PlanReadError::into_error)?;
    let b = PortablePlan::from_wire(b_json).map_err(PlanReadError::into_error)?;
    // This legacy transport field carries no source association. Validate its shape without borrowing
    // its statistics for either plan.
    let _: CompareContext = decode(context_json)?;
    a.require_header()?;
    b.require_header()?;
    let a = decode_browser_plan(a, &plans)?;
    let b = decode_browser_plan(b, &plans)?;
    let [view_a, view_b] = plans.open_pair(&a, &b)?;
    culprit_plans::compare_plans_in(view_a, name_a, view_b, name_b, culprit_plans::CompareCatalogs::default(), roster)
}

#[wasm_bindgen(js_name = parseDeadlockJson)]
pub fn parse_deadlock(input: &str) -> std::result::Result<String, String> {
    encode(culprit_plans::parse_deadlocks(input))
}

/// Decode a binary SQL Server Extended Events (.xel) buffer within explicit or default bounds.
/// XML text is refused on this route so binary session-clock framing stays distinct from XML exports.
#[wasm_bindgen(js_name = parseXelJson)]
pub fn parse_xel(input: &[u8], limits_json: &str) -> std::result::Result<String, String> {
    let run = || {
        let limits = decode::<Option<NativeLogLimits>>(limits_json)?.unwrap_or_else(NativeLogLimits::portable_events);
        culprit_plans::parse_xel_events(input, limits)
    };
    encode(run())
}

/// Decode exported SQL Server Extended Events XML (`<events>`, `<RingBufferTarget>`, or `<event>`) within bounds.
/// Binary .xel files are refused on this route.
#[wasm_bindgen(js_name = parseExtendedEventsXmlJson)]
pub fn parse_extended_events_xml(input: &[u8], limits_json: &str) -> std::result::Result<String, String> {
    let run = || {
        let limits = decode::<Option<NativeLogLimits>>(limits_json)?.unwrap_or_else(NativeLogLimits::portable_events);
        culprit_plans::parse_extended_events_xml(input, limits)
    };
    encode(run())
}

#[wasm_bindgen(js_name = exportPlanJson)]
pub fn export_plan(
    plan_json: &str,
    title: &str,
    format_json: &str,
    options_json: &str,
    exported_at: &str,
) -> std::result::Result<String, String> {
    encode(export_with_roster(
        plan_json,
        title,
        format_json,
        options_json,
        exported_at,
        &culprit_portable_roster::builtin_roster(),
    ))
}

fn export_with_roster(
    plan_json: &str,
    title: &str,
    format_json: &str,
    options_json: &str,
    exported_at: &str,
    roster: &culprit_core::Roster,
) -> Result<culprit_core::export::ExportFile> {
    let plans = PlanRoster::new(roster, BUILTIN_PLAN_FORMATS);
    let plan = PortablePlan::from_wire(plan_json).map_err(PlanReadError::into_error)?;
    let format = decode(format_json)?;
    let options = decode(options_json)?;
    let plan = decode_browser_plan(plan, &plans)?;
    let view = plans.open(&plan)?;
    culprit_plans::export::export_plan_in(view, title, format, &options, exported_at)
}

fn decode_browser_plan(input: PortablePlan<'_>, plans: &PlanRoster<'_>) -> Result<Plan> {
    plans.decode_preflighted(input, |_, _| {}).map_err(PlanReadError::into_error)
}

fn decode<T: DeserializeOwned>(input: &str) -> Result<T> {
    if input.len() > culprit_plans::MAX_PLAN_BYTES {
        return Err(Error::invalid(culprit_core::t!(
            "engine.plans.too_large",
            size = (input.len() / (1024 * 1024)).to_string()
        )));
    }
    // The browser wrapper serializes typed arguments. Those coordinates describe generated JSON.
    serde_json::from_str(input).map_err(|error| Error::invalid(culprit_plans::json_parse_message(&error, None)))
}

// Serde's existing Result representation preserves the complete Core Error, including code/hint/detail.
// A genuine transport-serialization failure is a bindgen exception, never a fabricated successful result.
fn encode<T: Serialize>(result: Result<T>) -> std::result::Result<String, String> {
    serde_json::to_string(&result).map_err(|_| culprit_core::t!("plans.parse.encode_wasm"))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod plan_fixture;
