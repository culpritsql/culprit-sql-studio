//! Pure operations over the existing models. JSON is the transport, never a second parser or DTO.
use culprit_model::plan::{NativeLogLimits, PlanReadError, PlanReadStep, PlanRegistration, WireDepth, WireShape};
use culprit_model::{EngineId, Error, PlanPolicy, Result, t};
use culprit_plans::{CompareCatalogs, CompareContext, PlanScope, PlanSource};
use culprit_portable_roster::{AnyNativePlan, BuiltinPlan, ExtendedEventsBatch, PLAN_REGISTRATIONS};
use serde::{Serialize, de::DeserializeOwned};
use wasm_bindgen::prelude::*;

type Registrations = [PlanRegistration<AnyNativePlan, ExtendedEventsBatch>];

fn plan_scope(registrations: &Registrations) -> PlanScope<'_, AnyNativePlan, ExtendedEventsBatch> {
    PlanScope { registrations, admission: None }
}

/// The optional hint selects the strict native parser; it is not source authority.
#[wasm_bindgen(js_name = parsePlanJson)]
pub fn parse_plan(input: &str, engine_json: &str) -> std::result::Result<String, String> {
    let run = || {
        let plan = parse_with_registrations(input, engine_json, PLAN_REGISTRATIONS, |_, _| {})
            .map_err(PlanReadError::into_error)?;
        let policy = plan_scope(PLAN_REGISTRATIONS).open(&plan)?.policy();
        Ok((plan, policy))
    };
    encode_presented(run())
}

fn parse_with_registrations(
    input: &str,
    engine_json: &str,
    registrations: &Registrations,
    observe: impl FnMut(PlanReadStep, &'static PlanPolicy),
) -> std::result::Result<BuiltinPlan, PlanReadError> {
    let hint = decode::<Option<EngineId>>(engine_json)?;
    let source = hint.as_ref().map_or(PlanSource::Detect, PlanSource::Hint);
    culprit_plans::read_plan_in(input, source, true, plan_scope(registrations), observe)
}

#[wasm_bindgen(js_name = diffPlansJson)]
pub fn diff_plans(
    a_json: &str,
    name_a: &str,
    b_json: &str,
    name_b: &str,
    context_json: &str,
) -> std::result::Result<String, String> {
    encode(diff_with_registrations(a_json, name_a, b_json, name_b, context_json, PLAN_REGISTRATIONS))
}

fn diff_with_registrations(
    a_json: &str,
    name_a: &str,
    b_json: &str,
    name_b: &str,
    context_json: &str,
    registrations: &Registrations,
) -> Result<culprit_plans::PlanDiff> {
    let a = saved_shape(a_json)?;
    let b = saved_shape(b_json)?;
    // Validate the legacy transport field without lending its unassociated statistics to either plan.
    let _: CompareContext = decode(context_json)?;
    a.check_companion()?;
    b.check_companion()?;
    let scope = plan_scope(registrations);
    let a = a.decode_input_in(&scope, None)?;
    let b = b.decode_input_in(&scope, None)?;
    let a = culprit_plans::finish_in(a, scope)?;
    let b = culprit_plans::finish_in(b, scope)?;
    culprit_plans::compare_in((&a, name_a), (&b, name_b), CompareCatalogs::default(), scope)
}

#[wasm_bindgen(js_name = parseDeadlockJson)]
pub fn parse_deadlock(input: &str) -> std::result::Result<String, String> {
    let parsed = culprit_plans::deadlocks::parse_in_with_policy(input, None, plan_scope(PLAN_REGISTRATIONS));
    encode_presented(parsed.map(|(batch, policy)| (batch, *policy)))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialEventLimits {
    input_bytes: Option<usize>,
    record_bytes: Option<usize>,
    field_bytes: Option<usize>,
    records: Option<usize>,
}

fn decode_event_limits(limits_json: &str) -> Result<NativeLogLimits> {
    let defaults = NativeLogLimits::portable_events();
    let Some(partial) = decode::<Option<PartialEventLimits>>(limits_json)? else {
        return Ok(defaults);
    };
    Ok(NativeLogLimits {
        input_bytes: partial.input_bytes.unwrap_or(defaults.input_bytes),
        record_bytes: partial.record_bytes.unwrap_or(defaults.record_bytes),
        field_bytes: partial.field_bytes.unwrap_or(defaults.field_bytes),
        records: partial.records.unwrap_or(defaults.records),
    })
}

/// Decode a binary SQL Server Extended Events (.xel) buffer within explicit or default bounds.
/// XML text is refused on this route so binary session-clock framing stays distinct from XML exports.
#[wasm_bindgen(js_name = parseXelJson)]
pub fn parse_xel(input: &[u8], limits_json: &str) -> std::result::Result<String, String> {
    parse_events("xel", input, limits_json)
}

/// Decode exported SQL Server Extended Events XML (`<events>`, `<RingBufferTarget>`, or `<event>`) within bounds.
/// Binary .xel files are refused on this route.
#[wasm_bindgen(js_name = parseExtendedEventsXmlJson)]
pub fn parse_extended_events_xml(input: &[u8], limits_json: &str) -> std::result::Result<String, String> {
    parse_events("xml", input, limits_json)
}

fn parse_events(tag: &str, input: &[u8], limits_json: &str) -> std::result::Result<String, String> {
    let run = || {
        let limits = decode_event_limits(limits_json)?;
        let (batch, policy) =
            culprit_plans::events::parse_in_with_policy(tag, input, &limits, plan_scope(PLAN_REGISTRATIONS))?;
        Ok((batch, *policy))
    };
    encode_presented(run())
}

#[wasm_bindgen(js_name = exportPlanJson)]
pub fn export_plan(
    plan_json: &str,
    title: &str,
    format_json: &str,
    options_json: &str,
    exported_at: &str,
) -> std::result::Result<String, String> {
    encode(export_with_registrations(plan_json, title, format_json, options_json, exported_at, PLAN_REGISTRATIONS))
}

fn export_with_registrations(
    plan_json: &str,
    title: &str,
    format_json: &str,
    options_json: &str,
    exported_at: &str,
    registrations: &Registrations,
) -> Result<culprit_model::plan::ExportFile> {
    let plan = saved_shape(plan_json)?;
    let format = decode(format_json)?;
    let options = decode(options_json)?;
    let scope = plan_scope(registrations);
    let plan = culprit_plans::finish_in(plan.decode_input_in(&scope, None)?, scope)?;
    culprit_plans::export_plan_in(&plan, title, format, &options, exported_at, scope)
}

fn saved_shape(input: &str) -> Result<WireShape<'_>> {
    WireShape::structure(input.as_bytes(), WireDepth::Saved, false)
}

fn decode<T: DeserializeOwned>(input: &str) -> Result<T> {
    if input.len() > culprit_plans::MAX_PLAN_BYTES {
        return Err(Error::invalid(t!("engine.plans.too_large", size = (input.len() / (1024 * 1024)).to_string())));
    }
    // The browser wrapper serializes typed arguments. Those coordinates describe generated JSON.
    serde_json::from_str(input).map_err(|error| Error::invalid(culprit_plans::json_parse_message(&error, None)))
}

/// Serialize the complete Result directly so the browser ABI retains the model's field order.
fn encode_presented<T: Serialize>(result: Result<(T, PlanPolicy)>) -> std::result::Result<String, String> {
    let presented = result.and_then(|(value, policy)| {
        let target = culprit_model::AdvicePresentation::granted_for(policy);
        culprit_model::present_json_string(&Ok::<_, Error>(value), target)
    });
    match presented {
        Ok(json) => Ok(json),
        Err(error) => encode::<()>(Err(error)),
    }
}

// Serde's existing Result representation preserves the complete model Error, including code/hint/detail.
// A genuine transport-serialization failure is a bindgen exception, never a fabricated successful result.
fn encode<T: Serialize>(result: Result<T>) -> std::result::Result<String, String> {
    serde_json::to_string(&result).map_err(|_| t!("plans.parse.encode_wasm"))
}

#[cfg(test)]
mod tests;
