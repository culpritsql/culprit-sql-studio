//! Registered codecs read native plan documents. Analysis and presentation work over Model's checked wire pair.

use culprit_model::plan::{
    Claim, CodecRegistration, ContributionInput, MAX_PLAN_DEPTH, NativePlanFacts, PlanRegistration, PlanViewContext,
    PlanWire, Probe, WireDepth, WireShape,
};
use culprit_model::{EngineId, EngineOwners, EngineRefusal, Error, PlanPolicy, Result, format, message, t};
use std::collections::BTreeMap;

pub mod admission;
mod compare;
pub mod deadlocks;
pub mod events;
pub mod export;
pub mod insights;
pub mod plan_compare;
pub mod plan_diff;
pub mod redact;
pub mod view;

pub use admission::PlanScope;
pub use culprit_model::plan::{PlanReadError, PlanReadStep, json_parse_message};
pub use export::{export_diff_in, export_plan_in, format_plan_tree_in};
pub use plan_compare::{CompareCatalog, CompareCatalogs, Scenario, ScenarioKind};
pub use plan_diff::{
    ChangeKind, NodeMatch, PlanChange, PlanDiff, PlanDiffOutcome, PlanDiffVerdict, PlanRegion, plan_cost_basis,
    what_differs_in,
};
pub use redact::{plan_for_profile, plan_in};

pub use culprit_model::plan::MAX_PLAN_BYTES;

/// A UTF-16 plan can use two bytes per source character.
pub const MAX_ENCODED_PLAN_BYTES: usize = MAX_PLAN_BYTES * 2;
/// Plan text from a file, with the provenance needed to report source positions.
#[derive(Debug)]
pub struct DecodedPlan {
    text: String,
    transformed: bool,
}

impl DecodedPlan {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Read a decoded file with its admitted parser, preserving its error-position policy.
    pub fn parse_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
        &self,
        scope: PlanScope<'_, F, E>,
    ) -> Result<PlanWire<F>> {
        read_plan_in(&self.text, PlanSource::Detect, !self.transformed, scope, |_, _| {})
            .map_err(PlanReadError::into_error)
    }
}

/// Decode a plan file: UTF-8 (with or without a byte-order mark) or UTF-16 with a byte-order mark, which is how SSMS
/// saves .sqlplan files. A UTF-16 file's XML declaration is rewritten to say UTF-8, which the text now is.
pub fn decode(bytes: &[u8]) -> Result<DecodedPlan> {
    if bytes.len() > MAX_ENCODED_PLAN_BYTES {
        return Err(too_large(bytes.len()));
    }
    let utf16 = |units: Vec<u16>| {
        String::from_utf16(&units)
            .map(|text| XML_ENCODINGS.iter().fold(text, |text, &(old, new)| text.replacen(old, new, 1)))
            .map_err(|_| Error::invalid(t!("engine.plans.bad_utf16")))
    };
    let (text, transformed) = match bytes {
        [0xFF, 0xFE, rest @ ..] => {
            (utf16(rest.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect())?, true)
        }
        [0xFE, 0xFF, rest @ ..] => {
            (utf16(rest.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect())?, true)
        }
        [0xEF, 0xBB, 0xBF, rest @ ..] => (text(rest)?, true),
        _ => (text(bytes)?, false),
    };
    Ok(DecodedPlan { text, transformed })
}

fn text(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| Error::invalid(t!("engine.plans.not_text")).with_hint(t!("engine.plans.not_text_hint")))
}

const XML_ENCODINGS: [(&str, &str); 2] =
    [("encoding=\"utf-16\"", "encoding=\"utf-8\""), ("encoding='utf-16'", "encoding='utf-8'")];

#[derive(Clone, Copy)]
pub enum PlanSource<'a> {
    Detect,
    Hint(&'a EngineId),
    Retained(&'a EngineId),
    /// A cache definition with no independent native statement selector.
    CachedDefinition(&'a EngineId),
}

impl PlanSource<'_> {
    fn expected(&self) -> Option<&EngineId> {
        match self {
            Self::Detect => None,
            Self::Hint(id) | Self::Retained(id) | Self::CachedDefinition(id) => Some(id),
        }
    }
}

pub struct DetectedFormat {
    pub tag: &'static str,
    pub owner: EngineId,
}

pub type NamedPlan<'a, F> = (&'a PlanWire<F>, &'a str);

enum Selected<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> {
    Saved(WireShape<'a>),
    Native(&'a PlanRegistration<F, E>, &'static CodecRegistration<F>),
}

fn selected<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    probe: &Probe<'a>,
    source: PlanSource<'_>,
    scope: PlanScope<'a, F, E>,
) -> std::result::Result<Option<Selected<'a, F, E>>, PlanReadError> {
    if probe.is_saved_plan() {
        let wire = WireShape::structure(probe.document.as_bytes(), WireDepth::Import, probe.positioned)?;
        wire.check_companion()?;
        return Ok(Some(Selected::Saved(wire)));
    }
    let mut candidates: Vec<_> =
        scope.registrations.iter().flat_map(|owner| owner.codecs.iter().map(move |codec| (owner, codec))).collect();
    candidates.sort_by_key(|(_, codec)| codec.priority);
    let mut shared = None;
    for (owner, registration) in candidates {
        let claim = (registration.detect)(probe)?;
        match claim {
            Claim::NoMatch => continue,
            Claim::Match => {
                (registration.preflight)(probe).map_err(|error| unreadable(registration, error))?;
                return Ok(Some(Selected::Native(owner, registration)));
            }
            Claim::Shared(group) => {
                if shared.is_none() {
                    shared = Some((owner, registration, group));
                }
                if shared.is_some_and(|(_, _, first_group)| group == first_group) && source.expected() == Some(owner.id)
                {
                    (registration.preflight)(probe).map_err(|error| unreadable(registration, error))?;
                    return Ok(Some(Selected::Native(owner, registration)));
                }
            }
        }
    }
    if let Some((owner, registration, _)) = shared {
        (registration.preflight)(probe).map_err(|error| unreadable(registration, error))?;
        return Ok(Some(Selected::Native(owner, registration)));
    }
    Ok(None)
}

pub fn detect_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    text: &str,
    source: PlanSource<'_>,
    original_input: bool,
    scope: PlanScope<'_, F, E>,
) -> std::result::Result<Option<DetectedFormat>, PlanReadError> {
    check_input_size(text)?;
    let cleaned = clean(text);
    let probe = prepare(text, &cleaned, original_input, scope)?;
    if probe.is_saved_plan() {
        // Detection identifies the format. The saved reader checks its fields before admission.
        let Some(owner) = probe.saved_owner() else { return Ok(None) };
        scope.check_expected(&owner, source.expected())?;
        scope.registration(&owner)?;
        return Ok(Some(DetectedFormat { tag: "culprit", owner }));
    }
    let Some(Selected::Native(owner, format)) = selected(&probe, source, scope)? else { return Ok(None) };
    scope.check_expected(owner.id, source.expected())?;
    scope.registration(owner.id)?;
    Ok(Some(DetectedFormat { tag: format.tag, owner: owner.id.clone() }))
}

impl<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static> PlanScope<'_, F, E> {
    /// An uninterpretable original is evidence of an unavailable plan. An
    /// absent or refused owner must stop the read, never become a payload gap.
    pub fn read_retained(
        self,
        text: &str,
        owner: &EngineId,
        observe: impl FnMut(PlanReadStep, &'static PlanPolicy),
    ) -> Result<Option<PlanWire<F>>> {
        retained(read_plan_in(text, PlanSource::Retained(owner), false, self, observe))
    }

    pub fn read_cache_definition(self, text: &str, owner: &EngineId) -> Result<Option<PlanWire<F>>> {
        retained(read_plan_in(text, PlanSource::CachedDefinition(owner), false, self, |_, _| {}))
    }
}

fn retained<P>(read: std::result::Result<P, PlanReadError>) -> Result<Option<P>> {
    match read {
        Ok(plan) => Ok(Some(plan)),
        Err(PlanReadError::Invalid(_)) => Ok(None),
        Err(refusal) => Err(refusal.into_error()),
    }
}

pub fn read_plan_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    text: &str,
    source: PlanSource<'_>,
    original_input: bool,
    scope: PlanScope<'_, F, E>,
    mut observe: impl FnMut(PlanReadStep, &'static PlanPolicy),
) -> std::result::Result<PlanWire<F>, PlanReadError> {
    check_input_size(text)?;
    let cleaned = clean(text);
    let probe = prepare(text, &cleaned, original_input, scope).or_else(|error| {
        // The general JSON probe can hit its recursion limit before it recognizes a saved envelope.
        // Confirm its current wire shape with the bounded reader before reporting its import limit.
        let document = cleaned.trim();
        if document.starts_with('{') && WireShape::structure(document.as_bytes(), WireDepth::Saved, false).is_ok() {
            WireShape::structure(document.as_bytes(), WireDepth::Import, false)?;
        }
        Err(error)
    })?;
    if probe.text.is_empty() {
        return Err(Error::invalid(t!("engine.plans.empty")).into());
    }
    let (mut plan, imported_native) = match selected(&probe, source, scope)? {
        Some(Selected::Saved(wire)) => {
            scope.check_expected(wire.engine_id(), source.expected())?;
            let owner = scope.registration(wire.engine_id())?;
            observe(PlanReadStep::Codec, owner.policy);
            let mut plan = wire.decode_in::<F>(&scope, source.expected())?;
            renumber_saved_plan(&mut plan)?;
            (plan, false)
        }
        Some(Selected::Native(owner, registration)) => {
            scope.check_expected(owner.id, source.expected())?;
            scope.registration(owner.id)?;
            // A bare batch has no authority to replace the selected statement
            // with whichever one a general purpose importer would choose.
            if registration.requires_statement_binding && matches!(source, PlanSource::CachedDefinition(_)) {
                return Err(Error::invalid(t!("collection.invalid_source")).into());
            }
            let codec = registration.codec.ok_or_else(|| EngineRefusal::ParserNotInstalled { id: owner.id.clone() })?;
            observe(PlanReadStep::Codec, owner.policy);
            let mut parsed = codec.parse(&probe, owner.policy).map_err(|error| unreadable(registration, error))?;
            if &parsed.plan.engine != owner.id {
                return Err(EngineRefusal::InvalidSource.into());
            }
            if parsed.plan.depth() > MAX_PLAN_DEPTH {
                return Err(unreadable(registration, culprit_model::plan::too_deep()).into());
            }
            parsed.plan.raw = Some(probe.block.into());
            (PlanWire::from_parts(parsed.plan, parsed.native)?, true)
        }
        None => {
            let unsupported_format =
                scope.registrations.iter().find_map(|owner| owner.policy.unsupported_format(probe.text));
            return Err(with_formats(unrecognized(probe.text, unsupported_format), scope).into());
        }
    };
    finalize(&mut plan, scope, None, &mut observe)?;
    scope.admit_value(&plan)?;
    let bytes = match plan.encode_wire() {
        Err(full) if imported_native && plan.raw.is_some() => {
            // Text within the import limit can exceed the wire limit once embedded as a JSON string.
            plan.edit_portable(|plan| {
                plan.raw = None;
                Ok(())
            })?;
            plan.encode_wire().map_err(|_| full)?
        }
        encoded => encoded?,
    };
    if !reopens_in(&plan, scope, &bytes) {
        return Err(Error::invalid(t!("engine.plans.number_too_large")).into());
    }
    Ok(plan)
}

/// Finish an owner-selected plan from a native acquisition, using the same pipeline as a pasted plan.
pub fn finish_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    mut plan: PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanWire<F>> {
    finalize(&mut plan, scope, None, &mut |_, _| {})?;
    Ok(plan)
}

fn redacted_facts<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanWire<F>> {
    let input = scope.open(wire)?;
    let owner = scope.registration(wire.engine_id())?;
    let mut redacted = PlanWire::from_parts(redact::portable(input), wire.native().cloned())?;
    redacted.redact_native(owner.policy)?;
    Ok(redacted)
}

/// Rebuild the viewer projection only after removing private facts. A saved
/// view can contain old measurements and explanations from the original scan.
/// Carry forward its advice restrictions, never its presentation.
pub fn present_redacted_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanWire<F>> {
    let mut redacted = redacted_facts(wire, scope)?;
    finalize(&mut redacted, scope, wire.insights.as_ref(), &mut |_, _| {})?;
    Ok(redacted)
}

/// Redact an admitted plan and regenerate the advice its portable and native facts still justify.
pub fn redact_plan_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    wire: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanWire<F>> {
    let redacted = redacted_facts(wire, scope)?;
    if let Some(recorded) = &wire.insights {
        let owner = scope.registration(wire.engine_id())?;
        let context = PlanViewContext { measurement: None, runs: None, insights: None };
        let insights = insights::with_owner(&redacted, owner, &context, Some(recorded))?;
        let (mut portable, native) = redacted.into_parts();
        portable.insights = Some(insights);
        return PlanWire::from_parts(portable, native);
    }
    Ok(redacted)
}

/// Derive fresh evidence from admitted facts and the supplied run context.
pub fn insights_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &PlanWire<F>,
    context: &PlanViewContext<'_>,
    scope: PlanScope<'_, F, E>,
) -> Result<culprit_model::plan::PlanInsights> {
    scope.admit_value(plan)?;
    let owner = scope.registration(plan.engine_id())?;
    insights::with_owner(plan, owner, context, None)
}

fn finalize<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &mut PlanWire<F>,
    scope: PlanScope<'_, F, E>,
    restrictions: Option<&culprit_model::plan::PlanInsights>,
    observe: &mut impl FnMut(PlanReadStep, &'static PlanPolicy),
) -> Result<()> {
    scope.admit_value(plan)?;
    let owner = scope.registration(plan.engine_id())?;
    plan.edit_portable(|plan| {
        plan.root.flag_misestimates();
        plan.compute_self_costs();
        Ok(())
    })?;
    observe(PlanReadStep::Insights, owner.policy);
    let insights = insights::with_owner(
        plan,
        owner,
        &PlanViewContext { measurement: None, runs: None, insights: None },
        restrictions.or(plan.insights.as_ref()),
    )?;
    observe(PlanReadStep::Presentation, owner.policy);
    let context = PlanViewContext { measurement: None, runs: None, insights: Some(&insights) };
    let mut view = view::plan_view_in(insights::PlanInput::for_policy(plan.portable(), *owner.policy)?, context);
    if let Some(hooks) = owner.hooks {
        let context = PlanViewContext { measurement: None, runs: None, insights: Some(&insights) };
        (hooks.view)(
            ContributionInput { plan: plan.portable(), policy: owner.policy, context: &context },
            plan.native(),
            &mut view,
        )?;
    }
    plan.edit_portable(|plan| {
        plan.insights = Some(insights);
        plan.view = Some(view);
        Ok(())
    })
}

pub fn can_reopen_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
) -> Result<bool> {
    scope.admit_value(plan)?;
    let bytes = plan.encode_wire()?;
    Ok(reopens_in(plan, scope, &bytes))
}

fn reopens_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    plan: &PlanWire<F>,
    scope: PlanScope<'_, F, E>,
    bytes: &[u8],
) -> bool {
    PlanWire::<F>::decode_wire(bytes, &scope, Some(plan.engine_id())).is_ok()
}

pub fn compare_in<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    (before, before_name): NamedPlan<'_, F>,
    (after, after_name): NamedPlan<'_, F>,
    catalogs: CompareCatalogs<'_>,
    scope: PlanScope<'_, F, E>,
) -> Result<PlanDiff> {
    let [a, b] = scope.open_pair(before, after)?;
    let catalogs = catalogs.for_pair(a, b)?;
    let native = compare::native_inputs(before, after, scope)?;
    Ok(compare::compare_redacted_in(a, before_name, b, after_name, catalogs, native))
}

fn check_input_size(text: &str) -> Result<()> {
    if text.len() > MAX_PLAN_BYTES {
        return Err(too_large(text.len()));
    }
    Ok(())
}

fn prepare<'a, F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    input: &'a str,
    cleaned: &'a str,
    original_input: bool,
    scope: PlanScope<'_, F, E>,
) -> Result<Probe<'a>> {
    let block = cleaned.trim_end().trim_start_matches(['\n', '\r']);
    let block = match block.find(|character: char| !character.is_whitespace()) {
        Some(first) => &block[block[..first].rfind('\n').map_or(0, |position| position + 1)..],
        None => "",
    };
    let text = block.trim_start();
    let preserves_document = input.trim_matches([' ', '\t', '\r', '\n']) == text;
    let document = if preserves_document { input } else { text };
    Probe::new(input, document, block, text, original_input && preserves_document)
        .map_err(|error| with_formats(error, scope))
}

fn too_large(bytes: usize) -> Error {
    Error::invalid(t!("engine.plans.too_large", size = format::digits((bytes / (1024 * 1024)).to_string())))
}

fn format_label<F: NativePlanFacts>(codec: &CodecRegistration<F>) -> String {
    culprit_model::i18n::t(codec.label, &[])
}

fn unreadable<F: NativePlanFacts>(codec: &CodecRegistration<F>, cause: Error) -> Error {
    let format = format_label(codec);
    let error = Error::invalid(message!("engine.plans.unreadable", format = format, why = cause.message_source()));
    match cause.hint_source() {
        Some(hint) => error.with_hint(hint),
        None => error,
    }
}

fn unrecognized(text: &str, unsupported_format: Option<culprit_model::i18n::CatalogKey<'static>>) -> Error {
    let prefix = text.trim_start();
    let message = if let Some(key) = unsupported_format {
        insights::plan_key_message(key).render()
    } else if prefix.starts_with('<') {
        t!("engine.plans.unrecognized.xml")
    } else if prefix.starts_with(['{', '[']) {
        t!("engine.plans.unrecognized.json")
    } else {
        t!("engine.plans.unrecognized.other")
    };
    Error::invalid(message)
}

/// Text that no reader took: say which formats the installed readers know.
fn with_formats<F: NativePlanFacts, E: EngineOwners<EngineId> + 'static>(
    error: Error,
    scope: PlanScope<'_, F, E>,
) -> Error {
    let formats: Vec<_> = scope
        .registrations
        .iter()
        .flat_map(|owner| owner.codecs)
        .filter(|codec| codec.codec.is_some())
        .map(format_label)
        .collect();
    if formats.is_empty() {
        return error;
    }
    error.with_hint(t!("engine.plans.unrecognized.hint", formats = format::list(&formats)))
}

fn clean(text: &str) -> String {
    let text = text.trim_start_matches('\u{feff}');
    let is_border = |t: &str| !t.is_empty() && t.chars().all(|c| matches!(c, '-' | '+'));
    let is_header = |t: &str| matches!(t.trim_matches('|').trim(), "QUERY PLAN" | "EXPLAIN");
    let is_footer = |t: &str| {
        t.strip_prefix('(')
            .and_then(|r| r.strip_suffix(" rows)").or_else(|| r.strip_suffix(" row)")))
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
    };
    let is_banner = |t: &str| t.starts_with("***") && t.ends_with("***") && t.contains(". row");
    if text.lines().any(|line| ["|--", "`--"].iter().any(|prefix| line.trim_start().starts_with(prefix))) {
        return text.to_owned();
    }
    let decorated = text.lines().any(|l| is_header(l.trim())) && text.lines().any(|l| is_border(l.trim()));
    let mut lines: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if is_border(t) || is_header(t) || is_footer(t) || is_banner(t) {
            continue;
        }
        let mut line = line.trim_end().to_string();
        if decorated && line.ends_with('+') {
            line = line.trim_end_matches('+').trim_end().to_string();
        }
        if let Some(rest) = line.trim_start().strip_prefix("EXPLAIN: ") {
            line = rest.to_string();
        }
        if let Some(rest) = line.strip_prefix("| ") {
            line = rest.to_string();
        }
        if line.ends_with(" |") || line.ends_with("\t|") {
            line = line[..line.len() - 1].trim_end().to_string();
        }
        lines.push(line);
    }
    let non_empty: Vec<&String> = lines.iter().filter(|l| !l.trim().is_empty()).collect();
    if !non_empty.is_empty()
        && non_empty.iter().all(|l| l.trim().len() >= 2 && l.trim().starts_with('"') && l.trim().ends_with('"'))
    {
        lines = lines
            .iter()
            .map(|l| {
                let t = l.trim();
                if t.len() >= 2 { t[1..t.len() - 1].replace("\"\"", "\"") } else { t.to_string() }
            })
            .collect();
    }
    lines.join("\n")
}

fn renumber_saved_plan<F: NativePlanFacts>(plan: &mut PlanWire<F>) -> Result<()> {
    let ids =
        plan.nodes().into_iter().enumerate().map(|(next, node)| (node.id, next as u32)).collect::<BTreeMap<_, _>>();
    let mut root = plan.root.clone();
    fn renumber(node: &mut culprit_model::plan::PlanNode, ids: &BTreeMap<u32, u32>) {
        node.id = ids[&node.id];
        for child in &mut node.children {
            renumber(child, ids);
        }
    }
    renumber(&mut root, &ids);
    let mut restrictions = plan.insights.clone();
    if let Some(recorded) = &mut restrictions {
        for item in &mut recorded.items {
            item.nodes.retain_mut(|id| {
                let Some(new_id) = ids.get(id) else { return false };
                *id = *new_id;
                true
            });
        }
    }
    plan.replace_tree(root, &ids)?;
    plan.edit_portable(|plan| {
        plan.insights = restrictions;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::NoNativePlanFacts;

    fn empty_scope() -> PlanScope<'static, NoNativePlanFacts, EngineId> {
        PlanScope { registrations: &[], admission: None }
    }

    #[test]
    fn malformed_json_is_refused_before_any_reader_callback() {
        let id = EngineId::from_static("external-test-owner");
        let failure = read_plan_in("[", PlanSource::Hint(&id), true, empty_scope(), |step, _| {
            panic!("malformed input reached {step:?}");
        });
        assert!(matches!(failure, Err(PlanReadError::Invalid(_))));
    }

    /// Without a reader there is no format to name, so the hint is left out.
    #[test]
    fn a_refusal_names_no_format_when_no_reader_is_installed() {
        for (input, message) in [
            ("an unrelated document", t!("engine.plans.unrecognized.other")),
            ("<html/>", t!("engine.plans.unrecognized.xml")),
            ("{\"rows\": []}", t!("engine.plans.unrecognized.json")),
        ] {
            let refused = read_plan_in(input, PlanSource::Detect, true, empty_scope(), |_, _| {});
            let error = refused.map(|_| ()).unwrap_err().into_error();
            assert_eq!((error.message, error.hint), (message, None), "{input}");
        }
    }

    #[test]
    fn a_detector_without_a_reader_cannot_advertise_its_format() {
        use std::sync::LazyLock;
        static POLICY: LazyLock<PlanPolicy> = LazyLock::new(redact::test_plan_policy);
        static DETECTOR: CodecRegistration<NoNativePlanFacts> = CodecRegistration {
            tag: "detector-only",
            label: culprit_model::catalog_key!("engine.plans.format.culprit"),
            requires_statement_binding: false,
            priority: 1,
            detect: |_| Ok(Claim::NoMatch),
            preflight: |_| Ok(()),
            codec: None,
        };
        let registrations = [PlanRegistration {
            id: POLICY.id,
            policy: &POLICY,
            codecs: std::slice::from_ref(&DETECTOR),
            deadlocks: &[],
            events: &[],
            hooks: None,
        }];
        let scope = PlanScope { registrations: &registrations, ..empty_scope() };
        let refused = read_plan_in("unrelated", PlanSource::Detect, true, scope, |_, _| {});
        let error = refused.map(|_| ()).unwrap_err().into_error();
        assert_eq!(error.message, t!("engine.plans.unrecognized.other"));
        assert_eq!(error.hint, None);
    }

    #[test]
    fn unrecognized_input_needs_no_installed_codec() {
        assert!(detect_in("an unrelated document", PlanSource::Detect, true, empty_scope()).unwrap().is_none());
    }
}
