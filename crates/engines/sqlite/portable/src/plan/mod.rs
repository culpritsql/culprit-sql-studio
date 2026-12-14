//! SQLite EXPLAIN QUERY PLAN detection, bounded row checks and decoding.
use culprit_model::plan::{Claim, CodecRegistration, NoNativePlanFacts, PlanContributions, Probe};
use culprit_model::{EngineId, OwnerVisitor, OwnerWalkResult, catalog_key};

#[cfg(feature = "plan-codecs")]
mod hooks;
pub(crate) mod redaction;
mod shape;
#[cfg(feature = "plan-codecs")]
mod text;

pub use shape::is_text_plan;
#[cfg(feature = "plan-codecs")]
pub use text::{parse_text_in, plan_from_rows_for_grammar};

pub type OwnerFacts = NoNativePlanFacts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlitePlanRule {
    AutomaticIndex,
}

impl SqlitePlanRule {
    pub const fn id(self) -> culprit_model::PlanRuleId {
        culprit_model::PlanRuleId::from_static(match self {
            Self::AutomaticIndex => "automatic-index",
        })
    }
}

pub const CODEC_SQLITE_TEXT: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "sqlite-text",
    label: catalog_key!("engine.plans.format.sqlite_text"),
    priority: 7,
    detect: |probe| Ok(if is_text_plan(probe_text(probe).0) { Claim::Match } else { Claim::NoMatch }),
    preflight: |probe| {
        let (text, positioned) = probe_text(probe);
        shape::require_text_depth(text, positioned)
    },
    #[cfg(feature = "plan-codecs")]
    codec: Some(&SqliteText),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

#[cfg(feature = "plan-codecs")]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = Some(&hooks::CONTRIBUTIONS);
#[cfg(not(feature = "plan-codecs"))]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;

fn probe_text<'a>(probe: &Probe<'a>) -> (&'a str, bool) {
    // The generic shell cleaner can strip SQLite's QUERY PLAN header, which belongs to the tree grammar.
    let original = probe.original.trim_start_matches('\u{feff}');
    if is_text_plan(original) { (original, probe.positioned) } else { (probe.text, false) }
}

pub fn claim_portable_plan(
    plan: &culprit_model::plan::PortablePlan,
    visitor: &mut OwnerVisitor<'_, EngineId>,
) -> OwnerWalkResult {
    if plan.nodes().into_iter().any(|node| {
        node.facts().automatic_index.is_some() || node.facts().temporary_table.is_some() && plan.engine == crate::ID
    }) {
        visitor.claim(&crate::ID)?;
    }
    Ok(())
}

#[cfg(feature = "plan-codecs")]
struct SqliteText;

#[cfg(feature = "plan-codecs")]
impl culprit_model::plan::PlanCodec for SqliteText {
    type Facts = OwnerFacts;

    fn parse(
        &self,
        probe: &Probe<'_>,
        policy: &'static culprit_model::PlanPolicy,
    ) -> culprit_model::Result<culprit_model::plan::ParsedPlan<Self::Facts>> {
        let (source, positioned) = probe_text(probe);
        let plan = text::parse_text_at(source, positioned, policy.grammar())?;
        Ok(culprit_model::plan::ParsedPlan { plan, native: None })
    }

    fn redact_raw(
        &self,
        raw: &str,
        policy: &'static culprit_model::PlanPolicy,
    ) -> culprit_model::Result<Option<String>> {
        Ok(Some(culprit_model::plan::redact_text_plan_for_policy(raw, policy)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_preserves_the_original_sqlite_shell_header_without_a_decoder() {
        let raw = "QUERY PLAN\n|--SCAN orders";
        let cleaned = "|--SCAN orders";
        let probe = Probe::new(raw, cleaned, cleaned, cleaned, false).unwrap();
        assert!(matches!((CODEC_SQLITE_TEXT.detect)(&probe), Ok(Claim::Match)));
        (CODEC_SQLITE_TEXT.preflight)(&probe).unwrap();
        assert_eq!(CODEC_SQLITE_TEXT.codec.is_some(), cfg!(feature = "plan-codecs"));
    }
}
