//! ClickHouse estimated JSON plans and recorded operator graphs.
use culprit_model::catalog_key;
use culprit_model::plan::{Claim, CodecRegistration, PlanContributions};

#[cfg(feature = "plan-codecs")]
mod json;
mod native;
mod recorded;
pub(crate) mod redaction;
mod shape;

#[cfg(feature = "plan-codecs")]
pub use json::{parse, parse_recorded};
pub use native::{CLICKHOUSE_MAX_PLAN_NODES, ClickHouseOperatorShape, ClickHousePlanFacts, recorded_operator_shape};

pub type OwnerFacts = ClickHousePlanFacts;

pub const CODEC_CLICK_HOUSE_JSON: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "click-house-json",
    label: catalog_key!("core.engines.clickhouse.plan_format"),
    priority: 0,
    detect: |probe| {
        Ok(if probe.json().is_some_and(|json| shape::recognized(json.as_value())) {
            Claim::Match
        } else {
            Claim::NoMatch
        })
    },
    preflight: |probe| {
        if let Some(json) = probe.json() {
            shape::require_operator_depth(json.as_value())?;
        }
        Ok(())
    },
    #[cfg(feature = "plan-codecs")]
    codec: Some(&ClickHouseJson),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;

#[cfg(feature = "plan-codecs")]
struct ClickHouseJson;

#[cfg(feature = "plan-codecs")]
impl culprit_model::plan::PlanCodec for ClickHouseJson {
    type Facts = OwnerFacts;

    fn parse(
        &self,
        probe: &culprit_model::plan::Probe<'_>,
        _: &'static culprit_model::PlanPolicy,
    ) -> culprit_model::Result<culprit_model::plan::ParsedPlan<Self::Facts>> {
        let json = probe.json().ok_or_else(shape::invalid)?;
        self::json::decode(probe.document, json.as_value())
    }

    fn redact_raw(
        &self,
        raw: &str,
        policy: &'static culprit_model::PlanPolicy,
    ) -> culprit_model::Result<Option<String>> {
        Ok(culprit_model::plan::redact_json_plan_for_policy(raw, policy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::Probe;

    #[test]
    fn recorded_graph_preflight_rejects_an_unreachable_step_without_a_decoder() {
        let raw = r#"{"Version":1,"Root":"1","Nodes":[
            {"NodeId":"1","NodeType":"Aggregating","Children":[]},
            {"NodeId":"2","NodeType":"Sorting","Children":[]}]}"#;
        let probe = Probe::new(raw, raw, raw, raw, true).unwrap();
        assert!(matches!((CODEC_CLICK_HOUSE_JSON.detect)(&probe), Ok(Claim::Match)));
        assert!((CODEC_CLICK_HOUSE_JSON.preflight)(&probe).is_err());
        assert_eq!(CODEC_CLICK_HOUSE_JSON.codec.is_some(), cfg!(feature = "plan-codecs"));
    }
}
