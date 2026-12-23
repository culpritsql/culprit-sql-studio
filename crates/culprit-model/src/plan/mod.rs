//! Engine-neutral plans, wire admission, and owner codec registration contracts.

#[cfg(not(target_family = "wasm"))]
const DECODE_STACK_BYTES: usize = include!("decode_stack_mib.txt") * 1024 * 1024;

pub mod access;
mod activity;
pub mod actual;
mod admitted;
mod assessment;
mod buffer;
mod codec;
pub mod deadlock;
mod definition;
pub mod export;
mod expressions;
pub mod facts;
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod fixture;
mod insight;
mod native_log;
mod node_map;
mod parse_failure;
mod portable;
pub mod predicates;
mod redact;
#[cfg(test)]
pub(crate) use redact::sanitize_deadlock_identifier;
pub mod view;
mod wire;

pub use crate::{
    Digest, PlanBitmapOperation, PlanJoinKind, PlanNodeNames, PlanRelationKind, PlanRelationName, PlanRuleId,
    PlanTemporaryTableUse, PortablePlanRule, SqlIdent, UtcInstant,
};
pub use activity::ActivityClient;
pub use actual::*;
pub use admitted::AdmittedPlan;
pub use assessment::*;
pub use codec::*;
pub use deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockFixMessages, DeadlockMessages, DeadlockPattern, DeadlockProcess,
    DeadlockReport, DeadlockResource, LockHolder,
};
pub use definition::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION, digest};
pub use export::*;
pub use expressions::{ConversionCall, ConversionUse, PlanExpressions};
pub use facts as plan_facts;
pub use facts::*;
pub use insight::{InsightDraft, subtree_share};
pub use native_log::*;
pub use node_map::decode_node_map;
pub use parse_failure::json_parse_message;
pub use portable::*;
pub use redact::{
    JsonKeyRole, PlanMetric, PropKeyRole, TextMeasure, find_subplan_sentinel_with_stats, format_plan_ident_for_grammar,
    format_plan_relation_for_grammar, is_hex_hash, is_known_operator, is_measurement, is_scanner_identifier,
    is_server_version, is_signed_int, is_unicode_format_char, is_valid_decoded_plan_ident, is_valid_subplan_name,
    matches_plan_metric, plan_redaction_codes, redact_json_plan_for_policy, redact_json_plan_for_profile,
    redact_json_prop_for_profile, redact_operator_description, redact_plan_expression_for_grammar,
    redact_text_plan_for_policy, redact_text_plan_for_profile, sanitize_plan_index_hint, sanitize_plan_relation_name,
    sanitize_scanner_identifier, sanitize_scanner_identifier_keep, sanitize_sql_type_name,
    strip_expression_db_qualifiers,
};
pub use view::*;
pub use wire::{
    PLAN_WIRE_VERSION, PlanAdmission, PlanInputWire, PlanWire, WireDepth, WireShape, admit_plan_owners,
    require_plan_owners,
};

pub const MAX_PLAN_BYTES: usize = 32 * 1024 * 1024;

/// A captured comparison bundled with the app, independently of live connections.
#[derive(serde::Serialize, serde::Deserialize, ts_rs::TS, Clone, Debug)]
#[serde(bound(deserialize = "F: NativePlanFacts"))]
#[ts(concrete(F = NoNativePlanFacts))]
pub struct PlanSample<F: NativePlanFacts> {
    pub product: crate::DatabaseProduct,
    pub names: [String; 2],
    #[ts(as = "[PlanWire<NoNativePlanFacts>; 2]")]
    pub plans: [PlanWire<F>; 2],
}
