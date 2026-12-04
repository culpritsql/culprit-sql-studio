//! Engine-neutral plans, wire admission, and owner codec registration contracts.

mod activity;
pub mod actual;
mod catalog;
mod codec;
pub mod deadlock;
mod definition;
pub mod export;
pub mod facts;
mod native_log;
mod node_map;
mod parse_failure;
mod portable;
pub mod view;
mod wire;

pub use crate::{
    Digest, PlanBitmapOperation, PlanJoinKind, PlanNodeNames, PlanRelationKind, PlanRelationName, PlanRuleId,
    PlanTemporaryTableUse, PortablePlanRule, SqlIdent, UtcInstant,
};
pub use activity::ActivityClient;
pub use actual::*;
pub use catalog::*;
pub use codec::*;
pub use deadlock::{
    Deadlock, DeadlockFix, DeadlockFixKind, DeadlockPattern, DeadlockProcess, DeadlockReport, DeadlockResource,
    LockHolder,
};
pub use definition::{DefinitionPayload, PayloadUnavailable, REDACTION_VERSION, digest};
pub use export::*;
pub use facts::*;
pub use native_log::*;
pub use node_map::decode_node_map;
pub use parse_failure::json_parse_message;
pub use portable::*;
pub use view::*;
pub use wire::{PLAN_WIRE_VERSION, PlanAdmission, PlanWire, WireDepth, WireShape};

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
