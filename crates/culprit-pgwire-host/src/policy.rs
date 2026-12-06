//! The selected provider supplies the SQL features and codec for a wire session.

use culprit_model::{
    EngineId, Error, ResolvedEngine, Result,
    plan::{PlanKind, PlanWire},
};

pub use culprit_protocol::GenericExplain as GenericPlan;

pub type DecodePlan<F> = fn(&str, PlanKind, &str, ResolvedEngine) -> Result<PlanWire<F>>;

pub struct PlanPolicy {
    pub analyze_option: &'static str,
    pub generic: fn(u32) -> Result<GenericPlan>,
    pub withheld: fn(&[String]) -> Error,
}

pub struct WirePolicy {
    pub owner: EngineId,
    pub statement_suffix: Option<&'static str>,
    pub entra_host_refusal: fn() -> Error,
    pub plan: PlanPolicy,
}

#[cfg(test)]
pub(crate) fn fixture(id: EngineId) -> &'static WirePolicy {
    use crate::fixture as engine_ids;
    use culprit_model::{ErrorCode, t};
    fn host_refused() -> Error {
        Error::new(ErrorCode::PermissionDenied, t!("provider.postgres.connect.entra_host"))
    }
    const PLAN: PlanPolicy = PlanPolicy {
        analyze_option: "DETAIL",
        generic: |_| Ok(GenericPlan::PreparedFallback),
        withheld: |_| panic!("wire-only fixture"),
    };
    static PRIMARY: WirePolicy = WirePolicy {
        owner: engine_ids::POSTGRES,
        statement_suffix: None,
        entra_host_refusal: host_refused,
        plan: PLAN,
    };
    static SECONDARY: WirePolicy = WirePolicy {
        owner: engine_ids::YUGABYTE,
        statement_suffix: None,
        entra_host_refusal: host_refused,
        plan: PLAN,
    };
    if id == PRIMARY.owner { &PRIMARY } else { &SECONDARY }
}
