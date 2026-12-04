//! The selected provider supplies the SQL features and codec for a wire session.

use culprit_core::{EngineId, Error, Plan, PlanKind, ResolvedEngine, Result};

pub use culprit_postgres_family_knowledge::session::GenericExplain as GenericPlan;

pub type DecodePlan = fn(&str, PlanKind, &str, ResolvedEngine) -> Result<Plan>;

pub struct PlanPolicy {
    pub analyze_option: &'static str,
    pub generic: fn(u32) -> Result<GenericPlan>,
    pub decode: DecodePlan,
    pub withheld: fn(&[String]) -> Error,
}

pub struct WirePolicy {
    pub owner: EngineId,
    pub statement_suffix: Option<&'static str>,
    pub entra_host_refusal: fn() -> Error,
    pub plan: PlanPolicy,
}

impl WirePolicy {
    pub(crate) fn sql(&self, sql: &str) -> String {
        crate::rows::decorate(sql, self.statement_suffix)
    }
}

#[cfg(test)]
pub(crate) fn fixture(id: EngineId) -> &'static WirePolicy {
    use culprit_core::{ErrorCode, engine_ids, t};
    fn host_refused() -> Error {
        Error::new(ErrorCode::PermissionDenied, t!("provider.postgres.connect.entra_host"))
    }
    const PLAN: PlanPolicy = PlanPolicy {
        analyze_option: "DETAIL",
        generic: |_| Ok(GenericPlan::PreparedFallback),
        decode: |_, _, _, _| panic!("wire-only fixture"),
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
