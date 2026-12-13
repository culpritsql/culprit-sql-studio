//! The selected provider supplies the SQL features and codec for a wire session.

use culprit_model::{
    EngineId, Error, ResolvedEngine, Result,
    plan::{PlanKind, PlanWire},
};

pub use culprit_protocol::GenericExplain as GenericPlan;

pub type DecodePlan<F> = fn(&str, PlanKind, &str, ResolvedEngine) -> Result<PlanWire<F>>;

/// One declared read, dispatched on the already admitted, bounded session.
pub type PlannerRead<T> = for<'a> fn(&'a mut dyn crate::QueryRead) -> futures_util::future::BoxFuture<'a, Result<T>>;

/// The wire owns savepoints and cleanup. The selected engine supplies the statement and its parameter shape.
pub struct PreparedPlan {
    pub name: &'static str,
    pub pending: PlannerRead<bool>,
    pub parameters: PlannerRead<u16>,
    pub explain: fn(u16) -> String,
}

pub struct PlanPolicy {
    pub elevated: PlannerRead<bool>,
    pub foreign_code: PlannerRead<Vec<String>>,
    pub server_version: PlannerRead<u32>,
    pub estimated: fn(&str) -> String,
    pub actual: fn(&str) -> String,
    pub native_generic: fn(&str) -> String,
    pub prepared: PreparedPlan,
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
        Error::new(ErrorCode::PermissionDenied, t!("provider.pgwire.connect.entra_host"))
    }
    const PLAN: PlanPolicy = PlanPolicy {
        elevated: |_| Box::pin(async { Ok(false) }),
        foreign_code: |_| Box::pin(async { Ok(Vec::new()) }),
        server_version: |_| panic!("wire-only fixture"),
        estimated: |_| panic!("wire-only fixture"),
        actual: |_| panic!("wire-only fixture"),
        native_generic: |_| panic!("wire-only fixture"),
        prepared: PreparedPlan {
            name: "test_plan",
            pending: |_| Box::pin(async { Ok(false) }),
            parameters: |_| panic!("wire-only fixture"),
            explain: |_| panic!("wire-only fixture"),
        },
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
    if id == PRIMARY.owner {
        return &PRIMARY;
    }
    assert_eq!(id, SECONDARY.owner, "unknown wire fixture owner");
    &SECONDARY
}
