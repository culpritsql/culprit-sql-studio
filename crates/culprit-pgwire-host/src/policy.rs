//! The selected provider supplies the SQL features and codec for a wire session.

use culprit_model::{
    Engine, EngineId, Error, Result,
    error::DeclaredRight,
    plan::{PlanKind, PlanWire},
};

use culprit_protocol::lost_read::{ReadEnd, RecordedSession, RecordedSessions};

pub use culprit_protocol::GenericExplain as GenericPlan;

pub type DecodePlan<F> = fn(&str, PlanKind, &str, Engine) -> Result<PlanWire<F>>;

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

/// Who a session is, and what the server says about one that was lost.
pub struct LostReadPolicy {
    /// One row about the session that runs it, on a server with this version if it named one to the login. The second
    /// statement is for a server that refuses the first one.
    pub identify: fn(Option<&str>) -> [String; 2],
    /// The name of the session in that row. The second value is the process ID that its login answered with.
    pub session: fn(&crate::Row, Option<i32>) -> Option<RecordedSession>,
    pub ask: LostReadQuestion,
}

pub type LostReadQuestion = for<'a> fn(
    &'a mut dyn crate::QueryRead,
    &'a RecordedSessions,
) -> futures_util::future::BoxFuture<'a, Result<ReadEnd>>;

pub struct WirePolicy {
    pub owner: EngineId,
    pub statement_suffix: Option<&'static str>,
    /// What the setup of every session ends with, for a setting that only this engine has. It changes only that session and
    /// returns no row. A server that doesn't know the setting or doesn't allow it has to accept the statement too.
    pub own_setting: Option<&'static str>,
    /// For a server that can run a statement a second time by itself: what a [`crate::ReadSession`] puts in front of each
    /// read without a parameter, in the same message, so that it doesn't. It has to repeat a part of the session's setup:
    /// then it changes nothing, and an approval has signed it already. A statement of a person never gets it.
    pub before_each_read: Option<&'static str>,
    /// Errors after which a session that goes on after a stopped read sends a read without a parameter once more, if no row
    /// had arrived.
    pub once_more_after: &'static [&'static str],
    /// Whether the server's answer that it cancelled this statement proves that it rolled the whole statement back.
    pub rolled_back_if_cancelled: fn(&str) -> bool,
    pub entra_host_refusal: fn() -> Error,
    /// What a login needs to be let into a database.
    pub database_access: &'static [DeclaredRight],
    pub plan: PlanPolicy,
    pub lost_read: LostReadPolicy,
}

impl WirePolicy {
    /// What the server gets as the setup of a session: the shared part, then the setting of its own engine.
    pub(crate) fn with_own_setting(&self, mut setup: String) -> String {
        if let Some(own) = self.own_setting {
            setup.push_str("; ");
            setup.push_str(&culprit_pgwire::rows::tagged(own));
        }
        setup
    }
}

#[cfg(test)]
pub(crate) fn fixture(id: EngineId) -> &'static WirePolicy {
    use crate::fixture as engine_ids;
    use culprit_model::{ErrorCode, t};
    use culprit_protocol::lost_read::{EndsAtLimit, StatementLimit};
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
    const LOST_READ: LostReadPolicy = LostReadPolicy {
        identify: |_| ["SELECT who, server".into(), "SELECT who".into()],
        session: |row, login| {
            let session = row.text("session")?;
            let limit = StatementLimit { session: 1, ends: EndsAtLimit::All, statement_ms: 1_000, sending_ms: 0 };
            let own = login?.to_string() == session;
            Some(RecordedSession::new(session).filter(|_| own)?.with_limit(Some(limit)))
        },
        ask: |reader, _| {
            Box::pin(async {
                let rows = reader.query("SELECT ended", 1).await?;
                Ok(if rows.is_empty() { ReadEnd::Ended } else { ReadEnd::Running })
            })
        },
    };
    static PRIMARY: WirePolicy = WirePolicy {
        owner: engine_ids::POSTGRES,
        statement_suffix: None,
        own_setting: None,
        before_each_read: None,
        once_more_after: &[],
        rolled_back_if_cancelled: |statement| !statement.starts_with("CALL"),
        entra_host_refusal: host_refused,
        database_access: &[DeclaredRight::everywhere("ENTER")],
        plan: PLAN,
        lost_read: LOST_READ,
    };
    static SECONDARY: WirePolicy = WirePolicy {
        owner: engine_ids::YUGABYTE,
        statement_suffix: None,
        own_setting: Some("SELECT own"),
        before_each_read: Some(crate::connect::READ_ONLY),
        once_more_after: &["XX000"],
        rolled_back_if_cancelled: |_| false,
        entra_host_refusal: host_refused,
        database_access: &[DeclaredRight::everywhere("ENTER")],
        plan: PLAN,
        lost_read: LOST_READ,
    };
    if id == PRIMARY.owner {
        return &PRIMARY;
    }
    assert_eq!(id, SECONDARY.owner, "unknown wire fixture owner");
    &SECONDARY
}
