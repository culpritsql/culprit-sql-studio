//! Where the plan cache has a statement, as a poll or an earlier read named it.
use super::{CachedStatementContext, CachedStatementIdentity};
use crate::request_work::decode_statement_identity;
use culprit_model::NativeIdentity;
use culprit_mssql_portable::reports::statements::{names_an_entry, valid_statement_range};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The plan, the text and the place in the text. The same statement can have several plans, and the cache can drop any of
/// them at any time.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct CachedStatementLocator {
    /// The compilation database. Only a read of this database finds the statement.
    pub database_id: u32,
    pub plan_handle: String,
    pub sql_handle: String,
    pub statement_start_bytes: u32,
    pub statement_end_bytes: i32,
}

impl CachedStatementLocator {
    /// What a poll says about one request. Both identities have to come from the same row.
    pub fn observed(statement: &NativeIdentity, plan: &NativeIdentity) -> Option<Self> {
        let native = plan.qualifiers.get("native_object")?;
        let statement = decode_statement_identity(statement)?;
        let handle = |value: &str| format!("0x{}", value.trim_start_matches("0x"));
        let found = Self {
            database_id: statement.database,
            plan_handle: handle(&plan.id),
            sql_handle: handle(statement.handle),
            statement_start_bytes: statement.start,
            statement_end_bytes: statement.end,
        };
        (native == "sys.dm_exec_requests.plan_handle" && found.is_valid()).then_some(found)
    }

    /// Only such a handle goes into the text of a parameter.
    pub fn is_valid(&self) -> bool {
        self.database_id > 0
            && names_an_entry(&self.plan_handle)
            && names_an_entry(&self.sql_handle)
            && valid_statement_range(self.statement_start_bytes, self.statement_end_bytes)
    }

    pub fn finds(&self, statement: &CachedStatementContext) -> bool {
        self.is_same(&Self::from(statement))
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.database_id == other.database_id
            && self.plan_handle.eq_ignore_ascii_case(&other.plan_handle)
            && self.sql_handle.eq_ignore_ascii_case(&other.sql_handle)
            && self.statement_start_bytes == other.statement_start_bytes
            && self.statement_end_bytes == other.statement_end_bytes
    }
}

impl From<&CachedStatementContext> for CachedStatementLocator {
    fn from(statement: &CachedStatementContext) -> Self {
        let CachedStatementIdentity { plan_handle, sql_handle, statement_start_bytes, statement_end_bytes, .. } =
            &statement.identity;
        Self {
            database_id: statement.database_id,
            plan_handle: plan_handle.clone(),
            sql_handle: sql_handle.clone(),
            statement_start_bytes: *statement_start_bytes,
            statement_end_bytes: *statement_end_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request_work::mssql_request_statement_identity;

    #[test]
    fn a_poll_names_a_statement_only_with_its_own_plan() {
        let statement = mssql_request_statement_identity("AABB", 10, 60, 5).unwrap();
        let plan = |object: &str, handle: &str| NativeIdentity::new(handle).qualified("native_object", object);
        let request = "sys.dm_exec_requests.plan_handle";
        let found = CachedStatementLocator::observed(&statement, &plan(request, "0C0D")).unwrap();
        assert_eq!((found.plan_handle.as_str(), found.sql_handle.as_str(), found.database_id), ("0x0C0D", "0xAABB", 5));
        assert_eq!((found.statement_start_bytes, found.statement_end_bytes), (10, 60));
        // Still compiling, another kind of handle, and no plan at all.
        for other in
            [plan(request, "0000"), plan("sys.dm_exec_requests.sql_handle", "0C0D"), NativeIdentity::new("0C0D")]
        {
            assert_eq!(CachedStatementLocator::observed(&statement, &other), None, "{other:?}");
        }
        assert_eq!(CachedStatementLocator::observed(&NativeIdentity::new("AABB"), &plan(request, "0C0D")), None);
    }

    #[test]
    fn a_locator_is_the_same_whatever_the_case_of_its_handles_and_no_more() {
        let statement = mssql_request_statement_identity("AABB", 0, -1, 5).unwrap();
        let plan = NativeIdentity::new("0C0D").qualified("native_object", "sys.dm_exec_requests.plan_handle");
        let found = CachedStatementLocator::observed(&statement, &plan).unwrap();
        let lower = CachedStatementLocator { sql_handle: "0xaabb".into(), ..found.clone() };
        assert!(lower.is_valid() && found.is_same(&lower));
        for other in [
            CachedStatementLocator { database_id: 6, ..found.clone() },
            CachedStatementLocator { plan_handle: "0x0C0E".into(), ..found.clone() },
            CachedStatementLocator { sql_handle: "0xAABC".into(), ..found.clone() },
            CachedStatementLocator { statement_start_bytes: 2, ..found.clone() },
            CachedStatementLocator { statement_end_bytes: 40, ..found.clone() },
        ] {
            assert!(other.is_valid() && !found.is_same(&other), "{other:?}");
        }
        assert!(!CachedStatementLocator { plan_handle: "0x0C'".into(), ..found.clone() }.is_valid());
        assert!(!CachedStatementLocator { statement_start_bytes: 8, statement_end_bytes: 4, ..found }.is_valid());
    }
}
