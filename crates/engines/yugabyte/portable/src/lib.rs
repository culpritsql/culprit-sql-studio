//! Portable YugabyteDB profile and dialect.

pub mod advice_fragments;
pub mod plan;
#[cfg(not(target_arch = "wasm32"))]
pub mod reports;

use culprit_model::EngineId;

mod dialect;
mod profile;

#[cfg(feature = "native-profile")]
pub use culprit_postgres_family_portable::BRIEF_RULES;
pub use dialect::{RESERVED_IDENTIFIERS, Yugabyte};
pub use profile::{PLAN_POLICY, PROFILE, session_target};

pub const ID: EngineId = EngineId::from_static("yugabyte");

/// Alternative names accepted by the connection CLI.
pub const ALIASES: &[&str] = &["yugabytedb", "ysql"];

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::dialect::{Dialect, NewIndex, Online};

    #[test]
    fn narrow_plan_policy_shares_the_owner_profile_facts() {
        assert_eq!(PLAN_POLICY.id().as_str(), "yugabyte");
        assert_eq!(PROFILE.id, &ID);
        assert!(std::ptr::eq(PLAN_POLICY.products(), PROFILE.products()));
        assert!(std::ptr::eq(PLAN_POLICY.grammar(), PROFILE.grammar()));
        assert_eq!(PLAN_POLICY.read_per_run_key(), PROFILE.reporting.statement_metrics.reads_label);
        assert_eq!(PLAN_POLICY.requires_sharding_for_index_catalog(), PROFILE.requires_sharding_for_index_catalog());
    }

    #[test]
    fn ysql_identifier_vocabulary_and_aliases_preserve_engine_identity() {
        assert!(RESERVED_IDENTIFIERS.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(Yugabyte.quote("nonconcurrently").unwrap(), "\"nonconcurrently\"");
        assert_eq!(Yugabyte.quote("system_user").unwrap(), "system_user");
        assert_eq!(ALIASES, &["yugabytedb", "ysql"]);
        assert_eq!(PROFILE.product("YugabyteDB 2026.1").unwrap().id, "yugabyte");
        assert_eq!(PROFILE.wire_sql_syntax, "postgres");
    }

    #[test]
    fn ysql_session_targets_require_node_pid_and_generation() {
        let node = "3d2d9e10-555b-4ae2-a683-a8402505e416";
        for started in ["2026-10-23T21:00:00.123456Z", "2026-10-23T21:00:00+03:00", "2026-10-23 21:00:00.123456+00"] {
            let session = format!("{node}/42/{started}");
            assert!(PROFILE.validate_session_id(&session).is_ok());
            let (parsed, pid, at) = session_target(&session).unwrap();
            assert_eq!(parsed, node.replace('-', ""));
            assert_eq!(pid, 42);
            assert_eq!(at, started);
            let sql = Yugabyte.end_session(&session).unwrap();
            assert!(sql.contains("yb_get_local_tserver_uuid") && sql.contains("backend_start"));
        }
        for session in [
            "42".to_string(),
            format!("{node}/0/2026-10-23T21:00:00Z"),
            format!("{node}/2147483648/2026-10-23T21:00:00Z"),
            format!("{node}/42/2026-02-31T21:00:00Z"),
            format!("{node}/42/2026-10-23T21:00:00Z/extra"),
        ] {
            assert!(PROFILE.validate_session_id(&session).is_err(), "{session}");
            assert!(Yugabyte.end_session(&session).is_none());
        }
    }

    #[test]
    fn ysql_index_advice_keeps_range_keys() {
        let keys = vec!["created_at".into(), "id DESC".into()];
        let sql = Yugabyte
            .create_index(&NewIndex {
                target: "public.orders",
                unique: false,
                name: "by_time",
                keys: &keys,
                include: &[],
                filter: None,
                online: Online::Unknown,
            })
            .unwrap();
        assert!(sql.contains("(created_at ASC, id DESC)"));
        assert!(!sql.contains("CONCURRENTLY"));
    }
}
