//! A fingerprint of ordered operator types deliberately excludes SQL, literals, object names and runtime values.
use super::*;

pub use crate::reads::source_id::CLICKHOUSE_PLAN_COMPARISON as CLICKHOUSE_PLAN_COMPARISON_SOURCE;
pub use culprit_clickhouse_portable::plan::CLICKHOUSE_MAX_PLAN_NODES;
const TWO_REGRESSION_WINDOWS_US: i64 = 30 * 60 * 1_000_000;

impl ClickHouseRequestIdentity {
    pub(super) fn precedes_for_plan_comparison(&self, recent: &Self) -> bool {
        self.is_valid()
            && recent.is_valid()
            && self.node == recent.node
            && self.database == recent.database
            && recent
                .ended_us
                .checked_sub(self.ended_us)
                .is_some_and(|span| (1..=TWO_REGRESSION_WINDOWS_US).contains(&span))
    }
}

pub use culprit_clickhouse_portable::plan::ClickHouseOperatorShape;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = culprit_clickhouse_portable::ID)]
pub struct ClickHousePlanComparison {
    pub family: String,
    pub earlier: ClickHouseRequestIdentity,
    pub recent: ClickHouseRequestIdentity,
    pub earlier_shape: ClickHouseOperatorShape,
    pub recent_shape: ClickHouseOperatorShape,
}
impl ClickHousePlanComparison {
    pub(super) fn is_valid(&self) -> bool {
        self.earlier.precedes_for_plan_comparison(&self.recent)
            && self.family.parse::<u64>().is_ok_and(|value| value.to_string() == self.family)
            && self.earlier_shape.is_valid()
            && self.recent_shape.is_valid()
            && (self.earlier_shape.fingerprint != self.recent_shape.fingerprint
                || self.earlier_shape == self.recent_shape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn terminal(id: &str, ended_us: i64) -> ClickHouseRequestIdentity {
        ClickHouseRequestIdentity {
            node: "coordinator".into(),
            database: "orders".into(),
            query_id: id.into(),
            started_us: ended_us - 1000,
            ended_us,
        }
    }

    #[test]
    fn a_single_request_keeps_its_content_key_and_a_second_terminal_is_scoped() {
        let recent = terminal("new", 2_000_000_000);
        let mut target = DatabaseIdentity::server(
            culprit_clickhouse_portable::ID,
            &recent.database,
            "example.test",
            8123,
            Some(recent.node.clone()),
        );
        target.incarnation = Some("server-uuid".into());
        let single = format!(
            r#"{{"target":{},"request":{},"table":null}}"#,
            serde_json::to_string(&target).unwrap(),
            serde_json::to_string(&recent).unwrap(),
        );
        let mut focus: ClickHouseInvestigation = serde_json::from_str(&single).unwrap();
        assert!(focus.is_valid());
        assert_eq!(focus.key().unwrap(), digest(single.as_bytes()));
        let earlier = terminal("old", recent.ended_us - TWO_REGRESSION_WINDOWS_US);
        focus.earlier_request = Some(earlier.clone());
        assert!(focus.is_valid());
        assert_ne!(focus.key().unwrap(), digest(single.as_bytes()));
        focus.table = Some("events".into());
        assert!(!focus.is_valid());
        focus.table = None;
        for incompatible in [
            recent,
            ClickHouseRequestIdentity { node: "replica".into(), ..earlier.clone() },
            ClickHouseRequestIdentity { database: "other".into(), ..earlier.clone() },
            terminal("expired", earlier.ended_us - 1),
        ] {
            focus.earlier_request = Some(incompatible);
            assert!(!focus.is_valid());
        }
    }
}
