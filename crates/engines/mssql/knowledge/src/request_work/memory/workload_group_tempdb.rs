//! SQL Server group data-space accounting excludes version stores and transaction-log space. Historical peaks
//! and error1138 counts belong to native group statistics, never to the request selecting this group context.
use super::*;
use culprit_model::SharedResourceKind;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlWorkloadGroupTempdbObservation {
    pub group_id: String,
    pub pool_id: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub statistics_started_without_offset: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub current_kibibytes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub peak_kibibytes: Option<Counter>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub limit_violations: Option<Counter>,
    /// None is unavailable catalog evidence. Some with both native NULLs means no stored group limits.
    #[serde(deserialize_with = "Option::deserialize")]
    pub stored_limits: Option<MssqlStoredTempdbDataLimits>,
    /// The right that shows these limits, if the login doesn't have it.
    #[serde(deserialize_with = "Option::deserialize")]
    pub limits_need: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MssqlStoredTempdbDataLimits {
    #[serde(deserialize_with = "Option::deserialize")]
    pub fixed_mebibytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub percent: Option<String>,
}

impl MssqlStoredTempdbDataLimits {
    pub fn is_valid(&self) -> bool {
        self.fixed_mebibytes.as_deref().is_none_or(|value| native_fraction(value, None))
            && self.percent.as_deref().is_none_or(|value| native_fraction(value, Some(100.0)))
    }
}

fn native_fraction(value: &str, maximum: Option<f64>) -> bool {
    value.len() <= 64
        && value.parse::<f64>().is_ok_and(|number| {
            number.is_finite()
                && number >= 0.0
                && maximum.is_none_or(|maximum| number <= maximum)
                && number.to_string() == value
        })
}

fn native_id(value: &str) -> bool {
    value.parse::<i32>().is_ok_and(|number| number > 0 && number.to_string() == value)
}

impl MssqlWorkloadGroupTempdbObservation {
    pub fn is_valid(&self) -> bool {
        native_id(&self.group_id)
            && native_id(&self.pool_id)
            && self.statistics_started_without_offset.as_deref().is_none_or(valid_local_time)
            && self.stored_limits.as_ref().is_none_or(MssqlStoredTempdbDataLimits::is_valid)
            && self.limits_need.as_ref().is_none_or(|right| !right.is_empty() && self.stored_limits.is_none())
    }

    pub fn matches_grant<Request>(&self, grant: &ExecutionGrantObservation<Request>) -> bool {
        grant.source == culprit_model::Source::CURRENT_REQUEST_MEMORY.name
            && grant.workload_group.as_ref().is_some_and(|group| {
                group.id == self.group_id
                    && group.qualifiers.get("kind").map(String::as_str) == Some("sql-server-resource-governor-group")
            })
            && grant.resource.as_ref().is_some_and(|pool| {
                pool.id == self.pool_id
                    && pool.qualifiers.get("kind").map(String::as_str) == Some("sql-server-resource-governor")
            })
    }

    pub(super) fn matches_context(&self, context: &NativeReadContext) -> bool {
        context.has_qualified_local_owner()
            && context.target.engine() == crate::ID
            && context.target.database().is_some()
            && matches!(&context.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                if member.kind == SharedResourceKind::Instance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{activity::MssqlActivityPoint, test_support::request_memory};

    #[test]
    fn the_space_of_a_group_is_shown_only_beside_a_request_of_that_group() {
        let group = MssqlWorkloadGroupTempdbObservation {
            group_id: "3".into(),
            pool_id: "2".into(),
            statistics_started_without_offset: None,
            current_kibibytes: Some(Counter::new(64)),
            peak_kibibytes: None,
            limit_violations: None,
            stored_limits: None,
            limits_need: None,
        };
        let labelled = |id: &str, kind: &str| Some(NativeIdentity::new(id).qualified("kind", kind));
        let (own_group, own_pool) = ("sql-server-resource-governor-group", "sql-server-resource-governor");
        let shown = |workload_group, resource| {
            let mut grant = request_memory::observation::<MssqlActivityPoint>("51", ExecutionGrantState::Waiting);
            (grant.workload_group, grant.resource) = (workload_group, resource);
            group.matches_grant(&grant)
        };
        assert!(shown(labelled("3", own_group), labelled("2", own_pool)));
        assert!(!shown(labelled("4", own_group), labelled("2", own_pool)));
        assert!(!shown(labelled("3", own_group), labelled("1", own_pool)));
        assert!(!shown(labelled("3", own_pool), labelled("2", own_pool)), "the number of a pool");
        assert!(!shown(labelled("3", own_group), labelled("2", own_group)), "the number of a group");
        assert!(!shown(None, labelled("2", own_pool)) && !shown(labelled("3", own_group), None));

        let mut elsewhere = request_memory::observation::<MssqlActivityPoint>("51", ExecutionGrantState::Waiting);
        elsewhere.source = "another read".into();
        (elsewhere.workload_group, elsewhere.resource) = (labelled("3", own_group), labelled("2", own_pool));
        assert!(!group.matches_grant(&elsewhere));
    }
}
