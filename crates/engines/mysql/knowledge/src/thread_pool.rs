//! Native group gauges and configuration for MariaDB's fixed-size worker pool.
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlIncidentFamily, invalid, reads::NativeEvidenceRow,
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::message;
use culprit_model::{
    MeasurementScope, NativeIdentity, Result, StateSourceCoverage,
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{
    NativeRecordIdentity,
    diagnostic_revision::{AfterRestart, IncidentRecovery},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MARIADB_THREAD_POOL_GROUPS: &str = "information_schema.thread_pool_groups";
pub const MAX_GROUPS: u32 = 128;
const GAUGES_PER_GROUP: usize = 4;

// The queue-detail table takes a group mutex while enumerating clients. Read only the group gauges.
pub fn groups_query() -> String {
    format!(
        "SELECT GROUP_ID, ACTIVE_THREADS, STANDBY_THREADS, QUEUE_LENGTH, IS_STALLED
            FROM information_schema.THREAD_POOL_GROUPS WHERE GROUP_ID < @@global.thread_pool_size LIMIT {MAX_GROUPS}"
    )
}

pub const CONFIGURATION_QUERY: &str = "SELECT @@global.server_uid AS server_uid, @@global.thread_handling AS handling,
            (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='THREAD_POOL_SIZE') AS groups_configured,
            EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='information_schema' AND TABLE_NAME='THREAD_POOL_GROUPS') AS groups_visible";

/// A group ID is local to the server process. A resize changes the population over which requests are distributed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MariadbThreadGroup {
    pub group: u32,
    pub group_count: u32,
    pub active: u64,
    pub standby: u64,
    pub queued: u64,
    pub stalled: bool,
}

impl MariadbThreadGroup {
    pub fn from_native(row: &impl NativeEvidenceRow, group_count: u32) -> Result<Self> {
        let read = |field| row.unsigned(field)?.ok_or_else(invalid);
        Ok(Self {
            group: read("group_id")?.try_into().map_err(|_| invalid())?,
            group_count,
            active: read("active_threads")?,
            standby: read("standby_threads")?,
            queued: read("queue_length")?,
            stalled: stalled(read("is_stalled")?).ok_or_else(invalid)?,
        })
    }

    fn from_recorded_gauges(group: u32, group_count: u32, gauge: impl Fn(&str) -> Option<u64>) -> Option<Self> {
        let point = Self {
            group,
            group_count,
            active: gauge("ACTIVE_THREADS")?,
            standby: gauge("STANDBY_THREADS")?,
            queued: gauge("QUEUE_LENGTH")?,
            stalled: stalled(gauge("IS_STALLED")?)?,
        };
        point.is_valid().then_some(point)
    }

    pub fn is_valid(&self) -> bool {
        self.group < self.group_count && self.group_count <= MAX_GROUPS
    }

    /// Native group IDs are local to one configured pool. Partial reads retain
    /// their subset. A complete census must cover every distinct configured ID.
    pub(crate) fn matches_population(groups: &[Self], coverage: &StateSourceCoverage) -> bool {
        if coverage.source != MARIADB_THREAD_POOL_GROUPS
            || groups.len() != coverage.records as usize
            || groups.len() > MAX_GROUPS as usize
        {
            return false;
        }
        let Some(first) = groups.first() else {
            return !coverage.complete_scope;
        };
        let mut seen = std::collections::BTreeSet::new();
        (!coverage.complete_scope || first.group_count == coverage.records)
            && groups.iter().all(|row| row.is_valid() && row.group_count == first.group_count && seen.insert(row.group))
    }

    pub fn stalled_with_waiters(&self) -> bool {
        self.stalled && self.queued > 0
    }

    pub fn stalled_group(&self) -> Option<StalledGroup> {
        (self.is_valid() && self.stalled_with_waiters()).then_some(StalledGroup { group: self.group })
    }

    /// How many requests wait in it.
    pub fn extent(&self) -> Extent {
        Extent::times(self.queued)
    }

    pub fn accepting_work(&self) -> bool {
        !self.stalled && self.queued == 0
    }

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(self.group.to_string()).qualified("configured_groups", self.group_count.to_string())
    }

    pub fn counters(&self) -> Result<NativeCounterSet> {
        if !self.is_valid() {
            return Err(invalid());
        }
        let counters = self.gauges().map(|(name, value)| server_gauge(name, value));
        Ok(NativeCounterSet {
            identity: self.identity(),
            scope: MeasurementScope::Server,
            counters: counters.into(),
            ratios: vec![],
            ratio_gaps: vec![],
            properties: Default::default(),
        })
    }

    pub fn gauges(&self) -> [(&'static str, u64); GAUGES_PER_GROUP] {
        [
            ("ACTIVE_THREADS", self.active),
            ("STANDBY_THREADS", self.standby),
            ("QUEUE_LENGTH", self.queued),
            ("IS_STALLED", u64::from(self.stalled)),
        ]
    }
}

fn server_gauge(name: &str, value: u64) -> NativeCounterSample {
    NativeCounterSample::gauge(
        name,
        value,
        CounterUnit::Count,
        MeasurementScope::Server,
        MARIADB_THREAD_POOL_GROUPS,
        name,
    )
}

/// Group order is immaterial. Recovery needs all four exact server gauges and the same configured population.
pub fn read_group(records: u32, sources: &[StateSourceCoverage], set: &NativeCounterSet) -> Option<MariadbThreadGroup> {
    let [scope] = sources else { return None };
    if scope.source != MARIADB_THREAD_POOL_GROUPS
        || !scope.is_valid()
        || !scope.complete_scope
        || records != scope.records
        || set.scope != MeasurementScope::Server
        || set.counters.len() != GAUGES_PER_GROUP
        || !set.ratios.is_empty()
        || !set.ratio_gaps.is_empty()
        || !set.properties.is_empty()
    {
        return None;
    }
    let group = set.identity.id.parse().ok()?;
    let value = |name: &str| {
        let gauge = set.counters.iter().find(|gauge| gauge.key == name)?;
        let value = gauge.value.integer()?;
        (gauge == &server_gauge(name, value)).then_some(value)
    };
    let point = MariadbThreadGroup::from_recorded_gauges(group, records, value)?;
    (point.identity() == set.identity).then_some(point)
}

fn stalled(value: u64) -> Option<bool> {
    match value {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Requests wait in a group of the thread pool, and none of its threads takes them.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct StalledGroup {
    pub group: u32,
}

impl DeclaredCase for StalledGroup {
    const KINDS: &'static [CaseKind<Self>] = &[CaseKind {
        asks: Asks::OwnReport,
        // The server calls a group stalled only after a while, so one look is enough to see that they wait.
        limit: IncidentLimit::CROWD,
        responsible: crate::who::THREAD_POOL,
        over: IncidentRecovery::CompleteScope(AfterRestart::Over),
        // How many wait is in the row of the group, and `OwnIncidents::extent` reads it.
        shown_by: |_| Some(Extent::default()),
        words: CaseWords {
            title: |case| message!("incident.mariadb.thread_pool.stalled", group = case.group.to_string()),
            next_step: |_| message!("incident.mariadb.thread_pool.action"),
            verify: |_| message!("incident.mariadb.thread_pool.verify"),
        },
    }];
}

impl IncidentCase for StalledGroup {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::ThreadPool
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(MARIADB_THREAD_POOL_GROUPS)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_matching_population_and_exact_server_gauges_recover_the_group() {
        let point = MariadbThreadGroup { group: 2, group_count: 3, active: 2, standby: 1, queued: 0, stalled: false };
        let mut counters = point.counters().unwrap();
        let coverage = [StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 3)];
        assert_eq!(read_group(3, &coverage, &counters), Some(point));
        counters.counters.reverse();
        assert_eq!(read_group(3, &coverage, &counters), Some(point));
        let partial = [StateSourceCoverage::observed(MARIADB_THREAD_POOL_GROUPS.into(), 3, false)];
        assert!(read_group(3, &partial, &counters).is_none());
        let resized = [StateSourceCoverage::collected(MARIADB_THREAD_POOL_GROUPS.into(), 4)];
        assert!(read_group(4, &resized, &counters).is_none());
        counters.counters[0].scope = MeasurementScope::Database;
        assert!(read_group(3, &coverage, &counters).is_none());
        counters.counters[0].scope = MeasurementScope::Server;
        counters.counters[0].unit = CounterUnit::Bytes;
        assert!(read_group(3, &coverage, &counters).is_none());
        assert!(MariadbThreadGroup { group_count: MAX_GROUPS + 1, ..point }.counters().is_err());
    }

    #[test]
    fn only_a_group_of_the_pool_that_is_stalled_while_requests_wait_opens_a_case() {
        let stalled = MariadbThreadGroup { group: 2, group_count: 3, active: 2, standby: 0, queued: 4, stalled: true };
        assert_eq!(stalled.stalled_group(), Some(StalledGroup { group: 2 }));
        for other in [
            MariadbThreadGroup { queued: 0, ..stalled },
            MariadbThreadGroup { stalled: false, ..stalled },
            MariadbThreadGroup { group: 3, ..stalled },
        ] {
            assert_eq!(other.stalled_group(), None, "{other:?}");
        }
    }
}
