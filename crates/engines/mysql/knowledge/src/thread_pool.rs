//! The groups of MariaDB's worker pool in which requests wait or a thread is stuck.
pub mod sessions;

use self::sessions::GroupSessions;
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident, incidents::MysqlIncidentFamily, invalid, reads::NativeEvidenceRow,
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::message;
use culprit_model::{
    MeasurementScope, NativeIdentity, Result, StateSourceCoverage,
    derived_diagnosis::DerivedParticipantRole as Role,
    i18n::{Message, MessageValue},
    native_counters::{CounterUnit, NativeCounterSample, NativeCounterSet},
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::SeenSession,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MARIADB_THREAD_POOL_GROUPS: &str = "information_schema.thread_pool_groups";
/// The most groups that one read lists. A server has as many as processors, if nobody says otherwise.
pub const MAX_GROUPS: u32 = 512;
const GAUGES_PER_GROUP: usize = 4;

/// Bind one group more than the read keeps. Those that stand still while requests wait come first, then the longest queues,
/// and the groups that take their work come last. So one of these at the end shows that all others take theirs too. A group
/// that a smaller pool doesn't use any more still has the requests that wait in it.
// The queue-detail table takes a group mutex while enumerating clients. Read only the group gauges.
pub const GROUPS_QUERY: &str = "SELECT GROUP_ID, ACTIVE_THREADS, STANDBY_THREADS, QUEUE_LENGTH, IS_STALLED
            FROM information_schema.THREAD_POOL_GROUPS
            ORDER BY IS_STALLED AND QUEUE_LENGTH > 0 DESC, QUEUE_LENGTH DESC, IS_STALLED DESC, GROUP_ID LIMIT ?";

pub const CONFIGURATION_QUERY: &str = "SELECT @@global.server_uid AS server_uid, @@global.thread_handling AS handling,
            (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_VARIABLES WHERE VARIABLE_NAME='THREAD_POOL_SIZE') AS groups_configured,
            EXISTS(SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA='information_schema' AND TABLE_NAME='THREAD_POOL_GROUPS') AS groups_visible";

/// The number of a group is only good for one run of the server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MariadbThreadGroup {
    pub group: u32,
    pub active: u64,
    pub standby: u64,
    pub queued: u64,
    pub stalled: bool,
}

impl MariadbThreadGroup {
    pub fn from_native(row: &impl NativeEvidenceRow) -> Result<Self> {
        let read = |field| row.unsigned(field)?.ok_or_else(invalid);
        Ok(Self {
            group: read("group_id")?.try_into().map_err(|_| invalid())?,
            active: read("active_threads")?,
            standby: read("standby_threads")?,
            queued: read("queue_length")?,
            stalled: stalled(read("is_stalled")?).ok_or_else(invalid)?,
        })
    }

    fn from_recorded_gauges(group: u32, gauge: impl Fn(&str) -> Option<u64>) -> Option<Self> {
        let point = Self {
            group,
            active: gauge("ACTIVE_THREADS")?,
            standby: gauge("STANDBY_THREADS")?,
            queued: gauge("QUEUE_LENGTH")?,
            stalled: stalled(gauge("IS_STALLED")?)?,
        };
        point.is_listed().then_some(point)
    }

    /// The read keeps no group that takes its work. So one that is missing in a complete answer works again.
    pub fn is_listed(&self) -> bool {
        self.stalled || self.queued > 0
    }

    /// Each group is there once, and none that the read doesn't list.
    pub(crate) fn matches_population(groups: &[Self], coverage: &StateSourceCoverage) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        coverage.source == MARIADB_THREAD_POOL_GROUPS
            && groups.len() == coverage.records as usize
            && groups.len() <= MAX_GROUPS as usize
            && groups.iter().all(|row| row.is_listed() && seen.insert(row.group))
    }

    /// Requests wait in it, and none of its threads takes them.
    pub fn stands_still(&self) -> bool {
        self.stalled && self.queued > 0
    }

    /// `run` is the run of the server in which it was read.
    pub fn stalled_group(&self, run: Option<&str>, running: GroupSessions) -> Option<StalledGroup> {
        let run = run.map(Into::into);
        self.stands_still().then_some(StalledGroup { group: self.group, run, running })
    }

    /// How many requests wait in it.
    pub fn extent(&self) -> Extent {
        Extent::times(self.queued)
    }

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(self.group.to_string())
    }

    pub fn counters(&self) -> Result<NativeCounterSet> {
        if !self.is_listed() {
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

    /// The group that these counters are of. `None` if they are something else.
    pub(crate) fn recorded_in(set: &NativeCounterSet) -> Option<Self> {
        if set.scope != MeasurementScope::Server
            || set.counters.len() != GAUGES_PER_GROUP
            || !set.ratios.is_empty()
            || !set.ratio_gaps.is_empty()
            || !set.properties.is_empty()
        {
            return None;
        }
        let value = |name: &str| {
            let gauge = set.counters.iter().find(|gauge| gauge.key == name)?;
            let value = gauge.value.integer()?;
            (gauge == &server_gauge(name, value)).then_some(value)
        };
        let point = Self::from_recorded_gauges(set.identity.id.parse().ok()?, value)?;
        (point.identity() == set.identity).then_some(point)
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
    pub run: Option<String>,
    pub running: GroupSessions,
}

impl DeclaredCase for StalledGroup {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: &[Opener::Read(
            "mariadb.thread-pool",
            First::Sorted("IS_STALLED AND QUEUE_LENGTH > 0 DESC, QUEUE_LENGTH DESC"),
        )],
        asks: Asks::OwnReport,
        // The server calls a group stalled only after a while, so one look is enough to see that they wait.
        limit: IncidentLimit::CROWD,
        responsible: crate::who::THREAD_POOL,
        names: &[
            Names::Session { role: Role::Contributor, session: |case| case.session(0) },
            Names::Session { role: Role::Contributor, session: |case| case.session(1) },
            Names::Session { role: Role::Contributor, session: |case| case.session(2) },
        ],
        over: IncidentRecovery::Listed(AfterRestart::Over),
        // How many wait is in the row of the group, and `OwnIncidents::extent` reads it.
        shown_by: |_| Some(Extent::default()),
        words: CaseWords {
            title: |case| {
                message!("incident.mariadb.thread_pool.stalled", group = MessageValue::name(&case.group.to_string()))
            },
            next_step: Self::guidance,
            verify: |_| message!("incident.mariadb.thread_pool.verify"),
        },
    };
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

    /// The row names the group. Others can have its threads by the next read.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![])
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.running.details()
    }
}

impl StalledGroup {
    fn session(&self, place: usize) -> Option<SeenSession> {
        self.running.at(place, self.run.as_deref())
    }

    fn guidance(&self) -> Message {
        match self.running.longest() {
            Some(session) => message!("incident.mariadb.thread_pool.action.session", session = session.to_owned()),
            None => message!("incident.mariadb.thread_pool.action"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::native_counters::{CounterRatioGap, CounterRatioKind, CounterRatioSupport, NativeCounterRatio};

    const STALLED: MariadbThreadGroup =
        MariadbThreadGroup { group: 2, active: 2, standby: 1, queued: 4, stalled: true };

    #[test]
    fn a_group_is_known_again_by_its_exact_server_gauges_only() {
        let recorded = |change: fn(&mut NativeCounterSet)| {
            let mut counters = STALLED.counters().unwrap();
            change(&mut counters);
            MariadbThreadGroup::recorded_in(&counters)
        };
        assert_eq!(recorded(|_| ()), Some(STALLED));
        assert_eq!(recorded(|set| set.counters.reverse()), Some(STALLED));
        assert_eq!(recorded(|set| set.counters[0].scope = MeasurementScope::Database), None);
        assert_eq!(recorded(|set| set.counters[0].unit = CounterUnit::Bytes), None);
        assert_eq!(recorded(|set| set.identity = NativeIdentity::new("02")), None);
        assert_eq!(recorded(|set| drop(set.counters.pop())), None);
        // Whatever else is in it, a group has none of it.
        assert_eq!(recorded(|set| set.counters.push(set.counters[0].clone())), None);
        assert_eq!(recorded(|set| drop(set.properties.insert("state".into(), "idle".into()))), None);
        let ratio = || NativeCounterRatio {
            kind: CounterRatioKind::LockWaitAverageInputs,
            numerator: None,
            base: None,
            support: CounterRatioSupport::Unknown,
            observed_at: None,
        };
        let gap = || CounterRatioGap {
            key: "ACTIVE_THREADS".into(),
            raw_value: "-1".into(),
            native_object: MARIADB_THREAD_POOL_GROUPS.into(),
            native_name: "ACTIVE_THREADS".into(),
            native_instance: None,
            native_type: "1".into(),
        };
        let mut with_a_ratio = STALLED.counters().unwrap();
        with_a_ratio.ratios.push(ratio());
        let mut with_a_gap = STALLED.counters().unwrap();
        with_a_gap.ratio_gaps.push(gap());
        assert_eq!([with_a_ratio, with_a_gap].map(|set| MariadbThreadGroup::recorded_in(&set)), [None, None]);
    }

    #[test]
    fn only_a_group_that_is_stalled_while_requests_wait_opens_a_case() {
        let stalled =
            |group: MariadbThreadGroup| group.stalled_group(None, GroupSessions::NotAsked).map(|case| case.group);
        assert_eq!(stalled(STALLED), Some(2));
        for other in [MariadbThreadGroup { queued: 0, ..STALLED }, MariadbThreadGroup { stalled: false, ..STALLED }] {
            assert!(other.is_listed(), "it says that the group doesn't work yet: {other:?}");
            assert_eq!(stalled(other), None, "{other:?}");
        }
    }

    #[test]
    fn a_group_that_takes_its_work_is_never_in_an_answer() {
        let works = MariadbThreadGroup { queued: 0, stalled: false, ..STALLED };
        assert!(works.counters().is_err());
        let coverage = |records| StateSourceCoverage::observed(MARIADB_THREAD_POOL_GROUPS.into(), records, true);
        let fits = |groups: &[MariadbThreadGroup]| {
            MariadbThreadGroup::matches_population(groups, &coverage(groups.len() as u32))
        };
        assert!(fits(&[]), "every group works");
        assert!(fits(&[STALLED, MariadbThreadGroup { group: 700, ..STALLED }]));
        assert!(!fits(&[STALLED, works]));
        assert!(!fits(&[STALLED, STALLED]));
        assert!(!MariadbThreadGroup::matches_population(&[STALLED], &coverage(2)));
    }
}
