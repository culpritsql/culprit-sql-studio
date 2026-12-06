//! Native group gauges and configuration for MariaDB's fixed-size worker pool.
use crate::{invalid, reads::NativeEvidenceRow};
use culprit_model::{NativeIdentity, Result, StateSourceCoverage};

pub const MARIADB_THREAD_POOL_GROUPS: &str = "information_schema.thread_pool_groups";
pub const MAX_GROUPS: u32 = 128;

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
        self.group < self.group_count
    }

    pub fn stalled_with_waiters(&self) -> bool {
        self.stalled && self.queued > 0
    }

    pub fn accepting_work(&self) -> bool {
        !self.stalled && self.queued == 0
    }

    pub fn gauges(&self) -> [(&'static str, u64); 4] {
        [
            ("ACTIVE_THREADS", self.active),
            ("STANDBY_THREADS", self.standby),
            ("QUEUE_LENGTH", self.queued),
            ("IS_STALLED", u64::from(self.stalled)),
        ]
    }
}

/// A stored row lends the canonical counter identity and exact server gauges.
pub trait RecordedThreadPoolGroup {
    fn source(&self) -> &str;
    fn group_identity(&self) -> Option<(&NativeIdentity, usize)>;
    fn server_gauge(&self, name: &str) -> Option<u64>;
}

pub fn read_group(
    records: u32,
    sources: &[StateSourceCoverage],
    row: &impl RecordedThreadPoolGroup,
) -> Option<MariadbThreadGroup> {
    let [scope] = sources else { return None };
    if row.source() != MARIADB_THREAD_POOL_GROUPS || scope.source != row.source() || !scope.complete_scope {
        return None;
    }
    let (identity, gauges) = row.group_identity()?;
    let group: u32 = identity.id.parse().ok()?;
    let group_count: u32 = identity.qualifiers.get("configured_groups")?.parse().ok()?;
    if records != scope.records
        || group_count != scope.records
        || gauges != 4
        || *identity != NativeIdentity::new(group.to_string()).qualified("configured_groups", group_count.to_string())
    {
        return None;
    }
    MariadbThreadGroup::from_recorded_gauges(group, group_count, |name| row.server_gauge(name))
}

fn stalled(value: u64) -> Option<bool> {
    match value {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

pub fn stalled_title(group: u32) -> String {
    culprit_model::t!("incident.mariadb.thread_pool.stalled", group = group.to_string())
}

pub fn stalled_guidance() -> String {
    culprit_model::t!("incident.mariadb.thread_pool.action")
}

pub fn stalled_verification() -> String {
    culprit_model::t!("incident.mariadb.thread_pool.verify")
}
