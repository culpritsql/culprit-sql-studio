//! One interpreter for an authenticated observer's group view; no database/query cause or reset is inferred.
use super::{MemberRead, MemberRow};
use crate::group_replication::{
    MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupMember, MysqlGroupReplicationMetadata,
    MysqlGroupReplicationPoint, MysqlGroupStatistics, describes_population,
};
use culprit_check_kit::replication::MemberReportView;
use culprit_model::replication::{ReplicationEntry, ReplicationField, ReplicationFieldGroup};
use culprit_model::{
    LocalizedText, MeasurementScope, Result, SourceOutcome, SourceState, StateSourceCoverage, format, key,
    locate_error, t,
};
use culprit_model::{i18n::ReportText, message};
use culprit_protocol::CollectionStop;
use std::collections::{BTreeMap, BTreeSet};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.group_replication.title"));

pub const MAX_GROUP_REPLICATION_ENTRIES: usize = 32;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct GroupReplicationReport {
    pub original: Option<GroupReplicationOrigin>,
    pub sources: Vec<SourceOutcome>,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ReplicationEntry>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct GroupReplicationOrigin {
    pub context: culprit_protocol::NativeReadContext,
    pub metadata: MysqlGroupReplicationMetadata,
}

pub fn explain(
    evidence: MemberRead<'_, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint>,
) -> Result<GroupReplicationReport> {
    if !describes_population(evidence.native_rows, evidence.sources)
        || !evidence.sources.iter().all(StateSourceCoverage::is_valid)
        || evidence.sources.iter().map(|source| source.records).sum::<u32>() != evidence.native_rows
        || !evidence.metadata.admits_context(&evidence.context, evidence.sources)
    {
        return Err(locate_error!(invalid()));
    }
    let mut counts = BTreeMap::<&str, u32>::new();
    let mut keys = BTreeSet::new();
    let mut members = BTreeMap::new();
    let mut statistics = BTreeMap::new();
    for row in evidence.observations {
        let point = row.point;
        let coverage = evidence
            .sources
            .iter()
            .find(|source| source.source == row.source)
            .ok_or_else(|| locate_error!(invalid()))?;
        if point.source() != row.source
            || point.key()? != row.key
            || !point.fits_capture(evidence.metadata, &evidence.context.observed_from, &evidence.context.observed_until)
            || !matches!(coverage.state, SourceState::Collected | SourceState::Partial)
            || !keys.insert((row.source, row.key))
        {
            return Err(locate_error!(invalid()));
        }
        *counts.entry(row.source).or_default() += 1;
        let key = (point.channel(), point.member_id());
        match point {
            MysqlGroupReplicationPoint::Member(member) => {
                members.insert(key, (row, member.as_ref()));
            }
            MysqlGroupReplicationPoint::Statistics(stats) => {
                statistics.insert(key, (row, stats.as_ref()));
            }
        }
    }
    let mut sources = Vec::new();
    for source in evidence.sources {
        let count = counts.get(source.source.as_str()).copied().unwrap_or(0);
        if count > source.records || evidence.read_complete && count != source.records {
            return Err(locate_error!(invalid()));
        }
        sources.push(source_outcome(source, !evidence.read_complete || count != source.records)?);
    }
    let selected: BTreeSet<_> = members.keys().chain(statistics.keys()).copied().collect();
    let entries_limited = selected.len() > MAX_GROUP_REPLICATION_ENTRIES;
    let entries = selected
        .into_iter()
        .take(MAX_GROUP_REPLICATION_ENTRIES)
        .map(|key| {
            let member = members.get(&key).copied();
            let stats = statistics.get(&key).copied();
            entry(member, stats)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut limitations = limitations();
    if !evidence.read_complete {
        limitations.push(t!("view.group_replication.partial"));
    }
    if entries_limited {
        limitations.push(t!("view.replication.limit.presentation"));
    }
    Ok(GroupReplicationReport {
        original: Some(GroupReplicationOrigin { context: evidence.context, metadata: evidence.metadata.clone() }),
        sources,
        read_complete: evidence.read_complete,
        native_rows: Some(evidence.native_rows),
        observed_rows: evidence.observations.len() as u32,
        presented_rows: entries.len() as u32,
        entries_limited,
        title: REPORT_TITLE.display(),
        summary: t!(
            "view.group_replication.summary",
            n = entries.len(),
            count = format::digits(entries.len().to_string())
        ),
        limitations,
        entries,
    })
}
fn source_outcome(source: &StateSourceCoverage, missing: bool) -> Result<SourceOutcome> {
    let state = match source.state {
        SourceState::Collected | SourceState::Empty if missing => SourceState::Partial,
        state => state,
    };
    let reason = if state == SourceState::Partial {
        Some(culprit_model::message!("view.group_replication.partial"))
    } else if source.error_code.is_some() || source.stopped.is_some() {
        Some(culprit_model::message!("view.group_replication.unavailable"))
    } else {
        None
    };
    Ok(SourceOutcome { source: source.source_id()?, state, reason: reason.map(LocalizedText::new) })
}

fn entry(
    member: Option<(&MemberRow<'_, MysqlGroupReplicationPoint>, &MysqlGroupMember)>,
    stats: Option<(&MemberRow<'_, MysqlGroupReplicationPoint>, &MysqlGroupStatistics)>,
) -> Result<ReplicationEntry> {
    let (row, member_id, channel) = member
        .map(|(row, member)| (row, member.member_id.as_str(), member.channel.as_str()))
        .or_else(|| stats.map(|(row, stats)| (row, stats.member_id.as_str(), stats.channel.as_str())))
        .ok_or_else(|| locate_error!(invalid()))?;
    let member = member.map(|(_, member)| member);
    let stats = stats.map(|(_, stats)| stats);
    let explanation = match member.map(|member| member.state.as_str()) {
        Some("ERROR") => ReportText::from(message!("view.group_replication.member_error")),
        Some("UNREACHABLE") => ReportText::from(message!("view.group_replication.member_unreachable")),
        Some("RECOVERING") => ReportText::from(message!("view.group_replication.member_recovering")),
        _ if stats.is_some_and(|stats| {
            [&stats.certification_queue, &stats.applier_queue]
                .into_iter()
                .flatten()
                .any(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
        }) =>
        {
            ReportText::from(message!("view.group_replication.queued"))
        }
        _ => ReportText::from(message!("view.group_replication.member_context")),
    };
    Ok(ReplicationEntry {
        reference: row.reference(),
        scope: MeasurementScope::Server,
        conditions: Vec::new(),
        title: if member.is_some() {
            t!("view.group_replication.member_title")
        } else {
            t!("view.group_replication.statistics_title")
        },
        explanation,
        fields: vec![
            field("member_id", key!("view.group_replication.field.member"), Some(member_id)),
            field("channel", key!("view.group_replication.field.channel"), Some(channel)),
            field("state", key!("view.group_replication.field.state"), member.map(|member| member.state.as_str())),
            field("role", key!("view.group_replication.field.role"), member.and_then(|member| member.role.as_deref())),
            field(
                "version",
                key!("view.group_replication.field.version"),
                member.and_then(|member| member.version.as_deref()),
            ),
            field(
                "member_observed_at",
                key!("view.group_replication.field.member_time"),
                member.map(|member| member.observed_at.as_str()),
            ),
            field(
                "statistics_observed_at",
                key!("view.group_replication.field.statistics_time"),
                stats.map(|stats| stats.observed_at.as_str()),
            ),
            field(
                "view_id",
                key!("view.group_replication.field.view"),
                stats.and_then(|stats| stats.view_id.as_deref()),
            ),
        ],
        groups: vec![
            ReplicationFieldGroup {
                title: t!("view.group_replication.gauges"),
                fields: vec![
                    quantity(
                        "certification_queue",
                        key!("view.group_replication.field.certification_queue"),
                        stats.and_then(|s| s.certification_queue.as_deref()),
                    ),
                    quantity(
                        "applier_queue",
                        key!("view.group_replication.field.applier_queue"),
                        stats.and_then(|s| s.applier_queue.as_deref()),
                    ),
                    quantity(
                        "rows_validating",
                        key!("view.group_replication.field.rows_validating"),
                        stats.and_then(|s| s.rows_validating.as_deref()),
                    ),
                ],
            },
            ReplicationFieldGroup {
                title: t!("view.group_replication.totals"),
                fields: vec![
                    quantity(
                        "checked",
                        key!("view.group_replication.field.checked"),
                        stats.and_then(|s| s.checked.as_deref()),
                    ),
                    quantity(
                        "conflicts",
                        key!("view.group_replication.field.conflicts"),
                        stats.and_then(|s| s.conflicts.as_deref()),
                    ),
                    quantity(
                        "remote_applied",
                        key!("view.group_replication.field.remote_applied"),
                        stats.and_then(|s| s.remote_applied.as_deref()),
                    ),
                    quantity(
                        "local_proposed",
                        key!("view.group_replication.field.local_proposed"),
                        stats.and_then(|s| s.local_proposed.as_deref()),
                    ),
                    quantity(
                        "local_rollback",
                        key!("view.group_replication.field.local_rollback"),
                        stats.and_then(|s| s.local_rollback.as_deref()),
                    ),
                ],
            },
        ],
        session: None,
        unresolved_session_id: None,
        investigation: t!("view.group_replication.investigate"),
        verify: t!("view.group_replication.verify"),
    })
}
fn field(key: &str, label: &'static str, value: Option<&str>) -> ReplicationField {
    ReplicationField { key: key.into(), label: culprit_model::i18n::t(label, &[]), value: value.map(String::from) }
}
fn quantity(key: &str, label: &'static str, value: Option<&str>) -> ReplicationField {
    let mut field = field(key, label, value);
    field.value = field.value.map(format::digits);
    field
}
fn limitations() -> Vec<String> {
    vec![
        t!("view.group_replication.limit.scope"),
        t!("view.group_replication.limit.propagation"),
        t!("view.group_replication.limit.reset"),
        t!("view.group_replication.limit.history"),
        t!("view.group_replication.limit.coverage"),
    ]
}
pub fn invalid_original() -> culprit_model::i18n::Message {
    culprit_model::message!("view.group_replication.invalid")
}

pub fn presentation_limited(shown: usize, total: usize) -> culprit_model::i18n::Message {
    culprit_model::message!(
        "view.group_replication.presentation_limited",
        shown = culprit_model::i18n::MessageValue::Digits(shown.to_string()),
        total = culprit_model::i18n::MessageValue::Digits(total.to_string())
    )
}

pub fn unavailable(reason: &culprit_model::i18n::Message) -> GroupReplicationReport {
    GroupReplicationReport {
        original: None,
        sources: [MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE]
            .into_iter()
            .map(|source| SourceOutcome {
                source: culprit_model::SourceId::parse(source).expect("declared replication source"),
                state: SourceState::Unavailable,
                reason: Some(LocalizedText::new(reason.clone())),
            })
            .collect(),
        read_complete: false,
        native_rows: None,
        observed_rows: 0,
        presented_rows: 0,
        entries_limited: false,
        title: REPORT_TITLE.display(),
        summary: reason.render(),
        limitations: limitations(),
        entries: Vec::new(),
    }
}
fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

impl GroupReplicationReport {
    pub fn public_view(&self) -> MemberReportView<'_> {
        MemberReportView {
            title: &self.title,
            summary: &self.summary,
            sources: &self.sources,
            limitations: &self.limitations,
            original_read_bounds: self
                .original
                .as_ref()
                .map(|original| (original.context.observed_from.as_str(), original.context.observed_until.as_str())),
            read_complete: self.read_complete,
            native_rows: self.native_rows,
            observed_rows: self.observed_rows,
            entries_limited: self.entries_limited,
            entries: &self.entries,
            public_fields: &["state", "role", "version"],
            compact_only_fields: &["member_observed_at", "statistics_observed_at"],
            public_group_fields: &[
                "certification_queue",
                "applier_queue",
                "rows_validating",
                "checked",
                "conflicts",
                "remote_applied",
                "local_proposed",
                "local_rollback",
            ],
        }
    }
}
