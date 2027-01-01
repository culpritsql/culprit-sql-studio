//! A query that the server ended, or a process of it that did. Each row of the last ones has its time and its reason.
use super::{YB_TERMINATED_QUERIES_SOURCE, YsqlTerminationObservation};
use crate::diagnostic_incident::{YugabyteDiagnosticIncident, YugabyteIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, HappenedAt, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    UtcInstant,
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{IncidentRecovery, Moment, OldMoment, TroubleOf},
    recipes::{Asks, First, Opener},
};
use culprit_yugabyte_portable::reports::TerminationReason;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The limit that somebody chose ended queries of this node. It does what it is there for, so one is no incident.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub struct TooLargeFiles {
    pub node: String,
}

const ENDED_QUERIES: &[Opener] = &[Opener::Read("yugabyte.operational", First::Sorted("query_end_time DESC"))];

impl DeclaredCase for TooLargeFiles {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: ENDED_QUERIES,
        asks: Asks::OwnReport,
        limit: IncidentLimit::SAME_ENTRY,
        responsible: crate::who::TEMPORARY_FILES,
        // The server writes the reason in words, and only this setting makes it end a query for it.
        names: &[Names::Part {
            kind: DerivedPartKind::Setting,
            shown_by: PartEvidence::EngineReported,
            name: |_| Some(PartName::new("temp_file_limit")),
        }],
        // The report lists the last queries that the server ended. They are one trouble of their node, so only the row
        // has the time of each.
        over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(HappenedAt::OnItsRow(
            |ended: &YsqlTerminationObservation| Some(Moment::at(&UtcInstant::parse(&ended.ended_at).ok()?)),
        ))),
        // Each row is one query, and the host counts them.
        shown_by: |case| is_a_node(&case.node).then(Extent::default),
        words: CaseWords {
            title: |case| message!("incident.native.ysql.temp", node = &case.node),
            next_step: |_| next_step(TerminationReason::TempFileLimit),
            verify: |_| message!("incident.native.ysql.verify"),
        },
    };
}

impl IncidentCase for TooLargeFiles {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(YB_TERMINATED_QUERIES_SOURCE)
    }

    /// The key of such a row also has the statement and more, which the case doesn't say.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.node])
    }
}

/// A process of the server was killed or crashed.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = culprit_yugabyte_portable::ID)]
pub struct EndedProcess {
    pub node: String,
    pub reason: TerminationReason,
    pub ended_at: UtcInstant,
}

impl DeclaredCase for EndedProcess {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: ENDED_QUERIES,
        // Only about one that was killed. The other had its own fault.
        asks: Asks::Reads(&["yugabyte.node-work"]),
        limit: IncidentLimit::Once("a process of the server was killed or crashed"),
        responsible: crate::who::ENDED_QUERY,
        names: &[],
        // The report lists it too.
        over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(HappenedAt::Kept(|case| Moment::at(&case.ended_at)))),
        shown_by: |case| {
            let by_a_signal = matches!(case.reason, TerminationReason::Sigkill | TerminationReason::Sigsegv);
            (by_a_signal && is_a_node(&case.node)).then(Extent::default)
        },
        words: CaseWords {
            title: Self::title,
            next_step: |case| next_step(case.reason),
            verify: |_| message!("incident.native.ysql.verify"),
        },
    };
}

impl IncidentCase for EndedProcess {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(YB_TERMINATED_QUERIES_SOURCE)
    }

    /// The key of such a row also has the statement and more, which the case doesn't say.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// One that was killed has another cause than one that crashed.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.node, if self.reason == TerminationReason::Sigsegv { "crash" } else { "kill" }])
    }
}

impl EndedProcess {
    fn title(&self) -> Message {
        let (node, at) = (self.node.as_str(), MessageValue::Timestamp(self.ended_at.to_string()));
        match self.reason {
            TerminationReason::Sigkill => message!("incident.native.ysql.kill", node = node, at = at),
            TerminationReason::Sigsegv => message!("incident.native.ysql.crash", node = node, at = at),
            TerminationReason::TempFileLimit | TerminationReason::Other => {
                message!("incident.native.ysql.other", node = node, at = at)
            }
        }
    }
}

fn is_a_node(name: &str) -> bool {
    crate::statements::node_member(name).is_some()
}

/// What to look at after the server ended a query for this reason.
pub(crate) fn next_step(reason: TerminationReason) -> Message {
    match reason {
        TerminationReason::TempFileLimit => message!("incident.native.ysql.temp.next"),
        TerminationReason::Sigsegv => message!("incident.native.ysql.crash.next"),
        TerminationReason::Sigkill | TerminationReason::Other => message!("incident.native.ysql.kill.next"),
    }
}

pub fn incident(
    point: &YsqlTerminationObservation,
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
    observed_until: &str,
) -> Option<YugabyteDiagnosticIncident> {
    if !point.confirms_local_termination(target, partition, source, observed_until) {
        return None;
    }
    let node = point.node.clone();
    if point.reason == TerminationReason::TempFileLimit {
        return Some(YugabyteDiagnosticIncident::TempFileLimit(TooLargeFiles { node }));
    }
    let ended_at = UtcInstant::parse(&point.ended_at).ok()?;
    Some(YugabyteDiagnosticIncident::YsqlTermination(EndedProcess { node, reason: point.reason, ended_at }))
}
