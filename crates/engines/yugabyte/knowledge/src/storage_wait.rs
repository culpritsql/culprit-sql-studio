//! Positive request-level evidence from original local active-session-history samples.
use crate::diagnostic_incident::{YugabyteDiagnosticIncident, YugabyteIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    MeasurementScope, NativeIdentity, ObservationBounds, UtcInstant, native_counters::NativeCounterSet,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    CollectionTarget, NativeRecordIdentity, SourcePartition,
    blocking::SampledWait,
    collector_fleet::BLOCKED_AFTER_MS,
    diagnostic_revision::{AfterRestart, IncidentRecovery},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};
use ts_rs::TS;
pub const YSQL_ASH_SOURCE: &str = "yb_active_session_history";
pub(crate) const MIN_SAMPLE_SPAN_SECONDS: i64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub enum YsqlStorageOperation {
    Read,
    Write,
}

impl YsqlStorageOperation {
    pub fn from_sample(component: &str, kind: &str, event: &str) -> Option<Self> {
        if (component, kind) != ("YSQL", "RPCWait") {
            return None;
        }
        Self::from_event(event)
    }

    fn from_event(event: &str) -> Option<Self> {
        match event {
            "TableRead" => Some(Self::Read),
            "TableWrite" => Some(Self::Write),
            _ => None,
        }
    }

    fn event(self) -> &'static str {
        match self {
            Self::Read => "TableRead",
            Self::Write => "TableWrite",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api=culprit_model)]
pub struct YsqlStorageRequest {
    pub node: String,
    pub database_oid: u32,
    pub query_id: String,
    pub request_id: String,
    pub operation: YsqlStorageOperation,
}

impl DeclaredCase for YsqlStorageRequest {
    const KIND: CaseKind<Self> = CaseKind {
        opened_by: &[Opener::Read("yugabyte.operational", First::Sorted("p.lasted DESC"))],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Lasts(Duration::from_millis(BLOCKED_AFTER_MS as u64)),
        responsible: crate::who::STORAGE_WAIT,
        names: &[],
        over: IncidentRecovery::Listed(AfterRestart::Over),
        // How long it waited is in the samples of its row, and `OwnIncidents::extent` reads them.
        shown_by: |request| request.is_valid().then(Extent::default),
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.ysql.storage.action"),
            verify: |_| message!("incident.ysql.storage.verify"),
        },
    };
}

impl IncidentCase for YsqlStorageRequest {
    type Incident = YugabyteDiagnosticIncident;

    fn family(&self) -> YugabyteIncidentFamily {
        YugabyteIncidentFamily::Operational
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(YSQL_ASH_SOURCE)
    }

    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity) && self.names(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

impl YsqlStorageRequest {
    pub fn is_valid(&self) -> bool {
        crate::statements::node_member(&self.node).is_some()
            && self.database_oid > 0
            && self.query_id.parse::<i64>().is_ok_and(|n| !(0..=12).contains(&n) && n.to_string() == self.query_id)
            && culprit_model::identity::native_guid(&self.request_id)
            && self.request_id.bytes().all(|b| !b.is_ascii_uppercase())
            && self.request_id.bytes().any(|b| !matches!(b, b'-' | b'0'))
    }

    fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(&self.request_id)
            .qualified("node", &self.node)
            .qualified("database_oid", self.database_oid.to_string())
            .qualified("query-id", &self.query_id)
            .qualified("storage-event", self.operation.event())
    }

    /// Whether it is the row of this request.
    fn names(&self, row: &NativeRecordIdentity) -> bool {
        matches!(row, NativeRecordIdentity::Operational { key, .. } if self.identity().key().as_ref().ok() == Some(key))
    }

    fn title(&self) -> Message {
        // A bare number would be hidden like a value of a statement.
        let query = MessageValue::name(&self.query_id);
        match self.operation {
            YsqlStorageOperation::Read => message!("incident.ysql.storage.read", query = query, node = &self.node),
            YsqlStorageOperation::Write => message!("incident.ysql.storage.write", query = query, node = &self.node),
        }
    }
}

/// Three separate native sampling instants. Parallel tasks in one sample cannot establish persistence.
pub struct YsqlStorageWaitEvidence {
    pub request: YsqlStorageRequest,
    pub samples: [String; 3],
    pub transaction_conflict: bool,
    /// `None` if the server didn't say it, or if several processes ran the request.
    pub process: Option<u32>,
}

impl YsqlStorageWaitEvidence {
    fn is_valid(&self) -> bool {
        let [first, middle, last] =
            self.samples.each_ref().map(|at| culprit_model::wire_leaves::parse_utc_instant(at).ok());
        self.request.is_valid()
            && matches!((first, middle, last), (Some(a), Some(b), Some(c))
            if a < b && b < c && c - a >= chrono::Duration::seconds(MIN_SAMPLE_SPAN_SECONDS))
    }

    pub fn extent(&self) -> Extent {
        Extent { sampled: vec![self.sampled_wait()], ..Extent::lasting(self.lasts()) }
    }

    /// From the first sample that shows the request in this wait to the last one.
    fn lasts(&self) -> Option<std::time::Duration> {
        let [first, _, last] = self.samples.each_ref().map(|at| culprit_model::wire_leaves::parse_utc_instant(at).ok());
        (last? - first?).to_std().ok()
    }

    /// What a poll can have seen of the same wait. A statement that changes a single row waits without a transaction, and
    /// the lock view counts it without a name.
    fn sampled_wait(&self) -> Option<SampledWait> {
        let [from, _, until] = self.samples.each_ref().map(|at| UtcInstant::parse(at).ok());
        Some(SampledWait {
            session: self.process.map(|process| crate::activity::session_id(&self.request.node, process)),
            from: from?,
            until: until?,
            can_be_unnamed: self.request.operation == YsqlStorageOperation::Write,
        })
    }

    pub fn counters(&self, from: &str, until: &str) -> Option<NativeCounterSet> {
        if !self.is_valid() || !self.in_window(from, until) {
            return None;
        }
        let mut properties = BTreeMap::from([
            ("observation-kind".into(), "sampled-storage-request".into()),
            ("requested-start".into(), from.into()),
            ("requested-end".into(), until.into()),
            ("first-sample".into(), self.samples[0].clone()),
            ("middle-sample".into(), self.samples[1].clone()),
            ("last-sample".into(), self.samples[2].clone()),
        ]);
        if let Some(process) = self.process {
            properties.insert("process".into(), process.to_string());
        }
        if self.transaction_conflict {
            properties.insert("coincident-tserver-event".into(), "ConflictResolution_WaitOnConflictingTxns".into());
        }
        let point = NativeCounterSet {
            identity: self.request.identity(),
            scope: MeasurementScope::Node,
            counters: vec![],
            ratios: vec![],
            ratio_gaps: vec![],
            properties,
        };
        point.key().ok()?;
        Some(point)
    }

    /// Rebuild the exact original request. The ASH window predates acquisition, so its end must
    /// be on the recorded source clock while the three samples belong to the requested window.
    pub fn from_counters(
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
        clock: ObservationBounds,
        point: &NativeCounterSet,
    ) -> Option<Self> {
        let node = crate::evidence::ysql_operational_node(source)?;
        let fields = &point.properties;
        if target.engine() != culprit_yugabyte_portable::ID
            || target.database().is_none()
            || *partition != SourcePartition::Target
            || point.scope != MeasurementScope::Node
            || fields.get("observation-kind")? != "sampled-storage-request"
            || point.identity.qualifiers.get("node")? != node
        {
            return None;
        }
        let qualifiers = &point.identity.qualifiers;
        let evidence = Self {
            request: YsqlStorageRequest {
                node: node.into(),
                database_oid: qualifiers.get("database_oid")?.parse().ok()?,
                query_id: qualifiers.get("query-id")?.clone(),
                request_id: point.identity.id.clone(),
                operation: YsqlStorageOperation::from_event(qualifiers.get("storage-event")?)?,
            },
            samples: [
                fields.get("first-sample")?.clone(),
                fields.get("middle-sample")?.clone(),
                fields.get("last-sample")?.clone(),
            ],
            transaction_conflict: fields.contains_key("coincident-tserver-event"),
            process: fields.get("process").map(|process| process.parse()).transpose().ok()?,
        };
        let from = fields.get("requested-start")?;
        let until = fields.get("requested-end")?;
        (clock.contains(until) && evidence.counters(from, until)?.eq(point)).then_some(evidence)
    }

    fn in_window(&self, from: &str, until: &str) -> bool {
        let parse = culprit_model::wire_leaves::parse_utc_instant;
        matches!((parse(from), parse(until), parse(&self.samples[0]), parse(&self.samples[2])),
            (Ok(from), Ok(until), Ok(first), Ok(last)) if from <= first && last < until && until - from <= chrono::Duration::minutes(5))
    }

    pub fn explanation(&self) -> Message {
        let observed = message!(
            "incident.ysql.storage.samples",
            request = &self.request.request_id,
            first = &self.samples[0],
            middle = &self.samples[1],
            last = &self.samples[2]
        );
        if self.transaction_conflict {
            Message::paragraph(vec![observed, message!("incident.ysql.storage.conflict")])
        } else {
            observed
        }
    }
}

/// Correlate sampled RPC and storage-layer tasks only within the same originating request and node.
#[derive(Default)]
pub struct RequestWaits {
    requests: BTreeMap<(String, String), RequestSamples>,
}

#[derive(Default)]
struct RequestSamples {
    operations: BTreeMap<YsqlStorageOperation, std::collections::BTreeSet<String>>,
    conflicts: std::collections::BTreeSet<String>,
    processes: std::collections::BTreeSet<Option<u32>>,
}

impl RequestWaits {
    pub fn observe(&mut self, query: &str, row: &crate::docdb::ActivityRow) {
        let kind = row.kind.as_deref().unwrap_or_default();
        let component = row.component.as_str();
        let event = row.event.as_str();
        let operation = YsqlStorageOperation::from_sample(component, kind, event);
        let conflict = (component, kind, event) == ("TServer", "Lock", "ConflictResolution_WaitOnConflictingTxns");
        if operation.is_none() && !conflict {
            return;
        }
        let Some(request) = &row.root_request else { return };
        if row.origin_node.as_ref() != Some(&row.node) {
            return;
        }
        let at = row.at.as_str();
        let samples = self.requests.entry((query.into(), request.clone())).or_default();
        match operation {
            Some(operation) => {
                samples.processes.insert(row.process);
                samples.operations.entry(operation).or_default().insert(at.into())
            }
            None => samples.conflicts.insert(at.into()),
        };
    }

    pub fn observations(self, node: &str, database_oid: u32, from: &str, until: &str) -> Vec<NativeCounterSet> {
        let mut records = vec![];
        for ((query_id, request_id), samples) in self.requests {
            let mut processes = samples.processes.into_iter();
            let process = processes.next().flatten().filter(|_| processes.next().is_none());
            for (operation, times) in samples.operations {
                let request = YsqlStorageRequest {
                    node: node.into(),
                    database_oid,
                    query_id: query_id.clone(),
                    request_id: request_id.clone(),
                    operation,
                };
                // Record exactly which three instants corroborate a conflict. A coincident sample from a
                // different request, or parallel tasks at one instant, cannot strengthen the explanation.
                let evidence = |times, transaction_conflict| {
                    let request = request.clone();
                    YsqlStorageWaitEvidence { request, samples: times, transaction_conflict, process }
                        .counters(from, until)
                };
                let confirmed = witness(times.intersection(&samples.conflicts)).and_then(|ticks| evidence(ticks, true));
                if let Some(point) =
                    confirmed.or_else(|| witness(times.iter()).and_then(|ticks| evidence(ticks, false)))
                {
                    records.push(point);
                }
            }
        }
        records
    }
}

fn witness<'a>(mut times: impl Iterator<Item = &'a String>) -> Option<[String; 3]> {
    Some([times.next()?.clone(), times.next()?.clone(), times.last()?.clone()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docdb::{ActivityRow, NodeId};

    const NODE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const ROOT: &str = "12345678-1111-2222-3333-444444444444";
    const OTHER: &str = "77777777-1111-2222-3333-444444444444";
    const TICKS: [&str; 3] = ["2026-11-28T12:00:01Z", "2026-11-28T12:00:04Z", "2026-11-28T12:00:07Z"];

    fn row(root: &str, query: &str, origin: &str, at: &str, conflict: bool) -> ActivityRow {
        let (component, kind, event) = if conflict {
            ("TServer", "Lock", "ConflictResolution_WaitOnConflictingTxns")
        } else {
            ("YSQL", "RPCWait", "TableWrite")
        };
        ActivityRow {
            at: culprit_model::UtcInstant::parse(at).unwrap(),
            query: Some(query.parse().unwrap()),
            node: NodeId::parse(NODE).unwrap(),
            component: component.into(),
            kind: Some(kind.into()),
            event: event.into(),
            weight: 1.0,
            root_request: Some(root.into()),
            origin_node: Some(NodeId::parse(origin).unwrap()),
            process: Some(if conflict { 0 } else { 4711 }),
        }
    }

    fn sample(waits: &mut RequestWaits, root: &str, query: &str, origin: &str, at: &str, conflict: bool) {
        waits.observe(query, &row(root, query, origin, at, conflict));
    }

    #[test]
    fn replay_requires_the_exact_storage_request_node_clock_and_conflict_witness() {
        let mut waits = RequestWaits::default();
        for at in TICKS {
            for conflict in [true, false] {
                sample(&mut waits, ROOT, "-42", NODE, at, conflict);
            }
        }
        let start = "2026-11-28T12:00:00Z";
        let end = "2026-11-28T12:01:00Z";
        let mut point = waits.observations(NODE, 1, start, end).pop().unwrap();
        let target =
            culprit_model::DatabaseIdentity::server(culprit_yugabyte_portable::ID, "app", "route.invalid", 5433, None)
                .into();
        let source = crate::evidence::ysql_operational_source(NODE);
        let replay = |point: &NativeCounterSet, source: &str, clock_end: &str| {
            YsqlStorageWaitEvidence::from_counters(
                &target,
                &SourcePartition::Target,
                source,
                ObservationBounds::new(start, clock_end).unwrap(),
                point,
            )
        };
        let request = replay(&point, &source, end).unwrap();
        assert_eq!(request.request.request_id, ROOT);
        assert!(request.transaction_conflict);
        let row = |key: String| NativeRecordIdentity::Operational { source: YSQL_ASH_SOURCE.into(), key };
        assert!(request.request.names(&row(point.key().unwrap())));
        let other = YsqlStorageRequest { request_id: OTHER.into(), ..request.request.clone() };
        assert!(!other.names(&row(point.key().unwrap())), "the row of another request");
        assert!(request.request.can_open_from(&row(point.key().unwrap())));
        assert!(!other.can_open_from(&row(point.key().unwrap())), "the row of another request");
        let elsewhere = NativeRecordIdentity::Operational { source: "sessions".into(), key: point.key().unwrap() };
        assert!(!request.request.can_open_from(&elsewhere), "the same key in another source");
        assert!(
            replay(&point, &crate::evidence::ysql_operational_source("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), end)
                .is_none()
        );
        assert!(replay(&point, &source, TICKS[2]).is_none());
        point.properties.insert("coincident-tserver-event".into(), "unrelated".into());
        assert!(replay(&point, &source, end).is_none());
    }

    #[test]
    fn a_poll_can_recognize_the_session_that_the_samples_show() {
        let read = |operation: &str, processes: [Option<u32>; 3]| {
            let mut waits = RequestWaits::default();
            for (at, process) in TICKS.into_iter().zip(processes) {
                let row = ActivityRow { event: operation.into(), process, ..row(ROOT, "-42", NODE, at, false) };
                waits.observe("-42", &row);
                // The storage's own task for the same request has no process of its own.
                waits.observe("-42", &self::row(ROOT, "-42", NODE, at, true));
            }
            let point = waits.observations(NODE, 1, "2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z").pop().unwrap();
            let target = culprit_model::DatabaseIdentity::server(culprit_yugabyte_portable::ID, "app", "h", 5433, None);
            let source = crate::evidence::ysql_operational_source(NODE);
            let clock = ObservationBounds::new("2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z").unwrap();
            let evidence = YsqlStorageWaitEvidence::from_counters(
                &target.into(),
                &SourcePartition::Target,
                &source,
                clock,
                &point,
            );
            evidence.unwrap().extent().sampled.into_iter().next().unwrap()
        };
        let ours = Some(4711);
        let wait = read("TableWrite", [ours; 3]).unwrap();
        assert_eq!(wait.session, Some(format!("{NODE}/4711")));
        assert_eq!((wait.from.as_str(), wait.until.as_str()), (TICKS[0], TICKS[2]));
        assert!(wait.can_be_unnamed, "a write of a single row has no transaction");
        assert!(!read("TableRead", [ours; 3]).unwrap().can_be_unnamed);
        assert_eq!(read("TableWrite", [ours, Some(4712), ours]).unwrap().session, None, "two processes ran it");
        assert_eq!(read("TableWrite", [ours, None, ours]).unwrap().session, None, "one sample doesn't say it");
        assert_eq!(read("TableWrite", [None; 3]).unwrap().session, None, "an older server doesn't say it");
    }

    #[test]
    fn only_distinct_instants_from_the_same_native_request_and_node_explain_a_sampled_storage_wait() {
        for (root, query, origin, times, expected) in [
            (ROOT, "-42", NODE, TICKS, true),
            (OTHER, "-42", NODE, TICKS, false),
            (ROOT, "-41", NODE, TICKS, false),
            (ROOT, "-42", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", TICKS, false),
            (ROOT, "-42", NODE, [TICKS[0]; 3], false),
        ] {
            let mut waits = RequestWaits::default();
            for at in TICKS {
                sample(&mut waits, ROOT, "-42", NODE, at, false);
            }
            for at in times {
                sample(&mut waits, root, query, origin, at, true);
            }
            let rows = waits.observations(NODE, 1, "2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z");
            let [point] = &rows[..] else { panic!("expected one qualified request") };
            assert_eq!(point.properties.contains_key("coincident-tserver-event"), expected);
        }
        let mut waits = RequestWaits::default();
        for _ in 0..12 {
            sample(&mut waits, ROOT, "-42", NODE, TICKS[0], false);
        }
        assert!(waits.observations(NODE, 1, "2026-11-28T12:00:00Z", "2026-11-28T12:01:00Z").is_empty());
    }
}
