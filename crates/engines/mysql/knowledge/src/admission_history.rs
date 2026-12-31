//! Continuity and meaning of the server status counters that describe admission refusals.
use crate::{
    connection_clients::{self, ClientRows, ConnectionClients},
    diagnostic_incident::MysqlDiagnosticIncident,
    incidents::MysqlIncidentFamily,
    operations::{complete_counter_source, status_spec},
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    Counter, MeasurementScope, NativeIdentity, ObservationBounds, ResetMarker, Result,
    native_counters::{MeasurementValue, NativeCounterSet},
    parse_utc_instant, valid_digest,
};
use culprit_model::{
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity, StateSnapshotDescription,
    derived_diagnosis::responsibility::PartEvidence,
    diagnostic_revision::{IncidentRecovery, OldMoment, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use crate::operations::{FLUSH_AGE, GLOBAL_STATUS as SOURCE, REFUSALS};

/// Only an uninstanced native scalar with the original status definition can establish a reading.
fn recorded_status<'a>(name: &str, set: &'a NativeCounterSet) -> Option<(&'a str, Counter)> {
    if set.identity.id != name
        || !set.identity.qualifiers.is_empty()
        || set.scope != MeasurementScope::Server
        || set.counters.len() != 1
    {
        return None;
    }
    let member = set.properties.get("counter_member")?;
    let (unit, nature) = status_spec(name)?.measurement();
    let sample = set.sample(name, SOURCE, name, unit, nature)?;
    let MeasurementValue::Integer(value) = &sample.value else { return None };
    (sample.native_instance.is_none()
        && sample.native_type.is_none()
        && sample.reset == ResetMarker::Unknown
        && valid_digest(member))
    .then_some((member, *value))
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlStatusReading {
    pub value: Counter,
    pub reference: DiagnosticEvidenceRef,
}

impl MysqlStatusReading {
    fn matches_key(&self, name: &str) -> bool {
        let Ok(expected) = NativeIdentity::new(name).key() else { return false };
        self.reference.is_valid()
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational { source, key } if source == SOURCE && key == &expected)
    }

    fn endpoint<'a>(&'a self, at: &'a str) -> CounterEndpoint<'a> {
        CounterEndpoint { at, reference: &self.reference, value: self.value }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlConnectionRefusalInterval {
    pub member: String,
    pub observed_from: String,
    pub observed_until: String,
    pub before: MysqlStatusReading,
    pub after: MysqlStatusReading,
    pub seconds_since_flush: MysqlStatusReading,
    /// Who had the connections when the later number was read.
    pub clients: ConnectionClients,
}

impl DeclaredCase for MysqlConnectionRefusalInterval {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: crate::questions::OPERATIONAL,
        asks: Asks::OwnReport,
        limit: IncidentLimit::COUNTER,
        responsible: crate::who::REFUSED_CONNECTIONS,
        // The server counts only those here that it refused because of this setting.
        // https://dev.mysql.com/doc/refman/8.4/en/server-status-variables.html
        names: &[
            Names::Part {
                kind: DerivedPartKind::Setting,
                shown_by: PartEvidence::EngineReported,
                name: |interval| interval.clients.limit(),
            },
            Names::Part {
                kind: DerivedPartKind::Application,
                shown_by: PartEvidence::Listed,
                name: |interval| interval.clients.application(),
            },
            Names::Part {
                kind: DerivedPartKind::Login,
                shown_by: PartEvidence::Listed,
                name: |interval| interval.clients.login(),
            },
        ],
        // The server only counts these, so each is something that happened between two reads. Nothing else tells of it.
        over: IncidentRecovery::Moment(OldMoment::OnlyInAnIncident),
        shown_by: |interval| interval.increase().map(Extent::times),
        words: CaseWords { title: Self::title, next_step: Self::guidance, verify: Self::verification },
    };
}

impl IncidentCase for MysqlConnectionRefusalInterval {
    type Incident = MysqlDiagnosticIncident;

    fn family(&self) -> MysqlIncidentFamily {
        MysqlIncidentFamily::GlobalStatus
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        self.after.reference.is_of(identity)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.member])
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.clients.details(&self.observed_from)
    }
}

impl MysqlConnectionRefusalInterval {
    fn guidance(&self) -> Message {
        message!("incident.mysql.connection_refusals.action")
    }

    fn verification(&self) -> Message {
        message!("incident.mysql.connection_refusals.verify")
    }

    pub fn increase(&self) -> Option<u64> {
        if !valid_digest(&self.member)
            || !self.before.matches_key(REFUSALS)
            || !self.after.matches_key(REFUSALS)
            || !self.seconds_since_flush.matches_key(FLUSH_AGE)
            || self.after.reference.capture_ref() != self.seconds_since_flush.reference.capture_ref()
        {
            return None;
        }
        let start = parse_utc_instant(&self.observed_from).ok()?;
        let end = parse_utc_instant(&self.observed_until).ok()?;
        let age = self.seconds_since_flush.value.as_i64()?;
        // SHOW reports whole seconds and the capture clock brackets the query. Even the latest
        // possible reset must predate the start of the first read, including the rounded second.
        let latest_reset = end.timestamp().checked_sub(age)?.checked_add(1)?;
        if !(0..start.timestamp()).contains(&latest_reset) {
            return None;
        }
        self.after.endpoint(&self.observed_until).increase_from(&self.before.endpoint(&self.observed_from), SOURCE)
    }

    pub fn confirms_after<D>(&self, snapshot: &StateSnapshotDescription<D>, set: &NativeCounterSet) -> bool {
        self.increase().is_some()
            && complete_counter_source(&snapshot.sources, SOURCE)
            && snapshot.observed_until == self.observed_until
            && recorded_status(REFUSALS, set)
                .is_some_and(|(member, value)| member == self.member && value == self.after.value)
    }

    fn title(&self) -> Message {
        let Some(n) = self.increase() else { return Message::paragraph(Vec::new()) };
        message!(
            "incident.mysql.connection_refusals",
            n = n,
            count = MessageValue::Digits(n.to_string()),
            from = MessageValue::Timestamp(self.observed_from.clone()),
            until = MessageValue::Timestamp(self.observed_until.clone())
        )
    }
}

#[derive(Clone, Debug)]
pub struct MysqlAdmissionFrame {
    member: String,
    from: String,
    until: String,
    refusals: MysqlStatusReading,
    seconds_since_flush: MysqlStatusReading,
    clients: ConnectionClients,
}

/// GLOBAL STATUS counters are meaningful only when the refusal and the reset clock were
/// recorded on the same member in a complete read. Keep at most one original for each.
#[derive(Default)]
pub(crate) struct AdmissionSamples<'a> {
    refusals: Option<(&'a str, MysqlStatusReading)>,
    clock: Option<(&'a str, MysqlStatusReading)>,
    clients: ClientRows,
}

impl<'a> AdmissionSamples<'a> {
    pub(crate) fn record(&mut self, set: &'a NativeCounterSet, reference: &DiagnosticEvidenceRef) -> Result<()> {
        let name = set.identity.id.as_str();
        let slot = match name {
            REFUSALS => &mut self.refusals,
            FLUSH_AGE => &mut self.clock,
            _ => return Ok(()),
        };
        let Some((member, value)) = recorded_status(name, set) else { return Ok(()) };
        let reading = MysqlStatusReading { value, reference: reference.clone() };
        if slot.replace((member, reading)).is_some() {
            return Err(culprit_model::locate_error!(crate::invalid()));
        }
        Ok(())
    }

    pub(crate) fn record_client(
        &mut self,
        at: &str,
        set: &NativeCounterSet,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<()> {
        self.clients.record(at, set, reference)
    }

    pub(crate) fn finish<D>(self, snapshot: &StateSnapshotDescription<D>) -> Option<MysqlAdmissionFrame> {
        let (member, refusals) = self.refusals?;
        let (clock_owner, seconds_since_flush) = self.clock?;
        let listed = snapshot.sources.iter().find(|coverage| coverage.source == connection_clients::SOURCE);
        let clients = self.clients.finish(listed);
        (member == clock_owner).then(|| MysqlAdmissionFrame {
            member: member.into(),
            from: snapshot.observed_from.clone(),
            until: snapshot.observed_until.clone(),
            refusals,
            seconds_since_flush,
            clients,
        })
    }
}

impl MysqlAdmissionFrame {
    pub fn change(&self, before: &Self) -> Option<MysqlConnectionRefusalInterval> {
        if self.member != before.member || !ObservationBounds::new(&before.until, &self.from)?.has_positive_duration() {
            return None;
        }
        let interval = MysqlConnectionRefusalInterval {
            member: self.member.clone(),
            observed_from: before.from.clone(),
            observed_until: self.until.clone(),
            before: before.refusals.clone(),
            after: self.refusals.clone(),
            seconds_since_flush: self.seconds_since_flush.clone(),
            clients: self.clients.clone(),
        };
        interval.increase().map(|_| interval)
    }

    pub fn contains_after(&self, interval: &MysqlConnectionRefusalInterval) -> bool {
        self.member == interval.member
            && self.until == interval.observed_until
            && self.refusals == interval.after
            && self.seconds_since_flush == interval.seconds_since_flush
            && self.clients == interval.clients
            && interval.increase().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection_clients::{
        counter_set,
        tests::{client, reference_in},
    };
    use culprit_model::{
        ErrorCode, StateSourceCoverage,
        native_counters::{CounterNature, CounterUnit, NativeCounterSample},
    };

    #[test]
    fn status_reading_requires_the_native_owner_scope_and_exact_scalar() {
        let scope = MeasurementScope::Server;
        let sample = NativeCounterSample {
            nature: CounterNature::Cumulative,
            ..NativeCounterSample::gauge(REFUSALS, u64::MAX, CounterUnit::Count, scope, SOURCE, REFUSALS)
        };
        let mut set = NativeCounterSet {
            identity: NativeIdentity::new(REFUSALS),
            scope,
            counters: vec![sample],
            ratios: vec![],
            ratio_gaps: vec![],
            properties: [("counter_member".into(), "a".repeat(64))].into(),
        };
        let (_, value) = recorded_status(REFUSALS, &set).unwrap();
        assert_eq!(value.get(), u64::MAX);
        assert!(recorded_status(FLUSH_AGE, &set).is_none());
        set.scope = MeasurementScope::Database;
        assert!(recorded_status(REFUSALS, &set).is_none());
        set.scope = scope;
        set.counters[0].unit = CounterUnit::Seconds;
        assert!(recorded_status(REFUSALS, &set).is_none());
        set.counters[0].unit = CounterUnit::Count;
        set.counters[0].native_instance = Some("other".into());
        assert!(recorded_status(REFUSALS, &set).is_none());
        set.counters[0].native_instance = None;
        let mut wire = serde_json::to_value(&set).unwrap();
        wire["counters"][0]["value"]["value"] = serde_json::json!("01");
        assert!(serde_json::from_value::<NativeCounterSet>(wire).is_err());
        set.counters[0].value = MeasurementValue::Real(1.0);
        assert!(recorded_status(REFUSALS, &set).is_none());
    }
    /// What a read says that began in this minute and took one second. The server has run for days.
    fn frame(
        read: &str,
        minute: u32,
        refused: u64,
        who: Option<&str>,
        list: StateSourceCoverage,
    ) -> MysqlAdmissionFrame {
        let status = |name: &str, value: u64| {
            let (unit, nature) = status_spec(name).unwrap().measurement();
            let sample = NativeCounterSample::gauge(name, value, unit, MeasurementScope::Server, SOURCE, name);
            NativeCounterSet {
                identity: NativeIdentity::new(name),
                scope: MeasurementScope::Server,
                counters: vec![NativeCounterSample { nature, ..sample }],
                ratios: vec![],
                ratio_gaps: vec![],
                properties: [("counter_member".into(), "a".repeat(64))].into(),
            }
        };
        let sets = [status(REFUSALS, refused), status(FLUSH_AGE, 900_000)];
        let until = format!("2026-12-30T14:{minute:02}:01.000Z");
        let mut samples = AdmissionSamples::default();
        for set in &sets {
            samples.record(set, &reference_in(read, SOURCE, set)).unwrap();
        }
        if let Some(who) = who {
            let set = counter_set(&client(who, 60, 97)).unwrap();
            samples.record_client(&until, &set, &reference_in(read, connection_clients::SOURCE, &set)).unwrap();
        }
        let snapshot = StateSnapshotDescription {
            dataset: (),
            observed_from: format!("2026-12-30T14:{minute:02}:00.000Z"),
            observed_until: until,
            records: 3,
            sources: vec![StateSourceCoverage::collected(SOURCE.into(), 2), list],
        };
        samples.finish(&snapshot).unwrap()
    }

    fn listed() -> StateSourceCoverage {
        StateSourceCoverage::collected(connection_clients::SOURCE.into(), 1)
    }

    /// The counters came, and the list of the clients didn't. Only its own source can say why.
    #[test]
    fn a_missing_list_of_the_clients_says_why_it_is_missing() {
        let denied =
            StateSourceCoverage::unavailable(connection_clients::SOURCE.into(), ErrorCode::PermissionDenied, None);
        let clients = frame("later", 5, 9, None, denied.clone()).clients;
        assert_eq!(clients, ConnectionClients::Unseen { gap: Some(Box::new(denied)) });
        assert_eq!(frame("later", 5, 9, None, listed()).clients, ConnectionClients::Unseen { gap: None });
    }

    /// A saved incident can come from outside. It is only that of this read if all of it is.
    #[test]
    fn a_read_shows_only_the_refusals_that_it_has_itself() {
        type Change = fn(&mut MysqlConnectionRefusalInterval);
        let later = frame("later", 5, 9, Some("nightly"), listed());
        let shown = later.change(&frame("earlier", 0, 4, Some("web"), listed())).unwrap();
        assert!(later.contains_after(&shown));
        let changes: [(&str, Change); 6] = [
            ("another server", |shown| shown.member = "b".repeat(64)),
            ("another time", |shown| shown.observed_until = "2026-12-30T14:06:00.000Z".into()),
            ("another number", |shown| shown.after.value = Counter::new(10)),
            ("another reset", |shown| shown.seconds_since_flush.value = Counter::new(900_001)),
            ("other clients", |shown| shown.clients = ConnectionClients::Unseen { gap: None }),
            ("no increase", |shown| shown.before.value = Counter::new(9)),
        ];
        for (what, change) in changes {
            let mut other = shown.clone();
            change(&mut other);
            assert_eq!(other.increase().is_none(), what == "no increase", "{what}");
            assert!(!later.contains_after(&other), "{what}");
        }
    }
}
