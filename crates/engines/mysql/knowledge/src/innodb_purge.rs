//! The current history length and the configured purge-lag target are gauges from the same server read.
pub use crate::innodb_transactions::read_views::PurgeHolder;
use crate::{
    diagnostic_incident::MysqlDiagnosticIncident,
    incidents::MysqlIncidentFamily,
    innodb_transactions::read_views::HolderRows,
    operations::{INNODB_HISTORY_LENGTH, INNODB_METRICS},
};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    Counter, NativeIdentity, derived_diagnosis::DerivedParticipantRole as Role, parse_utc_instant, valid_digest,
};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    CounterEndpoint, DiagnosticEvidenceRef, NativeRecordIdentity,
    derived_diagnosis::responsibility::SeenSession,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbPurgeReading {
    pub member: String,
    pub enabled_at: String,
    pub observed_at: String,
    pub limit: Counter,
    pub history_length: Counter,
    pub reference: DiagnosticEvidenceRef,
}

impl InnodbPurgeReading {
    pub fn is_valid(&self) -> bool {
        let Ok(expected) = NativeIdentity::new(INNODB_HISTORY_LENGTH).key() else { return false };
        valid_digest(&self.member)
            && self.limit.get() > 0
            && self.reference.is_valid()
            && matches!(&self.reference.native_key, NativeRecordIdentity::Operational {source, key} if source == INNODB_METRICS && key == &expected)
            && parse_utc_instant(&self.enabled_at)
                .ok()
                .zip(parse_utc_instant(&self.observed_at).ok())
                .is_some_and(|(start, at)| start.timestamp() < at.timestamp())
    }

    fn endpoint(&self) -> CounterEndpoint<'_> {
        CounterEndpoint { reference: &self.reference, at: &self.observed_at, value: self.history_length }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct InnodbPurgeBacklog {
    pub before: InnodbPurgeReading,
    pub after: InnodbPurgeReading,
    pub holder: PurgeHolder,
}

impl DeclaredCase for InnodbPurgeBacklog {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Server,
        opened_by: crate::questions::OPERATIONAL,
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the limit that the server is configured with"),
        responsible: crate::who::OLD_VERSIONS,
        names: &[Names::Session { role: Role::Retainer, session: Self::session }],
        // The old versions stay on the disk.
        over: IncidentRecovery::Compared(AfterRestart::GoesOn),
        shown_by: |crossing| crossing.exceeded_limit().then(Extent::default),
        words: CaseWords { title: Self::title, next_step: Self::guidance, verify: Self::verification },
    };
}

impl IncidentCase for InnodbPurgeBacklog {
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
        Some(vec![&self.after.member])
    }

    fn recorded_details(&self) -> Vec<Message> {
        self.holder.details()
    }
}

impl InnodbPurgeBacklog {
    /// The counter began in this run of the server, so its time names the run.
    fn session(&self) -> Option<SeenSession> {
        self.holder.seen_session(&self.after.enabled_at)
    }

    pub fn exceeded_limit(&self) -> bool {
        let (before, after) = (&self.before, &self.after);
        if !before.is_valid()
            || !after.is_valid()
            || before.member != after.member
            || before.enabled_at != after.enabled_at
            || before.limit != after.limit
        {
            return false;
        }
        before.history_length <= after.limit
            && after.history_length > after.limit
            && after.endpoint().increase_from(&before.endpoint(), INNODB_METRICS).is_some()
    }

    /// `views` are the transactions that the later read saw.
    pub(crate) fn between(before: &InnodbPurgeReading, after: &InnodbPurgeReading, views: &HolderRows) -> Option<Self> {
        let holder = views.between(&before.observed_at, &after.observed_at);
        let change = Self { before: before.clone(), after: after.clone(), holder };
        change.exceeded_limit().then_some(change)
    }

    /// Whether these two reads of the same server show that the old versions fit its limit again.
    pub fn is_over(&self, before: &InnodbPurgeReading, now: &InnodbPurgeReading) -> Option<bool> {
        let of_this_server =
            [before, now].into_iter().all(|reading| reading.is_valid() && reading.member == self.after.member);
        of_this_server.then_some(now.history_length <= now.limit)
    }

    fn guidance(&self) -> Message {
        match self.holder.session() {
            Some(session) => message!("incident.innodb.purge.action.holder", session = session.to_owned()),
            None => message!("incident.innodb.purge.action"),
        }
    }

    fn verification(&self) -> Message {
        message!("incident.innodb.purge.verify")
    }

    fn title(&self) -> Message {
        message!(
            "incident.innodb.purge.backlog",
            before = MessageValue::Digits(self.before.history_length.to_string()),
            after = MessageValue::Digits(self.after.history_length.to_string()),
            limit = MessageValue::Digits(self.after.limit.to_string()),
            from = MessageValue::Timestamp(self.before.observed_at.clone()),
            until = MessageValue::Timestamp(self.after.observed_at.clone())
        )
    }
}
