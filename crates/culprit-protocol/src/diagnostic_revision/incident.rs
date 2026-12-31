//! An engine supplies the identity, recovery requirements and wording of an original incident.
//! Only the protocol joins that declaration to a qualified population and its later receipt.
use crate::{
    DiagnosticLifecycle, NativeRecordIdentity,
    derived_diagnosis::responsibility::{Named, Responsibility},
    recipes::Trigger,
};
use culprit_model::{NativeQueryIdentity, i18n::Message};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// How a trouble is over. The one who declares it also says `When`: how the time of a moment is found. For everybody else
/// it is `()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentRecovery<When = ()> {
    /// It was over before anybody read about it, as a job that failed.
    Moment(OldMoment<When>),
    /// One run of work that starts again and again didn't succeed, as a job that failed. It was over at once too, and the
    /// server also records the runs that went well. A list of the runs shows the old ones. `listed_in` is the source that
    /// has a row for all such work, whether it runs or not.
    FailedRun { listed_in: &'static str, ended: When },
    /// It lasts, and only two reads that follow each other show it, such as a statement that got slower. The next two show
    /// whether it's still so.
    Compared(AfterRestart),
    /// It lasts, and its source shows everything of its kind as it is now or as it was in the last minutes. A complete read
    /// shows that it's over if its row says so, or if the row isn't there any more.
    Listed(AfterRestart),
    /// The original resource needs an uninterrupted native inventory and a stable epoch.
    CompleteScope(AfterRestart),
    /// The observation itself names a generation and its objective, even without a server epoch.
    HealthySubject(AfterRestart),
}

/// What becomes of a trouble when its server is started again. Its engine says it for each kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterRestart {
    /// It lived in the process that is gone: a session with its locks and its transaction, a worker, a queue, memory.
    Over,
    /// It is on a disk or on another server, such as a column that runs out of numbers, or a replica that lags. The next
    /// complete read shows whether it's still so.
    GoesOn,
}

/// What a person still sees of a moment that was long over when Culprit first read of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OldMoment<When = ()> {
    /// A finding or a section of the report has it, whatever its age. So it opens no incident, and it needs its time.
    ShownElsewhere(When),
    /// Nothing else would tell about it, so it opens an incident all the same. Only a counter in two reads shows it, and
    /// it was between them.
    OnlyInAnIncident,
}

impl<When> IncidentRecovery<When> {
    /// `None` for what lasts, and for what was between two reads.
    pub const fn when(&self) -> Option<&When> {
        match self {
            Self::Moment(OldMoment::ShownElsewhere(when)) | Self::FailedRun { ended: when, .. } => Some(when),
            Self::Moment(OldMoment::OnlyInAnIncident)
            | Self::Compared(_)
            | Self::Listed(_)
            | Self::CompleteScope(_)
            | Self::HealthySubject(_) => None,
        }
    }

    /// The same for everybody who doesn't look for its time.
    pub fn policy(&self) -> IncidentRecovery {
        match *self {
            Self::Moment(OldMoment::ShownElsewhere(_)) => IncidentRecovery::Moment(OldMoment::ShownElsewhere(())),
            Self::Moment(OldMoment::OnlyInAnIncident) => IncidentRecovery::Moment(OldMoment::OnlyInAnIncident),
            Self::FailedRun { listed_in, .. } => IncidentRecovery::FailedRun { listed_in, ended: () },
            Self::Compared(after) => IncidentRecovery::Compared(after),
            Self::Listed(after) => IncidentRecovery::Listed(after),
            Self::CompleteScope(after) => IncidentRecovery::CompleteScope(after),
            Self::HealthySubject(after) => IncidentRecovery::HealthySubject(after),
        }
    }
}

impl IncidentRecovery {
    pub fn old_moment(self) -> Option<OldMoment> {
        match self {
            Self::Moment(old) => Some(old),
            Self::FailedRun { ended, .. } => Some(OldMoment::ShownElsewhere(ended)),
            Self::Compared(_) | Self::Listed(_) | Self::CompleteScope(_) | Self::HealthySubject(_) => None,
        }
    }

    /// `None` for what doesn't last. A restart changes nothing about it.
    pub fn after_restart(self) -> Option<AfterRestart> {
        match self {
            Self::Compared(after) | Self::Listed(after) | Self::CompleteScope(after) | Self::HealthySubject(after) => {
                Some(after)
            }
            Self::Moment(_) | Self::FailedRun { .. } => None,
        }
    }

    pub fn is_moment(self) -> bool {
        self.old_moment().is_some()
    }

    /// Whether everything that happens to the same subject is one incident, whatever row shows it. Each record of a moment
    /// is a row of its own, and one row can have the counters of several subjects.
    pub fn is_named_by_its_subject(self) -> bool {
        self.is_moment() || matches!(self, Self::Compared(_))
    }
}

/// Whose trouble it is. One collector can watch a server and also each of its databases. Then both polls see the same
/// request, and this says which of them opens the incident.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum TroubleOf {
    /// It happens to a request, a statement or a table of one database.
    Database,
    /// The whole server is in trouble, whatever database the read came from.
    Server,
}

pub trait NativeIncident {
    fn is_valid(&self) -> bool;
    /// Whether a row with this identity can show the incident, also a later one.
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool;
    /// Whether the row that opened the incident can have this identity. If the incident says enough to name that row, only
    /// this one can. Each engine answers for each of its incidents, because `accepts_identity` also takes later rows.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool;
    fn recovery_policy(&self) -> IncidentRecovery;
    fn trouble_of(&self) -> TroubleOf;

    /// To what it happens, such as the job that failed or the sequence that has no numbers left. The next read that shows it
    /// shows the same trouble, whatever else has changed in it. `None` if nothing of it can change.
    fn happens_to(&self) -> Option<Vec<&str>>;

    fn group_namespace(&self) -> Option<&'static str> {
        None
    }

    /// So many healthy rows in its source mean that nothing is missing any more, such as the members of a group.
    /// Whoever takes the place of what failed has a row of its own. `None` if only the row of the incident counts.
    fn whole_at(&self) -> Option<u32> {
        None
    }

    /// What it means if the server no longer lists the row of this incident. Empty if nobody can say more than that.
    fn unlisted(&self) -> Vec<Message> {
        Vec::new()
    }

    /// The statement that it is about. Its record can have others too.
    fn statement(&self) -> Option<&NativeQueryIdentity> {
        None
    }

    fn title(&self) -> Message;
    /// Who or what can be responsible for it, and what shows that.
    fn responsible(&self) -> Responsibility;
    /// The jobs, limits, settings and maintenance that the incident itself names as responsible. Empty if it names none.
    fn names(&self) -> Vec<Named>;
    /// What opened a case with it, which decides what the collector asks the server.
    fn trigger(&self) -> Trigger;
    fn guidance(&self) -> Message;
    fn verification(&self) -> Message;

    fn recorded_details(&self) -> Vec<Message> {
        Vec::new()
    }

    fn next_step(&self, lifecycle: DiagnosticLifecycle) -> Message {
        if lifecycle == DiagnosticLifecycle::Resolved { self.verification() } else { self.guidance() }
    }
}
