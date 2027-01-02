//! Reporting durable and live collection outcomes without opening a native source.
use crate::{
    delivery::{journal::DeliveryJournal, recovery::EvidenceProblem, worker::DeliveryWorker},
    ending::Ended,
    failing::{Failed, Stage, rule_of},
};
use culprit_model::{CaptureIdentity, DatabaseIdentity, DatabaseLocation, Error, Result};
use culprit_model::{format, t};
use culprit_protocol::lost_read::{EndUnknown, ReadEnd};
use culprit_protocol::{
    ChangedDatabase, DeliveryBacklog, DeliveryEntry, DiagnosisRefusal, DiscardedQuarantine, FleetCollectionEvent,
    FleetScheduleRetry, HeldCaptures, MonitoringEnrollmentSummary, MonitoringGap, QuarantineCounts, QuarantinedCapture,
    RangeDomain, TelemetryStream,
};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;

/// The two independent delivery journals whose quarantines remain visible at startup.
#[derive(Clone, Copy, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryJournalRole {
    Archive,
    Delivery,
}

/// Evidence that a question or a diagnosis had to do without. It names the sample and never holds a value of it.
#[derive(Clone, Debug)]
pub struct UnusableEvidence {
    pub connection: String,
    /// What was being read, and for whom: a word of ours.
    pub operation: &'static str,
    pub capture: CaptureIdentity,
    /// None when the whole sample was read.
    pub stream: Option<TelemetryStream>,
    pub problem: EvidenceProblem,
    /// Has the size and the limit when the sample is too large.
    pub error: Error,
}

/// A piece of the collector's own work that failed for a reason nobody planned for. The rest goes on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedWork {
    pub stage: Stage,
    /// The sample, the hour, the question or the range. For work that comes back anyway, the word of its stage.
    pub piece: String,
    pub connection: Option<String>,
    /// When its sample was read.
    pub read_at: Option<String>,
    /// The place in the code that reported the error.
    pub rule: String,
    /// It didn't end within the collector's own limit.
    pub out_of_time: bool,
    /// It isn't tried again.
    pub given_up: bool,
}
impl FailedWork {
    pub fn new(failed: Failed<'_>, error: &Error, given_up: bool) -> Self {
        Self {
            stage: failed.stage,
            piece: failed.piece.into(),
            connection: failed.connection.map(str::to_owned),
            read_at: failed.read_at.map(str::to_owned),
            rule: rule_of(error),
            out_of_time: failed.out_of_time,
            given_up,
        }
    }
}

/// No capture leaves the queue meanwhile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveOutage {
    pub lasted: Duration,
    /// The archive that the start waits for. No database is watched meanwhile. None if the reads go on.
    pub awaited: Option<String>,
    /// Why nobody could sign in to the archive. None when the archive itself doesn't answer.
    pub sign_in: Option<String>,
}
impl ArchiveOutage {
    pub fn sentence(&self) -> String {
        let waited = format::duration(self.lasted.as_millis() as f64);
        match (&self.awaited, &self.sign_in) {
            (Some(archive), Some(reason)) => t!(
                "collector.ready.archive_sign_in_awaited",
                archive = archive.as_str(),
                waited = waited,
                reason = reason.as_str()
            ),
            (Some(archive), None) => {
                t!("collector.ready.archive_awaited", archive = archive.as_str(), waited = waited)
            }
            (None, Some(reason)) => t!("collector.ready.archive_sign_in", reason = reason.as_str()),
            (None, None) => t!("collector.ready.archive_silent", waited = waited),
        }
    }
}

pub trait ServiceReporter: Sync {
    /// Bounded snapshots during service and once after workers stop, even when delivery has stalled.
    fn periodic(&self, _status: &crate::health::ServiceStatus) -> Result<()> {
        Ok(())
    }

    /// Told when a piece fails for the first time and when it is given up.
    fn work_failed(&self, _work: &FailedWork) -> Result<()> {
        Ok(())
    }
    /// A persisted retry can postpone the first attempt after restart.
    fn restored_retry(&self, _retry: FleetScheduleRetry<'_>) -> Result<()> {
        Ok(())
    }
    /// Nothing can be read any sooner, so the fleet waits this long at most. Room in the outbox can end it early.
    fn resting(&self, _rest: Duration) -> Result<()> {
        Ok(())
    }
    /// Source-free startup enrollment. Unsupported/withheld work is separate from failed capture attempts.
    fn enrollment(&self, _summary: &MonitoringEnrollmentSummary) -> Result<()> {
        Ok(())
    }
    /// A server refused a scheduled read. It is told once for each reason, and the read is tried again now and then.
    fn monitoring_gap(&self, _gap: &MonitoringGap) -> Result<()> {
        Ok(())
    }
    /// Retained-evidence analysis has its own outcome; successful capture or delivery does not imply a diagnosis.
    fn synthesis(&self, _turn: &crate::synthesis_health::SynthesisTurn) -> Result<()> {
        Ok(())
    }
    /// New work waits until delivery frees room. The error names the limit that was reached. The `_held` captures
    /// don't leave with it.
    fn outbox_full(&self, _error: &Error, _held: HeldCaptures) -> Result<()> {
        Ok(())
    }
    /// Samples of this connection stay in the archive but have no findings.
    fn diagnosis_refused(&self, _connection: &str, _refusal: &DiagnosisRefusal, _samples: u64) -> Result<()> {
        Ok(())
    }
    /// A question isn't asked, or a diagnosis is made without this sample. Told once for each sample.
    fn evidence_unusable(&self, _evidence: &UnusableEvidence) -> Result<()> {
        Ok(())
    }
    /// Its copy here is damaged, or the archive has no usable one, so it stays in the queue until an operator discards it.
    fn capture_quarantined(&self, _capture: &QuarantinedCapture) -> Result<()> {
        Ok(())
    }
    /// The archive doesn't answer, or answers again.
    fn archive(&self, _outage: Option<ArchiveOutage>) -> Result<()> {
        Ok(())
    }
    /// So many captures stay until it is confirmed that their database work has stopped.
    fn outbox_unconfirmed(&self, _captures: u32) -> Result<()> {
        Ok(())
    }
    /// What earlier runs left of this connection waits for an operator. Told once, when a run starts.
    fn captures_held(&self, _connection: &str, _held: HeldCaptures) -> Result<()> {
        Ok(())
    }
    /// So many kinds of saved capture are missing for each connection because the outbox needed the room. Checks that
    /// need them have no answer until the next one is saved.
    fn outbox_context_dropped(&self, _kinds: &BTreeMap<String, u32>) -> Result<()> {
        Ok(())
    }
    /// An operator gave these up while no collector was running. Each is reported once.
    fn discarded_quarantines(&self, _discarded: &[DiscardedQuarantine]) -> Result<()> {
        Ok(())
    }
    fn saved_outbox_quarantines(
        &self,
        _entries: &[QuarantinedCapture],
        _rules: &QuarantineCounts,
        _omitted: u32,
    ) -> Result<()> {
        Ok(())
    }
    fn saved_quarantines(
        &self,
        _role: DeliveryJournalRole,
        _entries: &[DeliveryEntry],
        _backlog: &DeliveryBacklog,
    ) -> Result<()> {
        Ok(())
    }
    fn collection(&self, event: &FleetCollectionEvent) -> Result<()>;
    fn delivery(&self, previous: Option<&DeliveryEntry>, result: Result<DeliveryEntry>) -> Result<()>;
    fn source_notice(&self, notice: &SourceNotice) -> Result<()>;
}

/// Why something isn't read, for somebody who can change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceNotice {
    Wait(GroupWait),
    Unreadable(UnreadableRecord),
    /// Its saved settings are wrong, so no server is asked. The other connections go on.
    Unusable {
        connection: String,
        cause: String,
    },
    /// It couldn't be used before, and its settings are right now.
    Usable {
        connection: String,
    },
    /// Only this database waits, and only a person can end the wait.
    Changed(DatabaseChange),
    /// Somebody accepted the new database, so it is read from the beginning.
    Accepted(DatabaseChange),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DatabaseChange {
    pub database: ChangedDatabase,
    /// Where the collector keeps its progress, for the command that accepts the new database.
    pub state: PathBuf,
}
impl DatabaseChange {
    /// Which database was expected, which one was found and what to do about it.
    pub fn text(&self) -> String {
        let ChangedDatabase { connection, expected, found, .. } = &self.database;
        t!(
            "collector.source.database_changed",
            connection = name_text(connection),
            expected = database_text(expected),
            found = database_text(found),
            state = self.state.display().to_string()
        )
    }
}

const NAME_CHARS: usize = 1_024;

/// A name that a person or a server chose, inside a line of text, without a password that somebody put into it. Line
/// breaks, escape sequences and invisible marks are written out, so that one event can't look like two or change a
/// terminal. JSON keeps the exact name.
pub fn name_text(name: &str) -> String {
    format::escaped_preview(&culprit_model::without_secrets(name), NAME_CHARS).text
}

/// The name, where the database is and the ID that it keeps when it is renamed. Two databases can have the same name.
pub fn database_text(DatabaseIdentity { database, location, incarnation, .. }: &DatabaseIdentity) -> String {
    let place = match location {
        DatabaseLocation::Server { host, port, instance: Some(instance) } => {
            Some(format!("{}\\{}:{port}", name_text(host), name_text(instance)))
        }
        DatabaseLocation::Server { host, port, instance: None } => Some(format!("{}:{port}", name_text(host))),
        DatabaseLocation::Socket { directory, port } => Some(format!("{}:{port}", name_text(directory))),
        DatabaseLocation::File { path } => Some(name_text(path)),
        DatabaseLocation::Unknown => None,
    };
    let database = name_text(database);
    let details = place.into_iter().chain(incarnation.as_deref().map(name_text)).collect::<Vec<_>>();
    if details.is_empty() { database } else { format!("{database} ({})", details.join(", ")) }
}

/// The workspace's record of a connection can't be read, so only this connection is refused. Nothing says that a read
/// was lost, and the other databases of its group go on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableRecord {
    /// Unknown if no saved connection belongs to the file.
    pub connection: Option<String>,
    pub file: PathBuf,
}

/// A group of databases that starts no read for now. They share one server or one pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupWait {
    /// The admission group of the fleet's configuration.
    pub group: String,
    /// The connection whose read is the reason.
    pub connection: String,
    pub reason: WaitReason,
    pub waited: Duration,
    /// When the group goes on by itself, if that is known. When the wait is over, this says that it ended by time and
    /// not by an answer.
    pub resumes: Option<Duration>,
    /// When the reason is looked at again. Without it the wait is over.
    pub next: Option<Duration>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitReason {
    /// An earlier read may still run on the server. `answer` is what the server said about it, once somebody asked.
    /// Without a readable record nobody can ask, and no command can end the wait.
    MayStillRun { observation_id: String, answer: Option<ReadEnd>, unreadable: Option<PathBuf> },
    /// Contact was lost, and since then several reads in a row didn't come back complete.
    IncompleteReads,
}

/// By then the server has been asked seven times, and a failover or a restart is long over.
const OPERATOR_AFTER: Duration = Duration::from_secs(60 * 60);

impl GroupWait {
    /// Whether this wait is unlikely to end before somebody looks at the server. Asking goes on in any case.
    pub fn needs_operator(&self) -> bool {
        let WaitReason::MayStillRun { answer, unreadable, .. } = &self.reason else { return false };
        match answer {
            _ if self.next.is_none() || self.resumes.is_some() => false,
            _ if unreadable.is_some() => true,
            // The server is about to be asked, also about a read from before the last start.
            None => false,
            Some(ReadEnd::Unknown(EndUnknown::Unsupported | EndUnknown::Unnamed | EndUnknown::Hidden)) => true,
            Some(_) => self.waited >= OPERATOR_AFTER,
        }
    }

    /// What somebody has to do about it. It names no login, host, session or file.
    pub fn operator_step(&self) -> Option<String> {
        let WaitReason::MayStillRun { unreadable, .. } = &self.reason else { return None };
        self.needs_operator().then(|| match unreadable {
            Some(_) => t!("collector.source.operator_record"),
            None => t!("collector.source.operator"),
        })
    }

    /// When the group goes on although no server has answered.
    pub fn resumption(&self) -> Option<String> {
        let resumes = self.resumes.filter(|_| matches!(self.reason, WaitReason::MayStillRun { .. }))?;
        Some(t!("collector.source.resumes", resumes = format::duration(resumes.as_secs() as f64 * 1000.0)))
    }

    /// Why the group waits. It names no login, host or session.
    pub fn reason(&self) -> String {
        let WaitReason::MayStillRun { answer, .. } = &self.reason else {
            return t!("collector.source.reason.incomplete");
        };
        match answer {
            _ if self.next.is_none() => t!("collector.source.reason.ended"),
            None => t!("collector.source.reason.waiting"),
            Some(ReadEnd::Ended) => t!("collector.source.reason.ended"),
            Some(ReadEnd::Running) => t!("collector.source.reason.running"),
            Some(ReadEnd::Unknown(EndUnknown::Unsupported)) => t!("collector.source.reason.unsupported"),
            Some(ReadEnd::Unknown(EndUnknown::Unnamed)) => t!("collector.source.reason.unnamed"),
            Some(ReadEnd::Unknown(EndUnknown::Hidden)) => t!("collector.source.reason.hidden"),
            Some(ReadEnd::Unknown(EndUnknown::OtherProcess)) => t!("collector.source.reason.other_process"),
            Some(ReadEnd::Unknown(EndUnknown::NoAnswer)) => t!("collector.source.reason.no_answer"),
            Some(ReadEnd::Unknown(EndUnknown::Unrecorded)) => t!("collector.source.reason.unrecorded"),
        }
    }
}

/// Report durable state without calling the reporter that counts live operations.
pub async fn report_saved_quarantines(
    journal: &DeliveryJournal,
    role: DeliveryJournalRole,
    reporter: &dyn ServiceReporter,
) -> Result<()> {
    let backlog = journal.health_reader().backlog().await?;
    if backlog.quarantined == 0 {
        return Ok(());
    }
    let mut entries = Vec::new();
    let mut after = 0;
    while entries.len() < crate::quarantine::MAX_REPORTED_ENTRIES {
        let page = journal.quarantine_page(after).await?;
        if page.is_empty() {
            break;
        }
        for (ordinal, entry) in page.into_iter().take(crate::quarantine::MAX_REPORTED_ENTRIES - entries.len()) {
            entries.push(entry);
            after = ordinal;
        }
    }
    reporter.saved_quarantines(role, &entries, &backlog)
}

pub async fn run_delivery<D: RangeDomain + PartialEq>(
    worker: &mut DeliveryWorker<'_, D>,
    cancellation: &CancellationToken,
    reporter: &dyn ServiceReporter,
) -> Result<(), Ended> {
    worker.run(cancellation, &|id, result| reporter.delivery(id, result)).await
}

#[cfg(test)]
mod tests {
    use super::{GroupWait, OPERATOR_AFTER, WaitReason};
    use crate::lifecycle::with_background;
    use culprit_model::{
        Error,
        error_detail::{CollectionStop, DeliveryProblem},
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio_util::sync::CancellationToken;

    /// `group-needs-operator` makes the whole collector unready, so it's said only where waiting doesn't help.
    #[test]
    fn nobody_has_to_look_at_a_server_whose_wait_is_over_or_ends_by_itself() {
        let answer = Some(culprit_protocol::lost_read::ReadEnd::Running);
        let held = GroupWait {
            group: "orders".into(),
            connection: "orders".into(),
            reason: WaitReason::MayStillRun { observation_id: "read".into(), answer, unreadable: None },
            waited: OPERATOR_AFTER,
            resumes: None,
            next: Some(OPERATOR_AFTER),
        };
        assert!(held.needs_operator() && held.operator_step().is_some());
        let over = GroupWait { next: None, ..held.clone() };
        let ends_by_itself = GroupWait { resumes: Some(OPERATOR_AFTER), ..held };
        for wait in [over, ends_by_itself] {
            assert!(!wait.needs_operator() && wait.operator_step().is_none(), "{wait:?}");
        }
    }

    #[tokio::test]
    async fn fatal_delivery_waits_for_native_shutdown_and_preserves_unconfirmed_source_ownership() {
        let cancellation = CancellationToken::new();
        let stopped = AtomicBool::new(false);
        let source = async {
            cancellation.cancelled().await;
            tokio::task::yield_now().await;
            stopped.store(true, Ordering::Release);
            Err::<(), _>(CollectionStop::CancellationUnconfirmed.error())
        };
        let result = with_background(&cancellation, source, async { Err(DeliveryProblem::Fenced.error()) }).await;
        assert!(stopped.load(Ordering::Acquire));
        assert_eq!(
            result.unwrap_err().detail,
            Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed))
        );
    }

    #[tokio::test]
    async fn completed_source_work_awaits_the_admitted_delivery_transition() {
        let cancellation = CancellationToken::new();
        let saved = AtomicBool::new(false);
        let delivery = async {
            cancellation.cancelled().await;
            tokio::task::yield_now().await;
            saved.store(true, Ordering::Release);
            Ok(())
        };
        assert_eq!(with_background(&cancellation, async { Ok::<_, Error>(7) }, delivery).await.unwrap(), 7);
        assert!(saved.load(Ordering::Acquire));
    }
}
