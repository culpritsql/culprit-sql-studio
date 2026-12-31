//! Who or what can be responsible for the troubles that every engine has, and what a reader is told as long as nobody is
//! found. An engine declares the same for its own.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    i18n::Message,
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};

/// Whoever can hold a lock for which others wait.
const HAD_THE_LOCK: [Suspect; 6] = [
    Suspect::Statement(StatementEvidence::StatementTransaction),
    Suspect::Session(Role::HeadBlocker),
    Suspect::Session(Role::LastKnownBlocker),
    Suspect::Session(Role::Holder),
    Suspect::Part(DerivedPartKind::Job, PartEvidence::RanAsParticipant),
    Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::RanAsParticipant),
];

/// These, or whoever held a lock. `ALL` is the number of both together.
pub const fn or_had_the_lock<const OWN: usize, const ALL: usize>(own: [Suspect; OWN]) -> [Suspect; ALL] {
    assert!(ALL == OWN + HAD_THE_LOCK.len());
    let mut all = [HAD_THE_LOCK[0]; ALL];
    let mut at = 0;
    while at < ALL {
        all[at] = if at < OWN { own[at] } else { HAD_THE_LOCK[at - OWN] };
        at += 1;
    }
    all
}

/// Somebody waited for a lock.
pub const LOCK_HOLDER: Responsibility =
    Responsibility::OneOf { who: &HAD_THE_LOCK, unknown: || message!("view.case.who.lock") };

/// The time that a statement waited for locks was added up. Only a poll that saw one of these waits says who held them.
pub const LOCK_TIME: Responsibility =
    Responsibility::OneOf { who: &HAD_THE_LOCK, unknown: || message!("view.case.who.lock_time") };

/// A statement needed a large part of the recorded time. It did that work itself, or it waited for somebody else's lock.
pub const HEAVY_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &or_had_the_lock::<1, 7>([Suspect::Statement(StatementEvidence::MeasuredWork)]),
    unknown: || message!("view.case.who.heavy_statement"),
};

/// The waits of a whole day were added up. Nothing says who had what the others waited for.
pub const DAY_OF_WAITS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Session(Role::HeadBlocker),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("view.case.who.day_of_waits"),
};

/// Many sessions wait for the same thing in several hours of a day.
pub const REPEATED_WAIT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Statement(StatementEvidence::RunningTask),
        Suspect::Session(Role::HeadBlocker),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("view.case.who.repeated_wait"),
};

/// Everybody in it held what another one needed.
pub const DEADLOCK: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Session(Role::IntermediateBlocker)],
    unknown: || message!("view.case.who.deadlock"),
};

/// A request that has run for long.
pub const LONG_REQUEST: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::HeadBlocker),
        Suspect::Session(Role::LastKnownBlocker),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("view.case.who.long_request"),
};

/// The server waits until the application takes its rows.
pub const CLIENT: Responsibility =
    Responsibility::OneOf { who: &[Suspect::Session(Role::Contributor)], unknown: || message!("view.case.who.client") };

/// A statement stands out by its own work.
pub const MEASURED_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("view.case.who.measured_statement"),
};

/// A statement got slower. Its counters show whether its own work grew or the time that it waited for locks.
pub const SLOWER_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &or_had_the_lock::<1, 7>([Suspect::Statement(StatementEvidence::MeasuredWork)]),
    unknown: || message!("view.case.who.slower_statement"),
};

/// A statement is slow, or slower than before. The server says by how much, and not whether its own work or somebody else is
/// the reason.
pub const SLOW_STATEMENT: Responsibility =
    Responsibility::Unnamed { missing: || message!("view.case.who.slow_statement") };

/// The history of a statement says that its runs were stopped or failed. It has no error, so it can name a session that held
/// the statement up in that time, and nothing confirms that this is why the runs failed. The work of the statement itself
/// doesn't explain it either.
pub const STOPPED_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Session(Role::HeadBlocker),
        Suspect::Session(Role::LastKnownBlocker),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("view.case.who.stopped_statement"),
};

/// One statement, or all of them together, takes more time from week to week.
pub const GROWING_WORK: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("view.case.who.growing_work"),
};

/// The sessions of a statement were active in many samples. Nobody measured how long it ran.
pub const SAMPLED_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("view.case.who.sampled_statement"),
};

/// A statement failed. If its error says that it didn't get a lock, whoever held the lock is responsible.
pub const FAILED_STATEMENT: Responsibility = Responsibility::OneOf {
    who: &or_had_the_lock::<2, 8>([
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::Contributor),
    ]),
    unknown: || message!("view.case.who.failed_statement"),
};

/// Somebody opens connections all the time.
pub const CONNECTIONS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Session(Role::Contributor)],
    unknown: || message!("view.case.who.connections"),
};

/// An old transaction keeps the server from removing old rows.
pub const CLEANUP: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Session(Role::Holder), Suspect::Statement(StatementEvidence::StatementTransaction)],
    unknown: || message!("view.case.who.cleanup"),
};

/// A replica is behind.
pub const REPLICA: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: unnamed_writer,
};

/// A replica is behind, and the reading that shows it names nobody.
pub fn unnamed_writer() -> Message {
    message!("view.case.who.replica")
}

/// The storage answers slowly. Statements ask for too much, or the storage gives too little.
pub const STORAGE: Responsibility = Responsibility::Contributors { open: || message!("view.case.who.storage") };

/// There are no workers left.
pub const WORKERS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Holder),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("view.case.who.workers"),
};

/// The same, seen by a check that also reads the setting for their number.
pub const WORKER_SETTING: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Holder),
        Suspect::Session(Role::Contributor),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
    ],
    unknown: || message!("view.case.who.workers"),
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_heavy_statement_may_do_the_work_or_wait_for_any_kind_of_lock_holder() {
        let Responsibility::OneOf { who, .. } = HEAVY_STATEMENT else { panic!("no suspects") };
        let (first, holders) = who.split_first().unwrap();
        assert_eq!(*first, Suspect::Statement(StatementEvidence::MeasuredWork));
        assert_eq!(holders, HAD_THE_LOCK);
    }
}
