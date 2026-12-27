//! Who or what can be responsible for the troubles that only MySQL or MariaDB has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};
/// Replication stopped.
pub const CHANNEL: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
    ],
    unknown: || message!("who.mysql.channel"),
};

/// New connections were refused.
pub const REFUSED_CONNECTIONS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mysql.connections"),
};

/// Old row versions pile up.
pub const OLD_VERSIONS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Session(Role::Holder),
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
    ],
    unknown: || message!("who.mysql.old_versions"),
};

/// InnoDB had to wait.
pub const STORAGE_ENGINE_WAITS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Statement(StatementEvidence::MeasuredWork),
    ],
    unknown: || message!("who.mysql.innodb"),
};

/// A member of the group changed.
pub const MEMBER_CHANGE: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
    ],
    unknown: || message!("who.mysql.member"),
};

/// A group of the thread pool doesn't move on.
pub const THREAD_POOL: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Holder),
        Suspect::Session(Role::Contributor),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
    ],
    unknown: || message!("who.mysql.thread_pool"),
};

/// A member lost the cluster.
pub const CLUSTER: Responsibility = Responsibility::Nobody { reason: || message!("who.mysql.cluster") };

/// A member is missing from its group, and nobody saw why.
pub const MEMBER_GONE: Responsibility = Responsibility::Nobody { reason: || message!("who.mysql.member_gone") };
