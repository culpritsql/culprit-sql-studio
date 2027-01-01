//! Who or what can be responsible for the troubles that only MySQL or MariaDB has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, Suspect};
/// Replication stopped. The error can come from a write on either server or from a setting.
pub const CHANNEL: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Login, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Login, PartEvidence::Likely),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::Likely),
    ],
    unknown: || message!("who.mysql.channel"),
};

/// New connections were refused.
pub const REFUSED_CONNECTIONS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Application, PartEvidence::Listed),
        Suspect::Part(DerivedPartKind::Login, PartEvidence::Listed),
    ],
    unknown: || message!("who.mysql.connections"),
};

/// Old row versions pile up.
pub const OLD_VERSIONS: Responsibility =
    Responsibility::OneOf { who: &[Suspect::Session(Role::Retainer)], unknown: || message!("who.mysql.old_versions") };

/// InnoDB had to wait.
pub const STORAGE_ENGINE_WAITS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Setting, PartEvidence::EngineReported)],
    unknown: || message!("who.mysql.innodb"),
};

/// Writes on two members changed the same rows, and one of them was given up. No server records whose write won.
pub const WRITE_CONFLICTS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Login, PartEvidence::Likely)],
    unknown: || message!("who.mysql.conflicts"),
};

/// The cluster stopped its writes until the slowest member had caught up.
pub const FLOW_CONTROL: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Member, PartEvidence::EngineReported)],
    unknown: || message!("who.mysql.flow_control"),
};

/// A group of the thread pool doesn't move on.
pub const THREAD_POOL: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Session(Role::Contributor)],
    unknown: || message!("who.mysql.thread_pool"),
};

/// A member lost the cluster.
pub const CLUSTER: Responsibility = Responsibility::Nobody { reason: || message!("who.mysql.cluster") };

/// A member is missing from its group, and nobody saw why.
pub const MEMBER_GONE: Responsibility = Responsibility::Nobody { reason: || message!("who.mysql.member_gone") };
