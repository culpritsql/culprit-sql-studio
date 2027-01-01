//! Something keeps the server from using the space of its log again, and the log has grown large.
use super::{MssqlOperationalSpace, StoragePopulation};
use crate::{
    dataset::IncidentFamily,
    facts::MssqlFact,
    recorded_troubles::{RecordedCase, RecordedKind, RecordedWords, ShownByRow},
};
use culprit_check_kit::{
    declared_incident::CaseWords,
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{Counter, derived_diagnosis::DerivedPartKind, message};
use culprit_protocol::{
    derived_diagnosis::responsibility::{PartEvidence, PartName, Responsibility, Suspect},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};

pub struct KeptLog;

impl RecordedCase for KeptLog {
    type Seen = MssqlOperationalSpace;
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read("mssql.operational", First::All("One database has one log."))],
        asks: Asks::OwnReport,
        // A log waits for its next backup all the time. Chosen, not measured.
        limit: IncidentLimit::Bytes(100 << 30),
        responsible: Responsibility::OneOf {
            who: &[Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported)],
            unknown: || message!("who.mssql.log_reuse"),
        },
        names: &[Names::Part {
            kind: DerivedPartKind::Maintenance,
            shown_by: PartEvidence::EngineReported,
            name: |log| log.reuse_wait.as_deref().map(PartName::new),
        }],
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |log| {
            let kept = is_the_log(log) && log.reuse_wait.as_deref().is_some_and(|reason| reason != "NOTHING");
            kept.then(|| Extent::of_bytes(log.used_bytes.map(Counter::get)))
        },
        words: RecordedWords::Own(CaseWords {
            title: |_| message!("incident.mssql.kept_log.title"),
            next_step: |_| message!("incident.mssql.kept_log.action"),
            verify: |_| message!("incident.mssql.kept_log.verify"),
        }),
    };
    const FAMILY: Option<IncidentFamily> = Some(IncidentFamily::WorkerQueues);

    fn is_valid(&self) -> bool {
        true
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(Vec::new())
    }
}

impl ShownByRow for KeptLog {
    fn row<Request, Source, Row>(fact: &MssqlFact<Request, Source, Row>) -> Option<&MssqlOperationalSpace> {
        if let MssqlFact::MssqlOperationalSpace(space) = fact { Some(space) } else { None }
    }

    fn kept(_: &MssqlOperationalSpace) -> Option<Self> {
        Some(Self)
    }

    fn is_over(log: &MssqlOperationalSpace) -> bool {
        is_the_log(log) && log.reuse_wait.as_deref() == Some("NOTHING")
    }
}

fn is_the_log(space: &MssqlOperationalSpace) -> bool {
    space.population == StoragePopulation::DatabaseTransactionLog
}
