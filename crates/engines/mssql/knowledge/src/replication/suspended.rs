//! A database of an availability group whose copy no longer gets the changes, because somebody or the server suspended it.
use super::samples::{AvailabilityMovement, AvailabilityReplicaSample, Sample};
use crate::diagnostic_incident::{MssqlDiagnosticIncident, MssqlIncidentFamily};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
    named_parts::Names,
};
use culprit_model::{
    derived_diagnosis::DerivedPartKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct SuspendedCopy {
    pub group: String,
    pub database: String,
    pub replica: String,
    pub reason: Option<String>,
}

impl DeclaredCase for SuspendedCopy {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            "mssql.replication",
            First::All("It asks for every copy, and refuses a list of more than 1,024."),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("the copy no longer protects the database"),
        responsible: crate::who::SUSPENDED_MOVEMENT,
        names: &[Names::Part {
            kind: DerivedPartKind::Maintenance,
            shown_by: PartEvidence::EngineReported,
            name: |case| {
                // In every other case the server did it.
                let reason = case.reason.as_deref().filter(|reason| *reason != "SUSPEND_FROM_USER")?;
                Some(PartName::new(reason).on(&case.database))
            },
        }],
        // On a server of your own only a person resumes it, and on Managed Instance Azure does. Only a complete list shows either.
        over: IncidentRecovery::CompleteScope(AfterRestart::GoesOn),
        shown_by: |case| {
            let names_its_copy = AvailabilityReplicaSample::valid_replica(&case.group, &case.database, &case.replica)
                && case.reason.as_deref().is_none_or(culprit_model::ids::valid_evidence_key);
            names_its_copy.then(Extent::default)
        },
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.native.ag.next"),
            verify: |_| message!("incident.native.ag.verify"),
        },
    };
}

impl IncidentCase for SuspendedCopy {
    type Incident = MssqlDiagnosticIncident;

    fn family(&self) -> MssqlIncidentFamily {
        MssqlIncidentFamily::AvailabilityGroups
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        AvailabilityReplicaSample::matches_replica(&self.group, &self.database, &self.replica, identity)
    }

    /// It names its row, and no other shows it.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }

    fn unlisted(&self) -> Vec<Message> {
        vec![message!("incident.native.ag.left_out")]
    }
}

impl SuspendedCopy {
    pub fn from_sample(sample: Sample<'_>, source: &str) -> Option<Self> {
        let AvailabilityMovement::Suspended { group, database, replica, reason } =
            sample.availability_movement(source)?
        else {
            return None;
        };
        Some(Self {
            group: group.into(),
            database: database.into(),
            replica: replica.into(),
            reason: reason.map(str::to_owned),
        })
    }

    fn title(&self) -> Message {
        match self.reason.as_deref().map(MessageValue::state_word) {
            Some(reason) => message!("incident.native.ag.reason", replica = &self.replica, reason = reason),
            None => message!("incident.native.ag.suspended", replica = &self.replica),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suspended_copy_names_itself_and_says_why_in_a_word_or_not_at_all() {
        const ORDERS: &str = "11111111-1111-1111-1111-111111111111";
        let shown = |group: &str, reason: Option<&str>| {
            let [database, replica] = ["2", "3"].map(|digit| ORDERS.replace('1', digit));
            let case = SuspendedCopy { group: group.into(), database, replica, reason: reason.map(Into::into) };
            (SuspendedCopy::KIND.shown_by)(&case).is_some()
        };
        assert!(shown(ORDERS, Some("SUSPEND_FROM_USER")) && shown(ORDERS, None));
        assert!(!shown(ORDERS, Some("")) && !shown("", None) && !shown("", Some("SUSPEND_FROM_USER")));
    }

    /// If a person did it, the server isn't to blame.
    #[test]
    fn the_server_is_named_only_if_it_suspended_the_copy_itself() {
        let named = |reason: Option<&str>| {
            let [group, database, replica] = ["orders", "shop", "secondary"].map(str::to_owned);
            let case = SuspendedCopy { group, database, replica, reason: reason.map(Into::into) };
            let [Names::Part { name, .. }] = SuspendedCopy::KIND.names else { panic!("one part") };
            name(&case)
        };
        let by_the_server = Some(PartName::new("SUSPEND_FROM_REDO").on("shop"));
        assert_eq!(named(Some("SUSPEND_FROM_REDO")), by_the_server);
        assert_eq!((named(Some("SUSPEND_FROM_USER")), named(None)), (None, None));
    }

    #[test]
    fn a_shared_copy_shows_why_a_later_sql_server_suspended_a_database() {
        let shown = |reason: &str| {
            let [group, database, replica] = ["orders", "shop", "secondary"].map(str::to_owned);
            let title = SuspendedCopy { group, database, replica, reason: Some(reason.into()) }.title();
            title.shared(culprit_mssql_portable::PROFILE.grammar()).unwrap().render()
        };
        assert!(shown("SUSPEND_FROM_USER").contains("SUSPEND_FROM_USER"));
        assert!(shown("SUSPEND_FROM_SEEDING").contains("SUSPEND_FROM_SEEDING"));
        assert!(!shown("no row for 'alice'").contains("alice"));
    }
}
