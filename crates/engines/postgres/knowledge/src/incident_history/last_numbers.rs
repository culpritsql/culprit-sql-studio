//! A sequence that has nearly no numbers left.
use super::PostgresIncidentFamily;
use crate::{catalog_scan::SEQUENCES_SOURCE, diagnostic_incident::PostgresDiagnosticIncident};
use culprit_check_kit::{
    declared_incident::{CaseKind, CaseWords, DeclaredCase, IncidentCase},
    incident_limit::{Extent, IncidentLimit},
};
use culprit_model::{
    i18n::{Message, MessageValue},
    ids::valid_evidence_key as valid_key,
    message,
    resources::LowSequenceHeadroom,
};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::{Asks, First, Opener},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LastNumbers {
    pub sequence: String,
    /// Older boundary records carry zero remaining steps in their discriminator alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub remaining_steps: Option<NonZeroU16>,
}

impl DeclaredCase for LastNumbers {
    const KIND: CaseKind<Self> = CaseKind {
        of: TroubleOf::Database,
        opened_by: &[Opener::Read(
            "postgres.sequences",
            First::Sorted("listed.used / nullif(listed.max_value::numeric - listed.min_value::numeric, 0) DESC"),
        )],
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the last tenth of the numbers"),
        // The sequence is what has to change.
        responsible: Responsibility::ItsSubject,
        names: &[],
        over: IncidentRecovery::Listed(AfterRestart::GoesOn),
        shown_by: |case| {
            let are_the_last = valid_key(&case.sequence) && LowSequenceHeadroom::accepts_steps(case.remaining_steps);
            are_the_last.then(Extent::default)
        },
        words: CaseWords {
            title: Self::title,
            next_step: |_| message!("incident.native.sequence.next"),
            verify: |_| message!("incident.native.sequence.verify"),
        },
    };
}

impl IncidentCase for LastNumbers {
    type Incident = PostgresDiagnosticIncident;

    fn family(&self) -> PostgresIncidentFamily {
        PostgresIncidentFamily::Sequences
    }

    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        identity.is_operational_from(SEQUENCES_SOURCE)
    }

    /// It doesn't say enough to name its row.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool {
        self.accepts_identity(identity)
    }

    /// What a sequence has left changes while the trouble goes on.
    fn happens_to(&self) -> Option<Vec<&str>> {
        Some(vec![&self.sequence])
    }
}

impl LastNumbers {
    fn title(&self) -> Message {
        let name = self.sequence.as_str();
        match self.remaining_steps {
            None => message!("incident.native.sequence.boundary", name = name),
            Some(steps) => message!(
                "incident.native.sequence.near_boundary",
                name = name,
                n = steps.get(),
                count = MessageValue::Digits(steps.to_string())
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::diagnostic_revision::NativeIncident;

    #[test]
    fn the_last_numbers_need_a_sequence_and_few_steps() {
        let is_valid = |sequence: &str, steps| {
            let case = LastNumbers { sequence: sequence.into(), remaining_steps: NonZeroU16::new(steps) };
            PostgresDiagnosticIncident::SequenceBoundary(case).is_valid()
        };
        assert!(is_valid("orders_id_seq", 0), "none is left");
        assert!(is_valid("orders_id_seq", LowSequenceHeadroom::FEW_STEPS_LIMIT));
        assert!(!is_valid("orders_id_seq", LowSequenceHeadroom::FEW_STEPS_LIMIT + 1));
        assert!(!is_valid("", 1), "no sequence");
    }
}
