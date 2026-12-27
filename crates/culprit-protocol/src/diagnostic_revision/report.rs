//! One account of which row, prerequisite and participants support a durable answer.
use crate::{DiagnosticEvidenceRef, DiagnosticInputs, NativeRecordIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The native owner names the receipts for its question and checks the meaning of each role.
pub trait NativeAnswer {
    fn inputs(&self) -> DiagnosticInputs<'_>;
    fn roles_are_valid(&self) -> bool;
    /// Whether the question reached the server while there was still something to see. What was read later can be worth
    /// showing, but it doesn't answer the question.
    fn came_in_time(&self) -> bool;
}

/// A typed reference to a durable result keeps rendering language-neutral and avoids copying native evidence.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum DiagnosticReport<Verdict, Native> {
    /// Interpretation of the exact original row, including a source-reported reason when available.
    OriginalObservation {
        observation: DiagnosticEvidenceRef,
        peers: Vec<DiagnosticEvidenceRef>,
        /// So many more rows of the same read show the same trouble. They count, but only the ones that show most of it are
        /// listed.
        left_out: u32,
        /// The rows with the text of what was measured, if another capture has it.
        definitions: Vec<DiagnosticEvidenceRef>,
        /// The row of the read before, if only both together show it. That is how a counter shows that something happened.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        compared_with: Option<Box<DiagnosticEvidenceRef>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        verdict: Option<Verdict>,
    },
    Blocking {
        observation: DiagnosticEvidenceRef,
        participants: Vec<DiagnosticEvidenceRef>,
    },
    CurrentRequestWork {
        observation: DiagnosticEvidenceRef,
    },
    #[serde(untagged)]
    Native(Native),
}

impl<Verdict, Native> From<Native> for DiagnosticReport<Verdict, Native> {
    fn from(report: Native) -> Self {
        Self::Native(report)
    }
}

impl<Verdict: Copy, Native> DiagnosticReport<Verdict, Native> {
    pub fn original_verdict(&self) -> Option<Verdict> {
        if let Self::OriginalObservation { verdict, .. } = self { *verdict } else { None }
    }
}

impl<Verdict, Native: NativeAnswer> DiagnosticReport<Verdict, Native> {
    /// Whether it answers the question that it belongs to.
    pub fn came_in_time(&self) -> bool {
        if let Self::Native(answer) = self { answer.came_in_time() } else { true }
    }

    fn inputs(&self) -> DiagnosticInputs<'_> {
        match self {
            Self::OriginalObservation { observation, peers, definitions, compared_with, .. } => DiagnosticInputs {
                observation,
                participants: peers,
                context: definitions,
                prerequisite: compared_with.as_deref(),
            },
            Self::Blocking { observation, participants } => {
                DiagnosticInputs::from_observation(observation, participants)
            }
            Self::CurrentRequestWork { observation } => DiagnosticInputs::from_observation(observation, &[]),
            Self::Native(report) => report.inputs(),
        }
    }

    pub fn evidence(&self) -> &DiagnosticEvidenceRef {
        self.inputs().observation
    }

    pub fn prerequisite(&self) -> Option<&DiagnosticEvidenceRef> {
        self.inputs().prerequisite
    }

    pub fn definitions(&self) -> &[DiagnosticEvidenceRef] {
        if let Self::OriginalObservation { definitions, .. } = self { definitions } else { &[] }
    }

    pub fn compared_with(&self) -> Option<&DiagnosticEvidenceRef> {
        if let Self::OriginalObservation { compared_with, .. } = self { compared_with.as_deref() } else { None }
    }

    /// Every contributing row participates in pinning, validation and immutable history.
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.inputs().references()
    }

    pub fn is_valid(&self) -> bool {
        let inputs = self.inputs();
        let correct_roles = match self {
            Self::Blocking { .. } => inputs.valid_blocking_population(),
            Self::OriginalObservation { .. } => {
                inputs.same_stream_participants()
                    && inputs.context_is_of_texts()
                    && inputs.prerequisite.is_none_or(|before| {
                        before.capture != inputs.observation.capture && before.stream == inputs.observation.stream
                    })
                    && matches!(
                        inputs.observation.native_key,
                        NativeRecordIdentity::Operational { .. }
                            | NativeRecordIdentity::Replication { .. }
                            | NativeRecordIdentity::Runtime(_)
                            | NativeRecordIdentity::Deadlock { .. }
                    )
            }
            Self::CurrentRequestWork { .. } => {
                matches!(inputs.observation.native_key, NativeRecordIdentity::Operational { .. })
            }
            Self::Native(report) => report.roles_are_valid(),
        };
        correct_roles && inputs.originals_agree()
    }
}

impl<Verdict, Native: NativeAnswer> super::DiagnosticReferences for DiagnosticReport<Verdict, Native> {
    fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        Self::references(self)
    }
}

#[cfg(test)]
mod tests;
