//! The follow-up question that only YugabyteDB has: who worked on the node on which something went wrong.
use crate::{
    capture_dataset::YugabyteCaptureDataset,
    evidence::YugabyteFact,
    node_work::{NODE_WORK_SOURCE, NodeWorkAnswer, NodeWorkRequest},
};
use culprit_model::{i18n::Message, message};
use culprit_protocol::{
    DatasetFields,
    own_datasets::OwnQuestions,
    source_read::{QuestionDefinition, ReadAuthority, ReadPolicy, ReadSource, SameAs, SnapshotQuestion, SnapshotRows},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod answers;
mod followups;
mod scopes;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum YugabyteQuestion {
    NodeWork,
}

impl<Read> OwnQuestions for YugabyteFact<Read> {
    const QUESTIONS: &'static [YugabyteQuestion] = &[YugabyteQuestion::NodeWork];

    fn definition(question: YugabyteQuestion) -> QuestionDefinition<DatasetFields<YugabyteCaptureDataset>> {
        match question {
            YugabyteQuestion::NodeWork => QuestionDefinition::Snapshot(SnapshotQuestion {
                dataset: DatasetFields::Native(YugabyteCaptureDataset::NodeWork),
                rows: SnapshotRows::Restricted,
                policy: ReadPolicy {
                    order: 12,
                    // Nothing says which node of a cluster only reads, and each of them counts for itself.
                    authority: ReadAuthority::Node,
                    needs_same: SameAs::Run,
                    source: ReadSource::Selected(NODE_WORK_SOURCE),
                    // The samples of those minutes stay when the storage is fast again.
                    needs_live_episode: false,
                    prompt: Some(|| message!("incident.ysql.node_work.question")),
                    missing_right: Some(|| message!("incident.ysql.node_work.missing_right")),
                    without_answer: |why| message!("incident.ysql.node_work.without_answer", why = why),
                },
            }),
        }
    }

    fn admit_before(_: YugabyteQuestion) -> Option<YugabyteQuestion> {
        None
    }

    fn history_reuse(_: YugabyteQuestion) -> Option<(Message, [Message; 2])> {
        None
    }
}

/// Why the node is asked.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub enum YugabytePrerequisite {
    /// The row that opened the incident says which node, which minutes and what went wrong.
    NodeInTrouble { request: Box<NodeWorkRequest> },
}

impl YugabytePrerequisite {
    pub fn question(&self) -> YugabyteQuestion {
        match self {
            Self::NodeInTrouble { .. } => YugabyteQuestion::NodeWork,
        }
    }

    pub fn node_work(&self) -> &NodeWorkRequest {
        let Self::NodeInTrouble { request } = self;
        request
    }
}

culprit_protocol::own_answers! {
    #[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
    #[serde(tag = "kind", content = "answer", rename_all = "kebab-case", deny_unknown_fields)]
    #[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
    pub enum YugabyteAnswer to YugabyteQuestion {
        NodeWork(NodeWorkAnswer) => NodeWork,
    }
    {
        /// It's about minutes that are over.
        fn came_too_late(&self) -> bool {
            false
        }

        fn next_step(&self) -> Option<Message> {
            None
        }

        fn history(&self) -> Vec<Message> {
            let Self::NodeWork(answer) = self;
            answer.words()
        }

        /// The answer has everybody whom the node named.
        fn without_capture(&self) -> Option<Message> {
            None
        }
    }
}

#[cfg(test)]
mod tests;
