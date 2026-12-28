//! The questions about an open incident, as each engine names them in its captures.

use super::{EngineFact, ask};
use crate::telemetry::SourceReadQuestion;
use culprit_model::EngineId;
#[cfg(engine_answers = "questions")]
use culprit_protocol::{
    own_datasets::{AskedQuestion, OwnQuestionScopes},
    own_rows::Lends,
};
use std::sync::LazyLock;

/// An engine's answers about a question, without the types of its facts.
trait QuestionScopes: Send + Sync {
    fn scope(&self, question: SourceReadQuestion) -> Option<EngineFact>;
    fn is_urgent(&self, question: SourceReadQuestion) -> bool;
}

/// How the facts of one engine become the host's.
#[cfg(engine_answers = "questions")]
struct Of<Own>(fn(Own) -> EngineFact);

#[cfg(engine_answers = "questions")]
impl<Own: OwnQuestionScopes> QuestionScopes for Of<Own>
where
    SourceReadQuestion: Lends<Own::Question>,
{
    fn scope(&self, question: SourceReadQuestion) -> Option<EngineFact> {
        Own::scope(asked(question)?).map(self.0)
    }

    fn is_urgent(&self, question: SourceReadQuestion) -> bool {
        asked(question).is_some_and(Own::is_urgent)
    }
}

/// `None` for a question that only another engine asks.
#[cfg(engine_answers = "questions")]
fn asked<Question: Copy>(question: SourceReadQuestion) -> Option<AskedQuestion<Question>>
where
    SourceReadQuestion: Lends<Question>,
{
    match question {
        SourceReadQuestion::ReadableSecondaryRecovery => Some(AskedQuestion::SecondaryRecovery),
        own => own.lend().copied().map(AskedQuestion::Own),
    }
}

#[cfg(engine_answers = "questions")]
fn shared<Question: Into<SourceReadQuestion>>(question: AskedQuestion<Question>) -> SourceReadQuestion {
    match question {
        AskedQuestion::SecondaryRecovery => SourceReadQuestion::ReadableSecondaryRecovery,
        AskedQuestion::Own(own) => own.into(),
    }
}

/// `None` for an engine that asks nothing about an open incident. The generated list names the others.
fn scopes_of(engine: &EngineId) -> Option<&'static dyn QuestionScopes> {
    static ENGINES: LazyLock<Vec<(EngineId, Box<dyn QuestionScopes>)>> =
        LazyLock::new(|| culprit_knowledge_roster::each_engine!(questions, [EngineFact], placed).into());
    ENGINES.iter().find(|(id, _)| id == engine).map(|(_, scopes)| &**scopes)
}

#[cfg(engine_answers = "questions")]
fn placed<Own: 'static>(engine: EngineId, fact: fn(Own) -> EngineFact) -> (EngineId, Box<dyn QuestionScopes>)
where
    Of<Own>: QuestionScopes,
{
    (engine, Box::new(Of(fact)))
}

impl SourceReadQuestion {
    /// The fact with which a capture of this engine names the question.
    pub fn snapshot_scope(self, engine: EngineId) -> Option<EngineFact> {
        scopes_of(&engine)?.scope(self)
    }

    /// Whether the server may end the request before a question in second place is asked.
    pub fn is_urgent(self, engine: EngineId) -> bool {
        scopes_of(&engine).is_some_and(|scopes| scopes.is_urgent(self))
    }
}

impl EngineFact {
    /// The question that this fact names in a capture.
    pub(super) fn asked(&self) -> Option<SourceReadQuestion> {
        ask!(questions, self, |own| own.asked().map(shared), None)
    }
}
