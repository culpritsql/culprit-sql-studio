//! The room that a chain has in the file that describes its capture.
//!
//! That file has a limit, because the collector reads all of it before it trusts anything. The question about a chain
//! stands in it once and its answers once, so each of them gets a share that leaves enough for the rest.
use super::{ChainAnswer, CodeContent};
use culprit_model::{
    ActivityKey,
    plan::{DefinitionPayload, PayloadUnavailable},
};
use serde::Serialize;

/// For the others of a chain that a question names.
pub const MAX_CHAIN_BYTES: usize = 24 * 1024;
/// For what the server said about all of them, with their texts. With the longest names it still has room for the text of
/// the request itself and of the one in front of it.
pub const MAX_ANSWER_BYTES: usize = 44 * 1024;
/// How deep the file nests a member of a question, and an answer.
const MEMBER_DEPTH: usize = 5;
const ANSWER_DEPTH: usize = 8;

/// What is left of a share, counted as the file is written: indented by two for each level.
pub(super) struct Room {
    left: usize,
    depth: usize,
}

impl Room {
    pub(super) const fn for_chain() -> Self {
        Self { left: MAX_CHAIN_BYTES, depth: MEMBER_DEPTH }
    }

    const fn for_answers() -> Self {
        Self { left: MAX_ANSWER_BYTES, depth: ANSWER_DEPTH }
    }

    pub(super) fn takes(&mut self, value: &impl Serialize) -> bool {
        // What can't be written has no room.
        let left = self.size_of(value).and_then(|size| self.left.checked_sub(size));
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }

    pub(super) fn takes_all(mut self, values: &[impl Serialize]) -> bool {
        values.iter().all(|value| self.takes(value))
    }

    fn size_of(&self, value: &impl Serialize) -> Option<usize> {
        let text = serde_json::to_vec_pretty(value).ok()?;
        let lines = 1 + text.iter().filter(|byte| **byte == b'\n').count();
        Some(text.len() + lines * 2 * self.depth + ",\n".len())
    }
}

/// The one place in an answer that has a text.
fn text_of(answer: &mut ChainAnswer) -> Option<&mut DefinitionPayload> {
    let batch = answer.code.as_mut().and_then(|code| match &mut code.content {
        CodeContent::Batch { text } => Some(text),
        CodeContent::Unknown | CodeContent::Module { .. } => None,
    });
    [Some(&mut answer.statement), batch].into_iter().flatten().find(|text| text.is_available())
}

pub(super) fn has_room_for(answers: &[ChainAnswer]) -> bool {
    Room::for_answers().takes_all(answers)
}

/// Everything but the texts comes first, because it names the locks and who has them. Then the texts get what is left, in
/// the order of the question. One that doesn't fit says so.
pub(super) fn share(mut answers: Vec<ChainAnswer>, asked: &[&ActivityKey]) -> Vec<ChainAnswer> {
    let mut room = Room::for_answers();
    let place = |answer: &ChainAnswer| asked.iter().position(|key| **key == answer.key);
    answers.sort_by_key(|answer| place(answer).unwrap_or(asked.len()));
    let oversized = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Oversized };
    let mut texts = Vec::with_capacity(answers.len());
    for answer in &mut answers {
        let with_text = answer.clone();
        let text = text_of(answer).map(|text| std::mem::replace(text, oversized.clone()));
        if !room.takes(answer) {
            break;
        }
        texts.push(text.map(|text| (with_text, text)));
    }
    let fit = texts.into_iter().zip(answers).map(|(text, answer)| match text {
        Some((with_text, text)) if room.takes(&text) => with_text,
        _ => answer,
    });
    fit.collect()
}
