//! A catalog key is trustworthy only in the position where the classifier records it.
//! In particular, substituting a list of table names for an SQL clip must not turn statement
//! text into identifiers. Wire admission and in-memory disclosure use the same tree check.

use super::{Message, MessageValue};
use crate::i18n::catalog_key_text;

const MAX_DEPTH: usize = 128;
const MAX_NODES: usize = 512;

#[derive(Clone, Copy)]
pub(super) enum MessageSlot {
    Headline,
    Explanation,
    FixTitle,
    FixDetail,
}

impl MessageSlot {
    pub(super) fn matches_prose(self, prose: &str, message: &Message) -> bool {
        self.admits(message) && message.renders_as(prose)
    }

    pub(super) fn admits(self, message: &Message) -> bool {
        let Some((key, _)) = message.as_catalog() else {
            return false;
        };
        let mut nodes = 0;
        self.permits_root(catalog_key_text(key)) && valid_tree(message, 0, &mut nodes)
    }

    fn permits_root(self, key: &str) -> bool {
        match self {
            Self::Headline => matches!(
                key,
                "core.deadlock.headline.key_lookup"
                    | "core.deadlock.headline.key_lookup_unnamed"
                    | "core.deadlock.headline.key_lookup_victim"
                    | "core.deadlock.headline.key_lookup_unnamed_victim"
                    | "core.deadlock.headline.lock_conversion"
                    | "core.deadlock.headline.lock_conversion_victim"
                    | "core.deadlock.headline.opposite_order"
                    | "core.deadlock.headline.opposite_order_victim"
                    | "core.deadlock.headline.lock_escalation"
                    | "core.deadlock.headline.lock_escalation_victim"
                    | "core.deadlock.headline.parallelism"
                    | "core.deadlock.headline.cycle"
                    | "core.deadlock.headline.cycle_victim"
            ),
            Self::Explanation => matches!(
                key,
                "core.deadlock.explanation.key_lookup"
                    | "core.deadlock.explanation.key_lookup_unnamed"
                    | "core.deadlock.explanation.lock_conversion"
                    | "core.deadlock.explanation.opposite_order"
                    | "core.deadlock.explanation.opposite_order_story"
                    | "core.deadlock.explanation.lock_escalation"
                    | "core.deadlock.explanation.parallelism"
                    | "core.deadlock.explanation.cycle"
                    | "core.deadlock.explanation.unplaced"
            ),
            Self::FixTitle => matches!(
                key,
                "core.deadlock.fix.skip_lookup.title"
                    | "core.deadlock.fix.primary_key.title"
                    | "core.deadlock.fix.write_lock.title"
                    | "core.deadlock.fix.same_order.title"
                    | "core.deadlock.fix.short_transactions.title"
                    | "core.deadlock.fix.fewer_rows.title"
                    | "core.deadlock.fix.parallel_plan.title"
                    | "core.deadlock.fix.retry.title"
                    | "core.deadlock.fix.rcsi.title"
            ),
            Self::FixDetail => matches!(
                key,
                "core.deadlock.fix.skip_lookup.detail"
                    | "core.deadlock.fix.skip_lookup.detail_unnamed"
                    | "core.deadlock.fix.primary_key.detail"
                    | "core.deadlock.fix.write_lock.detail"
                    | "core.deadlock.fix.same_order.detail"
                    | "core.deadlock.fix.short_transactions.detail"
                    | "core.deadlock.fix.fewer_rows.detail"
                    | "core.deadlock.fix.parallel_plan.detail"
                    | "core.deadlock.fix.retry.detail_code"
                    | "core.deadlock.fix.retry.detail_error"
                    | "core.deadlock.fix.rcsi.detail"
            ),
        }
    }
}

fn valid_tree(message: &Message, depth: usize, nodes: &mut usize) -> bool {
    if depth > MAX_DEPTH || *nodes >= MAX_NODES {
        return false;
    }
    *nodes += 1;
    let Some((key, arguments)) = message.as_catalog() else {
        return false;
    };
    // A rendered sentence cannot vouch for a field that its template does not use.
    let Some(used) = crate::i18n::english_argument_names(key) else {
        return false;
    };
    arguments.iter().all(|(name, value)| {
        used.contains(name)
            && match value {
                MessageValue::Message(nested) => {
                    nested
                        .as_catalog()
                        .is_some_and(|(child, _)| permits_child(catalog_key_text(key), name, catalog_key_text(child)))
                        && valid_tree(nested, depth + 1, nodes)
                }
                _ => true,
            }
    })
}

/// The parent and argument name have already passed the template check. Each match below
/// corresponds to a nested argument emitted by the deadlock classifier.
fn permits_child(parent: &str, argument: &str, child: &str) -> bool {
    match (parent, argument) {
        (_, "tables") => matches!(child, "core.deadlock.tables.unknown" | "common.list.pair" | "common.list.more"),
        ("common.list.more", "rest") => matches!(child, "common.list.pair" | "common.list.more"),
        (_, "victim") | ("core.deadlock.story.ran", "first" | "second") => {
            matches!(child, "core.deadlock.participant.session" | "core.deadlock.participant.process")
        }
        ("core.deadlock.explanation.unplaced", "explanation") => {
            child != parent && MessageSlot::Explanation.permits_root(child)
        }
        ("core.deadlock.explanation.opposite_order_story", "story") => {
            matches!(child, "core.deadlock.story.ran" | "core.deadlock.story.held" | "core.deadlock.story.then")
        }
        ("core.deadlock.story.then", "first") => child == "core.deadlock.story.held",
        ("core.deadlock.story.then", "rest") => {
            matches!(child, "core.deadlock.story.held" | "core.deadlock.story.then")
        }
        ("core.deadlock.story.held", "who") => matches!(
            child,
            "core.deadlock.participant.session"
                | "core.deadlock.participant.session_opening"
                | "core.deadlock.participant.process"
                | "core.deadlock.participant.process_opening"
        ),
        ("core.deadlock.story.held", "held" | "wanted") => child == "core.deadlock.story.row_of",
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::permits_child;

    #[test]
    fn a_sentence_about_processes_without_a_lock_follows_one_other_explanation() {
        let follows = |child| permits_child("core.deadlock.explanation.unplaced", "explanation", child);
        assert!(follows("core.deadlock.explanation.cycle"));
        assert!(!follows("core.deadlock.explanation.unplaced"), "it would say it twice");
        assert!(!follows("core.deadlock.headline.cycle"), "this is no explanation");
    }
}
