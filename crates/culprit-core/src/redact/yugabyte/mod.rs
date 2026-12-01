//! YugabyteDB snapshot observation sharing redaction.

use super::{FactShareDisposition, opaque, redact_scoped_message};
use crate::facts::YugabyteFact;

pub(crate) fn redact_for_sharing(fact: &mut YugabyteFact) -> FactShareDisposition {
    match fact {
        YugabyteFact::NodeResources(resources) => {
            resources.source.redact(redact_scoped_message);
            for note in &mut resources.notes {
                note.redact(redact_scoped_message);
            }
            for node in &mut resources.nodes {
                node.node = opaque(&node.node);
                if let Some(memory) = &mut node.process_memory {
                    memory.name.redact(redact_scoped_message);
                }
            }
        }
        YugabyteFact::ActivityHistory(history) => {
            history.period.source.redact(redact_scoped_message);
            for note in &mut history.period.notes {
                note.redact(redact_scoped_message);
            }
            for node in &mut history.period.nodes {
                *node = opaque(node);
            }
            for event in &mut history.events {
                event.node = event.node.as_deref().map(opaque);
            }
        }
        YugabyteFact::TerminationHistory(history) => {
            history.source.redact(redact_scoped_message);
            history.visibility.redact(redact_scoped_message);
            for note in &mut history.notes {
                note.redact(redact_scoped_message);
            }
            for node in &mut history.nodes {
                *node = opaque(node);
            }
            for event in &mut history.events {
                event.node = event.node.as_deref().map(opaque);
            }
        }
        _ => {}
    }
    FactShareDisposition::Keep
}
