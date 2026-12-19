//! Record the same arguments used to render a deadlock for retained and live views.

use super::super::{Deadlock, who_held_what_message, who_ran_what_message};
use super::Cause;
use crate::{
    catalog_key,
    i18n::{Message, MessageValue},
};

impl Cause<'_> {
    pub(in crate::plan::deadlock) fn headline(self, graph: &Deadlock, tables: &MessageValue) -> Message {
        let victim = graph.victim().map(|process| graph.participant_message(&process.id, false));
        let key = match (self, victim.is_some()) {
            (Self::Parallelism, _) => return Message::catalog(catalog_key!("core.deadlock.headline.parallelism"), &[]),
            (Self::KeyLookup { secondary: Some(_), .. }, false) => catalog_key!("core.deadlock.headline.key_lookup"),
            (Self::KeyLookup { secondary: None, .. }, false) => {
                catalog_key!("core.deadlock.headline.key_lookup_unnamed")
            }
            (Self::KeyLookup { secondary: Some(_), .. }, true) => {
                catalog_key!("core.deadlock.headline.key_lookup_victim")
            }
            (Self::KeyLookup { secondary: None, .. }, true) => {
                catalog_key!("core.deadlock.headline.key_lookup_unnamed_victim")
            }
            (Self::LockConversion, false) => catalog_key!("core.deadlock.headline.lock_conversion"),
            (Self::LockConversion, true) => catalog_key!("core.deadlock.headline.lock_conversion_victim"),
            (Self::OppositeOrder, false) => catalog_key!("core.deadlock.headline.opposite_order"),
            (Self::OppositeOrder, true) => catalog_key!("core.deadlock.headline.opposite_order_victim"),
            (Self::LockEscalation, false) => catalog_key!("core.deadlock.headline.lock_escalation"),
            (Self::LockEscalation, true) => catalog_key!("core.deadlock.headline.lock_escalation_victim"),
            (Self::Cycle, false) => catalog_key!("core.deadlock.headline.cycle"),
            (Self::Cycle, true) => catalog_key!("core.deadlock.headline.cycle_victim"),
        };
        let mut args = Vec::new();
        if let Self::KeyLookup { table, secondary } = self {
            args.push(("table", MessageValue::Text(table.to_owned())));
            if let Some(index) = secondary {
                args.push(("index", MessageValue::Text(index.to_owned())));
            }
        } else {
            if matches!(self, Self::Cycle) {
                let count = graph.processes.len().max(2);
                args.push(("n", MessageValue::Number(count as f64)));
                args.push(("count", MessageValue::Digits(count.to_string())));
            }
            args.push(("tables", tables.clone()));
        }
        if let Some(victim) = victim {
            args.push(("victim", MessageValue::Message(Box::new(victim))));
        }
        Message::catalog(key, &args)
    }

    pub(in crate::plan::deadlock) fn explanation(self, graph: &Deadlock) -> Message {
        match self {
            Self::KeyLookup { secondary: Some(index), .. } => Message::catalog(
                catalog_key!("core.deadlock.explanation.key_lookup"),
                &[("index", MessageValue::Text(index.to_owned()))],
            ),
            Self::KeyLookup { secondary: None, .. } => {
                Message::catalog(catalog_key!("core.deadlock.explanation.key_lookup_unnamed"), &[])
            }
            Self::LockConversion => Message::catalog(catalog_key!("core.deadlock.explanation.lock_conversion"), &[]),
            Self::OppositeOrder => match who_held_what_message(graph).or_else(|| who_ran_what_message(graph)) {
                Some(story) => Message::catalog(
                    catalog_key!("core.deadlock.explanation.opposite_order_story"),
                    &[("story", MessageValue::Message(Box::new(story)))],
                ),
                None => Message::catalog(catalog_key!("core.deadlock.explanation.opposite_order"), &[]),
            },
            Self::LockEscalation => Message::catalog(catalog_key!("core.deadlock.explanation.lock_escalation"), &[]),
            Self::Parallelism => Message::catalog(catalog_key!("core.deadlock.explanation.parallelism"), &[]),
            Self::Cycle => Message::catalog(catalog_key!("core.deadlock.explanation.cycle"), &[]),
        }
    }
}
