//! Record the same arguments used to render a deadlock for retained and live views.

use super::super::{Deadlock, who_held_what_message, who_ran_what_message};
use super::{Cause, placed, unplaced};
use crate::{
    catalog_key,
    i18n::{Message, MessageValue},
};

impl Cause<'_> {
    pub(in crate::plan::deadlock) fn headline(self, graph: &Deadlock, tables: &MessageValue) -> Message {
        let victim = graph.victim().map(|process| graph.participant_message(&process.id, false));
        let has_victim = victim.is_some();
        let mut args = Vec::new();
        if let Self::KeyLookup { table, secondary } = self {
            args.push(("table", MessageValue::Text(table.to_owned())));
            if let Some(index) = secondary {
                args.push(("index", MessageValue::Text(index.to_owned())));
            }
        } else {
            if matches!(self, Self::Cycle) {
                let count = placed(graph).len().max(2);
                args.push(("n", MessageValue::Number(count as f64)));
                args.push(("count", MessageValue::Digits(count.to_string())));
            }
            args.push(("tables", tables.clone()));
        }
        if let Some(victim) = victim {
            args.push(("victim", MessageValue::Message(Box::new(victim))));
        }
        match (self, has_victim) {
            (Self::Parallelism, _) => Message::catalog(catalog_key!("core.deadlock.headline.parallelism"), &[]),
            (Self::KeyLookup { secondary: Some(_), .. }, false) => {
                Message::catalog(catalog_key!("core.deadlock.headline.key_lookup"), &args)
            }
            (Self::KeyLookup { secondary: None, .. }, false) => {
                Message::catalog(catalog_key!("core.deadlock.headline.key_lookup_unnamed"), &args)
            }
            (Self::KeyLookup { secondary: Some(_), .. }, true) => {
                Message::catalog(catalog_key!("core.deadlock.headline.key_lookup_victim"), &args)
            }
            (Self::KeyLookup { secondary: None, .. }, true) => {
                Message::catalog(catalog_key!("core.deadlock.headline.key_lookup_unnamed_victim"), &args)
            }
            (Self::LockConversion, false) => {
                Message::catalog(catalog_key!("core.deadlock.headline.lock_conversion"), &args)
            }
            (Self::LockConversion, true) => {
                Message::catalog(catalog_key!("core.deadlock.headline.lock_conversion_victim"), &args)
            }
            (Self::OppositeOrder, false) => {
                Message::catalog(catalog_key!("core.deadlock.headline.opposite_order"), &args)
            }
            (Self::OppositeOrder, true) => {
                Message::catalog(catalog_key!("core.deadlock.headline.opposite_order_victim"), &args)
            }
            (Self::LockEscalation, false) => {
                Message::catalog(catalog_key!("core.deadlock.headline.lock_escalation"), &args)
            }
            (Self::LockEscalation, true) => {
                Message::catalog(catalog_key!("core.deadlock.headline.lock_escalation_victim"), &args)
            }
            (Self::Cycle, false) => Message::catalog(catalog_key!("core.deadlock.headline.cycle"), &args),
            (Self::Cycle, true) => Message::catalog(catalog_key!("core.deadlock.headline.cycle_victim"), &args),
        }
    }

    pub(in crate::plan::deadlock) fn explanation(self, graph: &Deadlock) -> Message {
        let explanation = self.own_explanation(graph);
        if unplaced(graph).next().is_none() {
            return explanation;
        }
        Message::catalog(
            catalog_key!("core.deadlock.explanation.unplaced"),
            &[("explanation", MessageValue::Message(Box::new(explanation)))],
        )
    }

    fn own_explanation(self, graph: &Deadlock) -> Message {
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
