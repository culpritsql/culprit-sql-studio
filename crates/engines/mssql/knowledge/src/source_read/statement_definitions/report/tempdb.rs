//! Who kept space in tempdb, and what in the plan puts rows there.
use super::most_important;
use crate::source_read::named_statement::TemporaryShare;
use culprit_model::{
    Counter,
    i18n::{Message, MessageValue},
    message,
};
use culprit_mssql_portable::plan::ResourceNeed;

fn bytes(count: Counter) -> MessageValue {
    MessageValue::Bytes(count.get() as f64)
}

pub fn who(share: &TemporaryShare) -> Message {
    let (session, internal, user) = (&share.request.session.id, share.internal_bytes, share.user_bytes);
    match (internal.get(), user.get()) {
        (_, 0) => message!("view.statement_plans.space.internal", session = session, amount = bytes(internal)),
        (0, _) => message!("view.statement_plans.space.user", session = session, amount = bytes(user)),
        _ => message!(
            "view.statement_plans.space.both",
            session = session,
            internal = bytes(internal),
            user = bytes(user)
        ),
    }
}

/// Only what fits the kind of space that the task kept.
pub fn need(share: &TemporaryShare, need: &ResourceNeed) -> Vec<Message> {
    let mut words = Vec::new();
    if share.internal_bytes.get() > 0 {
        if let Some((steps, _)) = most_important(&need.in_tempdb) {
            words.push(message!("view.statement_plans.space.spools", steps = steps));
        }
        if let Some((steps, _)) = most_important(&need.in_memory) {
            words.push(message!("view.statement_plans.space.spills", steps = steps));
        }
    }
    if share.user_bytes.get() > 0 && !need.fills.is_empty() {
        words.push(message!("view.statement_plans.space.fills", tables = MessageValue::list(&need.fills)));
    }
    if words.is_empty() {
        words.push(message!("view.statement_plans.space.none"));
    }
    words
}
