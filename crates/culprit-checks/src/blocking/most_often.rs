//! Which procedures a wait hit most often. Whoever waits is affected, and that says nothing about who caused the wait.
use super::taking_part::{SeenAt, waits_for};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
    request_code::CodeContent,
    wait_resources::ObservedWaitResource,
};
use culprit_protocol::activity::{ActivityLock, NativeSessionDetails, RequestPoint};
use std::cmp::Reverse;
use std::collections::BTreeMap;

const MAX_NAMED: usize = 3;

/// Counted from the rows of one poll. `None` if only one request waited, or if nobody knows the name of a procedure.
pub fn hit_most_often<N: NativeSessionDetails + Clone, L: ActivityLock + Clone>(
    seen: &SeenAt<'_, '_, RequestPoint<N, L>>,
    resource: &ObservedWaitResource,
) -> Option<Message> {
    let waiting = seen.index.by_key().values().filter(|row| waits_for(row, resource));
    let mut procedures = BTreeMap::<String, u32>::new();
    let mut all = 0_u32;
    // Somebody whose procedure isn't known, or whom the poll missed, can have run one of those that are named.
    let mut is_exact = seen.sees_every_waiter;
    for row in waiting {
        all = all.saturating_add(1);
        match seen.with_text(row).0.code.as_ref().map(|code| &code.content) {
            Some(CodeContent::Module { name: Some(name), .. }) => *procedures.entry(name.clone()).or_default() += 1,
            Some(CodeContent::Batch { .. }) => {}
            Some(CodeContent::Module { name: None, .. } | CodeContent::Unknown) | None => is_exact = false,
        }
    }
    if all < 2 || procedures.is_empty() {
        return None;
    }
    let mut most: Vec<_> = procedures.into_iter().collect();
    most.sort_by_key(|(_, waits)| Reverse(*waits));
    most.truncate(MAX_NAMED);
    let theirs: u32 = most.iter().map(|(_, waits)| waits).sum();
    let names: Vec<_> = most.into_iter().map(|(name, _)| name).collect();
    Some(message!(
        "view.blocking.summary.most_often",
        procedures = MessageValue::list(&names),
        exact = MessageValue::keyword(if is_exact { "yes" } else { "no" }),
        waits = MessageValue::Digits(theirs.to_string()),
        all = MessageValue::Digits(all.to_string())
    ))
}

#[cfg(test)]
mod tests;
