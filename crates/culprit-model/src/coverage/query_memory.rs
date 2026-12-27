//! What a read lacks about who had the memory for queries while a request waited for it.
use super::UnreadAnswer;
use crate::{
    Counter, NativeIdentity,
    i18n::{Message, MessageValue},
    message,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum QueryMemoryGap {
    /// The server didn't show who had any.
    Unread(UnreadAnswer),
    Unlisted(UnlistedQueryMemory),
}

/// The rows don't show everybody who had memory.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnlistedQueryMemory {
    /// Whom the server did count, for each queue in which a listed request waits.
    pub counted: Vec<UnlistedReservations>,
    /// The server had even more of them than the read may list, so each number is the least that there were.
    pub at_least: bool,
    /// The login sees only its own database, and others can share the memory.
    pub others_are_hidden: bool,
    /// Why the server didn't say in which queue each of them was. The queues then follow from something else that it says.
    pub unread_queues: Option<UnreadAnswer>,
}

/// Requests with memory of one queue that the server counted and the rows don't show.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnlistedReservations {
    /// Only requests in the same queue compete for memory.
    pub queue: NativeIdentity,
    pub requests: u32,
    pub reserved_bytes: Counter,
    /// Nobody of them had more.
    pub most_each: Counter,
}

impl UnlistedReservations {
    /// `None` if there are none.
    pub fn of(queue: &NativeIdentity, reserved_bytes: impl IntoIterator<Item = Counter>) -> Option<Self> {
        let none =
            Self { queue: queue.clone(), requests: 0, reserved_bytes: Counter::new(0), most_each: Counter::new(0) };
        let all = reserved_bytes.into_iter().fold(none, |all, one| Self {
            requests: all.requests.saturating_add(1),
            reserved_bytes: Counter::new(all.reserved_bytes.get().saturating_add(one.get())),
            most_each: all.most_each.max(one),
            ..all
        });
        (all.requests > 0).then_some(all)
    }

    fn message(&self, at_least: bool) -> Message {
        let (count, size) = (self.requests, MessageValue::Bytes(self.reserved_bytes.get() as f64));
        if at_least {
            message!("collection.unlisted_query_memory.at_least", count = count, size = size)
        } else {
            let most = MessageValue::Bytes(self.most_each.get() as f64);
            message!("collection.unlisted_query_memory", count = count, size = size, most = most)
        }
    }
}

impl UnlistedQueryMemory {
    /// `None` if nobody is missing.
    pub fn gap(self) -> Option<QueryMemoryGap> {
        let has_gap =
            self.at_least || self.others_are_hidden || self.unread_queues.is_some() || !self.counted.is_empty();
        has_gap.then_some(QueryMemoryGap::Unlisted(self))
    }
}

impl QueryMemoryGap {
    /// Those with memory of this queue whom the server counted and the rows don't show.
    pub fn unlisted_in(&self, queue: &NativeIdentity) -> Option<&UnlistedReservations> {
        match self {
            Self::Unread(_) => None,
            Self::Unlisted(unlisted) => unlisted.counted.iter().find(|counted| counted.queue == *queue),
        }
    }

    /// Whether there were more than the server listed.
    pub fn is_least(&self) -> bool {
        matches!(self, Self::Unlisted(unlisted) if unlisted.at_least)
    }

    /// What nobody knows about this queue. About every queue, if none is given.
    pub fn message(&self, queue: Option<&NativeIdentity>) -> Option<Message> {
        let said = match self {
            Self::Unread(why) => vec![why.message(message!("collection.unread_query_memory"))],
            Self::Unlisted(unlisted) => {
                let counted =
                    unlisted.counted.iter().filter(|counted| queue.is_none_or(|queue| counted.queue == *queue));
                let hidden = unlisted.others_are_hidden.then(|| message!("collection.hidden_query_memory"));
                let unread = unlisted.unread_queues.as_ref();
                let unread = unread.map(|why| why.message(message!("collection.unread_query_memory")));
                let counted = counted.map(|counted| counted.message(unlisted.at_least));
                unread.into_iter().chain(counted).chain(hidden).collect()
            }
        };
        (!said.is_empty()).then(|| Message::paragraph(said))
    }

    pub(super) fn is_valid(&self) -> bool {
        match self {
            Self::Unread(unread) => unread.is_valid(),
            Self::Unlisted(unlisted) => {
                let is_valid = |one: &UnlistedReservations| {
                    one.queue.is_valid() && one.requests > 0 && one.most_each <= one.reserved_bytes
                };
                unlisted.clone().gap().is_some()
                    && unlisted.counted.iter().all(is_valid)
                    && unlisted.unread_queues.as_ref().is_none_or(UnreadAnswer::is_valid)
            }
        }
    }
}

#[cfg(test)]
mod tests;
