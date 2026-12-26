//! Which requests a read of query memory describes when the server has more of them than the read takes. Such a queue
//! comes up exactly in a shortage, and an answer about a part of it is better than none.
use culprit_model::{
    Counter, NativeIdentity, StateSourceCoverage,
    coverage::{CostliestPart, QueryMemoryGap, SourcePart, UnlistedQueryMemory, UnlistedReservations},
    i18n::Message,
    message,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

/// The list has a few small columns, so it may be this much longer than what the read describes in full.
const LISTED_PER_DESCRIBED: usize = 25;

/// The IDs of a session and of its request.
pub type RequestNumber = (i64, i64);

/// One request that has or awaits query memory.
pub struct Reservation {
    pub request: RequestNumber,
    /// Only those with the same one compete for memory.
    pub resource: Option<NativeIdentity>,
    pub granted_kibibytes: u64,
    /// SQL Server gives it memory next.
    pub is_next: bool,
}

/// Those whom the read describes, and how many others there were.
pub struct Choice {
    pub requests: BTreeSet<RequestNumber>,
    /// What each of them had, by the queue.
    left_out: BTreeMap<Option<NativeIdentity>, Vec<Counter>>,
    /// The list ended at its limit, so there are more.
    ended_early: bool,
}

pub fn listed_at_most(described: usize) -> usize {
    described * LISTED_PER_DESCRIBED
}

impl Choice {
    /// The first of `asked` is the request of the incident, and the others are named in the question. They stay in any
    /// case, also if the list doesn't have them. Then come the heads of the queues, and then those with the most memory.
    pub fn of(asked: &[RequestNumber], mut listed: Vec<Reservation>, described: usize) -> Self {
        let ended_early = listed.len() > listed_at_most(described);
        listed.truncate(listed_at_most(described));
        let own = asked.first().and_then(|asked| listed.iter().find(|row| row.request == *asked));
        let own = own.and_then(|row| row.resource.clone());
        // The IDs decide between equals, so two reads of the same rows describe the same ones.
        listed.sort_by_key(|row| (!row.is_next, Reverse(row.granted_kibibytes), row.request));
        let mut requests = asked.iter().copied().take(described).collect::<BTreeSet<_>>();
        let mut left_out = BTreeMap::new();
        for row in listed {
            let competes = own.is_none() || row.resource == own;
            if requests.contains(&row.request) || competes && requests.len() < described && requests.insert(row.request)
            {
                continue;
            }
            let reserved = Counter::new(row.granted_kibibytes.saturating_mul(1024));
            left_out.entry(row.resource).or_insert_with(Vec::new).push(reserved);
        }
        Self { requests, left_out, ended_early }
    }

    /// How much of the resource the read has, or of all of them. A request that ended after the list was made is in neither
    /// number.
    pub fn part(&self, read: u32, resource: Option<&NativeIdentity>) -> Option<SourcePart> {
        let left_out = match resource {
            Some(_) => self.left_out.get(&resource.cloned()).map_or(0, Vec::len),
            None => self.left_out.values().map(Vec::len).sum(),
        };
        let left_out = left_out as u64;
        let part = CostliestPart { read: read.into(), of: u64::from(read) + left_out };
        if self.ended_early {
            Some(SourcePart::CostliestOfMore(part))
        } else {
            (left_out > 0).then_some(SourcePart::Costliest(part))
        }
    }

    /// The same for a read of the whole database.
    pub fn words(&self, read: u32) -> Option<Message> {
        match self.part(read, None)? {
            SourcePart::Costliest(part) => Some(words(part, false)),
            SourcePart::CostliestOfMore(part) => Some(words(part, true)),
            _ => None,
        }
    }

    /// Those who had memory and aren't described.
    pub fn unlisted(&self) -> Option<QueryMemoryGap> {
        let counted = self.left_out.iter().filter_map(|(queue, reserved)| {
            UnlistedReservations::of(queue.as_ref()?, reserved.iter().copied().filter(|reserved| reserved.get() > 0))
        });
        let counted = counted.collect();
        let at_least = self.ended_early;
        UnlistedQueryMemory { counted, at_least, others_are_hidden: false, unread_queues: None }.gap()
    }
}

/// What a person reads about those who aren't described.
pub fn left_out(coverage: &StateSourceCoverage) -> Option<Message> {
    coverage.costliest.map(|part| words(part, coverage.has_more_than_listed()))
}

fn words(part: CostliestPart, at_least: bool) -> Message {
    let (read, of) = (part.read as usize, part.of as usize);
    if at_least {
        message!("view.request_memory.limit.left_out.at_least", read = read, of = of)
    } else {
        message!("view.request_memory.limit.left_out", read = read, of = of)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool(id: &str) -> Option<NativeIdentity> {
        Some(NativeIdentity::new(id))
    }

    fn waiting(session: i64) -> Reservation {
        Reservation { request: (session, 0), resource: pool("2"), granted_kibibytes: 0, is_next: false }
    }

    fn sessions(choice: &Choice) -> Vec<i64> {
        choice.requests.iter().map(|request| request.0).collect()
    }

    /// Four of nine have room, and the asked request has no memory and the highest ID.
    fn queue() -> Vec<Reservation> {
        let mut listed = (51..=59).rev().map(waiting).collect::<Vec<_>>();
        listed.iter_mut().find(|row| row.request.0 == 55).unwrap().is_next = true;
        listed.iter_mut().find(|row| row.request.0 == 57).unwrap().granted_kibibytes = 4096;
        listed
    }

    #[test]
    fn those_of_the_question_the_next_in_the_queue_and_the_most_memory_have_room_first() {
        let choice = Choice::of(&[(59, 0), (58, 0)], queue(), 4);
        assert_eq!(sessions(&choice), [55, 57, 58, 59]);
        assert_eq!(choice.part(4, pool("2").as_ref()), Some(SourcePart::Costliest(CostliestPart { read: 4, of: 9 })));
        assert_eq!(sessions(&Choice::of(&[(59, 0), (58, 0)], queue(), 1)), [59], "the incident is about this one");
    }

    #[test]
    fn equals_are_chosen_by_session_and_request_whatever_the_order_of_the_rows() {
        let mut listed = (51..=59).map(waiting).collect::<Vec<_>>();
        listed.push(Reservation { request: (52, 1), ..waiting(52) });
        let chosen = |listed| Choice::of(&[(59, 0)], listed, 4).requests;
        let expected = BTreeSet::from([(51, 0), (52, 0), (52, 1), (59, 0)]);
        let mut reversed = (51..=59).rev().map(waiting).collect::<Vec<_>>();
        reversed.insert(3, Reservation { request: (52, 1), ..waiting(52) });
        assert_eq!((chosen(listed), chosen(reversed)), (expected.clone(), expected));
    }

    #[test]
    fn only_those_with_the_same_resource_take_room_or_count() {
        let mut listed = queue();
        listed.extend((71..=79).map(|session| Reservation {
            resource: pool("3"),
            granted_kibibytes: 1 << 20,
            ..waiting(session)
        }));
        let choice = Choice::of(&[(59, 0)], listed, 4);
        assert_eq!(sessions(&choice), [51, 55, 57, 59]);
        assert_eq!(choice.part(4, pool("2").as_ref()), Some(SourcePart::Costliest(CostliestPart { read: 4, of: 9 })));
        assert_eq!(choice.part(4, None), Some(SourcePart::Costliest(CostliestPart { read: 4, of: 18 })));
    }

    #[test]
    fn a_request_that_ended_after_the_list_was_made_is_neither_described_nor_left_out() {
        let choice = Choice::of(&[(59, 0)], queue(), 4);
        let part = CostliestPart { read: 2, of: 7 };
        assert_eq!(choice.part(2, pool("2").as_ref()), Some(SourcePart::Costliest(part)), "two of the four have ended");
        let choice = Choice::of(&[(59, 0)], queue(), 9);
        assert_eq!(choice.part(8, pool("2").as_ref()), None, "nobody was left out");
    }

    #[test]
    fn a_list_that_ends_at_its_limit_keeps_the_asked_request_and_says_at_least() {
        let limit = listed_at_most(4);
        let listed = |rows: usize| (1000..1000 + rows as i64).map(waiting).collect::<Vec<_>>();
        let of = |rows, resource: Option<&NativeIdentity>| Choice::of(&[(59, 0)], listed(rows), 4).part(4, resource);
        let most = CostliestPart { read: 4, of: limit as u64 + 1 };
        assert_eq!(
            of(limit, pool("2").as_ref()),
            Some(SourcePart::Costliest(most)),
            "three of the list, and the asked one"
        );
        assert_eq!(of(limit + 1, pool("2").as_ref()), Some(SourcePart::CostliestOfMore(most)));
        let unknown = CostliestPart { read: 4, of: 4 };
        assert_eq!(of(limit + 1, pool("3").as_ref()), Some(SourcePart::CostliestOfMore(unknown)));
        assert!(Choice::of(&[(59, 0)], listed(limit + 1), 4).requests.contains(&(59, 0)));
    }

    #[test]
    fn the_words_say_how_many_there_were() {
        let said = |at_least| words(CostliestPart { read: 200, of: 5000 }, at_least).render();
        assert!(said(false).starts_with("5,000 requests had query memory or waited"), "{}", said(false));
        assert!(said(true).starts_with("At least 5,000 requests had query memory or waited"), "{}", said(true));
        assert!(said(false).contains("only 200 of them"), "{}", said(false));
    }
}
