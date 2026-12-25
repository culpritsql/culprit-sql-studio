//! Who and what has to go if a case is too large. It is counted, and the way from the head to who waited longest stays.
use super::{Case, DerivedParticipant, DerivedWaitEdge, Role, Statement};
use culprit_model::{
    Counter,
    i18n::{Message, MessageValue},
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
};
use culprit_protocol::derived_diagnosis::{
    participants::{DerivedStatement, MAX_PARTICIPANT_BYTES, MAX_PARTICIPANTS, MAX_SHARED_WAITS, MAX_WAIT_EDGES},
    validation::leave_long_sql_in_original,
};
use std::cmp::Reverse;

impl Case {
    fn fits(&self) -> bool {
        json_size(&self.participants, MAX_PARTICIPANT_BYTES).is_ok()
    }

    /// Puts who matters most first, so that a reader who shows only a part leaves out the end. Then makes the case small
    /// enough to be saved, and says what it left out.
    pub(super) fn limit(&mut self) -> Option<Message> {
        let mut order: Vec<_> =
            self.participants.entries.iter().map(|entry| (self.rank(entry), entry.id().to_owned())).collect();
        order.sort_by_key(|(rank, _)| *rank);
        let mut order: Vec<String> = order.into_iter().map(|(_, id)| id).collect();
        self.keep(&mut order, MAX_PARTICIPANTS);
        self.participants.entries.sort_by_key(|entry| order.iter().position(|id| id == entry.id()));
        for entry in &mut self.participants.entries {
            entry.roles.sort_by(|one, other| one.when.until().cmp(&other.when.until()));
        }
        self.keep_edges(&order);
        self.keep_shared_waits();
        let texts = self.participants.entries.iter_mut().flat_map(DerivedParticipant::texts_mut);
        texts.for_each(leave_long_sql_in_original);
        while !self.fits() && self.shorten(&order) {}
        while !self.fits() && order.len() > 1 {
            let fewer = order.len() - 1;
            self.keep(&mut order, fewer);
        }
        let case = &self.participants;
        (case.omitted_entries > 0 || case.omitted_edges > 0 || case.omitted_shared_waits > 0).then(|| {
            message!(
                "view.synthesis.limit.participants",
                participants = MessageValue::Digits(case.omitted_entries.to_string()),
                waits = MessageValue::Digits(case.omitted_edges.to_string()),
                resources = MessageValue::Digits(case.omitted_shared_waits.to_string())
            )
        })
    }

    /// The lowest stays longest: the ends of the chains and who waited longest, then who blocks an affected session
    /// directly, then the rest of the way. Equals keep the order in which they were added.
    fn rank(&self, entry: &DerivedParticipant) -> (u8, Reverse<u64>) {
        let case = &self.participants;
        let affected = |entry: &&DerivedParticipant| entry.is(Role::Affected);
        let longest = case.entries.iter().filter(affected).min_by_key(|entry| Reverse(self.waited_ms(entry)));
        let blocks_affected = case
            .edges
            .iter()
            .any(|edge| edge.blocker_id() == Some(entry.id()) && case.get(&edge.waiter).as_ref().is_some_and(affected));
        let proves = entry
            .statements
            .iter()
            .any(|statement| matches!(statement, Statement::Responsible { .. } | Statement::Supported { .. }))
            || !entry.narrowed.is_empty();
        let is_end = [Role::HeadBlocker, Role::LastKnownBlocker, Role::Holder].iter().any(|role| entry.is(*role));
        let group = if is_end || longest.is_some_and(|longest| longest.id() == entry.id()) {
            0
        } else if blocks_affected {
            1
        } else if proves {
            2
        } else if entry.is(Role::IntermediateBlocker) || entry.is(Role::Contributor) {
            3
        } else if entry.is(Role::Affected) {
            4
        } else {
            5
        };
        (group, Reverse(self.waited_ms(entry)))
    }

    fn waited_ms(&self, entry: &DerivedParticipant) -> u64 {
        let edges = self.participants.edges.iter().filter(|edge| edge.waiter == entry.id());
        let waits = entry.sightings.iter().filter_map(|sighting| sighting.wait.as_ref()?.elapsed_ms);
        edges.filter_map(|edge| edge.elapsed_ms).chain(waits).max().map_or(0, Counter::get)
    }

    fn keep(&mut self, order: &mut Vec<String>, most: usize) {
        order.truncate(most);
        let kept = |id: &str| order.iter().any(|kept| kept == id);
        let case = &mut self.participants;
        let (entries, edges) = (case.entries.len(), case.edges.len());
        case.entries.retain(|entry| kept(entry.id()));
        case.edges.retain(|edge| kept(&edge.waiter) && edge.blocker_id().is_none_or(kept));
        case.parts.retain(|part| part.worker().is_none_or(kept));
        case.omitted_entries = add(case.omitted_entries, entries - case.entries.len());
        case.omitted_edges = add(case.omitted_edges, edges - case.edges.len());
    }

    /// An edge matters as much as the less important of its two ends.
    fn keep_edges(&mut self, order: &[String]) {
        let case = &mut self.participants;
        let before = case.edges.len();
        let place = |id: &str| order.iter().position(|kept| kept == id);
        let rank = |edge: &DerivedWaitEdge| place(&edge.waiter).max(edge.blocker_id().and_then(place));
        case.edges.sort_by_key(rank);
        case.edges.truncate(MAX_WAIT_EDGES);
        case.omitted_edges = add(case.omitted_edges, before - case.edges.len());
    }

    fn keep_shared_waits(&mut self) {
        let case = &mut self.participants;
        let before = case.shared_waits.len();
        case.shared_waits
            .sort_by_key(|wait| Reverse(wait.by_type.iter().map(|count| u64::from(count.waiters)).sum::<u64>()));
        case.shared_waits.truncate(MAX_SHARED_WAITS);
        case.omitted_shared_waits = add(case.omitted_shared_waits, before - case.shared_waits.len());
    }

    /// Leaves the text of the least important participant that has one in the row it comes from, its longest first. A
    /// statement that is responsible, or one of the few that can be, is the last to go.
    fn shorten(&mut self, order: &[String]) -> bool {
        let mut texts = Vec::new();
        for entry in &mut self.participants.entries {
            let place = order.iter().position(|kept| kept == entry.id());
            let statements = entry.statements.iter_mut().flat_map(|statement| {
                let matters = matches!(statement, Statement::Responsible { .. });
                statement.texts_mut().map(move |sql| (matters, sql))
            });
            let narrowed = entry.narrowed.iter_mut().flat_map(|narrowing| &mut narrowing.statements);
            for (matters, sql) in
                statements.chain(narrowed.flat_map(DerivedStatement::texts_mut).map(|sql| (true, sql)))
            {
                if let DefinitionPayload::Available { text, .. } = sql {
                    texts.push(((!matters, place, text.len()), sql));
                }
            }
        }
        let Some((_, sql)) = texts.into_iter().max_by_key(|(rank, _)| *rank) else { return false };
        *sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
        true
    }
}

fn add(count: u32, more: usize) -> u32 {
    count.saturating_add(u32::try_from(more).unwrap_or(u32::MAX))
}
