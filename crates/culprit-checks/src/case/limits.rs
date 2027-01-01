//! Who and what has to go if a case is too large. It is counted, and the way from the head to who waited longest stays.
use super::{Case, DerivedParticipant, DerivedWaitEdge, Role, Statement, holders::most_held, looks};
use culprit_model::{
    Counter,
    i18n::{Message, MessageValue},
    message,
    plan::{DefinitionPayload, PayloadUnavailable},
    serialization::json_size,
};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedParticipants, DerivedStatement, MAX_PARTICIPANT_BYTES, MAX_PARTICIPANTS, MAX_SHARED_WAITS, MAX_WAIT_EDGES,
    has_room_for_text,
};
use std::cmp::Reverse;

impl Case {
    fn fits(&self) -> bool {
        json_size(&self.participants, MAX_PARTICIPANT_BYTES).is_ok()
    }

    /// Puts who matters most first, so that a reader who shows only a part leaves out the end. Then makes the case small
    /// enough to be saved, and says what it left out.
    pub(super) fn limit(&mut self) -> Vec<Message> {
        self.count_ends();
        self.give_waits_their_rows();
        let rows = looks::rows(&self.participants);
        let mut order: Vec<_> =
            self.participants.entries.iter().map(|entry| (self.rank(entry), entry.id().to_owned())).collect();
        order.sort_by_key(|(rank, _)| *rank);
        let mut order: Vec<String> = order.into_iter().map(|(_, id)| id).collect();
        self.keep(&mut order, MAX_PARTICIPANTS);
        self.participants.entries.sort_by_key(|entry| order.iter().position(|id| id == entry.id()));
        self.keep_telling_looks();
        for entry in &mut self.participants.entries {
            entry.roles.sort_by(|one, other| one.when.in_order(&other.when));
        }
        self.keep_edges(&order);
        self.keep_shared_waits();
        self.forget_rows(&rows);
        self.list_rows_once();
        shorten_long_texts(&mut self.participants);
        while !self.fits() && self.shorten(&order) {}
        while !self.fits() && order.len() > 1 {
            let fewer = order.len() - 1;
            self.keep(&mut order, fewer);
        }
        self.forget_end_counts_of_whole_lists();
        let case = &mut self.participants;
        // Some of those that the earlier answer left out can be the same ones, so a sum would count them twice.
        if let Some(before) = &self.before {
            case.omitted_entries = case.omitted_entries.max(before.omitted_entries);
            case.omitted_edges = case.omitted_edges.max(before.omitted_edges);
            case.omitted_shared_waits = case.omitted_shared_waits.max(before.omitted_shared_waits);
        }
        let is_cut = case.omitted_entries > 0 || case.omitted_edges > 0 || case.omitted_shared_waits > 0;
        let missing = is_cut.then(|| {
            message!(
                "view.synthesis.limit.participants",
                participants = MessageValue::Digits(case.omitted_entries.to_string()),
                waits = MessageValue::Digits(case.omitted_edges.to_string()),
                resources = MessageValue::Digits(case.omitted_shared_waits.to_string())
            )
        });
        let looks = case.omits_looks.then(|| message!("view.synthesis.limit.looks"));
        // A later reading can have brought a whole text for a short one.
        let mut texts = case.entries.iter_mut().flat_map(DerivedParticipant::texts_mut);
        case.shortens_texts &= texts.any(|sql| sql.is_cut());
        let texts = case.shortens_texts.then(|| message!("view.synthesis.limit.texts"));
        missing.into_iter().chain(looks).chain(texts).collect()
    }

    /// The lowest stays longest: the ends of the chains and who waited longest, then who blocks an affected session
    /// directly, then the rest of the way. Of two ends, the one that had more of what ran short comes first, and then the one
    /// that waited longer. Equals keep the order in which they were added.
    fn rank(&self, entry: &DerivedParticipant) -> (u8, Reverse<Option<Counter>>, Reverse<u64>) {
        let case = &self.participants;
        let affected = |entry: &&DerivedParticipant| entry.is_victim();
        let longest = case.entries.iter().filter(affected).min_by_key(|entry| Reverse(self.waited_ms(entry)));
        let blocks_affected = case
            .edges
            .iter()
            .any(|edge| edge.blocker_id() == Some(entry.id()) && case.get(&edge.waiter).as_ref().is_some_and(affected));
        let proves = entry.statements.iter().any(|known| {
            matches!(
                known,
                Statement::Responsible { .. }
                    | Statement::Disputed { .. }
                    | Statement::Supported { .. }
                    | Statement::InRing { .. }
                    | Statement::InLine { .. }
            )
        }) || !entry.narrowed.is_empty();
        let is_end = [Role::HeadBlocker, Role::LastKnownBlocker, Role::Holder, Role::Retainer]
            .iter()
            .any(|role| entry.is(*role));
        let waited_longest = longest.is_some_and(|longest| longest.id() == entry.id());
        let group = if is_end || waited_longest {
            0
        } else if blocks_affected {
            1
        } else if proves {
            2
        } else if entry.is(Role::IntermediateBlocker) || entry.is(Role::Contributor) {
            3
        } else if entry.is_victim() {
            4
        } else {
            5
        };
        // However many holders there are, the case is about the one who waited. So it stays beside the largest of them.
        let held = if waited_longest { case.entries.iter().filter_map(most_held).max() } else { most_held(entry) };
        (group, Reverse(held), Reverse(self.waited_ms(entry)))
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

    /// An edge matters as much as the less important of its two ends, and most if a proof is about it.
    fn keep_edges(&mut self, order: &[String]) {
        let case = &mut self.participants;
        let (proving, telling) = (looks::waits_that_prove(case), looks::waits_that_tell(case));
        let place = |id: &str| order.iter().position(|kept| kept == id);
        let rank = |edge: &DerivedWaitEdge| place(&edge.waiter).max(edge.blocker_id().and_then(place));
        let edges = std::mem::take(&mut case.edges).into_iter().enumerate();
        let mut edges: Vec<_> = edges.filter(|(at, _)| proving.contains(at) || telling.contains(at)).collect();
        let listed = edges.len();
        edges.sort_by_key(|(at, edge)| (!proving.contains(at), rank(edge)));
        edges.truncate(MAX_WAIT_EDGES);
        case.omitted_edges = add(case.omitted_edges, listed - edges.len());
        edges.sort_by_key(|(_, edge)| rank(edge));
        case.edges = edges.into_iter().map(|(_, edge)| edge).collect();
    }

    fn keep_shared_waits(&mut self) {
        let case = &mut self.participants;
        case.shared_waits = looks::telling_counts(std::mem::take(&mut case.shared_waits));
        let before = case.shared_waits.len();
        case.shared_waits.sort_by_key(|wait| Reverse(looks::waiters(wait)));
        case.shared_waits.truncate(MAX_SHARED_WAITS);
        case.omitted_shared_waits = add(case.omitted_shared_waits, before - case.shared_waits.len());
    }

    /// Cuts the text of the least important participant that has one, its longest first. When everybody has only the
    /// beginning, those go as well. A statement that is responsible, or one of the few that can be, is the last to go.
    fn shorten(&mut self, order: &[String]) -> bool {
        let mut texts = Vec::new();
        for entry in &mut self.participants.entries {
            let place = order.iter().position(|kept| kept == entry.id());
            let statements = entry.statements.iter_mut().flat_map(|statement| {
                let matters = matches!(statement, Statement::Responsible { .. } | Statement::Disputed { .. });
                statement.texts_mut().map(move |sql| (matters, sql))
            });
            let narrowed = entry.narrowed.iter_mut().flat_map(|narrowing| &mut narrowing.statements);
            for (matters, sql) in
                statements.chain(narrowed.flat_map(DerivedStatement::texts_mut).map(|sql| (true, sql)))
            {
                if let DefinitionPayload::Available { text, .. } = sql {
                    texts.push(((!matters, text.len() > BEGINNING_BYTES, place, text.len()), sql));
                }
            }
        }
        let Some(((_, is_long, ..), sql)) = texts.into_iter().max_by_key(|(rank, _)| *rank) else { return false };
        if is_long {
            sql.cut_to(BEGINNING_BYTES);
            self.participants.shortens_texts = true;
        } else {
            leave_in_original(sql);
        }
        true
    }
}

/// So much is left of a text that has no room. A person recognizes the statement by it, and its hash finds the rest.
const BEGINNING_BYTES: usize = 1024;

fn shorten_long_texts(case: &mut DerivedParticipants) {
    for sql in case.entries.iter_mut().flat_map(DerivedParticipant::texts_mut) {
        if !has_room_for_text(sql) {
            sql.cut_to(BEGINNING_BYTES);
            case.shortens_texts = true;
        }
    }
}

/// Makes room for everybody who took part: nobody is left out for the length of a text. The longest is cut first.
pub(crate) fn shorten_texts(case: &mut DerivedParticipants) {
    shorten_long_texts(case);
    while json_size(case, MAX_PARTICIPANT_BYTES).is_err() {
        let texts = case.entries.iter_mut().flat_map(DerivedParticipant::texts_mut);
        let known = texts.filter_map(|sql| match &*sql {
            DefinitionPayload::Available { text, .. } => Some((text.len(), sql)),
            DefinitionPayload::Unavailable { .. } => None,
        });
        let longest = known.max_by_key(|(bytes, _)| *bytes).filter(|(bytes, _)| *bytes > BEGINNING_BYTES);
        let Some((_, sql)) = longest else { return };
        sql.cut_to(BEGINNING_BYTES);
        case.shortens_texts = true;
    }
}

/// The text stays in the row that is linked beside it, and what is saved says so. Refusing it would cost the whole case.
fn leave_in_original(sql: &mut DefinitionPayload) {
    *sql = DefinitionPayload::Unavailable { reason: PayloadUnavailable::KeptInOriginal };
}

fn add(count: u32, more: usize) -> u32 {
    count.saturating_add(u32::try_from(more).unwrap_or(u32::MAX))
}
