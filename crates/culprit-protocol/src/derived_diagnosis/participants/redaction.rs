//! What a published case shows. Names, numbers and the server's own words stay, and values from the customer's data go.
//!
//! Every field is named here. A new one doesn't compile until somebody has decided about it.
use super::{
    DerivedParticipant, DerivedParticipants, DerivedRelation, DerivedSharedWait, DerivedSighting, DerivedSightingWait,
    DerivedUnprovenAt, DerivedWaitBlocker, DerivedWaitEdge, DerivedWaitResource, resources::close_words,
};
use culprit_model::{
    dialect::grammar::GrammarProfile, plan::deadlock::disclosure, plan::sanitize_deadlock_identifier, redact::public,
};

impl DerivedParticipants {
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        let Self {
            entries,
            edges,
            shared_waits,
            parts,
            omitted_entries,
            omitted_edges,
            omitted_shared_waits,
            small_holders,
            counted_ends,
            misses_waiters,
            omits_looks,
            shortens_texts,
        } = self;
        public((omitted_entries, omitted_edges, omitted_shared_waits, small_holders, counted_ends));
        public((misses_waiters, omits_looks, shortens_texts));
        entries.iter_mut().for_each(|entry| entry.redact(grammar));
        edges.iter_mut().for_each(|edge| edge.redact(grammar));
        shared_waits.iter_mut().for_each(|wait| wait.redact(grammar));
        parts.iter_mut().for_each(|part| part.redact(grammar));
    }
}

/// A table, an index or a procedure. What is no name can be anything.
pub(super) fn keep_name(name: &mut Option<String>, grammar: &GrammarProfile) {
    *name = name.take().and_then(|name| sanitize_deadlock_identifier(&name, grammar));
}

impl DerivedParticipant {
    fn redact(&mut self, grammar: &GrammarProfile) {
        self.hide_secrets();
        let Self {
            id,
            actor,
            roles,
            sightings,
            unseen,
            statements,
            narrowed,
            unproven,
            client,
            client_library,
            client_process_id,
            evidence,
        } = self;
        public((id, actor, roles, unseen, client, client_library, client_process_id, evidence));
        sightings.iter_mut().for_each(DerivedSighting::redact);
        statements.iter_mut().for_each(|statement| statement.redact(grammar));
        narrowed.iter_mut().for_each(|narrowing| narrowing.redact(grammar));
        for DerivedUnprovenAt { reason, when } in unproven {
            public(when);
            reason.redact();
        }
    }
}

impl DerivedRelation {
    pub(super) fn redact(&mut self) {
        let Self { when, request, transaction, held, said_in } = self;
        public((when, request, transaction, said_in));
        if let Some(held) = held {
            held.redact();
        }
    }
}

impl DerivedSighting {
    fn redact(&mut self) {
        let Self {
            observed_at,
            waited,
            state,
            native_state,
            command,
            database,
            elapsed_ms,
            last_request_started_ms,
            last_request_ended_ms,
            logged_in_ms,
            reserved_memory_bytes,
            held,
            wait,
            waiters,
            transaction,
            evidence,
        } = self;
        public((observed_at, waited, state, native_state, command, database, transaction, evidence));
        public((
            elapsed_ms,
            last_request_started_ms,
            last_request_ended_ms,
            logged_in_ms,
            reserved_memory_bytes,
            held,
            waiters,
        ));
        if let Some(DerivedSightingWait { wait_type, resources, elapsed_ms }) = wait {
            public((wait_type, resources, elapsed_ms));
        }
    }
}

impl DerivedWaitEdge {
    fn redact(&mut self, grammar: &GrammarProfile) {
        let Self {
            waiter,
            blocker,
            observed_at,
            wait_type,
            mode,
            held_mode,
            resource,
            object,
            index,
            object_kind,
            being_changed,
            elapsed_ms,
            basis,
            evidence,
        } = self;
        public((waiter, observed_at, wait_type, object_kind, being_changed, elapsed_ms, basis, evidence));
        match blocker {
            DerivedWaitBlocker::Participant { id } => public(id),
            DerivedWaitBlocker::Unknown { native_id, reason } => public((native_id, reason)),
        }
        // A graph can come from a text that somebody pasted, so its modes are only the known ones.
        let of_graph = matches!(resource, Some(DerivedWaitResource::GraphLock { .. }));
        for mode in [mode, held_mode].into_iter().flatten() {
            if of_graph {
                *mode = disclosure::lock_mode(mode).into();
            } else {
                close_words(mode);
            }
        }
        if let Some(resource) = resource {
            resource.redact();
        }
        keep_name(object, grammar);
        keep_name(index, grammar);
    }
}

impl DerivedSharedWait {
    fn redact(&mut self, grammar: &GrammarProfile) {
        let Self {
            observed_at,
            waited_for,
            object,
            object_seen_at,
            object_kind,
            being_changed,
            by_type,
            longest_ms,
            evidence,
        } = self;
        public((observed_at, waited_for, object_seen_at, object_kind, being_changed, by_type, longest_ms, evidence));
        keep_name(object, grammar);
    }
}
