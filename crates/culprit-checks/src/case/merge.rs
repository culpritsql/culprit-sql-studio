//! A later reading adds to a case or makes it stronger. It never takes back what an earlier one saw: if both can't be
//! right, both stay, each with its time.
use super::{
    Case, DerivedActor, DerivedParticipant, DerivedParticipants, DerivedWaitEdge, ResponsiblePart, Role, Statement,
    fits_its_roles, heads_waited_for_nobody,
    history::{found_another, strengthen},
    holders, invalid, may_be_head, ring, waited_at,
};
use culprit_model::{
    Result,
    derived_diagnosis::{DerivedLockBasis, DerivedWaitBasis},
    plan::DefinitionPayload,
};
use culprit_protocol::{
    activity::{CodeContent, CodePhase, RequestCode},
    derived_diagnosis::participants::{
        DerivedNarrowing, DerivedPartProof, DerivedRelation, DerivedRolesAt, DerivedSighting, DerivedStatement,
        DerivedStatementProof, DerivedUnprovenAt, DerivedWaitBlocker, DerivedWhen, ResponsibleStatement,
    },
};
use std::collections::{BTreeMap, BTreeSet};

impl Case {
    /// Adds what a later reading of the same case found, whoever put it together.
    pub fn merge(&mut self, mut later: DerivedParticipants) -> Result<()> {
        let is_sound =
            |entry: &DerivedParticipant| fits_its_roles(entry) && heads_waited_for_nobody(entry, &later.edges);
        if !later.entries.iter().all(is_sound) {
            return Err(invalid());
        }
        ring::judge(&mut later);
        let mut ids = BTreeMap::new();
        for entry in later.entries {
            let before = entry.id().to_owned();
            ids.insert(before, self.join(entry)?);
        }
        let renamed = |id: &str| ids.get(id).cloned().ok_or_else(invalid);
        for mut edge in later.edges {
            edge.waiter = renamed(&edge.waiter)?;
            if let DerivedWaitBlocker::Participant { id } = &mut edge.blocker {
                *id = renamed(id)?;
            }
            self.join_edge(edge)?;
        }
        for wait in later.shared_waits {
            self.share(wait)?;
        }
        for part in later.parts {
            let part = match part.proof() {
                DerivedPartProof::RanAsParticipant { participant, when } => {
                    let proof =
                        DerivedPartProof::RanAsParticipant { participant: renamed(participant)?, when: when.clone() };
                    part.proven_by(proof)?
                }
                _ => part,
            };
            self.join_part(part)?;
        }
        self.name_prepared()?;
        self.settle();
        self.drop_innocent_parts();
        // Both may have left out the same ones, so their sum could count one twice.
        let case = &mut self.participants;
        case.omitted_entries = case.omitted_entries.max(later.omitted_entries);
        case.omitted_edges = case.omitted_edges.max(later.omitted_edges);
        case.omitted_shared_waits = case.omitted_shared_waits.max(later.omitted_shared_waits);
        case.misses_waiters |= later.misses_waiters;
        case.omits_looks |= later.omits_looks;
        case.shortens_texts |= later.shortens_texts;
        if let Some(line) = later.small_holders {
            self.keep_small_holders(line);
        }
        later.counted_ends.into_iter().for_each(|counted| self.keep_end_count(counted));
        Ok(())
    }

    /// What a new reading changes about what was known before.
    pub(super) fn settle(&mut self) {
        self.turn_waiting_heads();
        self.close_gaps();
    }

    pub(super) fn drop_innocent_parts(&mut self) {
        let responsible: Vec<bool> =
            self.participants.parts.iter().map(|part| self.worker_may_be_responsible(part)).collect();
        let mut responsible = responsible.into_iter();
        self.participants.parts.retain(|_| responsible.next().unwrap_or_default());
    }

    /// One reading saw it wait for nobody, another saw it wait at that same moment. So it isn't known to be the head.
    fn turn_waiting_heads(&mut self) {
        let edges = &self.participants.edges;
        let mut turned = Vec::new();
        for (entry, participant) in self.participants.entries.iter().enumerate() {
            for (at, DerivedRolesAt { when, roles }) in participant.roles.iter().enumerate() {
                let waited = roles.contains(&Role::IntermediateBlocker) || waited_at(participant, when, edges);
                if roles.contains(&Role::HeadBlocker) && (waited || !may_be_head(participant, when, edges)) {
                    turned.push((entry, at, if waited { Role::IntermediateBlocker } else { Role::LastKnownBlocker }));
                }
            }
        }
        for (entry, at, role) in turned {
            let entry = &mut self.participants.entries[entry];
            entry.roles[at].roles.remove(&Role::HeadBlocker);
            entry.roles[at].roles.insert(role);
            let id = entry.id().to_owned();
            self.disagree_about(id);
        }
    }

    /// A proof answers why there was none, and only for the times for which it counts.
    fn close_gaps(&mut self) {
        let is_open = |entry: &DerivedParticipant, when: &DerivedWhen| {
            let known = self.known_at(entry, when, Role::Holder);
            known.proven.is_empty() && known.disputed.is_empty()
        };
        let entries = self.participants.entries.iter();
        let open: Vec<Vec<DerivedUnprovenAt>> = entries
            .map(|entry| {
                let gaps = entry.unproven.iter().map(|gap| {
                    let when = gap.when.iter().filter(|when| is_open(entry, when)).cloned().collect();
                    DerivedUnprovenAt { reason: gap.reason.clone(), when }
                });
                gaps.filter(|gap| !gap.when.is_empty()).collect()
            })
            .collect();
        for (entry, open) in self.participants.entries.iter_mut().zip(open) {
            entry.unproven = open;
        }
    }

    fn disagree_about(&mut self, id: String) {
        if !self.disagreements.contains(&id) {
            self.disagreements.push(id);
        }
    }

    pub(super) fn join(&mut self, entry: DerivedParticipant) -> Result<String> {
        let entries = &self.participants.entries;
        let mut same = (0..entries.len()).filter(|at| is_same(&entries[*at], &entry));
        // A session that runs several requests at once can be meant with any of them.
        let (Some(at), None) = (same.next(), same.next()) else { return self.participants.add(entry) };
        let known = &mut self.participants.entries[at];
        let disagrees = absorb(known, entry)?;
        let id = known.id().to_owned();
        if disagrees {
            self.disagree_about(id.clone());
        }
        Ok(id)
    }

    pub(super) fn join_edge(&mut self, edge: DerivedWaitEdge) -> Result<()> {
        match self.participants.edges.iter_mut().find(|known| is_same_edge(known, &edge)) {
            Some(known) => absorb_edge(known, edge),
            None => return self.participants.connect(edge),
        }
        Ok(())
    }

    pub(super) fn join_part(&mut self, part: ResponsiblePart) -> Result<()> {
        match self.participants.parts.iter_mut().find(|known| is_same_part(known, &part)) {
            Some(known) => *known = joined_part(known, &part)?,
            None => return self.participants.blame(part),
        }
        Ok(())
    }
}

/// What one reading doesn't know contradicts nothing.
pub(super) fn agree<T: PartialEq>(one: &Option<T>, other: &Option<T>) -> bool {
    one.as_ref().zip(other.as_ref()).is_none_or(|(one, other)| one == other)
}

fn fill<T>(known: &mut Option<T>, later: Option<T>) {
    if known.is_none() {
        *known = later;
    }
}

pub(super) fn add_new<T: Clone + PartialEq>(known: &mut Vec<T>, later: &[T]) {
    for one in later {
        if !known.contains(one) {
            known.push(one.clone());
        }
    }
}

fn is_same(one: &DerivedParticipant, other: &DerivedParticipant) -> bool {
    match (&one.actor, &other.actor) {
        (Some(one), Some(other)) => is_same_actor(one, other),
        (None, None) => one.statements.iter().any(|statement| {
            let identity = &statement.statement().identity;
            identity.is_some() && other.statements.iter().any(|other| other.statement().identity == *identity)
        }),
        _ => false,
    }
}

fn is_same_actor(one: &DerivedActor, other: &DerivedActor) -> bool {
    if one == other {
        return one.is_identified();
    }
    let transaction = |actor: &DerivedActor| actor.key().and_then(|key| key.transaction.clone());
    one.session().is_some()
        && one.session() == other.session()
        && agree(&member(one), &member(other))
        && agree(&one.request(), &other.request())
        && agree(&transaction(one), &transaction(other))
}

/// The server on which a shared session was read.
fn member(actor: &DerivedActor) -> Option<&str> {
    match actor {
        DerivedActor::Shared { member_id, .. } => Some(member_id),
        DerivedActor::Activity(_) | DerivedActor::WaitOwner(_) => None,
    }
}

/// How much it says: only a session, or its row, or its request, and on which server it was read.
fn detail(entry: &DerivedParticipant) -> u8 {
    let Some(actor) = &entry.actor else { return 0 };
    1 + u8::from(actor.key().is_some()) + 2 * u8::from(actor.request().is_some()) + u8::from(member(actor).is_some())
}

/// Whether the two readings disagree about one and the same moment. That a session waits now and was the head before is a
/// change, and both hold.
pub(super) fn absorb(known: &mut DerivedParticipant, later: DerivedParticipant) -> Result<bool> {
    if detail(&later) > detail(known) {
        known.actor = later.actor;
    }
    let mut clashes = false;
    for at in later.roles {
        // An unknown time is the same as no other, but what was said of it needn't be said twice.
        if known.roles.contains(&at) {
            continue;
        }
        match known.roles.iter_mut().find(|known| known.when.is_same(&at.when)) {
            Some(known) => clashes |= add_roles(&mut known.roles, at.roles),
            None => known.roles.push(at),
        }
    }
    for sighting in later.sightings {
        match known.sightings.iter_mut().find(|known| fits(known, &sighting)) {
            Some(same) => {
                if same.evidence != sighting.evidence {
                    add_new(&mut known.evidence, std::slice::from_ref(&sighting.evidence));
                }
                absorb_sighting(same, sighting);
            }
            None => {
                clashes |= known.sightings.iter().any(|known| known.observed_at == sighting.observed_at);
                known.sightings.push(sighting);
            }
        }
    }
    for statement in later.statements {
        add_statement(&mut known.statements, statement);
    }
    for narrowing in later.narrowed {
        match known.narrowed.iter_mut().find(|known| is_same_narrowing(known, &narrowing)) {
            Some(known) => {
                known.checked = known.checked.max(narrowing.checked);
                known.shown_by = match (known.shown_by, narrowing.shown_by) {
                    (Some(known), Some(later)) => Some(stronger_basis(known, later)),
                    (known, later) => known.or(later),
                };
                add_new(&mut known.relations, &narrowing.relations);
                add_new(&mut known.evidence, &narrowing.evidence);
            }
            None => known.narrowed.push(narrowing),
        }
    }
    // A reading that shows it answers why no other one did.
    let is_shown = !known.sightings.is_empty() || !matches!(known.actor, Some(DerivedActor::WaitOwner(_)));
    known.unseen = match (known.unseen.take(), later.unseen) {
        (Some(known), Some(later)) => Some(known.or_better(later)),
        (known, later) => known.or(later),
    }
    .filter(|_| !is_shown);
    for gap in later.unproven {
        // A later try for the same time knows more.
        for known in known.unproven.iter_mut().filter(|known| known.reason != gap.reason) {
            known.when.retain(|when| !gap.when.contains(when));
        }
        known.unproven.retain(|known| !known.when.is_empty());
        match known.unproven.iter_mut().find(|known| known.reason == gap.reason) {
            Some(known) => add_new(&mut known.when, &gap.when),
            None => known.unproven.push(gap),
        }
    }
    fill(&mut known.client, later.client);
    fill(&mut known.client_library, later.client_library);
    fill(&mut known.client_process_id, later.client_process_id);
    add_new(&mut known.evidence, &later.evidence);
    Ok(clashes)
}

/// What two readings of one time saw it do. Whether they disagree: somebody who waits isn't the head.
fn add_roles(known: &mut BTreeSet<Role>, later: BTreeSet<Role>) -> bool {
    known.extend(later);
    if known.contains(&Role::HeadBlocker) {
        known.remove(&Role::LastKnownBlocker);
    }
    known.contains(&Role::IntermediateBlocker) && known.remove(&Role::HeadBlocker)
}

fn is_same_narrowing(one: &DerivedNarrowing, other: &DerivedNarrowing) -> bool {
    let names = |narrowing: &DerivedNarrowing| -> Vec<_> {
        narrowing.statements.iter().map(|statement| statement.identity.clone()).collect()
    };
    one.object == other.object
        && names(one) == names(other)
        && names(one).iter().all(Option::is_some)
        && (one.shown_by == other.shown_by || are_of_one_time(&one.relations, &other.relations))
}

/// A stronger proof for one time makes none for another.
fn are_of_one_time(one: &[DerivedRelation], other: &[DerivedRelation]) -> bool {
    let covers = |one: &[DerivedRelation], other: &[DerivedRelation]| {
        other.iter().all(|other| one.iter().any(|relation| relation.when.is_same(&other.when)))
    };
    covers(one, other) && covers(other, one)
}

/// The same moment, and nothing that both readings know differs. How long something took may differ: one of them looked a
/// little later.
fn fits(one: &DerivedSighting, other: &DerivedSighting) -> bool {
    let wait = one.wait.as_ref().zip(other.wait.as_ref()).is_none_or(|(one, other)| {
        agree(&one.wait_type, &other.wait_type)
            && (one.resources.is_empty() || other.resources.is_empty() || one.resources == other.resources)
    });
    let transaction = one.transaction.as_ref().zip(other.transaction.as_ref()).is_none_or(|(one, other)| {
        agree(&one.id, &other.id) && agree(&one.began, &other.began) && agree(&one.open_count, &other.open_count)
    });
    one.observed_at == other.observed_at
        && agree(&one.waited, &other.waited)
        && agree(&one.state, &other.state)
        && agree(&one.native_state, &other.native_state)
        && agree(&one.command, &other.command)
        && agree(&one.database, &other.database)
        && wait
        && transaction
}

fn absorb_sighting(known: &mut DerivedSighting, later: DerivedSighting) {
    fill(&mut known.waited, later.waited);
    fill(&mut known.state, later.state);
    fill(&mut known.native_state, later.native_state);
    fill(&mut known.command, later.command);
    fill(&mut known.database, later.database);
    known.elapsed_ms = known.elapsed_ms.max(later.elapsed_ms);
    known.last_request_started_ms = known.last_request_started_ms.max(later.last_request_started_ms);
    known.last_request_ended_ms = known.last_request_ended_ms.max(later.last_request_ended_ms);
    known.logged_in_ms = known.logged_in_ms.max(later.logged_in_ms);
    known.reserved_memory_bytes = known.reserved_memory_bytes.max(later.reserved_memory_bytes);
    known.held = holders::more_of(known.held.take(), later.held);
    match (&mut known.wait, later.wait) {
        (Some(known), Some(later)) => {
            fill(&mut known.wait_type, later.wait_type);
            if known.resources.is_empty() {
                known.resources = later.resources;
            }
            known.elapsed_ms = known.elapsed_ms.max(later.elapsed_ms);
        }
        (known, later) => fill(known, later),
    }
    known.waiters = match (known.waiters, later.waiters) {
        (Some(known), Some(later)) => Some(known.and(later)),
        (known, later) => known.or(later),
    };
    match (&mut known.transaction, later.transaction) {
        (Some(known), Some(later)) => {
            fill(&mut known.id, later.id);
            fill(&mut known.began, later.began);
            fill(&mut known.open_count, later.open_count);
            known.age_ms = known.age_ms.max(later.age_ms);
            known.log_bytes = known.log_bytes.max(later.log_bytes);
        }
        (known, later) => fill(known, later),
    }
}

/// Zero for what is only context, or what waited: neither becomes the cause by itself.
fn strength(statement: &Statement) -> u8 {
    match statement {
        Statement::Suffered { .. } | Statement::Previous { .. } | Statement::Current { .. } => 0,
        Statement::InRing { .. } | Statement::InLine { .. } => 1,
        Statement::Supported { .. } => 2,
        Statement::Disputed { .. } | Statement::Responsible { .. } => 3,
    }
}

/// The same statement, with nothing that contradicts it. What waited stays apart from what may be responsible. When each
/// reading saw it is said beside the session, so one that runs for an hour is listed once.
fn is_same_statement(known: &Statement, later: &Statement) -> bool {
    if known == later {
        return true;
    }
    let (one, other) = (known.statement(), later.statement());
    let fits = match (known, later) {
        // The dispute about one wait doesn't touch what is proven for another.
        (Statement::Responsible { .. }, Statement::Disputed { .. })
        | (Statement::Disputed { .. }, Statement::Responsible { .. }) => false,
        (Statement::Responsible { statement }, Statement::Responsible { statement: other })
        | (Statement::Disputed { statement, .. }, Statement::Disputed { statement: other, .. }) => {
            statement.proof() == other.proof()
                || (both_proofs(statement.proof(), other.proof()).is_some()
                    && are_of_one_time(statement.relations(), other.relations()))
        }
        (
            Statement::Suffered { .. } | Statement::Current { .. },
            Statement::Suffered { .. } | Statement::Current { .. },
        )
        | (Statement::Previous { .. }, Statement::Previous { .. }) => true,
        // Whoever takes part in a ring waits as well, and so does whoever stands in line.
        (Statement::InRing { .. } | Statement::InLine { .. }, Statement::Suffered { .. })
        | (Statement::Suffered { .. }, Statement::InRing { .. } | Statement::InLine { .. }) => true,
        (Statement::Suffered { .. }, _) | (_, Statement::Suffered { .. }) => false,
        // The part in a ring or in a line and the blame for another wait are two answers about the same statement, and both
        // stay. So do the ring and the line.
        (
            Statement::InRing { .. } | Statement::InLine { .. },
            Statement::Supported { .. } | Statement::Responsible { .. } | Statement::Disputed { .. },
        )
        | (
            Statement::Supported { .. } | Statement::Responsible { .. } | Statement::Disputed { .. },
            Statement::InRing { .. } | Statement::InLine { .. },
        )
        | (Statement::InRing { .. }, Statement::InLine { .. })
        | (Statement::InLine { .. }, Statement::InRing { .. }) => false,
        // A reason for one time and a proof for another are two answers about the same statement, and both stay.
        (
            Statement::Supported { support, .. },
            Statement::Responsible { statement } | Statement::Disputed { statement, .. },
        )
        | (
            Statement::Responsible { statement } | Statement::Disputed { statement, .. },
            Statement::Supported { support, .. },
        ) => {
            let is_proven = |when| statement.relations().iter().any(|relation| relation.when.is_same(when));
            support.iter().flat_map(|reason| &reason.relations).all(|relation| is_proven(&relation.when))
        }
        _ => strength(known) + strength(later) > 0,
    };
    let codes = one.code.as_ref().zip(other.code.as_ref());
    let hashes = one.query_hash.as_ref().zip(other.query_hash.as_ref());
    let is_in_one_code = codes.is_some_and(|(one, _)| one.is_identified());
    let is_named = one.identity.is_some() || is_in_one_code || hashes.is_some();
    fits && is_named
        && one.identity == other.identity
        && hashes.is_none_or(|(one, other)| one == other)
        && codes.is_none_or(|(one, other)| is_same_code(one, other))
        && !differ(&one.sql, &other.sql)
        && !one.history.as_ref().zip(other.history.as_ref()).is_some_and(|(one, other)| found_another(one, other))
}

/// One proof for both readings, if they prove the same. A lock can be shown in two ways.
fn both_proofs(one: &DerivedStatementProof, other: &DerivedStatementProof) -> Option<DerivedStatementProof> {
    match (one, other) {
        (
            DerivedStatementProof::StatementTransaction { basis: one },
            DerivedStatementProof::StatementTransaction { basis: other },
        ) => Some(DerivedStatementProof::StatementTransaction { basis: stronger_basis(*one, *other) }),
        _ => (one == other).then(|| one.clone()),
    }
}

/// What the server listed is stronger than what somebody concluded.
fn stronger_basis(one: DerivedLockBasis, other: DerivedLockBasis) -> DerivedLockBasis {
    if one == other { one } else { DerivedLockBasis::ServerListed }
}

/// Two texts that were both read and aren't the same in what both show. A cut one can be the beginning of another.
pub(super) fn differ(one: &DefinitionPayload, other: &DefinitionPayload) -> bool {
    let begins = |cut: &DefinitionPayload, longer: &DefinitionPayload| {
        cut.is_cut() && read_text(cut).zip(read_text(longer)).is_some_and(|(cut, text)| text.starts_with(cut))
    };
    one.is_available() && other.is_available() && one != other && !begins(one, other) && !begins(other, one)
}

/// What there is of a text, without a sign that it's cut.
fn read_text(sql: &DefinitionPayload) -> Option<&str> {
    match sql {
        DefinitionPayload::Available { text, .. } => Some(text),
        DefinitionPayload::Unavailable { .. } => None,
    }
}

fn is_same_code(one: &RequestCode, other: &RequestCode) -> bool {
    one.identity == other.identity && !one.batch().zip(other.batch()).is_some_and(|(one, other)| differ(one, other))
}

/// What can't be joined stays apart, so nothing gets lost.
pub(super) fn add_statement(known: &mut Vec<Statement>, later: Statement) {
    let same = known.iter_mut().find(|known| is_same_statement(known, &later));
    match same.and_then(|same| Some((joined(same.clone(), later.clone())?, same))) {
        Some((joined, same)) => *same = joined,
        None => known.push(later),
    }
}

/// The stronger of the two, with everything that the other one knows.
fn joined(known: Statement, later: Statement) -> Option<Statement> {
    // What waited at one moment is more than what ran at another.
    let waited = matches!((&known, &later), (Statement::Current { .. }, Statement::Suffered { .. }));
    let (stronger, weaker) =
        if waited || strength(&later) > strength(&known) { (later, known) } else { (known, later) };
    let more = weaker.statement().clone();
    Some(match stronger {
        Statement::Suffered { statement } => Statement::Suffered { statement: with_details(statement, more) },
        Statement::Current { statement } => Statement::Current { statement: with_details(statement, more) },
        Statement::Previous { statement } => Statement::Previous { statement: with_details(statement, more) },
        Statement::InRing { statement, mut relations } => {
            if let Statement::InRing { relations: rings, .. } = &weaker {
                add_new(&mut relations, rings);
            }
            Statement::InRing { statement: with_details(statement, more), relations }
        }
        Statement::InLine { statement, mut relations } => {
            if let Statement::InLine { relations: lines, .. } = &weaker {
                add_new(&mut relations, lines);
            }
            Statement::InLine { statement: with_details(statement, more), relations }
        }
        Statement::Supported { statement, mut support } => {
            if let Statement::Supported { support: reasons, .. } = weaker {
                for reason in reasons {
                    match support.iter_mut().find(|known| known.why == reason.why) {
                        Some(known) => add_new(&mut known.relations, &reason.relations),
                        None => support.push(reason),
                    }
                }
            }
            Statement::Supported { statement: with_details(statement, more), support }
        }
        Statement::Disputed { statement: proven, mut against } => {
            if let Statement::Disputed { against: others, .. } = &weaker {
                add_new(&mut against, others);
            }
            Statement::Disputed { statement: joined_proofs(&proven, &weaker)?, against }
        }
        Statement::Responsible { statement } => {
            Statement::Responsible { statement: joined_proofs(&statement, &weaker)? }
        }
    })
}

fn joined_proofs(proven: &ResponsibleStatement, weaker: &Statement) -> Option<ResponsibleStatement> {
    let mut relations = proven.relations().to_vec();
    let mut evidence = proven.evidence().to_vec();
    let mut proof = proven.proof().clone();
    if let Statement::Responsible { statement } | Statement::Disputed { statement, .. } = weaker {
        proof = both_proofs(&proof, statement.proof())?;
        // Both count for the same times. What only the weaker one was seen with doesn't show the stronger one.
        if proof != *proven.proof() {
            relations.clear();
        }
        if proof == *statement.proof() {
            add_new(&mut relations, statement.relations());
        }
        add_new(&mut evidence, statement.evidence());
    }
    let statement = with_details(proven.statement().clone(), weaker.statement().clone());
    ResponsibleStatement::new(statement.identity.clone()?, statement, relations, proof, evidence).ok()
}

fn with_details(mut known: DerivedStatement, later: DerivedStatement) -> DerivedStatement {
    let is_better = !known.sql.is_available() || worth_of_text(&later) > worth_of_text(&known);
    known.code = match (known.code.take(), later.code) {
        (Some(known), Some(later)) => Some(fuller_code(known, later)),
        (known, later) => known.or(later),
    };
    fill(&mut known.query_hash, later.query_hash);
    fill(&mut known.history_name, later.history_name);
    fill(&mut known.object, later.object);
    fill(&mut known.inner_lock, later.inner_lock);
    if is_better && later.sql.is_available() {
        (known.sql, known.text_from) = (later.sql, later.text_from);
        known.observed_at = later.observed_at.or(known.observed_at);
    } else {
        fill(&mut known.observed_at, later.observed_at);
    }
    match (&mut known.history, later.history) {
        (Some(known), Some(later)) => strengthen(known, later),
        (known, later) => fill(known, later),
    }
    known
}

/// A whole text is worth more than a cut one, and a cut one that shows more is worth more than its beginning. After that, one
/// that was read for this case is worth more than the same one from an earlier read. It is in the row of the look that read
/// it.
fn worth_of_text(statement: &DerivedStatement) -> (Option<usize>, bool) {
    (shown_bytes(&statement.sql), statement.text_from.is_none())
}

/// How much of the statement a text shows. A whole one shows more than any other, and a missing one the least.
pub(super) fn shown_bytes(sql: &DefinitionPayload) -> Option<usize> {
    read_text(sql).map(|text| if sql.is_cut() { text.len() } else { usize::MAX })
}

/// The reading that says more about the code. If it doesn't know why no statement was named, the other one may.
fn fuller_code(known: RequestCode, later: RequestCode) -> RequestCode {
    let detail = |code: &RequestCode| match &code.content {
        CodeContent::Unknown => 0,
        CodeContent::Module { name: None, .. } => 1,
        CodeContent::Batch { text } if !text.is_available() => 1,
        CodeContent::Module { .. } | CodeContent::Batch { .. } => 2,
    };
    let (mut fuller, other) = if detail(&later) > detail(&known) { (later, known) } else { (known, later) };
    if fuller.phase == CodePhase::Unknown {
        fuller.phase = other.phase;
    }
    fuller
}

/// How it is known doesn't matter: the server can name the blocker of a wait whose two locks were read as well.
fn is_same_edge(one: &DerivedWaitEdge, other: &DerivedWaitEdge) -> bool {
    one.waiter == other.waiter
        && one.blocker == other.blocker
        && one.observed_at == other.observed_at
        && agree(&one.wait_type, &other.wait_type)
        && agree(&one.mode, &other.mode)
        && agree(&one.held_mode, &other.held_mode)
        && agree(&one.resource, &other.resource)
        && agree(&one.object, &other.object)
        && agree(&one.index, &other.index)
        && agree(&one.object_kind, &other.object_kind)
        && agree(&one.being_changed, &other.being_changed)
}

fn strength_of(basis: DerivedWaitBasis) -> u8 {
    match basis {
        DerivedWaitBasis::OnlyCandidate => 0,
        DerivedWaitBasis::Concluded => 1,
        DerivedWaitBasis::EngineReported => 2,
        DerivedWaitBasis::LockPair => 3,
        DerivedWaitBasis::DeadlockReport => 4,
    }
}

fn absorb_edge(known: &mut DerivedWaitEdge, later: DerivedWaitEdge) {
    if strength_of(later.basis) > strength_of(known.basis) {
        known.basis = later.basis;
    }
    fill(&mut known.wait_type, later.wait_type);
    fill(&mut known.mode, later.mode);
    fill(&mut known.held_mode, later.held_mode);
    fill(&mut known.resource, later.resource);
    fill(&mut known.object, later.object);
    fill(&mut known.index, later.index);
    fill(&mut known.object_kind, later.object_kind);
    fill(&mut known.being_changed, later.being_changed);
    known.elapsed_ms = known.elapsed_ms.max(later.elapsed_ms);
    add_new(&mut known.evidence, &later.evidence);
}

/// The same part with the same proof, whatever else each reading knew of it.
fn is_same_part(one: &ResponsiblePart, other: &ResponsiblePart) -> bool {
    one.kind() == other.kind()
        && one.name() == other.name()
        && one.worker() == other.worker()
        && (one.worker().is_some() || one.proof() == other.proof())
        && agree(&one.identity(), &other.identity())
        && agree(&one.object(), &other.object())
        && agree(&one.value(), &other.value())
}

fn joined_part(known: &ResponsiblePart, later: &ResponsiblePart) -> Result<ResponsiblePart> {
    let mut evidence = known.evidence().to_vec();
    add_new(&mut evidence, later.evidence());
    let identity = known.identity().or(later.identity());
    let (object, value) = (known.object().or(later.object()), known.value().or(later.value()));
    let mut proof = known.proof().clone();
    if let (DerivedPartProof::RanAsParticipant { when, .. }, DerivedPartProof::RanAsParticipant { when: worked, .. }) =
        (&mut proof, later.proof())
    {
        add_new(when, worked);
    }
    let mut part = ResponsiblePart::new(known.kind(), known.name(), proof, evidence)?;
    if let Some(identity) = identity {
        part = part.identified(identity.clone())?;
    }
    if let Some(object) = object {
        part = part.on(object)?;
    }
    if let Some(value) = value {
        part = part.at(value)?;
    }
    match known.used().or(later.used()) {
        Some(used) => part.reached(used),
        None => Ok(part),
    }
}
