//! A later reading adds to a case or makes it stronger. It never takes back what an earlier one saw: if both can't be
//! right, both stay, each with its time.
use super::{
    Case, DerivedActor, DerivedParticipant, DerivedParticipants, DerivedWaitEdge, ResponsiblePart, Role, Statement,
    fits_its_roles, invalid, may_be_head, proves,
};
use culprit_model::{
    Result,
    derived_diagnosis::{DerivedLockBasis, DerivedPlanLink, DerivedWaitBasis},
    plan::DefinitionPayload,
};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{CodeContent, CodePhase, RequestCode},
    derived_diagnosis::participants::{
        DerivedHistoryMatch as History, DerivedNarrowing, DerivedPartProof, DerivedSighting, DerivedStatement,
        DerivedStatementProof, DerivedWaitBlocker, ResponsibleStatement,
    },
};
use std::collections::BTreeMap;

impl Case {
    /// Adds what a later reading of the same case found, whoever put it together.
    pub fn merge(&mut self, later: DerivedParticipants) -> Result<()> {
        let is_sound = |entry: &DerivedParticipant| {
            fits_its_roles(entry) && (!entry.is(Role::HeadBlocker) || may_be_head(entry, &later.edges))
        };
        if !later.entries.iter().all(is_sound) {
            return Err(invalid());
        }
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
        self.turn_waiting_heads();
        for part in later.parts {
            let part = match part.worker().map(renamed).transpose()? {
                Some(participant) => with_proof(&part, DerivedPartProof::RanAsParticipant { participant })?,
                None => part,
            };
            self.join_part(part)?;
        }
        let responsible: Vec<bool> =
            self.participants.parts.iter().map(|part| self.worker_may_be_responsible(part)).collect();
        let mut responsible = responsible.into_iter();
        self.participants.parts.retain(|_| responsible.next().unwrap_or_default());
        // Both may have left out the same ones, so their sum could count one twice.
        let case = &mut self.participants;
        case.omitted_entries = case.omitted_entries.max(later.omitted_entries);
        case.omitted_edges = case.omitted_edges.max(later.omitted_edges);
        case.omitted_shared_waits = case.omitted_shared_waits.max(later.omitted_shared_waits);
        Ok(())
    }

    /// One reading saw it wait for nobody, another saw it wait at that same moment. So it isn't known to be the head.
    fn turn_waiting_heads(&mut self) {
        let mut turned = Vec::new();
        for entry in &mut self.participants.entries {
            if entry.is(Role::HeadBlocker) && !may_be_head(entry, &self.participants.edges) {
                entry.roles.remove(&Role::HeadBlocker);
                let waited = entry.sightings.iter().any(|sighting| sighting.waited == Some(true))
                    || self.participants.edges.iter().any(|edge| edge.waiter == entry.id());
                entry.roles.insert(if waited { Role::IntermediateBlocker } else { Role::LastKnownBlocker });
                turned.push(entry.id().to_owned());
            }
        }
        turned.into_iter().for_each(|id| self.disagree_about(id));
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
fn agree<T: PartialEq>(one: &Option<T>, other: &Option<T>) -> bool {
    one.as_ref().zip(other.as_ref()).is_none_or(|(one, other)| one == other)
}

fn fill<T>(known: &mut Option<T>, later: Option<T>) {
    if known.is_none() {
        *known = later;
    }
}

fn add_receipts(known: &mut Vec<DiagnosticEvidenceRef>, later: &[DiagnosticEvidenceRef]) {
    for receipt in later {
        if !known.contains(receipt) {
            known.push(receipt.clone());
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

/// Whether the two readings disagree: about who was the head, or about one and the same moment.
fn absorb(known: &mut DerivedParticipant, later: DerivedParticipant) -> Result<bool> {
    let turned = |one: &DerivedParticipant, other: &DerivedParticipant| {
        one.is(Role::HeadBlocker) && other.is(Role::IntermediateBlocker)
    };
    let turned = turned(known, &later) || turned(&later, known);
    if detail(&later) > detail(known) {
        known.actor = later.actor;
    }
    known.roles.extend(later.roles);
    if known.is(Role::HeadBlocker) {
        known.roles.remove(&Role::LastKnownBlocker);
    }
    let mut clashes = false;
    for sighting in later.sightings {
        add_receipts(&mut known.evidence, std::slice::from_ref(&sighting.evidence));
        match known.sightings.iter_mut().find(|known| fits(known, &sighting)) {
            Some(known) => absorb_sighting(known, sighting),
            None => {
                clashes |= known.sightings.iter().any(|known| known.observed_at == sighting.observed_at);
                known.sightings.push(sighting);
            }
        }
    }
    for statement in later.statements {
        match known.statements.iter_mut().find(|known| is_same_statement(known, &statement)) {
            Some(known) => *known = joined(known.clone(), statement)?,
            None => known.statements.push(statement),
        }
    }
    for narrowing in later.narrowed {
        match known.narrowed.iter_mut().find(|known| is_same_narrowing(known, &narrowing)) {
            Some(known) => {
                known.checked = known.checked.max(narrowing.checked);
                known.shown_by = match (known.shown_by, narrowing.shown_by) {
                    (Some(known), Some(later)) => Some(stronger_basis(known, later)),
                    (known, later) => known.or(later),
                };
                add_receipts(&mut known.evidence, &narrowing.evidence);
            }
            None => known.narrowed.push(narrowing),
        }
    }
    // A reading that shows it answers why no other one did.
    let is_shown = !known.sightings.is_empty() || !matches!(known.actor, Some(DerivedActor::WaitOwner(_)));
    known.unseen = known.unseen.or(later.unseen).filter(|_| !is_shown);
    known.unproven = later.unproven.or(known.unproven.take()).filter(|_| !is_proven(known));
    fill(&mut known.client, later.client);
    fill(&mut known.client_library, later.client_library);
    fill(&mut known.client_process_id, later.client_process_id);
    add_receipts(&mut known.evidence, &later.evidence);
    Ok(clashes || turned)
}

fn is_same_narrowing(one: &DerivedNarrowing, other: &DerivedNarrowing) -> bool {
    let names = |narrowing: &DerivedNarrowing| -> Vec<_> {
        narrowing.statements.iter().map(|statement| statement.identity.clone()).collect()
    };
    one.object == other.object && names(one) == names(other) && names(one).iter().all(Option::is_some)
}

/// Whether one of its statements is known to have what the others waited for.
fn is_proven(entry: &DerivedParticipant) -> bool {
    entry.statements.iter().any(|statement| {
        matches!(statement, Statement::Responsible { statement } if proves(statement.proof(), Role::Holder))
    })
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
    match (&mut known.transaction, later.transaction) {
        (Some(known), Some(later)) => {
            fill(&mut known.id, later.id);
            fill(&mut known.began, later.began);
            fill(&mut known.open_count, later.open_count);
            known.age_ms = known.age_ms.max(later.age_ms);
        }
        (known, later) => fill(known, later),
    }
}

/// Zero for what is only context, or what waited: neither becomes the cause by itself.
fn strength(statement: &Statement) -> u8 {
    match statement {
        Statement::Suffered { .. } | Statement::Previous { .. } | Statement::Current { .. } => 0,
        Statement::Supported { .. } => 1,
        Statement::Responsible { .. } => 2,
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
        (Statement::Responsible { statement }, Statement::Responsible { statement: other }) => {
            both_proofs(statement.proof(), other.proof()).is_some()
        }
        (
            Statement::Suffered { .. } | Statement::Current { .. },
            Statement::Suffered { .. } | Statement::Current { .. },
        )
        | (Statement::Previous { .. }, Statement::Previous { .. }) => true,
        (Statement::Suffered { .. }, _) | (_, Statement::Suffered { .. }) => false,
        _ => strength(known) + strength(later) > 0,
    };
    let codes = one.code.as_ref().zip(other.code.as_ref());
    let is_named = one.identity.is_some() || codes.is_some();
    fits && is_named
        && one.identity == other.identity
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

/// Two texts that were both read.
fn differ(one: &DefinitionPayload, other: &DefinitionPayload) -> bool {
    one.is_available() && other.is_available() && one != other
}

fn is_same_code(one: &RequestCode, other: &RequestCode) -> bool {
    one.identity == other.identity && !one.batch().zip(other.batch()).is_some_and(|(one, other)| differ(one, other))
}

/// Two readings that found it as different queries can't both be right, and neither is dropped.
fn found_another(one: &History, other: &History) -> bool {
    matches!((one, other), (History::Exact { query, .. }, History::Exact { query: other, .. }) if query != other)
}

/// The stronger of the two, with everything that the other one knows.
fn joined(known: Statement, later: Statement) -> Result<Statement> {
    // What waited at one moment is more than what ran at another.
    let waited = matches!((&known, &later), (Statement::Current { .. }, Statement::Suffered { .. }));
    let (stronger, weaker) =
        if waited || strength(&later) > strength(&known) { (later, known) } else { (known, later) };
    let more = weaker.statement().clone();
    Ok(match stronger {
        Statement::Suffered { statement } => Statement::Suffered { statement: with_details(statement, more) },
        Statement::Current { statement } => Statement::Current { statement: with_details(statement, more) },
        Statement::Previous { statement } => Statement::Previous { statement: with_details(statement, more) },
        Statement::Supported { statement, mut support } => {
            if let Statement::Supported { support: reasons, .. } = weaker {
                let new: Vec<_> = reasons.into_iter().filter(|reason| !support.contains(reason)).collect();
                support.extend(new);
            }
            Statement::Supported { statement: with_details(statement, more), support }
        }
        Statement::Responsible { statement: proven } => {
            let mut evidence = proven.evidence().to_vec();
            let mut proof = proven.proof().clone();
            if let Statement::Responsible { statement } = &weaker {
                add_receipts(&mut evidence, statement.evidence());
                proof = both_proofs(&proof, statement.proof()).ok_or_else(invalid)?;
            }
            let statement = with_details(proven.statement().clone(), more);
            let identity = statement.identity.clone().ok_or_else(invalid)?;
            let statement = ResponsibleStatement::new(identity, statement, proof, evidence)?;
            Statement::Responsible { statement }
        }
    })
}

fn with_details(mut known: DerivedStatement, later: DerivedStatement) -> DerivedStatement {
    known.code = match (known.code.take(), later.code) {
        (Some(known), Some(later)) => Some(fuller_code(known, later)),
        (known, later) => known.or(later),
    };
    fill(&mut known.query_hash, later.query_hash);
    fill(&mut known.history_name, later.history_name);
    fill(&mut known.object, later.object);
    fill(&mut known.observed_at, later.observed_at);
    // A text that was read for this case is worth more than the same one from an earlier read.
    let is_better = !known.sql.is_available() || (known.text_from.is_some() && later.text_from.is_none());
    if is_better && later.sql.is_available() {
        (known.sql, known.text_from) = (later.sql, later.text_from);
    }
    match (&mut known.history, later.history) {
        (Some(known), Some(later)) => strengthen(known, later),
        (known, later) => fill(known, later),
    }
    known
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

fn strengthen(known: &mut History, later: History) {
    let strength = |found: &History| match found {
        History::NoMatch { .. } => 0,
        History::Ambiguous { .. } => 1,
        History::Family { .. } => 2,
        History::Exact { .. } | History::Recorded { .. } => 3,
    };
    if let (History::Exact { plans, evidence, .. }, History::Exact { plans: more, evidence: receipts, .. }) =
        (&mut *known, &later)
    {
        for plan in more {
            match plans.iter_mut().find(|known| known.identity == plan.identity) {
                Some(known) if plan.link == DerivedPlanLink::Running => known.link = plan.link,
                Some(_) => {}
                None => plans.push(plan.clone()),
            }
        }
        add_receipts(evidence, receipts);
    } else if strength(&later) > strength(known) {
        *known = later;
    }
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

fn absorb_edge(known: &mut DerivedWaitEdge, later: DerivedWaitEdge) {
    if later.basis == DerivedWaitBasis::LockPair {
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
    add_receipts(&mut known.evidence, &later.evidence);
}

/// The same part with the same proof, whatever else each reading knew of it.
fn is_same_part(one: &ResponsiblePart, other: &ResponsiblePart) -> bool {
    one.kind() == other.kind()
        && one.name() == other.name()
        && one.proof() == other.proof()
        && agree(&one.identity(), &other.identity())
        && agree(&one.object(), &other.object())
        && agree(&one.value(), &other.value())
}

fn joined_part(known: &ResponsiblePart, later: &ResponsiblePart) -> Result<ResponsiblePart> {
    let mut evidence = known.evidence().to_vec();
    add_receipts(&mut evidence, later.evidence());
    let identity = known.identity().or(later.identity());
    let (object, value) = (known.object().or(later.object()), known.value().or(later.value()));
    let mut part = ResponsiblePart::new(known.kind(), known.name(), known.proof().clone(), evidence)?;
    if let Some(identity) = identity {
        part = part.identified(identity.clone())?;
    }
    if let Some(object) = object {
        part = part.on(object)?;
    }
    match value {
        Some(value) => part.at(value),
        None => Ok(part),
    }
}

fn with_proof(part: &ResponsiblePart, proof: DerivedPartProof) -> Result<ResponsiblePart> {
    let renamed = ResponsiblePart::new(part.kind(), part.name(), proof, part.evidence().to_vec())?;
    joined_part(&renamed, part)
}
