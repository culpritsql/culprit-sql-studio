//! Two proofs that name different statements for one and the same wait. At most one of them can be right and nothing tells
//! which, so neither is confirmed and both stay named.
use super::{Case, DerivedParticipant, DerivedStatementProof, Statement, merge::add_statement, proves, words};
use culprit_model::{i18n::Message, message};
use culprit_protocol::derived_diagnosis::participants::{
    DerivedRelation, DerivedStatementIdentity, ResponsibleStatement,
};

/// A statement of the participant, a wait that its proof explains, and the statement that another proof names for it.
struct Rival {
    place: usize,
    relation: DerivedRelation,
    named: Vec<DerivedStatementIdentity>,
}

impl Case {
    /// What contradicts each other becomes disputed, but only for that wait: the same statement can stay proven for another
    /// one. Once two proofs were in dispute they stay it, even if a later answer no longer has both.
    pub(super) fn dispute_proofs(&mut self) {
        let rivals: Vec<Vec<Rival>> = self.participants.entries.iter().map(|entry| self.rivals(entry)).collect();
        for (entry, rivals) in self.participants.entries.iter_mut().zip(rivals) {
            divide(entry, &rivals);
        }
    }

    fn rivals(&self, entry: &DerivedParticipant) -> Vec<Rival> {
        let mut found = Vec::new();
        for (when, role) in entry.roles.iter().flat_map(|at| at.roles.iter().map(move |role| (&at.when, *role))) {
            let counting: Vec<_> = proofs(entry)
                .filter(|(_, proven)| proves(proven.proof(), role))
                .flat_map(|(place, proven)| {
                    let shown_for = proven.proof().shown_for();
                    let counts = move |relation: &&_| self.participants.counts_at(entry, relation, shown_for, when);
                    proven.relations().iter().filter(counts).map(move |relation| (place, proven, relation))
                })
                .collect();
            for (place, proven, relation) in &counting {
                let others = counting.iter().filter(|(_, other, about)| contradict((proven, relation), (other, about)));
                let named: Vec<_> = others.filter_map(|(_, other, _)| other.statement().identity.clone()).collect();
                if !named.is_empty() {
                    found.push(Rival { place: *place, relation: (*relation).clone(), named });
                }
            }
        }
        // A reading that comes again brings its proof again, and the dispute about that wait is known.
        for (place, proven) in proofs(entry) {
            for known in &entry.statements {
                let Statement::Disputed { statement, against } = known else { continue };
                if statement.statement().identity == proven.statement().identity {
                    let is_disputed = |relation: &&DerivedRelation| {
                        statement.relations().iter().any(|one| one.is_of_the_wait_of(relation))
                    };
                    let relations = proven.relations().iter().filter(is_disputed);
                    found.extend(relations.map(|relation| Rival {
                        place,
                        relation: relation.clone(),
                        named: against.clone(),
                    }));
                }
            }
        }
        found
    }

    /// Which statements are in dispute, once for each two of them.
    pub(super) fn disputes(&self) -> Vec<Message> {
        let mut told = Vec::new();
        for entry in &self.participants.entries {
            let mut pairs: Vec<(&DerivedStatementIdentity, &DerivedStatementIdentity)> = Vec::new();
            for known in &entry.statements {
                let Statement::Disputed { statement, against } = known else { continue };
                let Some(one) = &statement.statement().identity else { continue };
                for other in against {
                    if !pairs.contains(&(one, other)) && !pairs.contains(&(other, one)) {
                        pairs.push((one, other));
                    }
                }
            }
            told.extend(pairs.into_iter().map(|(one, other)| {
                let (one, other) = (words::named(entry, one), words::named(entry, other));
                message!("view.synthesis.limit.proofs_disagree", who = words::who(entry), one = one, other = other)
            }));
        }
        told
    }
}

fn proofs(entry: &DerivedParticipant) -> impl Iterator<Item = (usize, &ResponsibleStatement)> {
    entry.statements.iter().enumerate().filter_map(|(place, known)| match known {
        Statement::Responsible { statement } | Statement::Disputed { statement, .. } => Some((place, statement)),
        Statement::Suffered { .. }
        | Statement::Current { .. }
        | Statement::Previous { .. }
        | Statement::InRing { .. }
        | Statement::InLine { .. }
        | Statement::Supported { .. } => None,
    })
}

type Proof<'p> = (&'p ResponsibleStatement, &'p DerivedRelation);

/// A session can do work with several statements. Only one of them took what the others waited for, unless they waited for
/// several things.
fn contradict((one, wait): Proof<'_>, (other, about): Proof<'_>) -> bool {
    let is_work = |statement: &ResponsibleStatement| *statement.proof() == DerivedStatementProof::MeasuredWork;
    one.statement().identity != other.statement().identity
        && !is_work(one)
        && !is_work(other)
        && !wait.is_about_another_thing_than(about)
}

/// Takes the waits in dispute out of what is proven, and puts them beside it.
fn divide(entry: &mut DerivedParticipant, rivals: &[Rival]) {
    if rivals.is_empty() {
        return;
    }
    let mut divided: Vec<Statement> = Vec::new();
    for (place, known) in std::mem::take(&mut entry.statements).into_iter().enumerate() {
        let mine: Vec<&Rival> = rivals.iter().filter(|rival| rival.place == place).collect();
        let (proven, mut against) = match known {
            Statement::Responsible { statement } if !mine.is_empty() => (statement, Vec::new()),
            Statement::Disputed { statement, against } => (statement, against),
            other => {
                add_statement(&mut divided, other);
                continue;
            }
        };
        let was_disputed = !against.is_empty();
        for named in mine.iter().flat_map(|rival| &rival.named) {
            if !against.contains(named) {
                against.push(named.clone());
            }
        }
        let in_dispute =
            |relation: &DerivedRelation| was_disputed || mine.iter().any(|rival| rival.relation == *relation);
        let clear =
            proven.only_for(|relation| !in_dispute(relation)).map(|statement| Statement::Responsible { statement });
        let disputed = proven.only_for(in_dispute).map(|statement| Statement::Disputed { statement, against });
        clear.into_iter().chain(disputed).for_each(|statement| add_statement(&mut divided, statement));
    }
    entry.statements = divided;
}
