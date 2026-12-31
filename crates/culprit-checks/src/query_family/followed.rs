//! Which statement of an hour is which one of the hours before.
//!
//! An hour names its statements by what it knows itself. The next one can have a text that was missing, or miss one that
//! was there. Everything that goes on from hour to hour, such as a finding or an incident, uses the ID from here.
use super::recorded::can_be_one_statement;
use culprit_model::{
    Digest, Result,
    error_detail::CollectionStop,
    locate_error,
    workload::family::{FollowedAs, StatementId},
};
use std::collections::{BTreeMap, BTreeSet};

/// What the hours before know about statements, and how each of them was followed last.
#[derive(Default)]
pub struct KnownStatements(BTreeMap<StatementId, FollowedAs>);

impl KnownStatements {
    /// The newest hour comes first. All of them name their statements by the same rules as this one.
    pub fn of(earlier: impl IntoIterator<Item = (StatementId, FollowedAs)>) -> Self {
        let mut known = BTreeMap::new();
        for (id, followed) in earlier {
            known.entry(id).or_insert(followed);
        }
        Self(known)
    }

    fn goes_on_as(&self, id: &StatementId, read: &[&StatementId]) -> FollowedAs {
        // The same read has the text of one query and not of the other, so they can be two statements.
        if read.iter().any(|other| says_more(other, id)) {
            return FollowedAs::OneOfSeveral;
        }
        let known = self.0.iter().filter(|(other, _)| *other == id || says_more(other, id));
        match different(known.map(|(_, followed)| followed))[..] {
            [] => FollowedAs::Statement { id: self.known_by_less(id, read).unwrap_or(id).clone() },
            [only] => only.clone(),
            _ => FollowedAs::OneOfSeveral,
        }
    }

    /// What the hours before call this statement because they didn't have its text. `None` if that can be another one.
    fn known_by_less(&self, id: &StatementId, read: &[&StatementId]) -> Option<&StatementId> {
        let known = self.0.iter().filter(|(other, _)| says_more(id, other));
        let known = different(known.map(|(_, followed)| followed));
        let [FollowedAs::Statement { id: before }] = known[..] else { return None };
        let is_another = |other: &StatementId| can_be(other, before) && !can_be(other, id);
        let is_certain = can_be(before, id)
            && !read.iter().any(|other| says_more(id, other))
            && !read.iter().copied().chain(self.0.keys()).any(is_another);
        is_certain.then_some(before)
    }
}

/// How each statement of one read goes on. `read` also has those that the read doesn't list.
///
/// A hash without a text joins a statement only if it can't be another one. Two texts never join.
pub fn follow(read: &[&StatementId], known: &KnownStatements) -> BTreeMap<StatementId, FollowedAs> {
    read.iter().map(|&id| (id.clone(), known.goes_on_as(id, read))).collect()
}

fn different<'a>(followed: impl Iterator<Item = &'a FollowedAs>) -> Vec<&'a FollowedAs> {
    followed.collect::<BTreeSet<_>>().into_iter().collect()
}

/// Whether nobody can tell these two apart by their hash alone.
pub(crate) fn shares_hash(one: &StatementId, other: &StatementId) -> bool {
    let has_hash = |id: &StatementId| !matches!(id, StatementId::Text { .. });
    has_hash(one) && has_hash(other) && can_be_one_statement(one, other, false)
}

fn can_be(one: &StatementId, other: &StatementId) -> bool {
    one == other || can_be_one_statement(one, other, true)
}

fn says_more(one: &StatementId, other: &StatementId) -> bool {
    let known = |id: &StatementId| match id {
        StatementId::HashAndText { schema, .. } => (true, schema.is_some()),
        StatementId::HashOnly { schema, .. } => (false, schema.is_some()),
        StatementId::Text { .. } => (true, true),
    };
    known(one) > known(other) && can_be_one_statement(one, other, true)
}

pub(crate) fn hash(id: &StatementId) -> Option<&str> {
    match id {
        StatementId::HashAndText { hash, .. } | StatementId::HashOnly { hash, .. } => Some(hash),
        StatementId::Text { .. } => None,
    }
}

pub(crate) fn has_text(id: &StatementId) -> bool {
    !matches!(id, StatementId::HashOnly { .. })
}

/// Names a statement in the ID of what goes on from hour to hour. Two statements never have the same.
pub fn subject_key(id: &StatementId, followed: &FollowedAs) -> Result<String> {
    let (id, is_certain) = match followed {
        FollowedAs::Statement { id } => (id, true),
        FollowedAs::OneOfSeveral => (id, false),
    };
    let hash = hash(id).unwrap_or("text");
    let digest = Digest::json(&(id, is_certain)).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
    Ok(format!("{hash}-{}", &digest.as_str()[..DIGEST_PART]))
}

/// Statements with the same hash are few.
const DIGEST_PART: usize = 16;

#[cfg(test)]
mod tests;
