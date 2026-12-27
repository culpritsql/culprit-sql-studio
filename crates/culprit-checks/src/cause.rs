//! What a finding is about, the same each time that somebody finds it.
//!
//! A finding's ID can name a query as its report does, and that changes with the hour. Here the statement itself takes
//! its place. Everything else that a check names in an ID, such as a table, a file or a limit, stays as it is.
//!
//! Several checks look at how much of the recorded work a statement did, each at another kind of work. Which of them
//! speaks for the statement changes with the hour, so to all of them it is one trouble.

use crate::refine::PortableFacts;
use culprit_model::{
    Result,
    cause::{CauseId, CauseIdentity, CauseSubject, SubjectId},
    finding::{CatalogObjectRef, Finding, SubjectKind},
    identity::NativeQueryIdentity,
    outlook::Outlook,
    workload::{QueryStat, family::StatementId},
};

/// The names of the query that a finding is about, without its hour.
#[derive(Clone, Copy, Debug)]
pub struct QueryNames<'a> {
    pub statement: Option<&'a StatementId>,
    pub native: Option<&'a NativeQueryIdentity>,
}

impl<'a, P, C, V, W> From<&'a QueryStat<P, C, V, W>> for QueryNames<'a> {
    fn from(query: &'a QueryStat<P, C, V, W>) -> Self {
        Self { statement: query.statement.as_ref(), native: query.native_identity.as_ref() }
    }
}

/// Where the things are that one capture is about, as telemetry IDs.
#[derive(Clone, Copy, Debug)]
pub struct Places<'a> {
    /// The database or the server that was judged.
    pub own: &'a str,
    /// The server that the database runs on, if it's known. Its other databases share what belongs to it.
    pub server: Option<&'a str>,
}

impl<'a> Places<'a> {
    pub fn of(self, of_the_server: bool) -> &'a str {
        self.server.filter(|_| of_the_server).unwrap_or(self.own)
    }
}

/// `query` finds a query of the report by its ID.
pub fn identify<'q, Facts: PortableFacts>(
    places: Places<'_>,
    finding: &Finding<Facts>,
    query: impl FnOnce(&str) -> Option<QueryNames<'q>>,
) -> Result<CauseIdentity> {
    let named = (finding.subject.kind == SubjectKind::Query).then(|| query(&finding.subject.name)).flatten();
    let subject = match &finding.facts.portable().outlook {
        Some(Outlook::SameThingAgain { thing, of_the_server, .. }) => SubjectId::of(places.of(*of_the_server), thing),
        _ => SubjectId::of(places.own, &subject(finding, named)),
    }?;
    let id = CauseId::of(&subject, &trouble(finding, named)?)?;
    Ok(CauseIdentity { subject, id })
}

/// The statement, if all that a finding says is how much of the recorded work it did. Two reports of one database compare
/// such findings by it, because another check can speak for the statement in the second one. A check gives the statement
/// with the facts, and the finding of a report has it in its case.
pub fn recorded_work<Facts: PortableFacts>(facts: &Facts) -> Option<&StatementId> {
    let given = facts.portable().recorded_statement.as_ref().map(|recorded| &recorded.statement.id);
    given.or_else(|| facts.case()?.recorded_statement())
}

fn subject<Facts: PortableFacts>(finding: &Finding<Facts>, query: Option<QueryNames<'_>>) -> CauseSubject {
    if let Some(id) = recorded_work(&finding.facts) {
        return CauseSubject::Statement { id: id.clone() };
    }
    let named = &finding.facts.portable().catalog_refs;
    let table = || {
        let (schema, name) = named.iter().find_map(CatalogObjectRef::table)?;
        Some(CauseSubject::Object { schema: schema.into(), name: name.into(), part: None })
    };
    let index = || {
        named.iter().find_map(|object| match object {
            CatalogObjectRef::Index { schema, table, index } => {
                Some(CauseSubject::Object { schema: schema.clone(), name: table.clone(), part: Some(index.clone()) })
            }
            _ => None,
        })
    };
    match finding.subject.kind {
        SubjectKind::Query => {
            // The samples of a server name a statement also where no query of the report has it.
            let sampled = finding.facts.portable().sampled_hour.as_ref().map(|hour| hour.statement.clone());
            let named = query.and_then(|query| query.statement.cloned());
            named.or(sampled).map(|id| CauseSubject::Statement { id })
        }
        SubjectKind::Table => table(),
        SubjectKind::Index => index().or_else(table),
        SubjectKind::Setting => Some(CauseSubject::Setting { name: finding.subject.name.clone() }),
        SubjectKind::Database | SubjectKind::Server => None,
    }
    // The finding's own ID then says which part of the database it is.
    .filter(CauseSubject::is_valid)
    .unwrap_or(CauseSubject::Database)
}

/// The finding's ID, with the query's place in it instead of the query's ID in this report.
fn trouble<Facts: PortableFacts>(finding: &Finding<Facts>, query: Option<QueryNames<'_>>) -> Result<String> {
    if recorded_work(&finding.facts).is_some() {
        return Ok("recorded-work".to_owned());
    }
    let id = finding.id.as_str().to_owned();
    let lasting = match query {
        Some(QueryNames { statement: Some(_), .. }) => "the statement".to_owned(),
        // Its source says nothing about the statement, so all that lasts is the source's own ID.
        Some(QueryNames { statement: None, native: Some(native) }) => native.digest()?.into_string(),
        _ => return Ok(id),
    };
    let subject = replace_whole(finding.id.subject_key(), &finding.subject.name, &lasting);
    Ok(format!("{}:{subject}", finding.check))
}

/// Query 8 isn't in `node-88`.
fn replace_whole(key: &str, name: &str, with: &str) -> String {
    let goes_on = |next: Option<char>| next.is_some_and(char::is_alphanumeric);
    let mut replaced = String::with_capacity(key.len());
    let mut done = 0;
    for (at, _) in key.match_indices(name).filter(|(_, found)| !found.is_empty()) {
        let after = at + name.len();
        if goes_on(key[..at].chars().next_back()) || goes_on(key[after..].chars().next()) {
            continue;
        }
        replaced.push_str(&key[done..at]);
        replaced.push_str(with);
        done = after;
    }
    replaced + &key[done..]
}

#[cfg(test)]
mod tests;
