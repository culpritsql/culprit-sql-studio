//! What the digest of a statement says about it. The server makes the digest from the text without its values, and keeps
//! one row for each digest and default database.
use culprit_check_kit::recorded_statement::{
    CallLevel, FoundQueries, RecordedName, RecordedPlan, RecordedStatements, SeenRunning, StatementHash,
    StatementIdentity, TextKey,
};
use culprit_model::{NativePlanIdentity, workload::family::RecordedQuery};
use culprit_protocol::{CountedHistory, CountedNumbers, CountedSource};
use std::collections::BTreeMap;

/// The server makes a digest from the text alone, so it's still the same one after a restart.
pub static HOURS: CountedSource = CountedSource {
    name: crate::digest_history::MYSQL_DIGEST_CAPTURE,
    history: CountedHistory::of_server,
    numbers: CountedNumbers::SinceReadBefore,
};

pub struct DigestStatements;

impl RecordedStatements for DigestStatements {
    fn identify<'q>(&self, recorded: &RecordedQuery<'q>) -> Option<StatementIdentity<'q>> {
        let RecordedQuery { query, text, .. } = *recorded;
        Some(StatementIdentity {
            hash: StatementHash::OfText {
                hash: crate::workload::native_digest(&query.query_id).then_some(&query.query_id)?,
                // The same text means other tables in another default database, and the digest is still the same.
                schema: query.qualifiers.get("schema").map(String::as_str),
            },
            text_key: TextKey::NotKept,
            text,
            told_apart_by: BTreeMap::new(),
            object: None,
            object_lookup: None,
            level: CallLevel::NotRecorded,
        })
    }

    fn counted_source(&self) -> Option<&'static CountedSource> {
        Some(&HOURS)
    }

    fn find(&self, seen: &SeenRunning<'_>, recorded: &[RecordedName<'_>], complete: bool) -> FoundQueries {
        let Some(digest) = seen.query_hash.filter(|digest| crate::workload::native_digest(digest)) else {
            return FoundQueries::Unknown;
        };
        let places = |fits: &dyn Fn(&RecordedName<'_>) -> bool| -> Vec<usize> {
            recorded.iter().enumerate().filter(|(_, one)| fits(one)).map(|(place, _)| place).collect()
        };
        let schema =
            |one: &RecordedName<'_>| one.query.qualifiers.get("schema").is_some_and(|own| own == seen.database);
        let same = places(&|one| one.query.query_id == digest);
        let own = places(&|one| one.query.query_id == digest && schema(one));
        // A full digest table counts every further statement in one row without a digest.
        let has_all = complete && recorded.iter().all(|one| crate::workload::native_digest(&one.query.query_id));
        match (own.last(), same.is_empty()) {
            // Several reads can have brought the same row. Their last one counts.
            (Some(place), _) => FoundQueries::Exact(*place),
            (None, false) => FoundQueries::Family(same),
            (None, true) if has_all => FoundQueries::NoMatch,
            (None, true) => FoundQueries::Unknown,
        }
    }

    /// The server doesn't record which plans a digest had.
    fn plan_of<'p>(&self, _seen: &SeenRunning<'_>, _plan: &'p NativePlanIdentity) -> Option<RecordedPlan<'p>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, UtcInstant, workload::family::RecordedWork};

    const DIGEST: &str = "0123456789abcdef0123456789abcdef";

    fn hash<T>(query_id: &str, schema: Option<&str>, read: impl Fn(Option<StatementHash<'_>>) -> T) -> T {
        let qualifiers = schema.map(|schema| ("schema".to_owned(), schema.to_owned())).into_iter().collect();
        let query = NativeQueryIdentity { query_id: query_id.into(), qualifiers };
        let context = BTreeMap::new();
        let text = Some("UPDATE orders SET paid = ? WHERE id = ?");
        let work = RecordedWork::nothing();
        let recorded = RecordedQuery { query: &query, context: &context, text, plans: vec![], work };
        let identity = DigestStatements.identify(&recorded);
        assert!(identity.iter().all(|identity| identity.text == text && identity.text_key == TextKey::NotKept));
        read(identity.map(|identity| identity.hash))
    }

    #[test]
    fn the_hours_of_a_server_go_on_after_a_restart_and_belong_to_no_other_one() {
        use crate::{instance::resource, reads::Flavor};
        use culprit_protocol::SourcePartition;
        let read = |flavor, id: &str, start: &str| {
            let member = Some(resource(flavor, id).unwrap());
            (HOURS.history)(&SourcePartition::InstanceLocal { member, epoch: Some(start.into()) }).unwrap()
        };
        let (one, other) = ("3e11fa47-71ca-11e1-9e33-c80aa9429562", "3e11fa47-71ca-11e1-9e33-c80aa9429563");
        let known = read(Flavor::Mysql, one, "first start");
        assert_eq!(known, read(Flavor::Mysql, one, "second start"));
        assert_ne!(known.population, read(Flavor::Mysql, other, "first start").population);
        assert_eq!(
            known.query_ids,
            read(Flavor::Mysql, other, "first start").query_ids,
            "a digest is made from the text"
        );
        assert!(read(Flavor::Mariadb, "abcdefghijklmnopqrstuvwxyzA=", "first start").query_ids.id().is_some());
    }

    #[test]
    fn a_digest_is_one_statement_only_within_its_default_database() {
        for schema in [Some("shop"), Some("archive"), None] {
            hash(DIGEST, schema, |hash| assert_eq!(hash, Some(StatementHash::OfText { hash: DIGEST, schema })));
        }
    }

    #[test]
    fn a_row_without_a_digest_is_no_known_statement() {
        assert!(hash("", Some("shop"), |hash| hash.is_none()));
    }

    #[test]
    fn a_running_statement_is_the_digest_of_its_own_default_database() {
        let row = |digest: &str, schema: &str| NativeQueryIdentity {
            query_id: digest.into(),
            qualifiers: [("schema".to_owned(), schema.to_owned())].into(),
        };
        let (nothing, at) = (BTreeMap::new(), UtcInstant::parse("2030-05-06T10:00:00Z").unwrap());
        let find = |digest: Option<&str>, rows: &[NativeQueryIdentity], complete: bool| {
            let seen = SeenRunning { at: &at, database: "shop", history_name: None, code: None, query_hash: digest };
            let recorded: Vec<_> = rows.iter().map(|query| RecordedName { query, context: &nothing }).collect();
            DigestStatements.find(&seen, &recorded, complete)
        };
        let (own, archived) = (row(DIGEST, "shop"), row(DIGEST, "archive"));
        let other = row("fedcba9876543210fedcba9876543210", "shop");
        let both = [archived.clone(), own];
        assert_eq!(find(Some(DIGEST), &both, false), FoundQueries::Exact(1));
        assert_eq!(find(None, &both, true), FoundQueries::Unknown, "the poll has no digest");
        assert_eq!(find(Some(DIGEST), &[archived], true), FoundQueries::Family(vec![0]), "it can mean other tables");
        assert_eq!(find(Some(DIGEST), std::slice::from_ref(&other), true), FoundQueries::NoMatch);
        assert_eq!(find(Some(DIGEST), std::slice::from_ref(&other), false), FoundQueries::Unknown);
        assert_eq!(find(Some(DIGEST), &[other, row("", "shop")], true), FoundQueries::Unknown, "the table was full");
    }
}
