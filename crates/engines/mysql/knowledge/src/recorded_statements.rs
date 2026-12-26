//! What the digest of a statement says about it. The server makes the digest from the text without its values, and keeps
//! one row for each digest and default database.
use culprit_check_kit::recorded_statement::{CallLevel, RecordedStatements, StatementHash, StatementIdentity, TextKey};
use culprit_model::workload::family::RecordedQuery;
use std::collections::BTreeMap;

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
            level: CallLevel::NotRecorded,
        })
    }

    fn counted_source(&self) -> Option<&'static culprit_protocol::CountedSource> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{NativeQueryIdentity, workload::family::RecordedWork};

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
    fn a_digest_is_one_statement_only_within_its_default_database() {
        for schema in [Some("shop"), Some("archive"), None] {
            hash(DIGEST, schema, |hash| assert_eq!(hash, Some(StatementHash::OfText { hash: DIGEST, schema })));
        }
    }

    #[test]
    fn a_row_without_a_digest_is_no_known_statement() {
        assert!(hash("", Some("shop"), |hash| hash.is_none()));
    }
}
