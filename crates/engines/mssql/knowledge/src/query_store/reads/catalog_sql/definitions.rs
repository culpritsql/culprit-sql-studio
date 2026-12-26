//! A bounded VALUES relation lets SQL Server seek the referenced IDs without XML shredding.
//! The widths are the complete set of plan-cache shapes. Only placeholders enter the SQL.
use crate::changing_modules::name_in_this_database;
use crate::query_store::reads::variants_sql;
use crate::{row::invalid_data, sql_parameter::SqlParameter};
use culprit_model::Result;

pub const MAX_DEFINITION_IDS: usize = 250;
const WIDTHS: [usize; 4] = [1, 16, 64, MAX_DEFINITION_IDS];
const UNUSED_ID: i64 = -1;

// SQL enforces this budget even if every plan grows after its size was observed.
const FINGERPRINT_BYTES_PER_STATEMENT: usize = 32 * 1024 * 1024;

pub(crate) fn fingerprint_bytes_per_plan(ids: usize) -> usize {
    FINGERPRINT_BYTES_PER_STATEMENT / ids.max(1)
}

/// A second header read must have room for the largest eligible value in every slot.
#[cfg(feature = "plan-codecs")]
pub(crate) fn large_plan_capacity(limit: usize) -> usize {
    (FINGERPRINT_BYTES_PER_STATEMENT / limit.max(1)).clamp(1, MAX_DEFINITION_IDS)
}

#[derive(Clone, Copy)]
pub enum PayloadRead {
    Inline(usize),
    Header(usize),
    FollowUp(usize),
}

impl PayloadRead {
    fn payload_limit(self) -> usize {
        match self {
            Self::Header(_) => 0,
            Self::Inline(limit) | Self::FollowUp(limit) => limit,
        }
    }

    fn fingerprint_limit(self, ids: usize) -> usize {
        match self {
            Self::Inline(_) => 0,
            Self::Header(limit) | Self::FollowUp(limit) => limit.min(fingerprint_bytes_per_plan(ids)),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Kind {
    Query,
    Plan,
}

impl Kind {
    pub fn lengths(self, ids: &[i64]) -> Result<(String, Vec<SqlParameter>)> {
        let (width, parameters) = bind(ids)?;
        Ok((lengths(self, width), parameters))
    }

    pub fn payloads(self, ids: &[i64], read: PayloadRead, families: bool) -> Result<(String, Vec<SqlParameter>)> {
        let (width, mut parameters) = bind(ids)?;
        if matches!(self, Self::Plan) {
            parameters.push(SqlParameter::Integer(crate::row::narrow(read.fingerprint_limit(ids.len()))?));
        }
        parameters.push(SqlParameter::Integer(crate::row::narrow(read.payload_limit())?));
        Ok((payloads(self, width, families), parameters))
    }
}

fn bind(ids: &[i64]) -> Result<(usize, Vec<SqlParameter>)> {
    if ids.is_empty() || ids.iter().any(|id| *id < 0) {
        return Err(invalid_data());
    }
    let width = WIDTHS.into_iter().find(|width| *width >= ids.len()).ok_or_else(invalid_data)?;
    let mut parameters = Vec::with_capacity(width + 2);
    parameters.extend(ids.iter().copied().map(SqlParameter::Integer));
    parameters.resize(width, SqlParameter::Integer(UNUSED_ID));
    Ok((width, parameters))
}

#[cfg(feature = "native-reads")]
pub(crate) fn templates() -> impl Iterator<Item = String> {
    WIDTHS.into_iter().flat_map(|width| {
        [
            lengths(Kind::Query, width),
            lengths(Kind::Plan, width),
            payloads(Kind::Query, width, false),
            payloads(Kind::Query, width, true),
            payloads(Kind::Plan, width, false),
        ]
    })
}

fn relation(width: usize) -> String {
    let ids = (1..=width).map(|p| format!("(@P{p})")).collect::<Vec<_>>().join(",");
    format!("FROM (VALUES {ids}) ids(id)")
}

const QUERY_JOINS: &str = r#"
LEFT JOIN sys.query_store_query q ON q.query_id = ids.id
LEFT JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id"#;
const PLAN_JOIN: &str = "LEFT JOIN sys.query_store_plan p ON p.plan_id = ids.id";

fn lengths(kind: Kind, width: usize) -> String {
    let (payload, joins) = match kind {
        Kind::Query => ("t.query_sql_text", QUERY_JOINS),
        Kind::Plan => ("p.query_plan", PLAN_JOIN),
    };
    let ids = relation(width);
    format!(
        "SELECT /* culprit */ ids.id, DATALENGTH({payload}) AS source_bytes\n{ids}\n{joins}\nWHERE ids.id >= 0 ORDER BY ids.id OPTION (MAXDOP 1)"
    )
}

const QUERY_COLUMNS: &str = concat!(
    query_identity_columns!("q.query_id"),
    r#",
 q.query_text_id,
 CONVERT(varchar(128),t.statement_sql_handle,2) AS statement_sql_handle,
 CONVERT(varchar(128),q.batch_sql_handle,2) AS batch_sql_handle,
 CAST(q.is_internal_query AS int) AS engine_internal, CAST(q.is_clouddb_internal_query AS int) AS cloud_internal,"#,
    name_in_this_database!("q.object_id"),
    r#" AS object_name,
 c.context_settings_id AS observed_context_settings_id,
 CONVERT(varchar(16), c.set_options, 2) AS set_options, c.language_id, c.date_format, c.date_first,
 CONVERT(varchar(4), c.status, 2) AS status, c.required_cursor_options, c.acceptable_cursor_options,
 c.merge_action_type, c.default_schema_id"#
);

const PLAN_COLUMNS: &str = concat!(
    query_identity_columns!("q.query_id"),
    ",",
    plan_identity_columns!("p", ""),
    ",",
    name_in_this_database!("q.object_id"),
    r#" AS object_name,
 p.engine_version, p.compatibility_level"#
);

// SQL Server returns complete bounded values or NULL. The client handles all compression.
fn payloads(kind: Kind, width: usize, families: bool) -> String {
    // At most 250 IDs, and every join is by a key. With loops SQL Server reserves no memory for the texts.
    let (columns, payload, joins, by_key) = match kind {
        Kind::Query => (
            QUERY_COLUMNS,
            "t.query_sql_text",
            format!(
                "{QUERY_JOINS}\nLEFT JOIN sys.query_context_settings c ON c.context_settings_id = q.context_settings_id"
            ),
            ", LOOP JOIN",
        ),
        Kind::Plan => (
            PLAN_COLUMNS,
            "p.query_plan",
            format!(
                "{PLAN_JOIN}\nLEFT JOIN sys.query_store_query q ON q.query_id = p.query_id\nLEFT JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id"
            ),
            "",
        ),
    };
    let (family_columns, family_joins) =
        if families && matches!(kind, Kind::Query) { (variants_sql::COLUMNS, variants_sql::JOINS) } else { ("", "") };
    let ids = relation(width);
    let (fingerprint, limit) = match kind {
        Kind::Query => (String::new(), width + 1),
        Kind::Plan => (
            format!(
                r#" CASE WHEN DATALENGTH(p.query_plan) BETWEEN 1 AND @P{} AND t.is_part_of_encrypted_module = 0
       AND t.has_restricted_text = 0 THEN CONVERT(varchar(64), HASHBYTES('SHA2_256', p.query_plan), 2) END AS plan_content_digest,
"#,
                width + 1
            ),
            width + 2,
        ),
    };
    format!(
        r#"SELECT /* culprit */ ids.id,{columns}{family_columns},
 DATALENGTH({payload}) AS source_bytes,
 t.is_part_of_encrypted_module AS encrypted, t.has_restricted_text AS restricted,
{fingerprint} CASE WHEN DATALENGTH({payload}) <= @P{limit} AND t.is_part_of_encrypted_module = 0
       AND t.has_restricted_text = 0 THEN {payload} END AS payload
{ids}
{joins}{family_joins}
WHERE ids.id >= 0 OPTION (MAXDOP 1{by_key})"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fixed_shapes_are_bound_and_padding_never_selects_an_id() {
        let allowed: std::collections::BTreeSet<_> = templates().collect();
        assert_eq!(allowed.len(), WIDTHS.len() * 5);
        for n in [1, 2, 16, 17, 64, 65, MAX_DEFINITION_IDS] {
            let ids = (0..n as i64).collect::<Vec<_>>();
            let (sql, params) = Kind::Query.payloads(&ids, PayloadRead::Inline(1234567), true).unwrap();
            assert!(allowed.contains(&sql));
            assert!(sql.contains("WHERE ids.id >= 0"));
            assert!(!sql.contains("1234567"));
            assert!(sql.contains(&format!("<= @P{} AND", params.len())));
            assert_eq!(params.last(), Some(&SqlParameter::Integer(1234567)));
            assert_eq!(params[0], SqlParameter::Integer(0));
            assert!(params[n..params.len() - 1].iter().all(|id| *id == SqlParameter::Integer(UNUSED_ID)));
            let (sql, lengths) = Kind::Plan.lengths(&ids).unwrap();
            assert!(allowed.contains(&sql));
            assert_eq!(lengths, params[..params.len() - 1]);
        }
        for ids in [vec![], vec![-1], vec![2; MAX_DEFINITION_IDS + 1]] {
            assert!(Kind::Query.lengths(&ids).is_err());
            assert!(Kind::Plan.payloads(&ids, PayloadRead::Header(1), false).is_err());
        }
    }

    #[test]
    fn a_query_is_read_with_its_statement_and_batch_handles_and_a_plan_is_not() {
        for column in [
            "CONVERT(varchar(128),t.statement_sql_handle,2) AS statement_sql_handle",
            "CONVERT(varchar(128),q.batch_sql_handle,2) AS batch_sql_handle",
        ] {
            assert!(payloads(Kind::Query, 1, false).contains(column));
            assert!(!payloads(Kind::Plan, 1, false).contains(column));
        }
    }

    /// Plain joins with the variants asked for 13 to 26 MB on SQL Server 2022, also for a single text.
    #[test]
    fn a_text_with_its_variant_is_found_by_keys_and_in_loops() {
        for width in WIDTHS {
            let sql = payloads(Kind::Query, width, true);
            assert!(sql.ends_with("OPTION (MAXDOP 1, LOOP JOIN)"));
            let variants = &sql[sql.find("sys.query_store_query_variant").expect("the variants")..];
            assert!(!variants.contains("JOIN sys."), "{variants}");
            assert_eq!(sql.matches("OUTER APPLY (SELECT TOP (1)").count(), 3);
        }
    }

    #[test]
    fn the_plan_header_reservation_shrinks_for_large_plans_and_cannot_grow_in_sql() {
        let large = 2 * 1024 * 1024;
        assert_eq!(large_plan_capacity(128 * 1024), 250);
        assert_eq!(large_plan_capacity(256 * 1024), 128);
        assert_eq!(large_plan_capacity(large), 16);
        for n in 1..=MAX_DEFINITION_IDS {
            let ids = (0..n as i64).collect::<Vec<_>>();
            let (_, params) = Kind::Plan.payloads(&ids, PayloadRead::Header(large), false).unwrap();
            let SqlParameter::Integer(bytes) = params[params.len() - 2] else { panic!() };
            assert!(bytes as usize * n <= FINGERPRINT_BYTES_PER_STATEMENT);
            assert_eq!(bytes as usize, large.min(fingerprint_bytes_per_plan(n)));
        }
    }

    #[test]
    fn only_eligible_scheduled_plans_get_bounded_fingerprints() {
        let large = 2 * 1024 * 1024;
        for (read, hash, send) in [
            (PayloadRead::Inline(large), 0, large),
            (PayloadRead::Header(2048), 2048, 0),
            (PayloadRead::Header(large), large, 0),
            (PayloadRead::FollowUp(large), large, large),
        ] {
            let (sql, params) = Kind::Plan.payloads(&[1], read, false).unwrap();
            assert_eq!(
                params,
                [SqlParameter::Integer(1), SqlParameter::Integer(hash as i64), SqlParameter::Integer(send as i64)]
            );
            assert!(sql.contains("DATALENGTH(p.query_plan) BETWEEN 1 AND @P2"));
            assert!(sql.contains("t.has_restricted_text = 0 THEN CONVERT(varchar(64), HASHBYTES("));
            assert!(sql.contains("DATALENGTH(p.query_plan) <= @P3"));
            let (sql, _) = Kind::Query.payloads(&[1], read, false).unwrap();
            assert!(!sql.contains("HASHBYTES"));
        }
    }
}
