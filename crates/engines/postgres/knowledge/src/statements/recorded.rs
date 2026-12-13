//! Resolve a recorded PostgreSQL entry by its captured native dimensions, never its opaque report ID.
use super::scan_identity;
use crate::family::{QuotedRelation, iso_micros};
use crate::row_helpers::opt_text;
use culprit_model::{Error, ErrorCode, NativeQueryIdentity, Profile, Result, message};
use culprit_protocol::{
    NativeRow, RecordedStatement,
    text_query::{ArrayParameter, QueryRead, Row, query_one},
};

const NATIVE_KEYS: &[&str] = &["userid", "dbid", "postmaster_started_at", "toplevel", "stats_since"];

pub const ENTRY_FIELDS: &[&str] =
    &["queryid", "userid", "dbid", "postmaster_started_at", "toplevel", "stats_since", "query", "own_query"];

pub const CATALOG_SQL: &str = "SELECT n.nspname::text AS schema,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attname='toplevel' AND NOT a.attisdropped) AS has_toplevel,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=c.oid AND a.attname='stats_since' AND NOT a.attisdropped) AS has_stats_since
 FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
 JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname='pg_stat_statements' AND c.relkind='v'
 WHERE e.extname='pg_stat_statements'";

pub fn not_its_own() -> Error {
    Error::new(ErrorCode::PermissionDenied, message!("provider.pgwire.plans.not_its_own"))
        .with_hint(message!("provider.pgwire.plans.monitoring_login"))
}

pub struct ExpectedEntry {
    pub identity: NativeQueryIdentity,
}

impl ExpectedEntry {
    pub fn from_statement(statement: RecordedStatement<'_>) -> Result<Option<Self>> {
        let Some(source_id) = statement.source_id() else { return Ok(None) };
        let Some(identity) = statement.native_identity() else { return Err(not_its_own()) };
        if source_id.is_empty()
            || !identity.is_valid()
            || identity.query_id.parse::<i64>().is_err()
            || identity.qualifiers.keys().any(|key| !NATIVE_KEYS.contains(&key.as_str()))
        {
            return Err(not_its_own());
        }
        for key in ["userid", "dbid"] {
            if !identity
                .qualifiers
                .get(key)
                .is_some_and(|value| value.parse::<u32>().is_ok_and(|id| id > 0 && id.to_string() == *value))
            {
                return Err(not_its_own());
            }
        }
        let mut identity = identity.clone();
        let started = identity.qualifiers.get_mut("postmaster_started_at").ok_or_else(not_its_own)?;
        *started = culprit_model::time::canonical_time(started).map_err(|_| not_its_own())?;
        if let Some(since) = identity.qualifiers.get_mut("stats_since") {
            *since = culprit_model::time::canonical_time(since).map_err(|_| not_its_own())?;
        }
        if identity.qualifiers.get("toplevel").is_some_and(|value| !matches!(value.as_str(), "true" | "false")) {
            return Err(not_its_own());
        }
        Ok(Some(Self { identity }))
    }

    pub fn is_top_level(&self) -> bool {
        self.identity.qualifiers.get("toplevel").map(String::as_str) == Some("true")
    }

    pub fn parameters(&self) -> Vec<String> {
        let field = |key| self.identity.qualifiers.get(key).cloned().unwrap_or_default();
        vec![
            self.identity.query_id.clone(),
            field("userid"),
            field("dbid"),
            field("postmaster_started_at"),
            field("toplevel"),
            field("stats_since"),
        ]
    }

    pub fn text(&self, row: &impl NativeRow, elevated: bool) -> Result<String> {
        let actual = scan_identity(row).map_err(|_| not_its_own())?;
        if actual != self.identity || elevated && (!self.is_top_level() || !native_flag(row, "own_query")?) {
            return Err(not_its_own());
        }
        opt_text(row, "query")
            .filter(|text| !text.is_empty() && text != "<insufficient privilege>")
            .ok_or_else(not_its_own)
    }
}

pub struct NativeColumns {
    pub schema: String,
    pub toplevel: bool,
    pub stats_since: bool,
}

impl NativeColumns {
    pub fn from_row(row: &impl NativeRow, expected: &ExpectedEntry) -> Result<Self> {
        let columns = Self {
            schema: opt_text(row, "schema").filter(|schema| !schema.is_empty()).ok_or_else(not_its_own)?,
            toplevel: native_flag(row, "has_toplevel")?,
            stats_since: native_flag(row, "has_stats_since")?,
        };
        if columns.toplevel != expected.identity.qualifiers.contains_key("toplevel")
            || columns.stats_since != expected.identity.qualifiers.contains_key("stats_since")
        {
            return Err(not_its_own());
        }
        Ok(columns)
    }

    pub fn query(&self, profile: &Profile) -> Result<String> {
        let top = if self.toplevel { "s.toplevel::text" } else { "NULL::text" };
        let since = if self.stats_since { iso_micros("s.stats_since") } else { "NULL::text".into() };
        let top_predicate = if self.toplevel { " AND s.toplevel=(($1::text[])[5])::boolean" } else { "" };
        let since_predicate = if self.stats_since { " AND s.stats_since=(($1::text[])[6])::timestamptz" } else { "" };
        let relation = QuotedRelation::qualified(profile, &self.schema, "pg_stat_statements")?;
        Ok(format!(
            "SELECT s.queryid::text AS queryid,s.userid::text AS userid,s.dbid::text AS dbid,
             {started} AS postmaster_started_at,{top} AS toplevel,{since} AS stats_since,s.query,
             CASE WHEN pg_catalog.pg_get_userbyid(s.userid)=session_user AND current_user=session_user THEN 't' ELSE 'f' END AS own_query
             FROM {relation} s
             WHERE s.queryid=(($1::text[])[1])::bigint AND s.userid=(($1::text[])[2])::oid
              AND s.dbid=(($1::text[])[3])::oid
              AND s.dbid=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())
              AND pg_catalog.pg_postmaster_start_time()=(($1::text[])[4])::timestamptz{top_predicate}{since_predicate}
             LIMIT 2",
            started = iso_micros("pg_catalog.pg_postmaster_start_time()"),
        ))
    }
}

fn native_flag(row: &impl NativeRow, key: &str) -> Result<bool> {
    match opt_text(row, key).as_deref() {
        Some("t" | "true") => Ok(true),
        Some("f" | "false") => Ok(false),
        _ => Err(not_its_own()),
    }
}

pub fn entry_row(values: Vec<Option<String>>) -> Result<Row> {
    if values.len() != ENTRY_FIELDS.len() {
        return Err(not_its_own());
    }
    // Omitted native dimensions stay absent; present-but-NULL dimensions fail the expected-identity check.
    Ok(Row::from_fields(ENTRY_FIELDS.iter().zip(values).filter_map(|(key, value)| {
        if value.is_none() && matches!(*key, "toplevel" | "stats_since") { None } else { Some(((*key).into(), value)) }
    })))
}

pub async fn lookup(
    reader: &mut impl QueryRead,
    expected: &ExpectedEntry,
    elevated: bool,
    profile: &culprit_model::Profile,
) -> Result<String> {
    let catalog = query_one(reader, CATALOG_SQL).await?.ok_or_else(not_its_own)?;
    let columns = NativeColumns::from_row(&catalog, expected)?;
    let mut rows =
        reader.query_array_rows(&columns.query(profile)?, ArrayParameter::Text(expected.parameters()), 2).await?;
    if rows.len() != 1 {
        return Err(not_its_own());
    }
    let row = rows.pop().ok_or_else(not_its_own)?;
    let values = ENTRY_FIELDS
        .iter()
        .map(|name| row.value(name).ok_or_else(not_its_own).map(|value| value.map(str::to_owned)))
        .collect::<Result<Vec<_>>>()?;
    expected.text(&entry_row(values)?, elevated)
}
