//! SQL and decoded row shapes shared with the wire adapter. Capture framing stays in Knowledge.

pub mod activity;
pub mod catalog;
pub mod settings;
pub mod statements;

pub(crate) fn bounded_rows(limit: u32) -> u32 {
    limit.min(culprit_model::limits::MAX_CAPTURE_ROWS)
}

pub const CULPRIT_TAG: &str = "/* culprit */";

pub fn iso_micros(expression: &str) -> String {
    format!("pg_catalog.to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
}

/// UTC ISO-8601 text to whole seconds for display-oriented read projections.
pub fn iso_seconds(expression: &str) -> String {
    format!("to_char(({expression}) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')")
}

pub fn quote_ident_for(
    profile: &culprit_model::Profile,
    name: &str,
) -> Result<String, culprit_model::dialect::EmptyIdentifier> {
    if name.is_empty() { profile.grammar().quote_strict(name) } else { profile.dialect().quote(name) }
}

/// A schema-qualified SQL relation identifier constructed solely through an engine's strict identifier quoter.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct QuotedRelation(String);

impl QuotedRelation {
    fn strict_part(grammar: &culprit_model::GrammarProfile, part: &str) -> culprit_model::Result<String> {
        if part.is_empty() || part.contains('\0') {
            return Err(culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")));
        }
        grammar
            .quote_strict(part)
            .map_err(|_| culprit_model::Error::invalid(culprit_model::t!("collection.invalid_source")))
    }

    /// Quote `schema` and `relation` unconditionally via `profile`'s strict identifier quoter
    /// (`"schema"."relation"`), refusing empty or NUL-containing parts with a typed error.
    pub fn qualified(profile: &culprit_model::Profile, schema: &str, relation: &str) -> culprit_model::Result<Self> {
        Self::strict_schema(profile.grammar(), schema, relation)
    }

    /// Quote a relation identifier in `pg_catalog` (`"pg_catalog"."<relation>"`),
    /// refusing empty or NUL-containing relation names with a typed error.
    pub fn pg_catalog(profile: &culprit_model::Profile, relation: &str) -> culprit_model::Result<Self> {
        Self::strict_schema(profile.grammar(), "pg_catalog", relation)
    }

    /// Quote `schema` and `relation` unconditionally via `grammar.quote_strict`,
    /// refusing empty or NUL-containing parts with a typed error.
    pub fn strict_schema(
        grammar: &culprit_model::GrammarProfile,
        schema: &str,
        relation: &str,
    ) -> culprit_model::Result<Self> {
        Ok(Self(format!("{}.{}", Self::strict_part(grammar, schema)?, Self::strict_part(grammar, relation)?)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for QuotedRelation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for QuotedRelation {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn elevated_for(role: &str) -> String {
    format!(
        "(coalesce((SELECT r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolbypassrls OR r.rolreplication
                     FROM pg_catalog.pg_roles r WHERE r.rolname = {role}), true)
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles m
                      WHERE m.rolname <> {role}
                        AND m.rolname NOT IN ('pg_monitor', 'pg_read_all_stats', 'pg_read_all_settings', 'pg_stat_scan_tables')
                        AND pg_catalog.pg_has_role({role}, m.oid, 'MEMBER'))
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_database d
                      WHERE d.datname = pg_catalog.current_database() AND pg_catalog.pg_has_role({role}, d.datdba, 'MEMBER'))
          OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc p
                      WHERE p.proowner <> (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = {role})
                        AND pg_catalog.has_function_privilege({role}, p.oid, 'EXECUTE')
                        AND NOT pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE')
                        AND NOT coalesce(pg_catalog.has_function_privilege(
                              (SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = 'pg_monitor'), p.oid, 'EXECUTE'), false)))"
    )
}

/// Whether the login can do more than read statistics, as a boolean SQL expression.
pub fn elevated_sql() -> String {
    format!("({} OR {})", elevated_for("current_user"), elevated_for("session_user"))
}

pub use culprit_protocol::{GenericExplain, NativeRow};

pub const MIN_GENERIC_VERSION: u32 = 120_000;
pub const NATIVE_GENERIC_VERSION: u32 = 160_000;

/// Generic-plan support by server compatibility version (`server_version_num`).
pub fn generic_explain_mode(version: u32) -> Option<GenericExplain> {
    if version < MIN_GENERIC_VERSION {
        None
    } else if version >= NATIVE_GENERIC_VERSION {
        Some(GenericExplain::Native)
    } else {
        Some(GenericExplain::PreparedFallback)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExplainMode {
    Estimated,
    Actual,
    Generic,
}

/// Native probe facts supplied by the owner. Preparation and transaction protection remain in the provider.
#[derive(Clone, Copy)]
pub struct ExplainCapabilities {
    pub actual_option: Option<&'static str>,
    pub generic: GenericExplain,
    pub statement_suffix: &'static str,
}

impl ExplainCapabilities {
    /// Called only after the provider qualifies one statement and its required permissions.
    /// No text command is supplied for the prepared generic fallback.
    pub fn sql(self, mode: ExplainMode, statement: &str) -> Option<String> {
        let options = match mode {
            ExplainMode::Estimated => "FORMAT JSON, VERBOSE".into(),
            ExplainMode::Generic => match self.generic {
                GenericExplain::Native => "GENERIC_PLAN, FORMAT JSON, VERBOSE".into(),
                GenericExplain::PreparedFallback => return None,
            },
            ExplainMode::Actual => match self.actual_option {
                Some(option) => format!("ANALYZE, {option}, VERBOSE, FORMAT JSON"),
                None => "ANALYZE, VERBOSE, FORMAT JSON".into(),
            },
        };
        let suffix = self.statement_suffix;
        Some(format!("EXPLAIN ({options}) {statement}\n{suffix} /* culprit */"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_relation_constructors_always_quote_and_never_emit_nul_or_empty_parts() {
        let profile = &culprit_yugabyte_portable::PROFILE;
        let grammar = profile.grammar();

        assert_eq!(
            QuotedRelation::strict_schema(grammar, "public", "select").unwrap().as_str(),
            "\"public\".\"select\""
        );
        assert_eq!(
            QuotedRelation::qualified(profile, "public", "pg_stat_statements").unwrap().as_str(),
            "\"public\".\"pg_stat_statements\""
        );
        assert_eq!(
            QuotedRelation::pg_catalog(profile, "pg_stat_statements").unwrap().as_str(),
            "\"pg_catalog\".\"pg_stat_statements\""
        );
        for (schema, relation) in [("", "t"), ("public", ""), ("a\0b", "t"), ("public", "a\0b")] {
            assert_eq!(
                QuotedRelation::strict_schema(grammar, schema, relation).unwrap_err().code,
                culprit_model::ErrorCode::InvalidInput
            );
            assert_eq!(
                QuotedRelation::qualified(profile, schema, relation).unwrap_err().code,
                culprit_model::ErrorCode::InvalidInput
            );
        }
        for bad_rel in ["", "a\0b"] {
            assert_eq!(
                QuotedRelation::pg_catalog(profile, bad_rel).unwrap_err().code,
                culprit_model::ErrorCode::InvalidInput
            );
        }
    }
}
