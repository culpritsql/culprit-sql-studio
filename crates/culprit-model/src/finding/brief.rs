//! Engine-contributed syntax classification and phrasing for agent briefs.
//!
//! Portable brief rendering carries no engine names, engine SQL spellings, or engine metric keys.
//! Each engine declares its own rules in its portable crate and passes them at composition time.

/// Classification flags for one SQL statement in a finding's fix.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FixStatementClass {
    pub setting: bool,
    pub database_setting: bool,
    pub role_setting: bool,
    pub local: bool,
    pub upkeep: bool,
    pub plan_pin: bool,
    pub event_session: bool,
    pub starts_diagnostic_session: bool,
    pub schema: bool,
    pub index: bool,
    pub creates_index: bool,
    pub non_transactional_ddl: bool,
}

/// Engine-declared syntax classification and phrasing contributed to portable agent briefs.
#[derive(Clone, Copy)]
pub struct BriefRules {
    /// Metrics whose `Unit::Ms` value totals a wait and is rendered to the second under an hour.
    pub total_wait_metrics: &'static [&'static str],
    /// Engine-specific classifier for one uppercase-tokenized statement from a fix's SQL.
    pub classify_fix_statement: fn(&[String]) -> Option<FixStatementClass>,
    /// Optional notice appended to non-actionable observations when the lexed fix SQL starts a diagnostic session.
    pub diagnostic_session_notice: Option<&'static str>,
    /// Engine-specific syntax label for database-scoped settings.
    pub database_setting_syntax: Option<&'static str>,
    /// Engine-specific syntax label for transaction-local settings.
    pub local_setting_syntax: Option<&'static str>,
    /// Engine-specific syntax label for role settings.
    pub role_setting_syntax: Option<&'static str>,
    /// Unwrap an engine-specific conditional guard (such as `IF NOT EXISTS (...) <stmt>`) on lexed uppercase tokens.
    pub unwrap_guarded_tokens: for<'a> fn(&'a [String]) -> &'a [String],
    /// Engine-specific phrase when upkeep runs on connection close.
    pub connection_close_upkeep_phrase: Option<&'static str>,
    /// Engine-specific sentence when a fix pins or hints a plan in the database.
    pub plan_pin_sentence: Option<&'static str>,
    /// Engine-specific migration caveat for non-transactional concurrent index DDL.
    pub concurrent_ddl_note: Option<&'static str>,
}

impl BriefRules {
    /// Empty rule set for engines with no engine-specific brief syntax or wording.
    pub const EMPTY: Self = Self {
        total_wait_metrics: &[],
        classify_fix_statement: |_| None,
        diagnostic_session_notice: None,
        database_setting_syntax: None,
        local_setting_syntax: None,
        role_setting_syntax: None,
        unwrap_guarded_tokens: |tokens| tokens,
        connection_close_upkeep_phrase: None,
        plan_pin_sentence: None,
        concurrent_ddl_note: None,
    };
}
