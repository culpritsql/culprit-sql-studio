use std::borrow::Cow;

use culprit_model::{
    Engine, Environment, IndexKeys, NewIndex, Online, ServerInfo, SettingChange, UtcInstant,
    sql::scanner::{RawSpan, ScanOptions, scan_spans},
    t,
};

use crate::{Scan, Tense, evidence::RateBasis};

/// Explicit inputs for wording a decision. Findings, scores, and the snapshot remain with analysis.
///
/// ```compile_fail
/// use culprit_check_kit::Wording;
///
/// fn read_catalog_during_wording(wording: &Wording<'_>) {
///     let _ = wording.base();
/// }
/// ```
///
/// ```compile_fail
/// use culprit_check_kit::Wording;
/// use culprit_model::Severity;
///
/// fn change_the_verdict(wording: &mut Wording<'_>) {
///     wording.verdict.severity = Severity::High;
/// }
/// ```
pub struct Wording<'s> {
    server: &'s ServerInfo,
    environment: Environment,
    taken_at: &'s UtcInstant,
    engine: Engine,
    rate_basis: RateBasis,
    tense: Tense,
}

pub enum IndexTarget<'a> {
    Catalog {
        schema: &'a str,
        table: &'a str,
        kind: Option<&'a str>,
    },
    /// A target token and keys already checked by the statement reader.
    Statement {
        schema: &'a str,
        table: &'a str,
        kind: Option<&'a str>,
        token: &'a str,
        keys: &'a [&'a str],
    },
}

impl<'s> Wording<'s> {
    pub(crate) fn for_decision(scan: &Scan<'s>, rate_basis: RateBasis, tense: Tense) -> Self {
        Self {
            server: scan.server(),
            environment: scan.environment(),
            taken_at: scan.taken_at(),
            engine: scan.engine(),
            rate_basis,
            tense,
        }
    }

    pub fn server(&self) -> &'s ServerInfo {
        self.server
    }
    pub fn environment(&self) -> Environment {
        self.environment
    }
    pub fn taken_at(&self) -> &'s UtcInstant {
        self.taken_at
    }
    pub fn rate_basis(&self) -> RateBasis {
        self.rate_basis
    }
    pub fn tense(&self) -> Tense {
        self.tense
    }

    pub fn profile(&self) -> &'static culprit_model::Profile {
        self.engine.spec()
    }

    pub fn quote_identifier(&self, name: &str) -> String {
        self.engine.dialect().quote(name).unwrap_or_else(|_| "…".to_owned())
    }

    pub fn qualified_name(&self, parts: &[&str]) -> String {
        self.engine.dialect().qualified(parts).unwrap_or_else(|_| "…".to_owned())
    }

    /// The first unquoted word after leading trivia, using the admitted SQL grammar.
    pub fn first_statement_word<'a>(&self, sql: &'a str) -> Option<&'a str> {
        let mut word = None;
        scan_spans(sql, ScanOptions::for_fingerprint(self.engine.grammar()), |span| match span {
            RawSpan::Whitespace(_) | RawSpan::LineComment { .. } | RawSpan::BlockComment { closed: true, .. } => true,
            RawSpan::Word(raw) => {
                word = Some(raw);
                false
            }
            _ => false,
        });
        word
    }

    pub fn create_index(
        &self,
        target: IndexTarget<'_>,
        keys: &[String],
        include: &[String],
        filter: Option<&str>,
    ) -> Option<String> {
        let profile = self.engine.spec();
        let (table, dialect, target, key_source) = match target {
            IndexTarget::Catalog { schema, table, kind } => {
                let dialect = profile.table_dialect(kind);
                (table, dialect, Cow::Owned(dialect.qualified(&[schema, table]).ok()?), IndexKeys::Catalog)
            }
            IndexTarget::Statement { schema, table, kind, token, keys } => (
                table,
                profile.table_dialect(kind),
                Cow::Borrowed(token),
                IndexKeys::Statement { keys, table_schema: schema },
            ),
        };
        let name = index_name(table, keys);
        let name = if profile.preserves_generated_index_name_case() { name } else { name.to_ascii_lowercase() };
        let online = if profile.server_policy(self.server).is_ok_and(|policy| profile.supports_online_rebuild(policy)) {
            Online::Yes
        } else {
            Online::No
        };
        let index = NewIndex { target: &target, unique: false, name: &name, keys, include, filter, online };
        dialect.create_index_with_keys(&index, key_source)
    }

    pub fn setting_change(&self, name: &str, value: &str) -> SettingChange {
        let profile = self.engine.spec();
        let Ok(policy) = profile.server_policy(self.server) else {
            return SettingChange { how: String::new(), sql: None };
        };
        let Some(control) = self.server.platform().and_then(|platform| platform.settings_control()) else {
            return profile.change_setting(policy, name, value);
        };
        if let Some(mut database) = profile.database_setting(policy, name, value) {
            database.how.push(' ');
            database.how.push_str(&t!("support.setting.every_database", control = control));
            return database;
        }
        SettingChange {
            how: t!("support.setting.in_control", name = name, value = value, control = control),
            sql: None,
        }
    }
}

fn index_name(table: &str, keys: &[String]) -> String {
    const MAX_GENERATED_NAME_CHARS: usize = 60;
    let mut name = format!("IX_{table}");
    for key in keys {
        name.push('_');
        name.push_str(&key.replace(' ', ""));
    }
    name.chars().filter(|c| c.is_alphanumeric() || *c == '_').take(MAX_GENERATED_NAME_CHARS).collect()
}
