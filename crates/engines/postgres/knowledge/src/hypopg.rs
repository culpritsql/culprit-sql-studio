//! The virtual-index experiment belongs to the provider that has admitted HypoPG.

use culprit_model::{Error, ErrorCode, Result, message, plan::PortablePlan, t};

pub const NAMESPACE_SQL: &str = "SELECT n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'hypopg'";

#[derive(Debug, PartialEq, Eq)]
pub struct Experiment {
    pub reset_sql: String,
    /// Bind one candidate at a time as a text parameter.
    pub create_sql: String,
}

impl Experiment {
    pub fn from_namespace(namespace: Option<&str>) -> Result<Self> {
        let Some(namespace) = namespace.filter(|name| !name.is_empty() && !name.chars().any(char::is_control)) else {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.postgres.error.no_hypopg"))
                .with_hint(t!("provider.postgres.error.no_hypopg_hint")));
        };
        let schema = culprit_postgres_portable::PROFILE.dialect().quote(namespace);
        Ok(Self {
            reset_sql: format!("SELECT {schema}.hypopg_reset()"),
            create_sql: format!("SELECT * FROM {schema}.hypopg_create_index($1)"),
        })
    }

    /// The caller performs single-statement and CREATE INDEX validation using the admitted grammar.
    pub fn candidate_argument(&self, checked_create_index: &str) -> String {
        strip_concurrently_keyword(checked_create_index)
    }

    /// A candidate that produced no virtual index cannot authorize a comparison.
    pub fn require_created(&self, candidate: &str, returned_rows: usize) -> Result<()> {
        if returned_rows == 0 {
            return Err(Error::invalid(message!("provider.postgres.error.no_virtual_index", statement = candidate)));
        }
        Ok(())
    }

    /// Preserve the experiment's virtual-index metadata for the comparison presenter.
    pub fn record_indexes(&self, plan: &mut PortablePlan, names: Vec<String>) -> Result<()> {
        if plan.engine != culprit_postgres_portable::ID {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        }
        if !names.is_empty() {
            plan.props.insert("VirtualIndexes".into(), names.join(", "));
            plan.facts.virtual_indexes = names;
        }
        Ok(())
    }
}

pub fn strip_concurrently_keyword(stmt: &str) -> String {
    let mut cleaned = String::with_capacity(stmt.len());
    let mut chars = stmt.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if !in_single && !in_double {
            if c == '-' && chars.peek() == Some(&'-') {
                for ch in chars.by_ref() {
                    if ch == '\n' {
                        cleaned.push('\n');
                        break;
                    }
                }
                continue;
            }
            if c == '/' && chars.peek() == Some(&'*') {
                chars.next();
                while let Some(ch) = chars.next() {
                    if ch == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
                cleaned.push(' ');
                continue;
            }
        }
        if c == '\'' && !in_double {
            in_single = !in_single;
        } else if c == '"' && !in_single {
            in_double = !in_double;
        }
        cleaned.push(c);
    }
    let words: Vec<&str> = cleaned.split_whitespace().collect();
    if let Some(on_pos) = words.iter().position(|w| w.eq_ignore_ascii_case("ON")) {
        let mut head = Vec::with_capacity(on_pos);
        let mut i = 0;
        while i < on_pos {
            if words[i].eq_ignore_ascii_case("CONCURRENTLY") {
                i += 1;
                continue;
            }
            if words[i].eq_ignore_ascii_case("IF")
                && words.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("NOT"))
                && words.get(i + 2).is_some_and(|w| w.eq_ignore_ascii_case("EXISTS"))
            {
                i += 3;
                continue;
            }
            head.push(words[i]);
            i += 1;
        }
        let on_byte = words[on_pos].as_ptr() as usize - cleaned.as_ptr() as usize;
        return format!("{} {}", head.join(" "), &cleaned[on_byte..]);
    }
    words.into_iter().filter(|w| !w.eq_ignore_ascii_case("CONCURRENTLY")).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_virtual_index_uses_extension_sql_and_keeps_the_candidate_as_data() {
        assert!(Experiment::from_namespace(None).is_err());
        let experiment = Experiment::from_namespace(Some("system_user")).unwrap();
        assert_eq!(experiment.reset_sql, "SELECT \"system_user\".hypopg_reset()");
        assert_eq!(experiment.create_sql, "SELECT * FROM \"system_user\".hypopg_create_index($1)");
        let candidate =
            experiment.candidate_argument("CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders ON orders (id)");
        assert_eq!(candidate, "CREATE INDEX idx_orders ON orders (id)");
        assert!(experiment.require_created(&candidate, 0).is_err());
    }
}
