//! HypoPG statements shared by the PostgreSQL family. Each connection supplies its admitted dialect.
use culprit_model::{Dialect, Error, ErrorCode, Result, message, t};

pub const NAMESPACE_SQL: &str = "SELECT n.nspname AS schema FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'hypopg'";

#[derive(Debug, PartialEq, Eq)]
pub struct Experiment {
    pub reset_sql: String,
    /// Bind one candidate at a time as a text parameter.
    pub create_sql: String,
}

impl Experiment {
    pub fn from_namespace(namespace: Option<&str>, dialect: &dyn Dialect) -> Result<Self> {
        let Some(namespace) = namespace.filter(|name| !name.is_empty() && !name.chars().any(char::is_control)) else {
            return Err(Error::new(ErrorCode::Unsupported, t!("provider.postgres.error.no_hypopg"))
                .with_hint(t!("provider.postgres.error.no_hypopg_hint")));
        };
        let schema = dialect.quote(namespace).map_err(|_| Error::invalid(t!("collection.invalid_source")))?;
        Ok(Self {
            reset_sql: format!("SELECT {schema}.hypopg_reset()"),
            create_sql: format!("SELECT * FROM {schema}.hypopg_create_index($1)"),
        })
    }
}

/// A candidate that produced no virtual index cannot authorize a comparison.
pub fn require_created(candidate: &str, returned_rows: usize) -> Result<()> {
    if returned_rows == 0 {
        return Err(Error::invalid(message!("provider.postgres.error.no_virtual_index", statement = candidate)));
    }
    Ok(())
}

/// The provider has already admitted a single CREATE INDEX statement.
pub fn candidate_argument(stmt: &str) -> String {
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
#[test]
fn the_extension_receives_create_index_without_unsupported_modifiers() {
    assert_eq!(
        candidate_argument("CREATE INDEX CONCURRENTLY idx_orders_user ON public.orders (user_id)"),
        "CREATE INDEX idx_orders_user ON public.orders (user_id)"
    );
    assert_eq!(
        candidate_argument(
            "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
        ),
        "CREATE UNIQUE INDEX idx_orders_open ON public.orders (user_id) WHERE status = 'in  progress'"
    );
}
