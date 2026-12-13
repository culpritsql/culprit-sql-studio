use culprit_model::dialect::GrammarProfile;
use culprit_model::engine_access::{CheckPlans, PlanView};
use culprit_model::plan::{NativePlanFacts, NodeKind, PlanWire};
use culprit_model::sql::lexer::opaque_identifier_spans;
use culprit_model::sql::{
    cte_write_target_for_grammar, is_session_statement, main_statement, references_table_for_grammar, statement_body,
    table_aliases_for_grammar, tables_in_for_grammar,
};
use culprit_model::workload::QueryStat;
use culprit_model::{Profile, i18n::LabelPosition, t};

/// What a statement does, as its handle names it (the query handle): decided from what the statement is, worded by
/// [`Handle::words`]. Code that asks what a statement does matches this, never the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handle {
    /// A statement in a stored procedure or function: "a statement in dbo.usp_refresh".
    InObject(String),
    /// "a read from orders"; `None` for a read from something else (a subquery, VALUES): "a read".
    Read(Option<String>),
    Insert(String),
    Update(String),
    Delete(String),
    Merge(String),
    /// A write behind a WITH list whose table isn't resolved: "an update in a WITH statement".
    UpdateInWith,
    DeleteInWith,
    /// SQL Server's UPDATE STATISTICS: "a statistics refresh on orders".
    StatisticsRefresh(String),
    /// A call of a routine or a function: "a call to SLEEP".
    Call(String),
    /// A driver's or a pool's statement, named as it is: "DISCARD ALL", "SELECT 1".
    Session(String),
    /// Anything else: "a query".
    Query,
}

impl Handle {
    /// "a read from orders", "an update of users": the handle in words, for titles and sentences.
    pub fn words(&self) -> String {
        self.words_at(LabelPosition::Inline)
    }

    pub fn leading_words(&self) -> String {
        self.words_at(LabelPosition::Initial)
    }

    fn words_at(&self, position: LabelPosition) -> String {
        match self {
            Handle::InObject(object) => t!("support.handle.in_object", position = position, object = object),
            Handle::Read(Some(table)) => t!("support.handle.read", position = position, table = table),
            Handle::Read(None) => t!("support.handle.read_any", position = position),
            Handle::Insert(table) => t!("support.handle.insert", position = position, table = table),
            Handle::Update(table) => t!("support.handle.update", position = position, table = table),
            Handle::Delete(table) => t!("support.handle.delete", position = position, table = table),
            Handle::Merge(table) => t!("support.handle.merge", position = position, table = table),
            Handle::UpdateInWith => t!("support.handle.update_in_with", position = position),
            Handle::DeleteInWith => t!("support.handle.delete_in_with", position = position),
            Handle::StatisticsRefresh(table) => {
                t!("support.handle.statistics_refresh", position = position, table = table)
            }
            Handle::Call(name) => t!("support.handle.call", position = position, name = name),
            Handle::Session(text) => text.clone(),
            Handle::Query => t!("support.handle.query", position = position),
        }
    }
}

pub fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

pub fn mentions_word(text: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = lower[start..].find(word) {
        let at = start + pos;
        let before = lower[..at].chars().next_back();
        let after = lower[at + word.len()..].chars().next();
        let boundary = |c: Option<char>| c.is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if boundary(before) && boundary(after) {
            return true;
        }
        start = at + word.len();
    }
    false
}

/// One admitted relation match covers both the workload reference and the type of access observed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableAccess {
    PlanScan,
    OtherPlanStep,
    Statement,
}

/// Bind the target once for all statements in a snapshot. A bare table name in
/// SQL text is evidence only when the catalog identifies a single target.
pub struct TableTarget {
    database: String,
    schema: String,
    table: String,
    unambiguous: bool,
}

impl TableTarget {
    pub fn new(database: &str, schema: &str, table: &str, unambiguous: bool) -> Self {
        Self { database: database.to_owned(), schema: schema.to_owned(), table: table.to_owned(), unambiguous }
    }

    pub fn schema_table(&self) -> (&str, &str) {
        (&self.schema, &self.table)
    }

    /// Match decoded identifiers without losing quoted dots or treating a foreign catalog as local.
    /// A single name still requires an unambiguous entry in the admitted catalog.
    pub fn matches_parts(&self, parts: &[impl AsRef<str>]) -> bool {
        match parts {
            [table] => self.unambiguous && table.as_ref() == self.table,
            [schema, table] => schema.as_ref() == self.schema && table.as_ref() == self.table,
            [database, schema, table] => {
                database.as_ref() == self.database && schema.as_ref() == self.schema && table.as_ref() == self.table
            }
            _ => false,
        }
    }

    /// A single operator must prove the whole relation. A matching step elsewhere
    /// in the plan cannot supply a missing or contradictory qualifier.
    pub fn matches_relation(&self, name: &culprit_model::PlanRelationName) -> bool {
        let table = name.relation.as_str();
        match (&name.catalog, &name.schema) {
            (Some(catalog), Some(schema)) => self.matches_parts(&[catalog.as_str(), schema.as_str(), table]),
            (None, Some(schema)) => self.matches_parts(&[schema.as_str(), table]),
            (None, None) => self.matches_parts(&[table]),
            (Some(_), None) => false,
        }
    }

    pub fn mentioned_in(&self, text: &str, grammar: &GrammarProfile) -> bool {
        mentions_word(text, &self.table.to_ascii_lowercase())
            && references_table_for_grammar(text, grammar, &self.database, &self.schema, &self.table, self.unambiguous)
    }

    /// When a plan is present, only its decoded references establish the relation.
    /// A scan takes precedence over other uses of the same table in the statement.
    pub fn access(
        &self,
        statement: &str,
        plan: Option<&culprit_model::plan::PortablePlan>,
        grammar: &GrammarProfile,
    ) -> Option<TableAccess> {
        let Some(plan) = plan else {
            return self.mentioned_in(statement, grammar).then_some(TableAccess::Statement);
        };
        let mut matched = None;
        for node in plan.nodes() {
            if node.names.relation.as_ref().is_some_and(|relation| self.matches_relation(relation)) {
                if node.kind == NodeKind::Scan {
                    return Some(TableAccess::PlanScan);
                }
                matched = Some(TableAccess::OtherPlanStep);
            }
        }
        matched
    }
}

/// Whether an object name as an engine writes it (`[app].[orders]`, `"public"."orders"`, `db.dbo.orders`, `orders`)
/// names `schema.table`.
pub fn names_table(object: &str, schema: &str, table: &str) -> bool {
    let o = object.to_ascii_lowercase().replace(['[', ']', '"', '`'], "");
    let qualified = format!("{schema}.{table}").to_ascii_lowercase();
    o == qualified || o.ends_with(&format!(".{qualified}")) || o == table.to_ascii_lowercase()
}

/// Where a statement's first SELECT, INSERT, UPDATE, DELETE or MERGE is, as a whole word, and which it is: past any
/// parameter declarations and comments the engine kept with the text (Query Store's `(@p0 int)UPDATE …`).
pub fn first_verb(text: &str) -> Option<(usize, &'static str)> {
    let lower = text.to_ascii_lowercase();
    ["select", "insert", "update", "delete", "merge"]
        .into_iter()
        .filter_map(|k| {
            lower
                .match_indices(k)
                .find(|(at, _)| {
                    let before = lower[..*at].chars().next_back();
                    let after = lower[at + k.len()..].chars().next();
                    !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                        && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .map(|(at, _)| (at, k))
        })
        .min_by_key(|(at, _)| *at)
}

pub fn write_target_in(text: &str, grammar: &GrammarProfile) -> Option<String> {
    if let Some(base) = cte_write_target_for_grammar(text, grammar) {
        return Some(base.to_ascii_lowercase());
    }
    // MySQL's digest text spaces the dot of a qualified name: `shop` . `orders`.
    let text = text.replace("` . `", "`.`");
    let main = main_statement(&text);
    let (at, verb) = first_verb(main)?;
    if verb == "select" {
        return None;
    }
    let mut rest = main[at + verb.len()..].trim_start();
    loop {
        let word = rest.chars().take_while(|c| c.is_ascii_alphabetic() || *c == '_').collect::<String>();
        match word.to_ascii_lowercase().as_str() {
            "into" | "from" | "only" | "low_priority" | "quick" | "ignore" | "delayed" | "high_priority" => {
                rest = rest[word.len()..].trim_start();
            }
            // TOP (1000), TOP 50, TOP (@n) PERCENT
            "top" => {
                rest = rest[word.len()..].trim_start();
                let end = if rest.starts_with('(') {
                    rest.find(')').map_or(rest.len(), |i| i + 1)
                } else {
                    rest.find(char::is_whitespace).unwrap_or(rest.len())
                };
                rest = rest[end..].trim_start();
                if rest.get(..7).is_some_and(|w| w.eq_ignore_ascii_case("percent")) {
                    rest = rest[7..].trim_start();
                }
            }
            _ => break,
        }
    }
    if opaque_identifier_spans(rest, grammar).ok()?.first().is_some_and(|span| span.start == 0) {
        return None;
    }
    let token: String = rest
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '"' | '`' | '#' | '$' | '@'))
        .collect();
    let name = token
        .split('.')
        .map(|part| part.trim_matches(|c| matches!(c, '[' | ']' | '"' | '`')))
        .collect::<Vec<_>>()
        .join(".")
        .to_ascii_lowercase();
    if name.is_empty() || name.starts_with('@') {
        return None;
    }
    if !name.contains('.')
        && let Some((_, table)) = table_aliases_for_grammar(main, grammar).into_iter().find(|(a, _)| *a == name)
    {
        return Some(table);
    }
    Some(name)
}

/// The tables `q` changes rows of, as named: those its plan's modifying steps write, or, with no such step in a
/// captured plan, the target its INSERT, UPDATE, DELETE or MERGE names ([`write_target_in`]). A table it only reads
/// (in a join, a subquery, an EXISTS) isn't one.
pub fn write_targets_with<'g, P, C, V, W, F: NativePlanFacts>(
    q: &QueryStat<P, C, V, W>,
    plan: Option<&PlanWire<F>>,
    grammar: impl FnOnce() -> &'g GrammarProfile,
) -> Vec<String> {
    write_targets_for_portable(q, plan.map(PlanWire::portable), grammar)
}

/// Same as [`write_targets_with`] when the caller holds an already-projected portable plan.
pub fn write_targets_for_portable<'g, P, C, V, W>(
    q: &QueryStat<P, C, V, W>,
    plan: Option<&culprit_model::plan::PortablePlan>,
    grammar: impl FnOnce() -> &'g GrammarProfile,
) -> Vec<String> {
    let modified: Vec<String> = plan
        .into_iter()
        .flat_map(|p| p.nodes())
        .filter(|n| n.kind == NodeKind::Modify)
        .filter_map(|n| n.object.clone())
        .collect();
    if !modified.is_empty() {
        return modified;
    }
    write_target_in(&q.text, grammar()).into_iter().collect()
}

/// A preparation step can replace a plan after pipeline admission, and a public check can be
/// called directly. In either case a plan refused by the roster cannot provide query evidence.
pub fn check_query_plan_view<'a, F: NativePlanFacts, C, V, W>(
    q: &'a QueryStat<PlanWire<F>, C, V, W>,
    plans: Option<CheckPlans<'_>>,
) -> Option<PlanView<'a, F>> {
    plans?.plan_view(q.plan.as_ref()?).ok().flatten()
}

/// Whether `q` changes rows of `schema.table`, rather than only reading it.
pub fn writes_table_in<F: NativePlanFacts, C, V, W>(
    q: &QueryStat<PlanWire<F>, C, V, W>,
    plans: Option<CheckPlans<'_>>,
    grammar: &GrammarProfile,
    schema: &str,
    table: &str,
) -> bool {
    let plan = check_query_plan_view(q, plans).map(|view| view.wire());
    write_targets_with(q, plan, || grammar).iter().any(|o| names_table(o, schema, table))
}

pub fn is_monitoring_query_view<P, C, V, W, F: NativePlanFacts>(
    q: &QueryStat<P, C, V, W>,
    view: PlanView<'_, F>,
    base_monitoring: impl FnOnce(&str) -> bool,
) -> bool {
    let policy = view.policy();
    is_monitoring_with(&q.text, base_monitoring, || (policy.monitoring_relations(), policy.grammar()))
}

pub fn is_monitoring_with(
    text: &str,
    base_monitoring: impl FnOnce(&str) -> bool,
    policy: impl FnOnce() -> (&'static [&'static str], &'static GrammarProfile),
) -> bool {
    base_monitoring(text) || {
        let (relations, grammar) = policy();
        if relations.is_empty() || text.contains('"') {
            return false;
        }
        // tables_in folds identifiers; quoted, case-sensitive application names stay unclassified here.
        let lower = text.to_ascii_lowercase();
        relations.iter().any(|relation| lower.contains(relation))
            && tables_in_for_grammar(text, grammar).iter().any(|table| relations.contains(&table.as_str()))
    }
}

/// The application's queries in a slice, without monitoring and catalog statements.
pub fn app_queries_with_profile<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    profile: &Profile,
    base_monitoring: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = &'a QueryStat<P, C, V, W>> {
    indexed_app_queries(queries, profile, base_monitoring).map(|(_, query)| query)
}

/// Retain positions in the original workload for native contributions and parallel
/// display projections. A filtered catalog statement never shifts another query's evidence.
pub fn indexed_app_queries<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    profile: &Profile,
    base_monitoring: impl Fn(&str) -> bool + 'a,
) -> impl Iterator<Item = (usize, &'a QueryStat<P, C, V, W>)> {
    let policy = (profile.unqualified_monitoring_relations(), profile.grammar());
    queries.iter().enumerate().filter(move |(_, q)| !is_monitoring_with(&q.text, &base_monitoring, || policy))
}

/// "a read from Orders", "an UPDATE of Users" — a short handle for a query in titles.
pub fn query_handle<P, C, V, W>(q: &QueryStat<P, C, V, W>) -> String {
    query_handle_of(q).words()
}

/// What [`query_handle`] names statement `q` by.
pub fn query_handle_of<P, C, V, W>(q: &QueryStat<P, C, V, W>) -> Handle {
    query_handle_of_with(q, |_| None)
}

/// [`query_handle_of`] with an engine-supplied statistics-maintenance classifier.
pub fn query_handle_of_with<P, C, V, W>(
    q: &QueryStat<P, C, V, W>,
    statistics_maintenance: impl Fn(&str) -> Option<String>,
) -> Handle {
    if let Some(object) = &q.object_name {
        return Handle::InObject(object.clone());
    }
    if let Some(base) = &q.resolved_write_target {
        let verb = first_verb(main_statement(&q.text)).map(|(_, v)| v);
        let name = base.rsplit('.').next().unwrap_or(base).to_string();
        if verb == Some("update") {
            return Handle::Update(name);
        }
        if verb == Some("delete") {
            return Handle::Delete(name);
        }
    }
    let body = statement_body(&q.text);
    let main = main_statement(body);
    if body.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("with")) && main.len() != body.len() {
        match first_verb(main).map(|(_, v)| v) {
            Some("update") => return Handle::UpdateInWith,
            Some("delete") => return Handle::DeleteInWith,
            _ => {}
        }
    }
    statement_handle_inner(&q.text, &statistics_maintenance)
}

/// `query_handle` for bare statement text.
pub fn statement_handle(text: &str) -> String {
    statement_handle_of(text).words()
}

/// What [`statement_handle`] names a statement by.
pub fn statement_handle_of(text: &str) -> Handle {
    statement_handle_inner(text, &|_| None)
}

/// [`statement_handle_of`] with an engine-supplied statistics-maintenance classifier.
pub fn statement_handle_of_with(text: &str, statistics_maintenance: impl Fn(&str) -> Option<String>) -> Handle {
    statement_handle_inner(text, &statistics_maintenance)
}

fn statement_handle_inner(text: &str, statistics_maintenance: &dyn Fn(&str) -> Option<String>) -> Handle {
    if let Some(table) = statistics_maintenance(text) {
        return Handle::StatisticsRefresh(table);
    }
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '(');
    // A driver's or a pool's statement (BEGIN, COMMIT, DISCARD ALL, SELECT 1) is named as it is: it is short, and
    // "a query" would hide what sends it.
    if is_session_statement(text) && text.len() <= 40 {
        return Handle::Session(text.trim_end_matches(';').split_whitespace().collect::<Vec<_>>().join(" "));
    }
    // A write behind a WITH list is named as the write.
    let main = main_statement(text);
    if main.len() != text.len() && !main.get(..6).is_some_and(|w| w.eq_ignore_ascii_case("select")) {
        return statement_handle_inner(main, statistics_maintenance);
    }
    let lower = text.to_ascii_lowercase();
    let verb = ["select", "insert", "update", "delete", "merge", "with"]
        .into_iter()
        .find(|v| lower.starts_with(v))
        .unwrap_or("");
    // A read whose FROM is a subquery or a VALUES list names its first joined table instead.
    let table = main_table(text, &lower, verb)
        .or_else(|| matches!(verb, "select" | "with").then(|| joined_table(text, &lower)).flatten());
    match (verb, table) {
        ("select" | "with", Some(t)) => Handle::Read(Some(t)),
        ("insert", Some(t)) => Handle::Insert(t),
        ("update", Some(t)) => Handle::Update(t),
        ("delete", Some(t)) => Handle::Delete(t),
        ("merge", Some(t)) => Handle::Merge(t),
        // A read from something else (a subquery, VALUES) is still a read, not a call to its first function.
        ("select" | "with", None) if lower.contains(" from ") => Handle::Read(None),
        // Statements without a table still have a name people recognise: `SELECT SLEEP(?)`, `DO SLEEP(?)`, `CALL p(?)`.
        _ => other_handle(text, &lower).map_or(Handle::Query, Handle::Call),
    }
}

/// `CALL proc(…)`, `EXEC proc`, `DO f(…)`, `SELECT f(…)` without a table: the routine or function it calls. Names may
/// be quoted the engine's way (MySQL's digest text writes ``DO `SLEEP` (?)``).
fn other_handle(text: &str, lower: &str) -> Option<String> {
    // The name at `from`, parts unquoted and joined by dots, and the text after it.
    let name_at = |from: usize| -> Option<(String, &str)> {
        let mut rest = text.get(from..)?.trim_start();
        let mut parts = Vec::new();
        loop {
            let close = match rest.chars().next()? {
                '`' => Some('`'),
                '[' => Some(']'),
                '"' => Some('"'),
                _ => None,
            };
            if close.is_some() {
                rest = &rest[1..];
            }
            let part: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if part.is_empty() {
                return None;
            }
            rest = &rest[part.len()..];
            if let Some(c) = close {
                rest = rest.strip_prefix(c)?;
            }
            parts.push(part);
            match rest.strip_prefix('.') {
                Some(next) => rest = next,
                None => break,
            }
        }
        Some((parts.join("."), rest))
    };
    for verb in ["call ", "exec ", "execute "] {
        if lower.starts_with(verb) {
            return name_at(verb.len()).map(|(n, _)| n);
        }
    }
    for verb in ["do ", "select "] {
        if lower.starts_with(verb)
            && let Some((name, after)) = name_at(verb.len())
            && after.trim_start().starts_with('(')
        {
            return Some(name);
        }
    }
    None
}

/// The first table after a JOIN, as `main_table` reads names.
fn joined_table(text: &str, lower: &str) -> Option<String> {
    let at = lower.find(" join ")? + " join ".len();
    let rest = text[at..].trim_start();
    let token: String =
        rest.chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '"' | '`')).collect();
    let name = token.rsplit('.').next()?.trim_matches(|c| matches!(c, '[' | ']' | '"' | '`')).to_string();
    (!name.is_empty()).then_some(name)
}

/// `lower` is `text` ASCII-lowercased, so byte offsets line up and the name keeps its original casing.
fn main_table(text: &str, lower: &str, verb: &str) -> Option<String> {
    let marker = match verb {
        "insert" | "merge" => " into ",
        "update" => "update ",
        _ => " from ",
    };
    let at = lower.find(marker)? + marker.len();
    let mut rest = text[at..].trim_start();
    if verb == "update"
        && rest.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("top"))
        && rest[3..].starts_with(|c: char| c.is_whitespace() || c == '(')
    {
        let after = rest[3..].trim_start();
        let tail = if after.starts_with('(') {
            after.find(')').map(|end| &after[end + 1..])
        } else {
            let digits = after.bytes().take_while(u8::is_ascii_digit).count();
            (digits > 0 && after[digits..].starts_with(char::is_whitespace)).then(|| &after[digits..])
        };
        if let Some(tail) = tail {
            rest = tail.trim_start();
            if rest.get(..7).is_some_and(|s| s.eq_ignore_ascii_case("percent"))
                && rest[7..].starts_with(char::is_whitespace)
            {
                rest = rest[7..].trim_start();
            }
        }
    }
    let token: String =
        rest.chars().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '[' | ']' | '"' | '`')).collect();
    let name = token.rsplit('.').next()?.trim_matches(|c| matches!(c, '[' | ']' | '"' | '`')).to_string();
    (!name.is_empty() && name != "(").then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_matching() {
        assert!(mentions_word("SELECT * FROM [dbo].[Orders] m", "orders"));
        assert!(!mentions_word("SELECT * FROM OrdersArchive", "orders"));
        assert!(!mentions_word("SELECT * FROM orders", ""));
    }

    #[test]
    fn statements_without_a_table_are_named() {
        assert_eq!(statement_handle("DO SLEEP(?)"), "a call to SLEEP");
        assert_eq!(statement_handle("DISCARD ALL"), "DISCARD ALL");
        assert_eq!(statement_handle("WITH b AS (SELECT id FROM jobs) DELETE FROM jobs USING b"), "a delete from jobs");
        assert_eq!(statement_handle("WITH b AS (SELECT 'delete' FROM x) UPDATE t SET a = 1"), "an update of t");
        assert_eq!(statement_handle("SELECT sleep(?)"), "a call to sleep");
        assert_eq!(statement_handle("SELECT pg_sleep($1)"), "a call to pg_sleep");
        assert_eq!(statement_handle("DO `SLEEP` (?)"), "a call to SLEEP");
        assert_eq!(statement_handle("CALL `refresh_totals` (?)"), "a call to refresh_totals");
        assert_eq!(statement_handle("EXEC [dbo].[usp_orders] @id = 1"), "a call to dbo.usp_orders");
        assert_eq!(statement_handle("CALL shop.refresh(?)"), "a call to shop.refresh");
        assert_eq!(statement_handle("CALL refresh_totals(?)"), "a call to refresh_totals");
        assert_eq!(statement_handle("SELECT id FROM orders WHERE id = ?"), "a read from orders");
        assert_eq!(statement_handle("SELECT 1"), "SELECT 1");
        assert_eq!(
            statement_handle("SELECT count(*) FROM (VALUES ($1),($2)) v(x) JOIN orders o ON o.id = v.x"),
            "a read from orders"
        );
        assert_eq!(statement_handle("SELECT count(*) FROM (SELECT 1) s"), "a read");
    }

    #[test]
    fn sentence_initial_handles_preserve_native_session_text() {
        let native = "set application_name = 'MixedCaseApp'";
        for language in ["en", "de", "fr", "es"] {
            culprit_model::i18n::scope(language, || {
                let handle = Handle::Session(native.into());
                assert_eq!(handle.leading_words(), native);
            });
        }
    }

    #[test]
    fn unqualified_monitoring_relations_do_not_require_a_hardcoded_prefix() {
        let grammar = crate::tests::profile::engine().grammar();
        let relations: &'static [&'static str] = &["catalog_runtime_view"];
        assert!(is_monitoring_with("SELECT * FROM catalog_runtime_view", |_| false, || (relations, grammar)));
        assert!(!is_monitoring_with("SELECT * FROM \"catalog_runtime_view\"", |_| false, || (relations, grammar)));
        assert!(!is_monitoring_with("SELECT * FROM orders", |_| false, || (relations, grammar)));
    }
}
