use culprit_model::dialect::GrammarProfile;
use culprit_model::engine_access::{CheckPlans, PlanView};
use culprit_model::plan::{NativePlanFacts, NodeKind, PlanWire};
use culprit_model::sql::{
    SqlCode, bare_relation_name, code_for_grammar, is_session_statement, main_statement, references_table_for_grammar,
    scanner::{RawSpan, ScanOptions, scan_spanned},
    search_code, statement_body_for_grammar, statement_words, write_relation_for_grammar,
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
    /// A driver's or a pool's statement, named by its own text on one line and without comments: "DISCARD ALL",
    /// "SELECT 1".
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
            // The argument says that this is a statement, whatever the sentence around it calls the query.
            Handle::Session(text) => t!("support.handle.session", statement = text),
            Handle::Query => t!("support.handle.query", position = position),
        }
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
    unique_qualified_case: bool,
}

impl TableTarget {
    pub fn new(database: &str, schema: &str, table: &str, unambiguous: bool) -> Self {
        Self {
            database: database.to_owned(),
            schema: schema.to_owned(),
            table: table.to_owned(),
            unambiguous,
            unique_qualified_case: false,
        }
    }

    /// Only a unique name in this database can bind an unqualified reference.
    pub fn from_catalog<'a>(
        database: &str,
        schema: &str,
        table: &str,
        names: impl Iterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut leaf_matches = 0usize;
        let mut qualified_matches = 0usize;
        for (owner, name) in names {
            if name.eq_ignore_ascii_case(table) {
                leaf_matches += 1;
                if owner.eq_ignore_ascii_case(schema) {
                    qualified_matches += 1;
                }
            }
        }
        Self {
            database: database.to_owned(),
            schema: schema.to_owned(),
            table: table.to_owned(),
            unambiguous: leaf_matches == 1 && qualified_matches == 1,
            unique_qualified_case: qualified_matches == 1,
        }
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

    /// Match a plan relation under `grammar`'s identifier-case rules, permitting ASCII case
    /// differences only where the engine folds identifier case and the catalog has one unique match.
    pub fn matches_relation_for_grammar(
        &self,
        name: &culprit_model::PlanRelationName,
        grammar: &GrammarProfile,
    ) -> bool {
        if self.matches_relation(name) {
            return true;
        }
        if !grammar.catalog_identifier_case_may_be_ambiguous {
            return false;
        }
        let table = name.relation.as_str();
        match (&name.catalog, &name.schema) {
            (Some(catalog), Some(schema)) => {
                self.unique_qualified_case
                    && catalog.as_str().eq_ignore_ascii_case(&self.database)
                    && schema.as_str().eq_ignore_ascii_case(&self.schema)
                    && table.eq_ignore_ascii_case(&self.table)
            }
            (None, Some(schema)) => {
                self.unique_qualified_case
                    && schema.as_str().eq_ignore_ascii_case(&self.schema)
                    && table.eq_ignore_ascii_case(&self.table)
            }
            (None, None) => self.unambiguous && table.eq_ignore_ascii_case(&self.table),
            (Some(_), None) => false,
        }
    }

    pub fn mentioned_in(&self, text: &str, grammar: &GrammarProfile) -> bool {
        let fast_check =
            self.table.contains(['"', '`', ']', '\\']) || mentions_word(text, &self.table.to_ascii_lowercase());
        fast_check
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
            if node.names.relation.as_ref().is_some_and(|relation| self.matches_relation_for_grammar(relation, grammar))
            {
                if node.kind == NodeKind::Scan {
                    return Some(TableAccess::PlanScan);
                }
                matched = Some(TableAccess::OtherPlanStep);
            }
        }
        matched
    }
}

pub fn is_write_statement(text: &str, grammar: &GrammarProfile) -> bool {
    let verb = main_statement(text, grammar).split(|c: char| !c.is_ascii_alphabetic()).next().unwrap_or("");
    ["insert", "update", "delete", "merge", "copy", "replace", "upsert"]
        .iter()
        .any(|keyword| verb.eq_ignore_ascii_case(keyword))
}

/// The first SELECT, INSERT, UPDATE, DELETE or MERGE of a statement, and where it is in the main one: behind a WITH list,
/// and past the comments and the parameters that the engine kept with the text (Query Store's `(@p0 int)UPDATE …`).
pub fn first_verb(text: &str, grammar: &GrammarProfile) -> Option<(usize, &'static str)> {
    search_code(main_statement(text, grammar), grammar, |code| {
        let verbs = ["select", "insert", "update", "delete", "merge"].into_iter();
        verbs.filter_map(|verb| Some((code.position(verb)?, verb))).min()
    })
}

/// Statement positions are local to the admitted workload. A later source
/// can have the same acquisition ID while naming different statements or plans.
pub fn same_statement<P, C, V, W, Q, D, X, Y>(query: &QueryStat<P, C, V, W>, original: &QueryStat<Q, D, X, Y>) -> bool {
    query.id == original.id
        && query.query_hash == original.query_hash
        && query.native_identity == original.native_identity
        && query.text == original.text
        && query.plan_id == original.plan_id
        && query.native_plan_identity == original.native_plan_identity
        && query.plan.is_some() == original.plan.is_some()
}

/// The admitted plan of each statement. A plan may only stand beside the statement that it was recorded for.
pub fn admitted_plans<'a, F: NativePlanFacts, C, V, W>(
    base: &culprit_model::SnapshotBase,
    originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
    admission: CheckPlans<'_>,
) -> culprit_model::Result<Vec<Option<&'a culprit_model::plan::PortablePlan>>> {
    verify_plan_rows(base, originals)?;
    let admitted = |query| Some(check_query_plan_view(query, Some(admission))?.wire().portable());
    Ok(originals.iter().map(admitted).collect())
}

/// Verify the complete positional join before any plan can contribute to
/// a finding. Roster admission still determines which plans supply evidence.
pub fn verify_plan_rows<F: NativePlanFacts, C, V, W>(
    base: &culprit_model::SnapshotBase,
    originals: &[QueryStat<PlanWire<F>, C, V, W>],
) -> culprit_model::Result<()> {
    let queries = base.queries();
    if queries.len() != originals.len()
        || queries.iter().zip(originals).any(|(query, original)| {
            !same_statement(query, original)
                || query.plan.as_ref().map(|plan| &plan.engine) != original.plan.as_ref().map(|plan| &plan.engine)
        })
    {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    Ok(())
}

/// A preparation step can replace a plan after pipeline admission, and a public check can be
/// called directly. In either case a plan refused by the roster cannot provide query evidence.
pub fn check_query_plan_view<'a, F: NativePlanFacts, C, V, W>(
    q: &'a QueryStat<PlanWire<F>, C, V, W>,
    plans: Option<CheckPlans<'_>>,
) -> Option<PlanView<'a, F>> {
    plans?.plan_view(q.plan.as_ref()?).ok().flatten()
}

/// An admitted pasted plan supplies its own SQL dialect and monitoring rules.
/// Missing and refused plans both leave only the workload owner's text evidence.
pub struct ApplicationPlan<'a, F: NativePlanFacts> {
    pub view: Option<PlanView<'a, F>>,
    pub grammar: &'static GrammarProfile,
}

impl<'a, F: NativePlanFacts> ApplicationPlan<'a, F> {
    pub fn for_query<C, V, W>(
        query: &'a QueryStat<PlanWire<F>, C, V, W>,
        owner: &Profile,
        plans: Option<CheckPlans<'_>>,
    ) -> Option<Self> {
        let view = check_query_plan_view(query, plans);
        let grammar = match view {
            Some(plan) if !plan.policy().is_monitoring_text(&query.text) => plan.policy().grammar(),
            None if !owner.is_monitoring_text(&query.text) => owner.grammar(),
            _ => return None,
        };
        Some(Self { view, grammar })
    }

    pub fn portable(&self) -> Option<&'a culprit_model::plan::PortablePlan> {
        self.view.map(|view| view.wire().portable())
    }
}

/// Pair the entire native acquisition before an engine consumes the first
/// statement. Filtering preserves positions in the original workload.
pub fn application_plan_rows<'a, F: NativePlanFacts, C, V, W>(
    base: &'a culprit_model::SnapshotBase,
    originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
    plans: CheckPlans<'_>,
) -> culprit_model::Result<impl Iterator<Item = (usize, &'a QueryStat, ApplicationPlan<'a, F>)>> {
    verify_plan_rows(base, originals)?;
    let owner = plans.roster().require(&base.fields().server.engine)?.spec();
    Ok(base.queries().iter().zip(originals).enumerate().filter_map(move |(position, (query, original))| {
        let plan = ApplicationPlan::for_query(original, owner, Some(plans))?;
        Some((position, query, plan))
    }))
}

/// A statement of the application with its admitted plan, and what only the scan's own engine read from that plan.
pub struct AppStatement<'a, Own> {
    /// Its place among all statements of the scan.
    pub position: usize,
    pub query: &'a QueryStat,
    pub grammar: &'static GrammarProfile,
    pub plan: Option<&'a culprit_model::plan::PortablePlan>,
    pub own: Option<&'a Own>,
}

impl<Own> AppStatement<'_, Own> {
    pub fn touches(&self, target: &TableTarget) -> bool {
        target.access(&self.query.text, self.plan, self.grammar).is_some()
    }
}

/// [`application_plan_rows`] for a check of one engine. `own` finds this engine's part of a plan's native facts.
pub fn app_statements<'a, F: NativePlanFacts, C, V, W, Own>(
    base: &'a culprit_model::SnapshotBase,
    originals: &'a [QueryStat<PlanWire<F>, C, V, W>],
    plans: CheckPlans<'_>,
    own: impl Fn(&'a F) -> Option<&'a Own>,
) -> culprit_model::Result<Vec<AppStatement<'a, Own>>> {
    let rows = application_plan_rows(base, originals, plans)?.map(|(position, query, plan)| AppStatement {
        position,
        query,
        grammar: plan.grammar,
        plan: plan.portable(),
        own: plan.view.and_then(|view| own(view.wire().native()?)),
    });
    Ok(rows.collect())
}

/// A captured modification must identify the same destination throughout the plan. If it has
/// none, admit the statement's resolved target through exactly the same catalog lookup.
pub fn write_destination<T: Eq>(
    statement: &str,
    plan: Option<&culprit_model::plan::PortablePlan>,
    grammar: &GrammarProfile,
    resolve: impl Fn(&culprit_model::PlanRelationName) -> Option<T>,
) -> Option<T> {
    let mut modified = plan.into_iter().flat_map(|plan| plan.nodes()).filter(|node| node.kind == NodeKind::Modify);
    let Some(first) = modified.next() else {
        return resolve(&write_relation_for_grammar(statement, grammar)?);
    };
    let destination = resolve(first.names.relation.as_ref()?)?;
    modified
        .all(|node| node.names.relation.as_ref().and_then(&resolve).as_ref() == Some(&destination))
        .then_some(destination)
}

/// The application's queries in a slice, without monitoring and catalog statements.
pub fn app_queries_with_profile<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    profile: &Profile,
) -> impl Iterator<Item = &'a QueryStat<P, C, V, W>> {
    indexed_app_queries(queries, profile).map(|(_, query)| query)
}

/// Retain positions in the original workload for native contributions and parallel
/// display projections. A filtered catalog statement never shifts another query's evidence.
pub fn indexed_app_queries<'a, P, C, V, W>(
    queries: &'a [QueryStat<P, C, V, W>],
    profile: &Profile,
) -> impl Iterator<Item = (usize, &'a QueryStat<P, C, V, W>)> {
    let monitoring = profile.monitoring();
    let grammar = profile.grammar();
    queries.iter().enumerate().filter(move |(_, q)| !monitoring.classifies(&q.text, grammar))
}

/// "a read from Orders", "an UPDATE of Users" — a short handle for a query in titles.
pub fn query_handle<P, C, V, W>(q: &QueryStat<P, C, V, W>, grammar: &GrammarProfile) -> String {
    query_handle_of(q, grammar).words()
}

/// What [`query_handle`] names statement `q` by.
pub fn query_handle_of<P, C, V, W>(q: &QueryStat<P, C, V, W>, grammar: &GrammarProfile) -> Handle {
    query_handle_of_with(q, grammar, |_| None)
}

/// [`query_handle_of`] with an engine-supplied statistics-maintenance classifier.
pub fn query_handle_of_with<P, C, V, W>(
    q: &QueryStat<P, C, V, W>,
    grammar: &GrammarProfile,
    statistics_maintenance: impl Fn(&str) -> Option<String>,
) -> Handle {
    if let Some(object) = &q.object_name {
        return Handle::InObject(object.clone());
    }
    if let Some(base) = &q.resolved_write_target {
        let verb = first_verb(&q.text, grammar).map(|(_, v)| v);
        let name = base.rsplit('.').next().unwrap_or(base).to_string();
        if verb == Some("update") {
            return Handle::Update(name);
        }
        if verb == Some("delete") {
            return Handle::Delete(name);
        }
    }
    let body = statement_body_for_grammar(&q.text, grammar);
    let main = main_statement(body, grammar);
    if body.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("with")) && main.len() != body.len() {
        match first_verb(main, grammar).map(|(_, v)| v) {
            Some("update") => return Handle::UpdateInWith,
            Some("delete") => return Handle::DeleteInWith,
            _ => {}
        }
    }
    statement_handle_of_with(&q.text, grammar, statistics_maintenance)
}

/// `query_handle` for bare statement text.
pub fn statement_handle(text: &str, grammar: &GrammarProfile) -> String {
    statement_handle_of(text, grammar).words()
}

/// What [`statement_handle`] names a statement by.
pub fn statement_handle_of(text: &str, grammar: &GrammarProfile) -> Handle {
    statement_handle_of_with(text, grammar, |_| None)
}

/// [`statement_handle_of`] with an engine-supplied statistics-maintenance classifier.
pub fn statement_handle_of_with(
    text: &str,
    grammar: &GrammarProfile,
    statistics_maintenance: impl Fn(&str) -> Option<String>,
) -> Handle {
    if let Some(table) = statistics_maintenance(text) {
        return Handle::StatisticsRefresh(table);
    }
    let text = statement_words(text, grammar);
    // A driver's or a pool's statement (BEGIN, COMMIT, DISCARD ALL, SELECT 1) is named as it is: it is short, and
    // "a query" would hide what sends it.
    if text.len() <= 40
        && is_session_statement(text)
        && let Some(line) = one_line(text, grammar)
    {
        return Handle::Session(line.trim_end_matches(';').trim_end().to_owned());
    }
    // A write behind a WITH list is named as the write.
    let main = main_statement(text, grammar);
    let text = if main.get(..6).is_some_and(|w| w.eq_ignore_ascii_case("select")) { text } else { main };
    if let Some(handle) = search_code(text, grammar, |code| named_table(code, grammar)) {
        return handle;
    }
    let code = code_for_grammar(text, grammar);
    // A read from something else (a subquery, VALUES) is still a read, not a call to its first function.
    if ["select", "with"].iter().any(|verb| code.keywords().starts_with(verb)) && code.after_from().is_some() {
        return Handle::Read(None);
    }
    // Statements without a table still have a name people recognise: `SELECT SLEEP(?)`, `DO SLEEP(?)`, `CALL p(?)`.
    other_handle(&code, grammar).map_or(Handle::Query, Handle::Call)
}

/// What a statement does and to which table. A word in a literal or in a comment is no table, and neither is one behind a
/// literal that has no end.
fn named_table(code: &SqlCode, grammar: &GrammarProfile) -> Option<Handle> {
    let verb = ["select", "insert", "update", "delete", "merge", "with"]
        .into_iter()
        .find(|verb| code.keywords().starts_with(verb))?;
    let table = main_table(code, grammar, verb);
    Some(match verb {
        "insert" => Handle::Insert(table?),
        "update" => Handle::Update(table?),
        "delete" => Handle::Delete(table?),
        "merge" => Handle::Merge(table?),
        // A read whose FROM is a subquery or a VALUES list names its first joined table instead.
        _ => Handle::Read(Some(table.or_else(|| table_name(code.after("join")?, grammar, READ_MODIFIERS))?)),
    })
}

/// A short statement on one line and without its comments, which can hold a customer's value. Nothing when a literal, a
/// comment or a name in it doesn't end, or has a line break.
fn one_line(text: &str, grammar: &GrammarProfile) -> Option<String> {
    let mut line = String::with_capacity(text.len());
    let mut whole = true;
    scan_spanned(text, ScanOptions::for_fingerprint(grammar), |start, end, span| {
        let raw = &text[start..end];
        match span {
            _ if !span.is_closed() => whole = false,
            RawSpan::Whitespace(_)
            | RawSpan::LineComment { .. }
            | RawSpan::OpaqueText(_)
            | RawSpan::BlockComment { .. } => {
                if !line.is_empty() && !line.ends_with(' ') {
                    line.push(' ');
                }
            }
            _ if raw.contains(['\n', '\r']) => whole = false,
            _ => line.push_str(raw),
        }
        whole
    });
    (whole && !line.is_empty()).then(|| line.trim_end().to_owned())
}

/// `CALL proc(…)`, `EXEC proc`, `DO f(…)`, `SELECT f(…)` without a table: the routine or function it calls. Names may
/// be quoted the engine's way (MySQL's digest text writes ``DO `SLEEP` (?)``).
fn other_handle(code: &SqlCode, grammar: &GrammarProfile) -> Option<String> {
    let first = code.keywords().split(|c: char| !c.is_ascii_alphabetic()).next()?;
    let (parts, rest) = match first {
        "call" | "exec" | "execute" | "do" | "select" => name_at(code.after(first)?, grammar)?,
        _ => return None,
    };
    (!matches!(first, "do" | "select") || rest.trim_start().starts_with('(')).then(|| parts.join("."))
}

/// The name that `text` starts with, its parts without their quotes, and the text after it.
fn name_at<'a>(text: &'a str, grammar: &GrammarProfile) -> Option<(Vec<String>, &'a str)> {
    let mut rest = text;
    let mut parts = Vec::new();
    loop {
        let close = match rest.chars().next()? {
            '"' => Some('"'),
            '`' if grammar.accept_backtick_identifiers => Some('`'),
            '[' if grammar.accept_bracket_identifiers => Some(']'),
            _ => None,
        };
        let mut part = String::new();
        if let Some(close) = close {
            rest = &rest[1..];
            loop {
                let end = rest.find(close)?;
                part.push_str(&rest[..end]);
                rest = &rest[end + 1..];
                // A doubled quote is one in the name.
                let Some(more) = rest.strip_prefix(close) else { break };
                part.push(close);
                rest = more;
            }
        } else if rest.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            let end = rest.find(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$' | '#')).unwrap_or(rest.len());
            part.push_str(&rest[..end]);
            rest = &rest[end..];
        } else if parts.is_empty() || !rest.starts_with('.') {
            // A number or a parameter is no name. Only SQL Server's `shop..orders` leaves out a part.
            return None;
        }
        parts.push(part);
        // MySQL writes a blank on both sides of the dot.
        match rest.trim_start().strip_prefix('.') {
            Some(next) => rest = next.trim_start(),
            None => return Some((parts, rest)),
        }
    }
}

/// `FROM ONLY orders`, `JOIN LATERAL (…)`.
const READ_MODIFIERS: &[&str] = &["only", "lateral"];

/// The last part of the name that `text` starts with. At most two of `modifiers` can stand in front of it, as in
/// `UPDATE LOW_PRIORITY IGNORE orders`. One of them with no name behind it is the table's own name.
fn table_name(mut text: &str, grammar: &GrammarProfile, modifiers: &[&str]) -> Option<String> {
    let modifies = |name: &str| modifiers.iter().any(|word| name.eq_ignore_ascii_case(word));
    for _ in 0..3 {
        let (mut parts, rest) = name_at(text, grammar)?;
        let name = parts.pop().filter(|name| !name.is_empty())?;
        if !parts.is_empty() || text.starts_with(['"', '`', '[']) {
            return Some(name);
        }
        let rest = rest.trim_start();
        let named_behind = || {
            rest.starts_with(['(', '"', '`', '['])
                || name_at(rest, grammar)
                    .is_some_and(|(parts, _)| parts.len() > 1 || modifies(&parts[0]) || bare_relation_name(&parts[0]))
        };
        if !modifies(&name) {
            return bare_relation_name(&name).then_some(name);
        }
        if !named_behind() {
            return Some(name);
        }
        text = rest;
    }
    None
}

fn main_table(code: &SqlCode, grammar: &GrammarProfile, verb: &str) -> Option<String> {
    let (rest, modifiers): (_, &[&str]) = match verb {
        "insert" => (code.after("into"), &[]),
        "merge" => (code.after("into"), &["only"]),
        "update" => (code.after("update"), &["only", "low_priority", "ignore"]),
        _ => (code.after_from(), READ_MODIFIERS),
    };
    let mut rest = rest?;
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
    table_name(rest, grammar, modifiers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::profile::sqlite_grammar;

    fn statement_handle(text: &str) -> String {
        super::statement_handle(text, &sqlite_grammar())
    }

    #[test]
    fn application_statements_only_touch_tables_the_query_can_identify() {
        let fixture = crate::test_support::ScanFixture::healthy()
            .query("41", "SELECT * FROM orders WHERE state = 'jobs'", |_| {})
            .admit();
        let statement = AppStatement::<()> {
            position: 0,
            query: &fixture.base().queries()[0],
            grammar: fixture.engine().spec().grammar(),
            plan: None,
            own: None,
        };
        let target = |name| {
            TableTarget::from_catalog("demo.db", "main", name, [("main", "orders"), ("main", "jobs")].into_iter())
        };
        assert!(statement.touches(&target("orders")));
        assert!(!statement.touches(&target("jobs")));
    }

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
    fn a_long_statement_names_the_table_that_the_whole_of_it_names() {
        for length in 4_070..4_100 {
            let columns = format!("{}'from alice'", "a, ".repeat(length / 3));
            for (from, name) in [("shop . orders o", "orders"), ("[Order Details]", "Order Details")] {
                let read = format!("SELECT {columns}{} FROM {from} WHERE id = 1", " ".repeat(length % 3));
                assert_eq!(statement_handle(&read), format!("a read from {name}"));
                let delete = format!("WITH a AS (SELECT {columns} FROM b) DELETE FROM {from} WHERE id = 1");
                assert_eq!(statement_handle(&delete), format!("a delete from {name}"));
                assert_eq!(first_verb(&delete, &sqlite_grammar()), Some((0, "delete")));
            }
        }
        assert_eq!(statement_handle(&format!("SELECT '{}", "from alice ".repeat(2_000))), "a query");
    }

    /// A monitored database sends any text it likes, and a stack overflow ends the whole process.
    #[test]
    fn a_text_that_repeats_itself_neither_goes_deep_nor_takes_long() {
        let names = || {
            let handle = |start: &str, again: &str, end: &str| {
                statement_handle(&format!("{start}{}{end}", again.repeat(200_000)))
            };
            [
                handle("SELECT 1 FROM ", "only ", "orders"),
                handle("UPDATE ", "ignore ", "orders SET a = 1"),
                handle("", "WITH a AS (SELECT 1) ", "DELETE FROM orders"),
                handle("", "(/**/", "DELETE FROM orders"),
                handle("SELECT 1 FROM ", "a.", "orders"),
            ]
        };
        let started = std::time::Instant::now();
        let small = std::thread::Builder::new().stack_size(256 * 1024).spawn(names).unwrap();
        assert_eq!(
            small.join().unwrap(),
            ["a read", "a query", "a delete from orders", "a delete from orders", "a read from orders"]
        );
        // Starting again at each repetition would take many minutes.
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn a_word_in_front_of_a_table_is_its_name_only_when_no_other_follows() {
        for (statement, name) in [
            ("SELECT 1 FROM only WHERE a = 1", "a read from only"),
            ("SELECT 1 FROM \"only\" o", "a read from only"),
            ("SELECT 1 FROM only", "a read from only"),
            ("SELECT 1 FROM ignore i", "a read from ignore"),
            ("UPDATE ignore SET a = 1", "an update of ignore"),
            ("UPDATE low_priority ignore SET a = 1", "an update of ignore"),
            ("UPDATE LOW_PRIORITY IGNORE orders SET a = 1", "an update of orders"),
            ("UPDATE LOW_PRIORITY IGNORE ignore orders SET a = 1", "a query"),
            ("INSERT INTO ignore (a) VALUES (1)", "an insert into ignore"),
            ("MERGE INTO ONLY orders USING b ON a = b", "a merge into orders"),
        ] {
            assert_eq!(statement_handle(statement), name, "{statement}");
        }
    }

    #[test]
    fn a_verb_is_read_from_the_main_statement() {
        for (text, verb) in [
            ("-- it's an update\nDELETE FROM jobs", Some((0, "delete"))),
            ("(@p0 int)UPDATE jobs SET a = 1", Some((0, "update"))),
            ("WITH a AS (SELECT 1 /* it's */) INSERT INTO jobs SELECT 1", Some((0, "insert"))),
            ("EXPLAIN /* delete */ SELECT 1", Some((21, "select"))),
            ("DECLARE @note varchar(9) = 'delete'; SELECT 1", Some((37, "select"))),
            ("VACUUM \"update\"", None),
        ] {
            assert_eq!(first_verb(text, &sqlite_grammar()), verb, "{text}");
        }
    }

    /// Statements and what a title names each by. A shared copy of the title shows neither "4217" nor "alice".
    const SESSION_STATEMENTS: [(&str, &str); 12] = [
        ("-- x\nSET app.tenant = 4217", "SET app.tenant = 4217"),
        ("/* 4217 */ SET app.tenant = 1;", "SET app.tenant = 1"),
        ("SET /* alice */ app.tenant\r\n = 4217 ;", "SET app.tenant = 4217"),
        ("SET x = 4217 -- alice", "SET x = 4217"),
        ("SET x = 'a  b' /* alice */", "SET x = 'a  b'"),
        ("SET x = 'it''s -- alice'", "SET x = 'it''s -- alice'"),
        ("SET app.tenant TO alice", "SET app.tenant TO alice"),
        ("SELECT 4217", "SELECT 4217"),
        ("SET x = 1 /* alice", "a query"),
        ("SET x = 1 # alice", "SET x = 1 # alice"),
        ("SET x = 'alice\\' -- 4217'", "SET x = 'alice\\'"),
        ("SET x = 'alice\n4217'", "a query"),
    ];

    #[test]
    fn a_session_statement_is_named_on_one_line_without_its_comments() {
        for (statement, name) in SESSION_STATEMENTS {
            assert_eq!(statement_handle(statement), name);
        }
        assert_eq!(statement_handle("/* ping */ SELECT 1"), "SELECT 1");
        assert_eq!(statement_handle("-- keep-alive\nDISCARD ALL;"), "DISCARD ALL");
    }

    #[test]
    fn a_shared_title_shows_no_value_of_a_session_statement() {
        use culprit_model::{LocalizedText, i18n::recipe};

        let grammar = &sqlite_grammar();
        // The second title takes the handle as finished text, as one does whose recipe is lost.
        let shared = |statement: &str| {
            let handle = statement_handle(statement);
            [
                recipe(|| t!("check.plan_insights.summary.seen_in", query = statement_handle(statement))),
                culprit_model::message!("check.plan_insights.summary.seen_in", query = handle.as_str()),
            ]
            .map(|title| {
                let mut title = LocalizedText::new(title);
                assert!(title.share(grammar));
                title.to_string()
            })
        };
        let forty = format!("SET app.tenant_number_of_today = {}", "4217".repeat(2))[..40].to_owned();
        let longer = format!("{forty}7");
        assert_eq!((forty.len(), longer.len()), (40, 41));
        assert_eq!((statement_handle(&forty), statement_handle(&longer).as_str()), (forty.clone(), "a query"));
        for statement in SESSION_STATEMENTS.iter().map(|(statement, _)| *statement).chain([&*forty, &*longer]) {
            for title in shared(statement) {
                for value in ["4217", "alice", "a  b", "a b"] {
                    assert!(!title.contains(value), "{statement} gave {title}");
                }
            }
        }
        for whole in ["DISCARD ALL", "BEGIN", "COMMIT"] {
            assert_eq!(shared(whole), [format!("Seen in {whole}."), format!("Seen in {whole}.")]);
        }
        assert_eq!(shared("EXEC dbo.usp_2024_total")[0], "Seen in a call to dbo.usp_2024_total.");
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
        let grammar = crate::test_support::profile::engine().grammar();
        let custom = culprit_model::MonitoringProfile {
            relations: &["catalog_runtime_view"],
            ..culprit_model::MonitoringProfile::EMPTY
        };
        assert!(custom.classifies("SELECT * FROM catalog_runtime_view", grammar));
        assert!(!custom.classifies("SELECT * FROM \"catalog_runtime_view\"", grammar));
        assert!(!custom.classifies("SELECT * FROM orders", grammar));
        assert!(!custom.classifies("SELECT * FROM catalog_runtime_view, orders", grammar));
        assert!(!culprit_model::MonitoringProfile::EMPTY.classifies("SELECT * FROM catalog_runtime_view", grammar));
    }

    #[test]
    fn table_target_resolves_quoted_case_and_duplicate_schemas_independently_of_order() {
        use culprit_model::{PlanRelationName, SqlIdent};

        let sqlite_grammar = crate::test_support::profile::sqlite_grammar();
        let pg_grammar = crate::test_support::profile::case_sensitive_grammar();

        let rel = |schema: Option<&str>, name: &str| PlanRelationName {
            catalog: None,
            schema: schema.map(|s| SqlIdent::new(s).unwrap()),
            relation: SqlIdent::new(name).unwrap(),
        };

        // Quoted names with embedded dots and doubled quotes match SQL text and decoded plan relations.
        let special = [("main", r#"orders."2026""#)];
        let target = TableTarget::from_catalog("demo.db", "main", r#"orders."2026""#, special.iter().copied());
        assert!(target.mentioned_in(r#"SELECT * FROM "orders.""2026""""#, &sqlite_grammar));
        assert!(target.mentioned_in(r#"SELECT * FROM [orders."2026"]"#, &sqlite_grammar));
        assert!(target.matches_relation_for_grammar(&rel(None, r#"ORDERS."2026""#), &sqlite_grammar));
        assert!(target.matches_relation_for_grammar(&rel(Some("MAIN"), r#"ORDERS."2026""#), &sqlite_grammar));
        assert!(!target.matches_relation_for_grammar(&rel(Some("main"), r#"ORDERS."2026""#), &pg_grammar));

        // Duplicate schemas reject unqualified references while keeping qualified matches in either catalog order.
        let dup_a = [("main", "Orders"), ("archive", "orders")];
        let dup_b = [("archive", "orders"), ("main", "Orders")];
        for catalog in [&dup_a[..], &dup_b[..]] {
            let main_target = TableTarget::from_catalog("demo.db", "main", "Orders", catalog.iter().copied());
            assert!(!main_target.matches_relation_for_grammar(&rel(None, "Orders"), &sqlite_grammar));
            assert!(!main_target.matches_relation_for_grammar(&rel(None, "orders"), &sqlite_grammar));
            assert!(!main_target.mentioned_in("SELECT * FROM Orders", &sqlite_grammar));
            assert!(main_target.matches_relation_for_grammar(&rel(Some("MAIN"), "orders"), &sqlite_grammar));
            assert!(!main_target.matches_relation_for_grammar(&rel(Some("archive"), "orders"), &sqlite_grammar));
        }

        // Case-colliding tables in the same schema refuse non-exact case matches in either order.
        let col_a = [("main", "Orders"), ("main", "orders")];
        let col_b = [("main", "orders"), ("main", "Orders")];
        for catalog in [&col_a[..], &col_b[..]] {
            let upper = TableTarget::from_catalog("demo.db", "main", "Orders", catalog.iter().copied());
            assert!(upper.matches_relation_for_grammar(&rel(Some("main"), "Orders"), &sqlite_grammar));
            assert!(!upper.matches_relation_for_grammar(&rel(Some("main"), "ORDERS"), &sqlite_grammar));
            assert!(!upper.matches_relation_for_grammar(&rel(Some("main"), "orders"), &sqlite_grammar));
        }

        // Missing catalog context never matches unqualified or case-folded plan relations.
        let empty = TableTarget::from_catalog("demo.db", "main", "Orders", std::iter::empty());
        assert!(!empty.matches_relation_for_grammar(&rel(None, "Orders"), &sqlite_grammar));
        assert!(!empty.matches_relation_for_grammar(&rel(Some("main"), "orders"), &sqlite_grammar));
    }
}
