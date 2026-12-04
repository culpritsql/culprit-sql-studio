//! The `query-family` check: The same statement sent many times with different literal values (or value-list lengths), so the database compiles and tracks each copy separately; and plan caches filled with single-use plans.

use std::sync::LazyLock;

use super::*;
use crate::{
    checks::maintenance::kit::{Bound, kit_entry, legacy_info, native_assessment, number},
    evidence::{QueryMeasure, Requirement as UpperEvidence},
};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, Verdict, Wording, Words,
    evidence::Requirement,
};
use culprit_core::engines::QueryFamilyGrouping;
use culprit_model::t;
use culprit_model::{
    CheckId, FindingFacts, Result,
    finding::{
        Actionability, ApplicationAdvice, ElapsedTimeExplanation, FindingCause, QueryRef, StatementQuote, Subject,
        WorkloadDependency,
    },
    workload::QueryFamily,
};

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = CheckDecl::new(CheckId::parse("query-family").expect("a valid check id"), Category::Queries);
    decl.applicability = Applicability::Where(|engine| engine.spec().check_support().untrusted_or_query_family);
    decl.requires = &[Requirement::Observed(native_assessment)];
    decl.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    decl
});

pub fn query_family_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    legacy_info(&DECLARATION, engines, t!("check.query_family.info.title"), t!("check.query_family.info.description"))
}

kit_entry!(QueryFamilyCheck: query_family_info, decide = prepare_query_families, evidence = &[UpperEvidence::Query(QueryMeasure::FamiliesOrPlanCache)]);

pub(crate) struct QueryFamilyDiagnosis<'a> {
    families: Bound<'a, Vec<FamilyCase<'a>>>,
}

pub(crate) fn prepare_query_families<'a>(
    snapshot: &'a Snapshot,
    access: culprit_core::EngineAccess,
    _: culprit_core::CheckPlans<'_>,
    base: &'a culprit_model::SnapshotBase,
) -> QueryFamilyDiagnosis<'a> {
    QueryFamilyDiagnosis { families: Bound::new(base, query_family_cases(snapshot, access)) }
}

impl<'a> Diagnosis for QueryFamilyDiagnosis<'a> {
    type Case<'s> = FamilyCase<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        self.families.get(scan).into_iter().flatten().cloned().map(decision).collect()
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        judge(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        match case {
            FamilyCase::Copies(copies) => copies_words(wording, copies),
            FamilyCase::SingleUsePlans(plans) => single_use_words(wording, plans),
        }
    }
}

culprit_check_kit::diagnose!(QueryFamilyDiagnosis<'_>);

/// What the workload's statement families and the plan cache establish.
#[derive(Clone)]
pub enum FamilyCase<'s> {
    /// One statement sent as many copies, each compiled and tracked on its own.
    Copies(Copies<'s>),
    /// Plans compiled for statements that ran once fill much of the plan cache (SQL Server).
    SingleUsePlans(SingleUsePlans),
}

/// A statement family, and what its copies differ in.
#[derive(Clone)]
pub struct Copies<'s> {
    family: &'s QueryFamily,
    differ: Differ,
    /// What the copies differ in is inferred from the one text Culprit has.
    inferred: bool,
    /// Its share of database time; `None` where the workload has no time.
    share: Option<f64>,
    timed: bool,
    retains_entries: bool,
    query_ids: Vec<&'s str>,
}

/// What a family's copies differ in, which decides its fix.
#[derive(Clone)]
enum Differ {
    /// Their parameters' declarations (one or two examples): the driver sizes them from each value.
    Declarations(Vec<String>),
    /// Literal values (SQL Server): what parameterizing fixes.
    Literals,
    /// The lengths of their value lists (PostgreSQL and the like).
    ValueLists,
}

/// Single-use plans filling the plan cache, and where the setting that keeps a stub instead is.
#[derive(Clone, Copy)]
pub struct SingleUsePlans {
    plans: f64,
    bytes: f64,
    share: f64,
    ad_hoc_on: bool,
}

fn query_family_cases(snapshot: &Snapshot, access: culprit_core::EngineAccess) -> Vec<FamilyCase<'_>> {
    let Some(grouping) = access.profile().query_family_grouping() else { return Vec::new() };
    let mut out = Vec::new();
    let threshold = match grouping {
        QueryFamilyGrouping::CachedStatements => 20.0,
        QueryFamilyGrouping::NormalizedValueLists => 5.0,
    };
    let total_ms = snapshot.workload.as_ref().map(|w| w.total_time_ms).unwrap_or(0.0);
    for family in snapshot.query_families.iter().filter(|f| f.variants >= threshold) {
        // What the copies differ in decides the fix; copies whose text is the same are split by something no
        // parameterization changes (the role that ran them, the schema a name resolved in, the module they're in).
        let Some(split) = family_split(snapshot, family, grouping) else { continue };
        let inferred =
            matches!(&split, FamilySplit::Unknown) || matches!(&split, FamilySplit::Declarations(e) if e.len() < 2);
        let differ = match split {
            FamilySplit::Declarations(examples) => Differ::Declarations(examples),
            FamilySplit::Values | FamilySplit::Unknown => match grouping {
                QueryFamilyGrouping::CachedStatements => Differ::Literals,
                QueryFamilyGrouping::NormalizedValueLists => Differ::ValueLists,
            },
        };
        let share = if total_ms > 0.0 { family.total_time_ms / total_ms } else { 0.0 };
        // Thousands of copies cost compiles and plan cache whatever their time; a share needs an amount behind it.
        let timed = share >= 0.1 && severity_for_time(snapshot, family.total_time_ms, share) >= Severity::Medium;
        out.push(FamilyCase::Copies(Copies {
            family,
            differ,
            inferred,
            share: (total_ms > 0.0).then_some(share),
            timed,
            retains_entries: access.profile().retains_statement_family_entries(),
            query_ids: family
                .query_ids
                .iter()
                .filter(|id| snapshot.workload.as_ref().is_some_and(|w| w.query(id).is_some()))
                .map(String::as_str)
                .collect(),
        }));
    }

    if let Some(cache) = &snapshot.plan_cache
        && cache.total_bytes > 0.0
    {
        let share = cache.single_use_bytes / cache.total_bytes;
        if cache.single_use_bytes >= 256.0 * 1024.0 * 1024.0 && share >= 0.25 {
            out.push(FamilyCase::SingleUsePlans(SingleUsePlans {
                plans: cache.single_use_plans,
                bytes: cache.single_use_bytes,
                share,
                ad_hoc_on: snapshot.setting("optimize for ad hoc workloads").is_some_and(|s| s.value.trim() == "1"),
            }));
        }
    }
    out
}

fn judge(case: &FamilyCase<'_>) -> Verdict {
    let (medium, confidence, category) = match case {
        FamilyCase::Copies(copies) => (
            copies.family.variants >= 1000.0 || copies.timed,
            if copies.inferred { Confidence::Medium } else { Confidence::High },
            Category::Queries,
        ),
        FamilyCase::SingleUsePlans(plans) => (plans.share >= 0.5, Confidence::High, Category::Configuration),
    };
    Verdict {
        severity: if medium { Severity::Medium } else { Severity::Low },
        actionability: Actionability::OptionalImprovement,
        confidence,
        category,
    }
}

fn decision(case: FamilyCase<'_>) -> Result<Decision<FamilyCase<'_>>> {
    let mut facts = FindingFacts { workload_dependency: Some(WorkloadDependency::Independent), ..Default::default() };
    let base = base_score(judge(&case).severity);
    let (subject_key, subject, metrics, queries, score, share) = match &case {
        FamilyCase::Copies(copies) => {
            let family = copies.family;
            let share = copies.share.unwrap_or(0.0);
            let mut metrics = vec![
                number("check.query_family.metric.variants", family.variants, Unit::Count)?,
                number("common.metric.executions", family.executions, Unit::Count)?,
            ];
            if let Some(bytes) = family.cached_bytes {
                metrics.push(number("check.query_family.metric.plan_cache", bytes, Unit::Bytes)?);
            }
            facts.advice.statement_quote = (!family.sample.is_empty()).then_some(StatementQuote::Caveat);
            if matches!(copies.differ, Differ::Literals) {
                facts.advice.application = ApplicationAdvice::Preferred;
            }
            (
                family.key.chars().take(40).collect(),
                Subject { kind: SubjectKind::Query, name: family.key.clone() },
                metrics,
                copies.query_ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect(),
                base + family.variants.log10().max(0.0) * 3.0 + share * 20.0,
                (share > 0.0).then_some(share),
            )
        }
        FamilyCase::SingleUsePlans(plans) => {
            facts.cause = Some(FindingCause::PlanCache);
            (
                "plan-cache".into(),
                Subject { kind: SubjectKind::Setting, name: "plan cache".into() },
                vec![
                    number("check.query_family.plan_cache.metric.single_use_plans", plans.plans, Unit::Count)?,
                    number("check.query_family.plan_cache.metric.their_memory", plans.bytes, Unit::Bytes)?,
                    number("check.query_family.plan_cache.metric.share", plans.share, Unit::Ratio)?,
                ],
                Vec::new(),
                base + plans.share * 10.0,
                None,
            )
        }
    };
    Ok(Decision {
        subject_key,
        subject,
        evidence: Evidence {
            impact: ImpactEvidence { score: ScoreBasis::Explicit(score), db_time_share: share, ..Default::default() },
            metrics,
            queries,
            verification_basis: culprit_model::finding::VerificationBasis::Rescan,
            ..Default::default()
        },
        facts,
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    })
}

fn copies_words(wording: &Wording<'_>, copies: &Copies<'_>) -> Words {
    let Copies { family, differ, inferred, share, .. } = copies;
    let handle = statement_handle(without_declaration(&family.sample));
    let variants = format::count(family.variants);
    let title = match differ {
        Differ::Declarations(_) => {
            t!("check.query_family.title.declarations", count = &variants, statement = &handle)
        }
        Differ::Literals => t!("check.query_family.title.literals", count = &variants, statement = &handle),
        Differ::ValueLists => {
            t!("check.query_family.title.value_lists", statement = capitalize(&handle), count = &variants)
        }
    };
    let executions = format::count(family.executions);
    let timed = if share.is_some() { "yes" } else { "no" };
    let share_said = share.map(|s| format::percent(s.clamp(0.0, 1.0))).unwrap_or_default();
    let cache = family.cached_bytes.filter(|b| *b >= 1024.0 * 1024.0);
    let cached = if cache.is_some() { "yes" } else { "no" };
    let cache = cache.map(format::bytes).unwrap_or_default();
    let ran = match differ {
        Differ::Declarations(examples) => t!(
            "check.query_family.summary.declarations",
            variants = &variants,
            executions = &executions,
            timed = timed,
            share = &share_said,
            declarations = match examples.as_slice() {
                [one] => t!("check.query_family.summary.one_declaration", declaration = one),
                _ => format::list(&examples.iter().map(|e| format!("`{e}`")).collect::<Vec<_>>()),
            },
            cached = cached,
            cache = &cache
        ),
        Differ::Literals => t!(
            "check.query_family.summary.literals",
            variants = &variants,
            executions = &executions,
            timed = timed,
            share = &share_said,
            cached = cached,
            cache = &cache
        ),
        Differ::ValueLists => t!(
            "check.query_family.summary.value_lists",
            variants = &variants,
            executions = &executions,
            timed = timed,
            share = &share_said,
            cached = cached,
            cache = &cache
        ),
    };

    let quoted = !family.sample.is_empty();
    let fix = match differ {
        Differ::Declarations(_) => Fix {
            summary: if quoted {
                t!("check.query_family.fix.declarations_quoted")
            } else {
                t!("check.query_family.fix.declarations")
            },
            sql: None,
            cost: None,
        },
        Differ::Literals => Fix {
            summary: if quoted {
                t!("check.query_family.fix.literals_quoted")
            } else {
                t!("check.query_family.fix.literals")
            },
            sql: Some(format!(
                "-- Prefer fixing the app. As a database-wide fallback:\nALTER DATABASE {} SET PARAMETERIZATION FORCED;",
                wording.quote_identifier(&wording.server().database)
            )),
            cost: Some(t!("check.query_family.fix_cost.literals")),
        },
        Differ::ValueLists => Fix {
            summary: if quoted {
                t!("check.query_family.fix.value_lists_quoted")
            } else {
                t!("check.query_family.fix.value_lists")
            },
            sql: None,
            cost: None,
        },
    };

    let mut caveats = Vec::new();
    if *inferred {
        caveats.push(t!("check.query_family.caveat.inferred"));
    }
    if quoted {
        caveats.push(t!("check.query_family.caveat.sample", sample = family.sample.trim()));
    }
    let mut metric_labels = vec![t!("check.query_family.metric.variants"), t!("common.metric.executions")];
    if family.cached_bytes.is_some() {
        metric_labels.push(t!("check.query_family.metric.plan_cache"));
    }
    let verify = if copies.retains_entries {
        t!("check.query_family.verify.entries_kept", count = &variants)
    } else {
        t!("check.query_family.verify.shrinks")
    };
    Words {
        title,
        summary: [ran, t!("check.query_family.summary.statistics_split")].join(" "),
        impact_label: t!("check.query_family.impact", count = &variants),
        metric_labels,
        fix: Some(fix),
        verify: vec![verify],
        caveats,
        ..Default::default()
    }
}

fn single_use_words(wording: &Wording<'_>, plans: &SingleUsePlans) -> Words {
    let bytes = format::bytes(plans.bytes);
    let title = t!("check.query_family.plan_cache.title", share = format::percent(plans.share), size = &bytes);
    let mut summary = vec![t!("check.query_family.plan_cache.summary", plans = format::count(plans.plans))];
    if !plans.ad_hoc_on {
        summary.push(t!("check.query_family.plan_cache.summary_ad_hoc_off"));
    }
    // Where the setting lives: per database on Azure SQL Database, a server option elsewhere (the DB parameter
    // group on RDS, which refuses sp_configure).
    let fix = if plans.ad_hoc_on {
        Fix { summary: t!("check.query_family.plan_cache.fix.parameterize"), sql: None, cost: None }
    } else if wording.server().on(culprit_core::Platform::AzureSqlDatabase) {
        Fix {
            summary: t!("check.query_family.plan_cache.fix.stub"),
            sql: Some("ALTER DATABASE SCOPED CONFIGURATION SET OPTIMIZE_FOR_AD_HOC_WORKLOADS = ON;".to_string()),
            cost: None,
        }
    } else {
        let mut change = wording.setting_change("optimize for ad hoc workloads", "1");
        change.sql =
            change.sql.map(|sql| format!("EXEC sp_configure 'show advanced options', 1;\nRECONFIGURE;\n{sql}"));
        let mut summary = vec![t!("check.query_family.plan_cache.fix.stub")];
        if change.sql.is_none() {
            summary.push(change.how);
        }
        Fix { summary: summary.join(" "), sql: change.sql, cost: None }
    };

    Words {
        title,
        summary: summary.join(" "),
        impact_label: t!("check.query_family.plan_cache.impact", size = &bytes),
        metric_labels: vec![
            t!("check.query_family.plan_cache.metric.single_use_plans"),
            t!("check.query_family.plan_cache.metric.their_memory"),
            t!("check.query_family.plan_cache.metric.share"),
        ],
        fix: Some(fix),
        verify: vec![t!("check.query_family.plan_cache.verify")],
        ..Default::default()
    }
}

/// What the copies of a statement family differ in, as far as their texts show.
#[derive(Debug, PartialEq)]
pub(super) enum FamilySplit {
    /// Literal values (SQL Server) or value-list lengths (PostgreSQL): what parameterizing fixes.
    Values,
    /// The same parameterized statement with its parameters declared differently (sizes taken from each value).
    Declarations(Vec<String>),
    /// Inferred from the one text Culprit has.
    Unknown,
}

/// None when the copies are the same text: the split is by who ran them (PostgreSQL keeps an entry per role), the
/// schema a name resolved in, the module they belong to or the connection's settings, which no change to how values
/// are sent fixes.
fn family_split(snapshot: &Snapshot, family: &QueryFamily, grouping: QueryFamilyGrouping) -> Option<FamilySplit> {
    let members: Vec<&QueryStat> = snapshot
        .workload
        .as_ref()
        .map(|w| family.query_ids.iter().filter_map(|id| w.query(id)).collect())
        .unwrap_or_default();
    if members.len() >= 2 {
        let first = normalized(&members[0].text);
        if members.iter().any(|q| normalized(&q.text) != first) {
            return Some(FamilySplit::Values);
        }
        let mut declarations: Vec<String> = Vec::new();
        for d in members.iter().filter_map(|q| q.parameters.as_deref()) {
            if !declarations.iter().any(|x| x == d) {
                declarations.push(d.to_string());
            }
        }
        return (declarations.len() >= 2)
            .then(|| FamilySplit::Declarations(declarations.into_iter().take(2).collect()));
    }
    match grouping {
        QueryFamilyGrouping::CachedStatements => match split_declaration(&family.sample) {
            // Parameters the application named (`@p0`, `@P1`, `@id`) and no literal left in the text: the copies can't
            // differ in values, so the declarations are what differs.
            (Some(declaration), body) if !auto_parameterized(declaration) && !has_literals(body) => {
                Some(FamilySplit::Declarations(vec![declaration.trim().to_string()]))
            }
            _ => Some(FamilySplit::Unknown),
        },
        // Entries are grouped with their value lists collapsed: without a list, the copies are the same text.
        QueryFamilyGrouping::NormalizedValueLists => has_value_list(&family.sample).then_some(FamilySplit::Values),
    }
}

/// `(@p0 nvarchar(7),@p1 int)SELECT …` as (declaration, statement), the way Query Store keeps a parameterized text.
pub(super) fn split_declaration(text: &str) -> (Option<&str>, &str) {
    let trimmed = text.trim_start();
    if !trimmed.starts_with('(') || !trimmed[1..].trim_start().starts_with('@') {
        return (None, text);
    }
    let mut depth = 0usize;
    for (i, c) in trimmed.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (Some(&trimmed[1..i]), trimmed[i + 1..].trim_start());
                }
            }
            _ => {}
        }
    }
    (None, text)
}

pub(super) fn without_declaration(text: &str) -> &str {
    split_declaration(text).1
}

/// SQL Server's own parameterization names parameters by number (`@1`, `@2`): the application sent literals.
pub(super) fn auto_parameterized(declaration: &str) -> bool {
    declaration
        .split(',')
        .any(|d| d.trim().strip_prefix('@').is_some_and(|n| n.starts_with(|c: char| c.is_ascii_digit())))
}

/// A string or number literal in a statement (outside names, parameters and `TOP (n)`).
pub(super) fn has_literals(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let chars: Vec<char> = lower.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            return true;
        }
        if c == '[' {
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
        } else if c.is_ascii_digit() {
            let prev = i.checked_sub(1).map(|p| chars[p]);
            let in_name = prev.is_some_and(|p| p.is_ascii_alphanumeric() || matches!(p, '_' | '@' | '#' | '$'));
            let before: String = chars[..i].iter().collect();
            let top = before.trim_end().trim_end_matches('(').trim_end().ends_with("top");
            if !in_name && !top {
                return true;
            }
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '.') {
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    false
}

/// An IN list, multi-row VALUES or ARRAY of parameters: what PostgreSQL entries of different lengths come from.
pub(super) fn has_value_list(text: &str) -> bool {
    let t = text.to_ascii_lowercase().split_whitespace().collect::<Vec<_>>().join(" ").replace("( ", "(");
    [" in ($", " in($", "values ($", "values($", "array[$", "any(array[$"].iter().any(|m| t.contains(m))
}

/// Statement text without comments and with whitespace collapsed, to compare two copies.
pub(super) fn normalized(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("/*") {
            rest = after.split_once("*/").map_or("", |(_, r)| r);
        } else if let Some(after) = rest.strip_prefix("--") {
            rest = after.split_once('\n').map_or("", |(_, r)| r);
        } else {
            let c = rest.chars().next().expect("non-empty");
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_family_verification_distinguishes_retained_entries() {
        let family = QueryFamily {
            key: "orders-by-state".into(),
            sample: "SELECT id FROM orders WHERE state IN ('open', 'held')".into(),
            variants: 12.0,
            executions: 30.0,
            total_time_ms: 100.0,
            cached_bytes: None,
            query_ids: Vec::new(),
        };
        let retained = "After a deploy, no new copies should appear: pg_stat_statements keeps an entry for each copy until it evicts it or its statistics are reset, so compare the family's copies in a scan taken when the change ships and one a day or more later (12 in this scan): the count should stay as it is, or fall.";
        let shrinks = "Re-scan after a deploy: this family shrinks to one or a few statements.";
        for (engine, expected) in [
            (culprit_core::engine_ids::POSTGRES, retained),
            (culprit_core::engine_ids::YUGABYTE, retained),
            (culprit_core::engine_ids::MSSQL, shrinks),
        ] {
            let snapshot = crate::waits::snapshot_with(engine.clone());
            let owner = crate::test_engine_access(&snapshot).resolved().unwrap();
            let contributions = culprit_check_kit::Contributions::default();
            let paired = snapshot.checked_pair().unwrap();
            let scan = Scan::open(paired.base(), owner, &contributions).unwrap();
            let case = FamilyCase::Copies(Copies {
                family: &family,
                differ: Differ::ValueLists,
                inferred: false,
                share: None,
                timed: false,
                retains_entries: owner.spec().retains_statement_family_entries(),
                query_ids: Vec::new(),
            });
            let diagnosis = QueryFamilyDiagnosis { families: Bound::new(paired.base(), vec![case]) };
            let mut findings =
                culprit_core::i18n::scope("en", || culprit_check_kit::Check::run(&diagnosis, &scan)).unwrap();
            let finding = findings.pop().expect("query family finding");
            assert_eq!(finding.verify, [expected], "{engine:?}");
        }
    }
}
