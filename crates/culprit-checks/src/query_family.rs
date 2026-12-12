//! Shared findings for families of separately recorded statements.

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, Scan,
    ScoreBasis, Verdict, Wording, Words, evidence::severity_for_workload_time, workload_family::SampleSplit,
};
use culprit_model::finding::{
    Actionability, ApplicationAdvice, Category, Confidence, ElapsedTimeExplanation, QueryRef, StatementQuote, Subject,
    SubjectKind, VerificationBasis, WorkloadDependency,
};
use culprit_model::workload::{QueryFamily, Workload};
use culprit_model::{CheckId, FindingFacts, Fix, MetricKey, QueryFamilyGrouping, Result, Severity, Unit, format, t};

pub fn declaration(id: CheckId) -> CheckDecl {
    let mut declaration = CheckDecl::new(id, Category::Queries);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().untrusted_or_query_family);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
}

#[derive(Clone, Copy)]
pub struct StatementPolicy {
    pub sample_split: fn(&str) -> Option<SampleSplit>,
    pub statement_body: fn(&str) -> &str,
    pub statement_handle: fn(&str) -> String,
    pub parameterize_database: fn(&Wording<'_>) -> Option<culprit_model::SuggestedSql>,
}

pub struct QueryFamilyDiagnosis {
    declaration: CheckDecl,
    policy: StatementPolicy,
}

impl QueryFamilyDiagnosis {
    pub fn new(id: CheckId, policy: StatementPolicy) -> Self {
        Self { declaration: declaration(id), policy }
    }
}

impl Diagnosis for QueryFamilyDiagnosis {
    type Case<'s> = Copies<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        query_family_cases(scan, self.policy.sample_split).into_iter().map(decision).collect()
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        judge(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        copies_words(wording, case, self.policy)
    }
}

culprit_check_kit::diagnose!(QueryFamilyDiagnosis);

fn judge(case: &Copies<'_>) -> Verdict {
    Verdict {
        severity: if case.family.variants >= 1000.0 || case.timed { Severity::Medium } else { Severity::Low },
        actionability: Actionability::OptionalImprovement,
        confidence: if case.inferred { Confidence::Medium } else { Confidence::High },
        category: Category::Queries,
    }
}

fn number(key: &'static str, value: f64, unit: Unit) -> Result<MetricEvidence> {
    Ok(MetricEvidence { key: Some(MetricKey::parse(key)?), value: MetricValue::Number { value, unit } })
}

fn decision(case: Copies<'_>) -> Result<Decision<Copies<'_>>> {
    let family = case.family;
    let share = case.share.unwrap_or(0.0);
    let mut metrics = vec![
        number("check.query_family.metric.variants", family.variants, Unit::Count)?,
        number("common.metric.executions", family.executions, Unit::Count)?,
    ];
    if let Some(bytes) = family.cached_bytes {
        metrics.push(number("check.query_family.metric.plan_cache", bytes, Unit::Bytes)?);
    }
    let mut facts = FindingFacts { workload_dependency: Some(WorkloadDependency::Independent), ..Default::default() };
    facts.advice.statement_quote = (!family.sample.is_empty()).then_some(StatementQuote::Caveat);
    if matches!(case.differ, Differ::Literals) {
        facts.advice.application = ApplicationAdvice::Preferred;
    }
    let score = culprit_check_kit::severity_score(judge(&case).severity)
        + family.variants.log10().max(0.0) * 3.0
        + share * 20.0;
    let queries = case.query_ids.iter().map(|id| QueryRef { id: (*id).into(), plan_node: None, note: None }).collect();
    Ok(Decision {
        subject_key: family.key.chars().take(40).collect(),
        subject: Subject { kind: SubjectKind::Query, name: family.key.clone() },
        evidence: Evidence {
            impact: ImpactEvidence {
                score: ScoreBasis::Explicit(score),
                db_time_share: (share > 0.0).then_some(share),
                ..Default::default()
            },
            metrics,
            queries,
            verification_basis: VerificationBasis::Rescan,
            ..Default::default()
        },
        facts,
        rate_basis: Default::default(),
        tense: culprit_check_kit::Tense::Current,
        case,
    })
}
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

fn query_family_cases<'a>(scan: &Scan<'a>, sample_split: fn(&str) -> Option<SampleSplit>) -> Vec<Copies<'a>> {
    let profile = scan.engine().spec();
    let fields = scan.base().fields();
    let Some(grouping) = profile.query_family_grouping() else { return Vec::new() };
    let mut out = Vec::new();
    let threshold = match grouping {
        QueryFamilyGrouping::CachedStatements => 20.0,
        QueryFamilyGrouping::NormalizedValueLists => 5.0,
    };
    let total_ms = fields.workload.as_ref().map(|w| w.total_time_ms).unwrap_or(0.0);
    for family in fields.query_families.iter().filter(|f| f.variants >= threshold) {
        // What the copies differ in decides the fix; copies whose text is the same are split by something no
        // parameterization changes (the role that ran them, the schema a name resolved in, the module they're in).
        let Some(split) = family_split(fields.workload.as_ref(), family, sample_split) else { continue };
        let inferred =
            matches!(&split, SampleSplit::Unknown) || matches!(&split, SampleSplit::Declarations(e) if e.len() < 2);
        let differ = match split {
            SampleSplit::Declarations(examples) => Differ::Declarations(examples),
            SampleSplit::Values | SampleSplit::Unknown => match grouping {
                QueryFamilyGrouping::CachedStatements => Differ::Literals,
                QueryFamilyGrouping::NormalizedValueLists => Differ::ValueLists,
            },
        };
        let share = if total_ms > 0.0 { family.total_time_ms / total_ms } else { 0.0 };
        // Thousands of copies cost compiles and plan cache whatever their time; a share needs an amount behind it.
        let workload = fields.workload.as_ref();
        let daily = workload.and_then(|work| work.rate_per_day(family.total_time_ms));
        let timed = share >= 0.1
            && severity_for_workload_time(workload, daily, family.total_time_ms, share) >= Severity::Medium;
        out.push(Copies {
            family,
            differ,
            inferred,
            share: (total_ms > 0.0).then_some(share),
            timed,
            retains_entries: profile.retains_statement_family_entries(),
            query_ids: family
                .query_ids
                .iter()
                .filter(|id| fields.workload.as_ref().is_some_and(|w| w.query(id).is_some()))
                .map(String::as_str)
                .collect(),
        });
    }

    out
}
fn copies_words(wording: &Wording<'_>, copies: &Copies<'_>, policy: StatementPolicy) -> Words {
    let Copies { family, differ, inferred, share, .. } = copies;
    let handle = (policy.statement_handle)((policy.statement_body)(&family.sample));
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
            sql: (policy.parameterize_database)(wording),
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

/// None when the copies are the same text: the split is by who ran them (PostgreSQL keeps an entry per role), the
/// schema a name resolved in, the module they belong to or the connection's settings, which no change to how values
/// are sent fixes.
fn family_split(
    workload: Option<&Workload>,
    family: &QueryFamily,
    sample_split: fn(&str) -> Option<SampleSplit>,
) -> Option<SampleSplit> {
    let members: Vec<_> =
        workload.map(|w| family.query_ids.iter().filter_map(|id| w.query(id)).collect()).unwrap_or_default();
    if members.len() >= 2 {
        let first = normalized(&members[0].text);
        if members.iter().any(|q| normalized(&q.text) != first) {
            return Some(SampleSplit::Values);
        }
        let mut declarations: Vec<String> = Vec::new();
        for d in members.iter().filter_map(|q| q.parameters.as_deref()) {
            if !declarations.iter().any(|x| x == d) {
                declarations.push(d.to_string());
            }
        }
        return (declarations.len() >= 2)
            .then(|| SampleSplit::Declarations(declarations.into_iter().take(2).collect()));
    }
    sample_split(&family.sample)
}
/// Statement text without comments and with whitespace collapsed, to compare two copies.
fn normalized(text: &str) -> String {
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

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(c) => c.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}
