//! A statement that did most of one kind of recorded work, such as the waits for locks. Its share of the time doesn't
//! show that, because it can have needed very little time.
mod failures;
pub mod incident;
pub mod room;
mod time;

use crate::query_family::followed::subject_key;
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, SharedCheck, Verdict,
    Wording, Words, WorstCases,
    evidence::requirements::{QueryMeasure, Requirement},
    first_few,
    presentation::statement::how_to_find_the_name,
    severity_score,
    workload_finding::{number, times},
};
use culprit_model::{
    Fix, Result, Severity, Unit, UtcInstant,
    finding::{Actionability, Category, Confidence, FindingFacts, FindingStatement, QueryRef, Subject, SubjectKind},
    format,
    i18n::{Message, MessageValue},
    key, message, t,
    waits::WaitClass,
    workload::{
        QueryStat, Workload,
        family::{FamilyBasis, FamilyDifference, FamilyMember, FollowedAs, StatementFamily, StatementId, WorkExtent},
        share::{CallPattern, HourCompared, RankedStatements, RecordedShare, WorkMeasure},
    },
};

/// Most of it, so there can't be another statement with more.
const MOST: f64 = 0.5;
/// Below this, the largest share is still next to nothing.
const LEAST_MS: f64 = 1_000.0;
const LEAST_COUNT: f64 = 100_000.0;
const MOST_FINDINGS: usize = 3;

/// Every kind of work of which the statement did most, the largest share first.
pub fn main_shares(ranked: &RankedStatements, statement: &StatementFamily) -> Vec<RecordedShare> {
    let mut shares: Vec<_> =
        MEASURES.iter().filter_map(|&measure| ranked.share(statement, measure)).filter(is_most).collect();
    largest_first(&mut shares);
    shares
}

/// In a single hour the statement can have less than most of it, and still most of the day.
fn shares_over_day(
    ranked: &RankedStatements,
    statement: &StatementFamily,
    said: &[RecordedShare],
) -> Vec<RecordedShare> {
    let is_said = |measure| said.iter().any(|share| share.measure == measure);
    let shares = MEASURES.iter().filter_map(|&measure| ranked.share_over_day(statement, measure));
    let mut shares: Vec<_> = shares.filter(|share| is_said(share.measure) || is_most(share)).cloned().collect();
    largest_first(&mut shares);
    shares
}

fn is_most(share: &RecordedShare) -> bool {
    let least = if share.measure.unit() == Unit::Ms { LEAST_MS } else { LEAST_COUNT };
    share.ratio() >= MOST && share.own >= least
}

fn largest_first(shares: &mut [RecordedShare]) {
    shares.sort_by(|one, other| other.ratio().total_cmp(&one.ratio()));
}

/// Many calls or rows alone are no reason to look at a statement. Time on a processor is in the CPU time already, and
/// the other waits don't say what a statement waited for.
pub(crate) const MEASURES: &[WorkMeasure] = &[
    WorkMeasure::Elapsed,
    WorkMeasure::Cpu,
    WorkMeasure::LogicalReads,
    WorkMeasure::PhysicalReads,
    WorkMeasure::Wait { class: WaitClass::Workers },
    WorkMeasure::Wait { class: WaitClass::Rpc },
    WorkMeasure::Wait { class: WaitClass::Storage },
    WorkMeasure::Wait { class: WaitClass::Io },
    WorkMeasure::Wait { class: WaitClass::Rows },
    WorkMeasure::Wait { class: WaitClass::Lock },
    WorkMeasure::Wait { class: WaitClass::Latch },
    WorkMeasure::Wait { class: WaitClass::Log },
    WorkMeasure::Wait { class: WaitClass::LogGovernance },
    WorkMeasure::Wait { class: WaitClass::Network },
    WorkMeasure::Wait { class: WaitClass::Parallelism },
    WorkMeasure::Wait { class: WaitClass::Memory },
    WorkMeasure::Wait { class: WaitClass::Compilation },
];

/// What a finding says about the whole statement, whatever led to it.
pub fn facts<P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    statement: &StatementFamily,
) -> Option<Box<FindingStatement>> {
    let ranked = workload.contributors.as_ref()?;
    let shares = main_shares(ranked, statement);
    Some(Box::new(FindingStatement {
        statement: statement.clone(),
        over_day: shares_over_day(ranked, statement, &shares),
        shares,
        call_pattern: ranked.call_pattern(statement).cloned(),
        omitted_plans: 0,
    }))
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::WorkShare,
        Category::Queries,
        culprit_check_kit::who::HEAVY_STATEMENT,
        &[Requirement::Query(QueryMeasure::Shares(MEASURES))],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.work_share.info.title"),
            description: culprit_model::t!("check.work_share.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration
});

pub struct WorkShareDiagnosis;

pub struct WorkShare<'s> {
    workload: &'s Workload,
    recorded: Box<FindingStatement>,
    /// Its part of all recorded run time, which can be small.
    time: Option<RecordedShare>,
    /// Of its queries, the one that took most time. `None` when no text is known.
    query: Option<&'s QueryStat>,
    followed: FollowedAs,
}

impl WorkShare<'_> {
    fn main(&self) -> &RecordedShare {
        &self.recorded.shares[0]
    }

    fn is_proven(&self) -> bool {
        self.recorded.statement.basis == FamilyBasis::VerifiedDefinition
    }
}

impl Diagnosis for WorkShareDiagnosis {
    type Case<'s> = WorkShare<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(MOST_FINDINGS))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let workload = scan.base().fields().workload.as_ref().filter(|workload| workload.ranking_is_whole());
        let Some(workload) = workload else { return Ok(Vec::new()) };
        let application: Vec<_> = scan.application_queries().map(|(_, query)| query).collect();
        let mut cases = Vec::new();
        let ranked = workload.contributors.iter();
        for (ranked, statement) in ranked.flat_map(|ranked| ranked.statements.iter().map(move |one| (ranked, one))) {
            let is_one_of_them = |query: &&QueryStat| query.statement.as_ref() == Some(&statement.id);
            let query = application
                .iter()
                .copied()
                .filter(|query| is_one_of_them(query))
                .max_by(|one, other| one.total_time_ms.total_cmp(&other.total_time_ms));
            // Its text says that it isn't a statement of the application.
            if query.is_none() && workload.queries.iter().any(|query| is_one_of_them(&query)) {
                continue;
            }
            let Some(recorded) = facts(workload, statement).filter(|recorded| !recorded.shares.is_empty()) else {
                continue;
            };
            let time = ranked.share(statement, WorkMeasure::Elapsed);
            let followed = ranked.followed_as(&statement.id);
            cases.push(WorkShare { workload, recorded, time, query, followed });
        }
        // Between two with the same share, the one that is proven to be one statement comes first.
        cases.sort_by(|one, other| {
            let share = |case: &WorkShare<'_>| case.main().ratio();
            share(other).total_cmp(&share(one)).then_with(|| other.is_proven().cmp(&one.is_proven()))
        });
        cases.into_iter().map(decision).collect()
    }

    /// A share says who did it and nothing about how much it was, so it's never more than a hint.
    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: Severity::Low,
            confidence: if case.is_proven() { Confidence::High } else { Confidence::Medium },
            actionability: Actionability::OptionalImprovement,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let handle = match case.query {
            Some(query) => wording.query_handle_of(query).leading_words(),
            None => unnamed(&case.recorded.statement.id),
        };
        words(case, handle)
    }
}

culprit_check_kit::diagnose!(WorkShareDiagnosis);

fn decision(case: WorkShare<'_>) -> Result<Decision<WorkShare<'_>>> {
    let share = case.main();
    let unit = share.measure.unit();
    let mut metrics = vec![
        number(key!("check.work_share.metric.share"), share.ratio(), Unit::Ratio),
        number(key!("check.work_share.metric.own"), share.own, unit),
        number(key!("check.work_share.metric.whole"), share.whole, unit),
    ];
    metrics.extend(share.calls.map(|calls| number(key!("common.metric.runs"), calls, Unit::Count)));
    let subject = case.query.map_or_else(|| case.recorded.statement.id.label().to_owned(), |query| query.id.clone());
    Ok(Decision {
        // The next hour can list another of its queries, or none.
        subject_key: subject_key(&case.recorded.statement.id, &case.followed)?,
        subject: Subject { kind: SubjectKind::Query, name: subject },
        evidence: Evidence {
            metrics,
            impact: ImpactEvidence { score: ScoreBasis::Explicit(severity_score(Severity::Low)), ..Default::default() },
            queries: queries_of(case.workload, &case.recorded.statement.id),
            ..Default::default()
        },
        facts: FindingFacts { recorded_statement: Some(case.recorded.clone()), ..Default::default() },
        rate_basis: Default::default(),
        tense: Default::default(),
        case,
    })
}

/// The queries of the report that are this statement, the one with most time first.
pub fn queries_of<P, C, V, W>(workload: &Workload<P, C, V, W>, statement: &StatementId) -> Vec<QueryRef> {
    let mut queries: Vec<_> =
        workload.queries.iter().filter(|query| query.statement.as_ref() == Some(statement)).collect();
    queries.sort_by(|one, other| other.total_time_ms.total_cmp(&one.total_time_ms));
    first_few(MOST_QUERIES, queries)
        .into_iter()
        .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
        .collect()
}

const MOST_QUERIES: usize = culprit_model::workload::family::MAX_FAMILY_MEMBERS;

pub(crate) fn unnamed(id: &StatementId) -> String {
    t!("check.work_share.unnamed", hash = format::name(id.label()))
}

fn words(case: &WorkShare<'_>, handle: String) -> Words {
    let share = case.main();
    let (own, whole) = amounts(share);
    let percent = format::percent(share.ratio());
    let mut summary = Vec::new();
    if let (Some(calls), Some(each)) = (share.calls, share.per_call()) {
        summary.push(t!(
            "check.work_share.summary.runs",
            runs = times(calls),
            window = case.workload.window_phrase(),
            each = amount(share.measure, each)
        ));
    }
    summary.extend(whole_unread(share));
    // Most of the waits for locks can be very little of the time, and the title alone doesn't say that.
    let says_time = case.recorded.shares.iter().any(|share| share.measure == WorkMeasure::Elapsed);
    if let Some(time) = case.time.as_ref().filter(|_| !says_time) {
        summary.push(t!(
            "check.work_share.summary.time",
            time = format::duration(time.own),
            share = format::percent(time.ratio())
        ));
        summary.extend(whole_unread(time));
    }
    summary.extend(whole_statement(&case.recorded, share.measure));
    if share.earlier.is_none() {
        summary.push(t!("check.work_share.summary.not_compared"));
    }
    let mut caveats = Vec::new();
    if case.followed == FollowedAs::OneOfSeveral {
        caveats.push(t!("check.work_share.caveat.one_of_several"));
    } else if !case.is_proven() {
        caveats.push(t!("check.work_share.caveat.hash_only"));
    }
    caveats.extend(unnamed_object(&case.recorded.statement));
    Words {
        title: t!(
            "check.work_share.title",
            handle = handle,
            share = &percent,
            of = of(share.measure),
            own = own,
            whole = whole
        ),
        summary: summary.join(" "),
        impact_label: t!("check.work_share.impact", share = &percent, of = of(share.measure)),
        metric_labels: vec![
            t!("check.work_share.metric.share"),
            t!("check.work_share.metric.own"),
            t!("check.work_share.metric.whole"),
            t!("common.metric.runs"),
        ]
        .into_iter()
        .take(3 + usize::from(share.calls.is_some()))
        .collect(),
        caveats,
        fix: Some(Fix { summary: t!("check.work_share.fix", of = kind(share.measure)), sql: None, cost: None }),
        verify: vec![t!("check.work_share.verify")],
        ..Default::default()
    }
}

/// How the statement is recorded and what else it did most of. `said` is the kind of work that the reader knows already.
pub fn whole_statement(recorded: &FindingStatement, said: WorkMeasure) -> Vec<String> {
    let statement = &recorded.statement;
    let mut sentences = Vec::new();
    let members = statement.members.len() + statement.omitted.as_ref().map_or(0, |rest| rest.members as usize);
    if members > 1 {
        let differs: Vec<_> = statement.differs_in.iter().map(|&difference| difference_words(difference)).collect();
        sentences.push(if differs.is_empty() {
            t!("check.work_share.summary.ids", count = members)
        } else {
            t!("check.work_share.summary.ids_differ", count = members, by = format::list(&differs))
        });
    }
    for share in recorded.shares.iter().filter(|share| share.measure != said) {
        let (own, whole) = amounts(share);
        sentences.push(t!(
            "check.work_share.summary.also",
            share = format::percent(share.ratio()),
            of = of(share.measure),
            own = own,
            whole = whole
        ));
        sentences.extend(whole_unread(share));
    }
    for share in &recorded.over_day {
        let (own, whole) = amounts(share);
        sentences.push(t!(
            "check.work_share.summary.over_day",
            least = if share.own_extent == WorkExtent::AtLeast { "yes" } else { "no" },
            share = format::percent(share.ratio()),
            of = of(share.measure),
            own = own,
            whole = whole,
            read = share.periods,
            hours = share.expected_periods
        ));
    }
    if statement.also_in_callers {
        sentences.push(t!("check.work_share.summary.nested"));
    }
    sentences.extend(recorded.shares.iter().find(|share| share.measure == said).and_then(earlier_hours));
    sentences.extend(recorded.call_pattern.as_ref().and_then(|pattern| equal_calls(statement, pattern)));
    sentences
}

/// The counts, what they can mean and how to find out. They alone are no proof.
fn equal_calls(statement: &StatementFamily, pattern: &CallPattern) -> Option<String> {
    let (one, others): (Vec<_>, Vec<_>) = statement.members.iter().partition(|member| member.query == pattern.query);
    let hidden = statement.omitted.as_ref().map_or(0, |rest| rest.members as usize);
    let several = others.len() + hidden;
    let others = if several > MOST_NAMES || hidden > 0 {
        t!("check.work_share.other_queries", count = several)
    } else {
        format::list(&others.into_iter().map(query_name).collect::<Vec<_>>())
    };
    Some(t!(
        "check.work_share.summary.equal_calls",
        hours = pattern.hours,
        query = query_name(one.first()?),
        several = if several > 1 { "yes" } else { "no" },
        others = others,
        runs = format::count(pattern.calls_per_hour)
    ))
}

/// Names one of them. The same right shows the others.
fn unnamed_object(statement: &StatementFamily) -> Option<String> {
    let (query, lookup) =
        statement.members.iter().find_map(|member| Some((&member.query, member.object_lookup.as_ref()?)))?;
    let unnamed = message!("check.work_share.caveat.unnamed_object", id = MessageValue::name(&query.query_id));
    Some(Message::paragraph(vec![unnamed, how_to_find_the_name(lookup)]).render())
}

const MOST_NAMES: usize = 3;

fn query_name(member: &FamilyMember) -> String {
    let id = &member.query.query_id;
    match &member.object {
        Some(object) => t!("check.work_share.query_in", id = id, object = object),
        None => t!("check.work_share.query", id = id),
    }
}

/// Whether so much is normal for the statement. `None` when nobody compared it.
fn earlier_hours(share: &RecordedShare) -> Option<String> {
    let earlier = share.earlier.as_ref()?;
    let (hours, read, in_incident) = (earlier.hours, earlier.read, earlier.in_incident);
    let highest = amount(share.measure, earlier.highest);
    let compared = match earlier.compared {
        HourCompared::Unusual if earlier.highest <= 0.0 && read < hours => {
            t!("check.work_share.summary.none_read", hours = hours, read = read)
        }
        HourCompared::Unusual if earlier.highest <= 0.0 && earlier.last.is_none() => {
            t!("check.work_share.summary.new", hours = hours)
        }
        HourCompared::Unusual if earlier.highest <= 0.0 => t!("check.work_share.summary.none_before", hours = hours),
        HourCompared::Unusual => {
            t!("check.work_share.summary.unusual", highest = highest, hours = hours, read = read)
        }
        HourCompared::Scheduled => t!("check.work_share.summary.scheduled", hours = hours),
        HourCompared::Daily => {
            let time = MessageValue::Timestamp(earlier.last.as_ref()?.to_string());
            return Some(message!("check.work_share.summary.daily", time = time).render());
        }
        HourCompared::Usual => t!("check.work_share.summary.usual", highest = highest, hours = hours, read = read),
        HourCompared::TooFewHours if in_incident > 0 => {
            return Some(t!("check.work_share.summary.only_incident", n = in_incident));
        }
        HourCompared::TooFewHours => t!("check.work_share.summary.too_few_hours", hours = hours, read = read),
    };
    let left_out = (in_incident > 0).then(|| t!("check.work_share.summary.in_incident", n = in_incident));
    let last = earlier.last.as_ref().map(|last| last_like_it(last).render());
    let so_far = earlier.so_far.map(|own| t!("check.work_share.summary.so_far", own = amount(share.measure, own)));
    Some(so_far.into_iter().chain([compared]).chain(left_out).chain(last).collect::<Vec<_>>().join(" "))
}

/// When it had about as much before the hours that it was compared with.
fn last_like_it(last: &UtcInstant) -> Message {
    message!("check.work_share.last", time = MessageValue::Timestamp(last.to_string()))
}

fn difference_words(difference: FamilyDifference) -> String {
    let what = match difference {
        FamilyDifference::Batch => "batch",
        FamilyDifference::Object => "object",
        FamilyDifference::Parameters => "parameters",
        FamilyDifference::Settings => "settings",
        FamilyDifference::User => "user",
        FamilyDifference::Nesting => "nesting",
    };
    t!("check.work_share.differs", what = what)
}

fn whole_unread(share: &RecordedShare) -> Option<String> {
    crate::case::words::whole_unread(share).map(|words| words.render())
}

fn amounts(share: &RecordedShare) -> (String, String) {
    (amount(share.measure, share.own), amount(share.measure, share.whole))
}

fn amount(measure: WorkMeasure, value: f64) -> String {
    match measure.unit() {
        Unit::Ms => format::duration(value),
        Unit::Bytes => format::bytes(value),
        _ => format::count(value),
    }
}

/// The words for the whole, such as all recorded waits for locks.
fn of(measure: WorkMeasure) -> String {
    t!("check.work_share.of", of = kind(measure))
}

/// Selects the words in a message.
pub(crate) fn kind(measure: WorkMeasure) -> &'static str {
    match measure {
        WorkMeasure::Elapsed => "elapsed",
        WorkMeasure::Cpu => "cpu",
        WorkMeasure::LogicalReads => "logical_reads",
        WorkMeasure::PhysicalReads => "physical_reads",
        WorkMeasure::Wait { class } => match class {
            WaitClass::Lock => "lock",
            WaitClass::Latch => "latch",
            WaitClass::Storage => "storage",
            WaitClass::Io => "io",
            WaitClass::Log | WaitClass::LogGovernance => "log",
            WaitClass::Network => "network",
            WaitClass::Memory => "memory",
            WaitClass::Parallelism => "parallelism",
            WaitClass::Compilation => "compilation",
            WaitClass::Workers => "workers",
            WaitClass::Cpu | WaitClass::Rpc | WaitClass::Rows | WaitClass::Other => "other",
        },
        WorkMeasure::Calls
        | WorkMeasure::Rows
        | WorkMeasure::LogBytes
        | WorkMeasure::TemporaryBytes
        | WorkMeasure::Planning
        | WorkMeasure::Io => "other",
    }
}

#[cfg(test)]
mod tests;
