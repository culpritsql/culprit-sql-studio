//! What a person is told about a database, through the product's own read of the warehouse.
//!
//! The rows are the ones that the collector delivered. The read finds the analyses of a window, proves each of them
//! against the archive and puts the answers in order, as the app, the command line and an assistant get them.

use super::scripted_server::Collector;
use crate::evidence::{EvidenceService, NamedWindowQuery};
use culprit_collector::clock;
use culprit_core::{WarehouseWindowReport, evidence::NativeRange, warehouse_window::WindowPublishedAnalysis};
use culprit_evidence::{
    analytical::{evidence::EvidenceReadBudget, test_support::delivered::DeliveredRows},
    delivery::recovery::reopen,
};
use culprit_model::derived_diagnosis::AnsweredStatementKind;
use culprit_protocol::{
    PublishedResourceWindow, WarehouseWindowView,
    derived_diagnosis::{
        DerivedAnswer, DerivedAnswerKind, DerivedIncident, ListedStatements, RankedAnswer, RankedStatement,
        participants::DerivedWaitBlocker,
    },
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// The most analyses that one page has.
const PAGE: u32 = 8;

impl Collector {
    /// Every page about the last hours, in order.
    pub(super) async fn told_about(&self, database: &str, hours: i64) -> Vec<WarehouseWindowReport> {
        let archive = &*self.local.recovery;
        let ranges = archive.committed_ranges().await.unwrap();
        let contract = ranges.first().expect("the collector delivered nothing").contract.clone();
        let mut warehouse = DeliveredRows::new(&contract);
        for range in ranges {
            let range = reopen::<NativeRange>(archive, &range.range_id).await.unwrap();
            warehouse.add(&range, archive).await;
        }
        let roster = Arc::new(culprit_portable_roster::builtin_roster());
        let service = EvidenceService::from_test_reader(
            roster,
            contract,
            Arc::new(self.archive.clone()),
            warehouse.into_reader(),
        );

        let as_of = clock::now();
        let window = PublishedResourceWindow {
            from: (as_of - chrono::TimeDelta::hours(hours)).to_rfc3339(),
            until: as_of.to_rfc3339(),
        };
        let mut pages: Vec<WarehouseWindowReport> = vec![];
        loop {
            let request = NamedWindowQuery {
                resource_name: database,
                window: &window,
                as_of: &window.until,
                view: WarehouseWindowView::PublishedAnswers,
                page_rows: PAGE,
                after: pages.last().and_then(|page| page.next.as_ref()),
            };
            let page = service.window_named(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await;
            pages.push(page.unwrap());
            if pages.last().unwrap().next.is_none() {
                return pages;
            }
        }
    }
}

/// The statement to look at first. Those who waited for each other have none.
fn first(answer: &RankedAnswer) -> Option<&RankedStatement> {
    match answer.statements.as_ref()? {
        ListedStatements::First(statement) => Some(statement),
        ListedStatements::Ring(_) => None,
    }
}

/// What the statement of an answer is in its case.
pub(super) fn role(answer: &RankedAnswer) -> Option<AnsweredStatementKind> {
    first(answer).map(|statement| statement.kind)
}

pub(super) fn sql(answer: &RankedAnswer) -> Option<&str> {
    first(answer)?.sql.as_deref()
}

/// The last answer about each case, the worst first. An open case is on every page that has an analysis of it.
pub(super) fn answers(pages: &[WarehouseWindowReport]) -> Vec<&RankedAnswer> {
    let mut last: Vec<&RankedAnswer> = vec![];
    for answer in pages.iter().flat_map(|page| &page.answers.worst) {
        match last.iter_mut().find(|known| known.case_id == answer.case_id) {
            Some(known) if known.seen_until <= answer.seen_until => *known = answer,
            Some(_) => {}
            None => last.push(answer),
        }
    }
    last.sort_by(|one, other| other.score.total_cmp(&one.score));
    last
}

/// The case that a person sees who opens an answer.
pub(super) fn opened<'p>(pages: &'p [WarehouseWindowReport], answer: &RankedAnswer) -> &'p DerivedIncident {
    let revisions = pages.iter().flat_map(|page| &page.incidents.incidents);
    let of_the_case = revisions.filter(|one| one.entry.episode_id == answer.case_id);
    let newest = of_the_case.max_by_key(|one| one.entry.revision);
    newest.unwrap_or_else(|| panic!("nobody can open this: {answer:#?}"))
}

/// The finding that a person sees who opens an answer, with all of its statement's IDs.
pub(super) fn opened_finding(pages: &[WarehouseWindowReport], answer: &RankedAnswer) -> DerivedAnswer {
    let newest = |one: &&WindowPublishedAnalysis| one.context.description.analysis_id == answer.analysis_id;
    let published = pages.iter().flat_map(|page| &page.published).filter(newest);
    let mut same = published.flat_map(|one| &one.findings).map(|row| row.finding.answer());
    same.find(|one| one.case_id == answer.case_id).unwrap_or_else(|| panic!("nobody can open this: {answer:#?}"))
}

/// The only case that there is about a database: what the list says of it, and what opening it shows.
pub(super) fn only_case(pages: &[WarehouseWindowReport]) -> (&RankedAnswer, &DerivedIncident) {
    let [answer] = answers(pages)[..] else { panic!("one case:\n{}", list(pages)) };
    (answer, opened(pages, answer))
}

/// The same where the hours have findings of their own beside the incident.
pub(super) fn only_incident(pages: &[WarehouseWindowReport]) -> (&RankedAnswer, &DerivedIncident) {
    let mut incidents = answers(pages);
    incidents.retain(|answer| answer.kind == DerivedAnswerKind::Incident);
    let [answer] = incidents[..] else { panic!("one incident:\n{}", list(pages)) };
    (answer, opened(pages, answer))
}

/// All of it as the command line prints it.
pub(super) fn printed(pages: &[WarehouseWindowReport]) -> String {
    let roster = culprit_portable_roster::builtin_roster();
    let page = |page| crate::presentation::native::window(page, &roster).unwrap();
    pages.iter().map(page).collect::<Vec<_>>().join("\n\n")
}

/// Who waited for whom, by the numbers of their sessions, for which object and how many milliseconds.
pub(super) fn waited(case: &DerivedIncident) -> Vec<(&str, &str, Option<&str>, Option<u64>)> {
    let edges = case.case.participants.edges.iter().map(|edge| {
        let blocker = match &edge.blocker {
            DerivedWaitBlocker::Participant { id } => id,
            DerivedWaitBlocker::Unknown { native_id, .. } => native_id,
        };
        (edge.waiter.as_str(), blocker.as_str(), edge.object.as_deref(), edge.elapsed_ms.map(|ms| ms.get()))
    });
    edges.collect()
}

/// The whole list as a person would see it, and what the pages say is missing. For a test that fails.
pub(super) fn list(pages: &[WarehouseWindowReport]) -> String {
    let line = |answer: &RankedAnswer| {
        let RankedAnswer { score, kind, status, title, readings, .. } = answer;
        format!("{score:5.1} {kind:?} {status:?} {title:?} {:?} {:?}, {readings} times", role(answer), sql(answer))
    };
    let answers = answers(pages).into_iter().map(line);
    let gaps = pages.iter().flat_map(|page| &page.gaps).map(|gap| format!("gap: {gap:?}"));
    answers.chain(gaps).collect::<Vec<_>>().join("\n")
}
