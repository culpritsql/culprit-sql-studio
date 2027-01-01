//! What a person is told about a database, through the product's own read of the warehouse.
//!
//! The rows are the ones that the collector delivered. The read finds the analyses of a window, proves each of them
//! against the archive and puts the answers in order, as the app, the command line and an assistant get them.

use crate::{
    IncidentTime,
    evidence::{EvidenceService, IncidentRequest, NamedWindowQuery},
};
use chrono::{DateTime, Utc};
use culprit_collector::clock;
use culprit_core::{IncidentReadReport, WarehouseWindowReport, evidence::NativeRange};
use culprit_evidence::{
    analytical::test_support::delivered::DeliveredRows,
    delivery::{object_store::transport::ObjectReadTransport, recovery::reopen},
};
use culprit_model::{Result, derived_diagnosis::AnsweredStatementKind};
use culprit_native_collector::collector::delivery::object_store::ObjectRecoveryStore;
use culprit_protocol::{
    PublishedResourceWindow, WarehouseFleetReport, WarehouseFleetRequest, WarehouseWindowView,
    derived_diagnosis::{
        DerivedAnswer, DerivedAnswerKind, DerivedIncident, ListedStatements, RankedAnswer, RankedStatement,
        participants::DerivedWaitBlocker,
    },
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// The most analyses that one page has.
const PAGE: u32 = 8;

/// The product's reader over everything that an archive has. It opens all of it, so whoever reads often keeps the reader.
pub(super) async fn reader(archive: &ObjectRecoveryStore, objects: Arc<dyn ObjectReadTransport>) -> EvidenceService {
    let ranges = archive.committed_ranges().await.unwrap();
    let contract = ranges.first().expect("nothing was archived").contract.clone();
    let mut warehouse = DeliveredRows::new(&contract);
    for range in ranges {
        let range = reopen::<NativeRange>(archive, &range.range_id).await.unwrap();
        warehouse.add(&range, archive).await;
    }
    let roster = Arc::new(culprit_portable_roster::builtin_roster());
    EvidenceService::from_test_reader(roster, contract, objects, warehouse.into_reader())
}

/// The incidents around a moment. The command line finds them by the name of a connection. The app and an assistant find
/// them with the entry that the list of databases has for it, and there is none for a connection that reads only a server.
pub(super) async fn looked_up(
    service: &EvidenceService,
    connection: &str,
    around: DateTime<Utc>,
) -> Vec<(&'static str, Result<IncidentReadReport>)> {
    let (budget, stop) = (IncidentRequest::default_budget(), CancellationToken::new());
    // Five minutes to each side, as for a person. Here it's the collector's clock that says what is recorded by now.
    let as_of = clock::now().to_rfc3339();
    let [from, until] = [-5, 5].map(|minutes| (around + chrono::TimeDelta::minutes(minutes)).to_rfc3339());
    let window = PublishedResourceWindow { from, until };
    let time = IncidentTime::Window { window: &window, as_of: &as_of };
    let mut found = vec![("by name", service.incident_named(connection, time, budget, &stop).await)];
    let list = listed(service).await;
    if let Some(entry) = list.rows.iter().find(|row| row.connection_alias.as_deref() == Some(connection)) {
        found.push(("from the list", service.resource_incident(&entry.selector, time, budget, &stop).await));
    }
    found
}

/// The list of all databases, as the app, the command line and an assistant get it.
pub(super) async fn listed(service: &EvidenceService) -> WarehouseFleetReport {
    let request = WarehouseFleetRequest { as_of: clock::now().to_rfc3339(), ..Default::default() };
    service.fleet(&request, EvidenceService::fleet_budget(), &CancellationToken::new()).await.unwrap()
}

/// Every page about the last hours of a connection, in order, from what an archive has.
pub(super) async fn told_about(service: &EvidenceService, connection: &str, hours: i64) -> Vec<WarehouseWindowReport> {
    let as_of = clock::now();
    let window = PublishedResourceWindow {
        from: (as_of - chrono::TimeDelta::hours(hours)).to_rfc3339(),
        until: as_of.to_rfc3339(),
    };
    let mut pages: Vec<WarehouseWindowReport> = vec![];
    loop {
        let request = NamedWindowQuery {
            resource_name: connection,
            window: &window,
            as_of: &window.until,
            view: WarehouseWindowView::PublishedAnswers,
            page_rows: PAGE,
            after: pages.last().and_then(|page| page.next.as_ref()),
        };
        // Every view of the product reads with this allowance.
        let budget = IncidentRequest::default_budget();
        let page = service.window_named(&request, budget, &CancellationToken::new()).await;
        pages.push(page.unwrap());
        if pages.last().unwrap().next.is_none() {
            return pages;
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

/// What the command line prints about this case alone, as it stands now.
fn opened_text(pages: &[WarehouseWindowReport], answer: &RankedAnswer) -> String {
    let newest = opened(pages, answer);
    let has_it = |page: &&WarehouseWindowReport| page.incidents.incidents.contains(newest);
    let mut report = pages.iter().find(has_it).unwrap().incidents.clone();
    report.incidents = vec![newest.clone()];
    report.history.entries.clear();
    crate::presentation::native::incidents(&report)
}

/// The same, and what the case says isn't known. The command line prints that with the history of the case.
pub(super) fn all_said(pages: &[WarehouseWindowReport], answer: &RankedAnswer) -> String {
    let reasons = opened(pages, answer).entry.reasons.iter().map(|reason| format!("\n{reason}"));
    [opened_text(pages, answer)].into_iter().chain(reasons).collect()
}

/// The finding that a person sees who opens an answer, with all of its statement's IDs.
pub(super) fn opened_finding(pages: &[WarehouseWindowReport], answer: &RankedAnswer) -> DerivedAnswer {
    let published = pages.iter().flat_map(|page| &page.published);
    let published = published.filter(|one| one.context.description.analysis_id == answer.analysis_id);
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
    let [answer] = incidents[..] else { panic!("one incident:\n{}\n\n{}", list(pages), printed(pages)) };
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
