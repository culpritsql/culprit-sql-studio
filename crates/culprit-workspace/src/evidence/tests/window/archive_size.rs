//! What a question about one database costs is decided by its answer, not by the size of the archive. And whatever was read
//! is told, also when the read has to stop.

use super::*;
use crate::evidence::NamedWindowQuery;
use culprit_evidence::delivery::object_store::state::{MAX_ROOT_BYTES, ROOT_KEY};
use culprit_protocol::{CollectedEvidenceMetrics, CollectionTarget, TelemetryStream, derived_diagnosis::RankedAnswer};

const DATABASES: u32 = 50;
/// The name of the connection in every analysis of the database that is asked for.
const ASKED: &str = "window-source";

/// An analysis that looked at the minutes since `from` and found nothing.
fn quiet(found: &DerivedDiagnosis, alias: &str, from: chrono::DateTime<chrono::Utc>) -> DerivedDiagnosis {
    let mut quiet = found.clone();
    (quiet.incidents, quiet.findings, quiet.changes) = (vec![], vec![], vec![]);
    let description = &mut quiet.description;
    description.counts = Default::default();
    description.display.connection_alias = alias.into();
    description.observed_from = from.to_rfc3339();
    description.observed_until = (from + chrono::Duration::minutes(5)).to_rfc3339();
    sealed(quiet, format!("quiet-{}", from.timestamp()))
}

/// The analysis of another read, which has only some of the findings. Two analyses of one read would both have judged every
/// check, so the findings of the older one wouldn't count.
fn with_findings(found: &DerivedDiagnosis, kept: std::ops::Range<usize>) -> DerivedDiagnosis {
    let (mut part, name) = (found.clone(), format!("part-{}", kept.start));
    let read_until = culprit_model::parse_utc_instant(&found.description.judged_read_until).unwrap();
    let later = chrono::Duration::minutes(1 + i64::try_from(kept.start).unwrap());
    part.description.judged_read_until = (read_until + later).to_rfc3339();
    part.findings = found.findings[kept].to_vec();
    part.description.counts.findings = u32::try_from(part.findings.len()).unwrap();
    sealed(part, name)
}

/// All of them were made from the same captures, so only their name keeps one analysis from being a copy of another.
fn sealed(mut diagnosis: DerivedDiagnosis, name: String) -> DerivedDiagnosis {
    let description = &mut diagnosis.description;
    description.analyzer.revision = Some(name);
    description.analysis_id = description.expected_analysis_id().unwrap();
    for finding in &mut diagnosis.findings {
        finding.analysis_id.clone_from(&description.analysis_id);
    }
    diagnosis
}

/// Half of the analyses looked at the hour that is asked for, and the others at the days before.
async fn fleet(analyses_of_each: u32) -> (Fixture, WarehouseWindowQuery) {
    let (fixture, mut request) = fixture().await;
    request.view = WarehouseWindowView::PublishedAnswers;
    let (found, observed) = (current_findings(&fixture).await, observed_source(&fixture).await);
    let window = culprit_model::parse_utc_instant(&request.window.from).unwrap();
    for number in 0..DATABASES * analyses_of_each {
        let (database, analysis) = (number % DATABASES, i64::from(number / DATABASES));
        let (mut observed, mut alias) = (observed.clone(), ASKED.to_owned());
        if database > 0 {
            let CollectionTarget::Database(route) = &mut observed.target else { panic!("a database") };
            route.database = format!("orders_{database}");
            route.incarnation = Some(format!("the epoch of orders_{database}"));
            alias = format!("orders {database}");
        }
        let looked_at = match analysis % 2 {
            0 => window + chrono::Duration::minutes(analysis % 60),
            _ => window - chrono::Duration::days(analysis),
        };
        publish_analysis(&fixture, observed, quiet(&found, &alias, looked_at), 100_001 + u64::from(number)).await;
    }
    // A name resolves through the newest publication. Keep that proof identical in both archives.
    // If all publications tie on time, the source and range IDs can choose a different manifest.
    let latest = ["2020-01-01T12:00:02Z", "2020-01-01T12:00:03Z"];
    let source = analysis_source(observed, &found);
    fixture.append_collected(source, found.into_records().collect(), 200_000, latest).await;
    (fixture, request)
}

async fn named(fixture: &Fixture, name: &str, asked: &WarehouseWindowQuery) -> Result<WarehouseWindowReport> {
    let request = NamedWindowQuery {
        resource_name: name,
        window: &asked.window,
        as_of: &asked.as_of,
        view: asked.view,
        page_rows: asked.page_rows,
        after: asked.after.as_ref(),
    };
    fixture.service.window_named(&request, EvidenceReadBudget::default(), &CancellationToken::new()).await
}

async fn window(fixture: &Fixture, asked: &WarehouseWindowQuery, max_queries: u32) -> Result<WarehouseWindowReport> {
    let budget = EvidenceReadBudget { max_queries, ..Default::default() };
    fixture.service.window(asked, budget, &CancellationToken::new()).await
}

fn cases(report: &WarehouseWindowReport) -> Vec<&str> {
    report.answers.worst.iter().map(|answer: &RankedAnswer| answer.case_id.as_str()).collect()
}

fn left_out(report: &WarehouseWindowReport) -> Option<u32> {
    report.gaps.iter().find_map(|gap| match gap {
        WarehouseWindowGap::MoreCases { cases } => Some(*cases),
        _ => None,
    })
}

fn has(report: &WarehouseWindowReport, kind: &str) -> bool {
    report.gaps.iter().any(|gap| serde_json::to_value(gap).unwrap()["kind"] == kind)
}

#[tokio::test]
async fn one_database_of_fifty_costs_the_same_when_the_archive_is_twice_as_large() {
    let mut work: Vec<(CollectedEvidenceMetrics, u32)> = vec![];
    for analyses_of_each in [4, 8] {
        let (fixture, request) = fleet(analyses_of_each).await;
        let report = named(&fixture, ASKED, &request).await.unwrap();
        assert!(!report.answers.worst.is_empty(), "the finding is on the first page, before all that found nothing");
        assert_eq!(report.answers.cases as usize, report.answers.worst.len());
        assert!(!report.published[0].findings.is_empty());
        assert!(report.next.is_none() && report.discovery_complete, "{:?}", report.gaps);
        work.push((report.archive_work, report.incidents.candidate_rows));

        // Its own name isn't in the warehouse. Then the newest capture of each database tells it.
        let other = named(&fixture, "orders_37", &request).await.unwrap();
        assert!(other.answers.worst.is_empty() && !has(&other, "no-published-analyses"));
        assert_eq!(named(&fixture, "orders 37", &request).await.unwrap().request.resource, other.request.resource);
        let missing = named(&fixture, "orders_99", &request).await.unwrap_err();
        assert_eq!(missing.message, culprit_model::t!("incident.cli.resource_missing"));
    }
    let [(small, small_rows), (large, large_rows)] = &work[..] else { panic!("two archives") };
    assert_eq!((small.queries, small.selected_rows, small_rows), (large.queries, large.selected_rows, large_rows));
    assert_eq!(small.proof_bytes, large.proof_bytes);
    assert!(small.queries <= 16, "{small:?}");
}

/// Everything that a root may hold: 20,000 captures that wait for their first diagnosis, and read positions of so many
/// databases that a collector can't write more. Returns its size.
fn fill_the_root(fixture: &Fixture) -> u64 {
    let captures = 20_000;
    fixture.objects.rewrite(ROOT_KEY, |root| {
        let first = root["head"]["order"].as_u64().unwrap() + 1;
        let waiting = (first..first + captures).map(|order| {
            let range_id = culprit_model::plan::digest(&order.to_le_bytes());
            (order.to_string(), serde_json::json!(range_id))
        });
        root["pending"]["undiagnosed"] = serde_json::Value::Object(waiting.collect());
        root["head"]["order"] = (first + captures).into();
        root["indexed_order"] = (first + captures - 1).into();
        let position = "2020-01-01T06:00:00Z".repeat(10);
        let (used, each) = (root.to_string().len(), position.len() + 70);
        for database in 0..(MAX_ROOT_BYTES - used) / each {
            let stream = culprit_model::plan::digest(&database.to_le_bytes());
            root["checkpoints"][stream] = position.as_str().into();
        }
    })
}

#[tokio::test]
async fn an_answer_comes_from_the_largest_archive_that_a_collector_may_write() {
    let (fixture, request) = fleet(4).await;
    let before = named(&fixture, ASKED, &request).await.unwrap();
    let bytes = fill_the_root(&fixture);
    let budget = EvidenceReadBudget::default();
    assert!((MAX_ROOT_BYTES as u64 - 1024..=MAX_ROOT_BYTES as u64).contains(&bytes), "{bytes}");
    assert!(bytes > budget.max_proof_bytes, "as a part of the proofs it would leave no answer at all");
    fixture.objects.reads.lock().unwrap().clear();
    let report = named(&fixture, ASKED, &request).await.unwrap();
    assert!(report.next.is_none() && report.discovery_complete, "{:?}", report.gaps);
    let said = |report: &WarehouseWindowReport| serde_json::to_value((&report.answers, &report.published)).unwrap();
    assert_eq!(said(&report), said(&before));
    assert_eq!(report.archive_work.proof_bytes, before.archive_work.proof_bytes);

    let root = report.archive_work.root.unwrap();
    assert_eq!(root.bytes, bytes);
    assert!(culprit_model::parse_utc_instant(&root.at).is_ok(), "the answer says as of when it knows the archive");
    let reads = fixture.objects.reads.lock().unwrap();
    let [roots, manifests] =
        [ROOT_KEY, "manifests/"].map(|key| reads.iter().filter(|read| read.starts_with(key)).count());
    assert!(roots == 1 && manifests > 1, "{roots} roots for {manifests} originals");
}

#[tokio::test]
async fn a_page_begins_with_the_worst_case_and_says_how_many_it_leaves_out() {
    let (fixture, mut request) = fixture().await;
    request.view = WarehouseWindowView::PublishedAnswers;
    let (found, observed) = (current_findings(&fixture).await, observed_source(&fixture).await);
    let all = found.findings.len();
    assert!(all > 1, "one case in each of two analyses");
    let looked_at = culprit_model::parse_utc_instant(&request.window.from).unwrap();
    for (sequence, analysis) in [
        (100_100, with_findings(&found, 1..all)),
        (100_101, with_findings(&found, 0..1)),
        (100_102, quiet(&found, ASKED, looked_at)),
    ] {
        publish_analysis(&fixture, observed.clone(), analysis, sequence).await;
    }
    let everything = {
        let whole = WarehouseWindowQuery { page_rows: 3, ..request.clone() };
        window(&fixture, &whole, 128).await.unwrap()
    };
    assert_eq!(
        (everything.published.len(), left_out(&everything)),
        (2, None),
        "one that found nothing isn't an answer"
    );
    let ranked = cases(&everything);
    assert_eq!((everything.answers.cases as usize, ranked.len()), (all, all));

    let first = window(&fixture, &request, 128).await.unwrap();
    assert_eq!(first.answers.cases as usize, all, "the count is about the window and not about the page");
    let told = cases(&first);
    assert_eq!(told[0], ranked[0]);
    assert_eq!(left_out(&first).unwrap() as usize, all - told.len());
    assert!(!has(&first, "more-published-analyses") && !first.discovery_complete);
    let second = WarehouseWindowQuery { after: first.next.clone(), ..request.clone() };
    let second = window(&fixture, &second, 128).await.unwrap();
    assert_eq!((second.answers.cases as usize, left_out(&second)), (all, None));
    assert_eq!(told.len() + cases(&second).len(), all);
    assert!(second.next.is_none());
}

#[tokio::test]
async fn a_read_that_reaches_its_limit_tells_what_it_read_and_goes_on_with_the_next_page() {
    let (fixture, mut request) = fixture().await;
    request.view = WarehouseWindowView::PublishedAnswers;
    let (found, observed) = (current_findings(&fixture).await, observed_source(&fixture).await);
    let all = found.findings.len();
    for (sequence, analysis) in [(100_100, with_findings(&found, 1..all)), (100_101, with_findings(&found, 0..1))] {
        publish_analysis(&fixture, observed.clone(), analysis, sequence).await;
    }
    request.page_rows = 2;
    let whole = window(&fixture, &request, 128).await.unwrap();
    assert_eq!((whole.published.len(), whole.next.is_none()), (2, true));
    let ranked: Vec<_> = cases(&whole).into_iter().map(str::to_owned).collect();
    let mut stopped = 0;
    for max_queries in 1..=whole.archive_work.queries {
        let report = match window(&fixture, &request, max_queries).await {
            Ok(report) => report,
            Err(error) => {
                assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
                assert_eq!(stopped, 0, "more room never tells less");
                continue;
            }
        };
        assert!(report.archive_work.queries <= max_queries);
        assert_eq!(cases(&report)[0], ranked[0], "with {max_queries} queries");
        let Some(next) = report.next.clone() else { continue };
        stopped += 1;
        assert!(has(&report, "read-limit-reached") && !report.discovery_complete);
        assert_eq!(left_out(&report).unwrap() as usize, all - cases(&report).len());
        let rest = WarehouseWindowQuery { after: Some(next), ..request.clone() };
        let rest = window(&fixture, &rest, 128).await.unwrap();
        let told: Vec<_> = cases(&report).into_iter().chain(cases(&rest)).map(str::to_owned).collect();
        assert_eq!(told.len(), all, "nothing is lost between two pages");
    }
    assert!(stopped > 0, "at least one limit falls between the two analyses");
}

#[tokio::test]
async fn an_analysis_whose_rows_have_not_arrived_is_not_known_yet_and_never_good_news() {
    let none = culprit_model::t!("window.reader.no_warnings");
    for arrived in [true, false] {
        let (fixture, mut request) = fixture().await;
        let (found, observed) = (current_findings(&fixture).await, observed_source(&fixture).await);
        let range = publish_analysis(&fixture, observed, found, 100_100).await;
        if !arrived {
            fixture.omit_row(&range, TelemetryStream::DerivedFindings, 0);
        }
        request.window = crate::capture_fixtures::window::window(6, 7);
        request.view = WarehouseWindowView::EarlyWarnings;
        let report = window(&fixture, &request, 128).await.unwrap();
        assert!(report.published.is_empty());
        assert_eq!(report.qualifications.contains(&none), arrived, "{:?}", report.qualifications);
        assert_eq!(has(&report, "unread-analyses"), !arrived);
        request.view = WarehouseWindowView::PublishedAnswers;
        let report = window(&fixture, &request, 128).await.unwrap();
        assert_eq!(has(&report, "unread-analyses"), !arrived);
    }
}
