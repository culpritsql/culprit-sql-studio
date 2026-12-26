//! The digest: one report, compared with the previous one when there is one, in the few facts a scheduled job posts.

use std::borrow::Cow;

use crate::{
    Finding, Report, ResolvedReport,
    engines::place::{EnginePlace, engine_of},
};
use culprit_checks::refine::PortableFacts;
use culprit_checks::views::digest::{
    self as portable, DigestBaseline, DigestComposeInput, DigestFindingInput, DigestWorkload,
};
use culprit_model::Profile;
#[cfg(test)]
use culprit_model::Severity;
#[cfg(test)]
use culprit_model::finding::SubjectKind;
use culprit_model::reports::digest::{Digest, DigestDeadlocks, DigestFinding, DigestTopQuery};

pub fn digest_in(
    source: &ResolvedReport<'_>,
    previous: Option<&ResolvedReport<'_>>,
    top: usize,
    top_queries: usize,
) -> culprit_model::error::Result<Digest> {
    DigestView::original(source).digest(previous.map(DigestView::original).as_ref(), top, top_queries)
}

pub fn digest_since_in(
    source: &ResolvedReport<'_>,
    previous: &Digest,
    top: usize,
    top_queries: usize,
) -> culprit_model::error::Result<Digest> {
    DigestView::original(source).since(previous, top, top_queries)
}

/// Decision evidence and display fields for the same scan. Redaction never changes
/// eligibility, ranking, absence evidence, event baselines, or the findings chosen.
pub struct DigestView<'a> {
    source: ResolvedReport<'a>,
    snapshot: Cow<'a, crate::SnapshotDraft>,
    findings: Cow<'a, [Finding]>,
    headline: Cow<'a, str>,
    shared: bool,
}

impl<'a> DigestView<'a> {
    fn original(source: &ResolvedReport<'a>) -> Self {
        let report = source.wire();
        Self {
            source: *source,
            snapshot: Cow::Borrowed(&report.snapshot),
            findings: Cow::Borrowed(&report.findings),
            headline: Cow::Borrowed(&report.summary.headline),
            shared: false,
        }
    }

    /// Keep private join keys until the publisher can issue scoped public IDs.
    /// The intermediate view is deliberately not serializable.
    pub fn for_publication(source: &ResolvedReport<'a>) -> culprit_model::error::Result<Self> {
        let report = source.wire();
        let snapshot = crate::redact::redact_snapshot_in(source.snapshot())?;
        let findings = report
            .findings
            .iter()
            .map(|finding| crate::redact::redact_finding_in(finding, source.snapshot()))
            .collect::<culprit_model::error::Result<Vec<_>>>()?;
        let owner = source.snapshot().engine();
        let known_error = |error: &str| crate::redact::public_error_label(owner.spec(), error);
        let headline = report
            .summary
            .headline_message
            .as_ref()
            .and_then(|message| message.shared_naming(owner.grammar(), &known_error))
            .map(|message| message.render())
            .unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into());
        Ok(Self {
            source: *source,
            snapshot: Cow::Owned(snapshot),
            findings: Cow::Owned(findings),
            headline: Cow::Owned(headline),
            shared: true,
        })
    }

    pub fn snapshot(&self) -> &crate::SnapshotDraft {
        &self.snapshot
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// `None` is an engine that has nothing of its own to add.
    fn owner(&self) -> Option<&'static dyn EnginePlace> {
        engine_of(&self.source.snapshot().engine().id())
    }

    fn inputs(&self) -> impl Iterator<Item = DigestFindingInput<'_, crate::FindingFacts>> {
        let owner = self.owner();
        self.source.wire().findings.iter().zip(self.findings()).map(move |(raw, display)| DigestFindingInput {
            evidence: &raw.base,
            display_title: &display.title,
            display_impact: &display.impact.label,
            event_count: owner.and_then(|owner| owner.event_count(&raw.base)),
            plan_baseline: raw.facts.plan_baseline.as_ref(),
            recorded_work: culprit_checks::cause::recorded_work(raw.facts.portable()),
        })
    }

    pub fn digest(
        &self,
        previous: Option<&Self>,
        top: usize,
        top_queries: usize,
    ) -> culprit_model::error::Result<Digest> {
        // A comparable prior scan has the same database and engine as this admitted report.
        let baseline = previous
            .filter(|p| p.source.wire().snapshot.report_comparison(&self.source.wire().snapshot).allows_comparison())
            .map(|p| {
                DigestBaseline::from_scan(
                    culprit_model::identity::ScanReference::of(&p.source.wire().snapshot),
                    p.inputs(),
                    &p.source.wire().assessments,
                )
            });
        build(self, baseline, top, top_queries)
    }

    pub fn since(&self, previous: &Digest, top: usize, top_queries: usize) -> culprit_model::error::Result<Digest> {
        let baseline = self
            .snapshot()
            .digest_comparison(previous)
            .allows_comparison()
            .then(|| DigestBaseline::published(previous));
        build(self, baseline, top, top_queries)
    }
}

fn build(
    view: &DigestView<'_>,
    baseline: Option<DigestBaseline<'_, crate::FindingFacts>>,
    top: usize,
    top_queries: usize,
) -> culprit_model::error::Result<Digest> {
    let report = view.source.wire();
    let profile = view.source.snapshot().engine().spec();
    let mut advice = crate::analysis::index_advice_in(&view.source);
    if view.shared {
        advice.share_sentences(culprit_model::disclosure::SqlDisclosure::redacted(view.source.snapshot().engine()));
    }
    let owner = view.owner();
    let finding_inputs: Vec<_> = view.inputs().collect();
    let previous_at = baseline.as_ref().and_then(DigestBaseline::observed_at);
    let paired = view.snapshot.checked_pair()?;
    let top_queries = heaviest_queries(view, &finding_inputs, top_queries)?;
    let indexes = owner
        .map(|owner| owner.digest_indexes(&report.snapshot, &paired.base().fields().indexes, &report.findings))
        .unwrap_or_default();
    let index_advice = portable::compose_index_advice(advice, indexes.creates, indexes.drops, top);
    let deadlocks = deadlocks(view, previous_at.as_ref().map(culprit_model::UtcInstant::as_str), top, profile);

    let events_since = owner.map(|owner| owner.events_since(&report.snapshot));

    Ok(portable::compose(
        DigestComposeInput {
            base: paired.base(),
            findings: &finding_inputs,
            assessments: &report.assessments,
            headline: &view.headline,
            measurement: view.snapshot.identified_measurement(),
            baseline,
            top_queries,
            index_advice,
            deadlocks,
            top,
        },
        |finding| absence_assessed(report, finding),
        |finding, prior, previous| events_since.as_ref()?(finding, prior, previous),
    ))
}

fn absence_assessed(report: &Report, finding: &DigestFinding) -> bool {
    report
        .finding_absence_problem_with_baseline(
            &finding.id,
            &finding.check,
            &finding.queries.iter().map(String::as_str).collect::<Vec<_>>(),
            finding.plan_baseline.as_ref(),
        )
        .is_none()
}

fn heaviest_queries(
    view: &DigestView<'_>,
    findings: &[DigestFindingInput<'_, crate::FindingFacts>],
    n: usize,
) -> culprit_model::error::Result<Vec<DigestTopQuery>> {
    let source = view.source.snapshot();
    let snapshot = source.wire();
    DigestWorkload {
        observed: snapshot.workload.as_ref(),
        sources: &snapshot.sources,
        display: view.snapshot.workload.as_ref(),
        engine: source.engine(),
        policies: source.policies(),
    }
    .heaviest(findings, n)
}

fn deadlocks(view: &DigestView<'_>, previous_at: Option<&str>, top: usize, profile: &Profile) -> DigestDeadlocks {
    let s = view.snapshot();
    let missing_note = s.deadlocks.is_none().then(|| {
        s.source_problem(&[culprit_model::coverage::sources::DEADLOCKS]).or_else(|| {
            s.notes
                .iter()
                .find(|n| {
                    culprit_model::coverage::same_source(culprit_model::coverage::sources::DEADLOCKS, &n.collector)
                })
                .map(|n| n.message.to_string())
        })
    });
    portable::projected_deadlocks(
        s.deadlocks.as_ref(),
        view.source.wire().snapshot.deadlocks.as_ref(),
        missing_note.flatten(),
        previous_at,
        top,
        |statement| portable::one_line(statement, profile.grammar()),
    )
}

#[cfg(test)]
mod tests {
    use super::{Report, Severity, SubjectKind};
    use culprit_checks::views::digest::STATEMENT_CHARS;

    fn report() -> Report {
        let text = std::fs::read_to_string(format!("{}/../../fixtures/mssql-demo.json", env!("CARGO_MANIFEST_DIR")))
            .expect("fixture");
        {
            let snapshot: crate::SnapshotDraft = serde_json::from_str(&text).expect("snapshot");
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        }
    }

    #[test]
    fn a_first_digest_counts_and_ranks_without_changes() {
        let r = report();
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 3, 5).unwrap()
        };
        let active = r.findings.iter().filter(|f| f.is_actionable()).count() as u32;
        assert_eq!(d.counts.active, active);
        assert_eq!(d.counts.high + d.counts.medium + d.counts.low, active);
        assert_eq!(d.top.len(), 3.min(active as usize));
        assert_eq!(d.top[0].id, r.findings.iter().find(|f| f.is_actionable()).unwrap().id.as_str());
        assert!(d.since.is_none());
        assert_eq!(d.headline, r.summary.headline);
        // The demo's history covers under a day: no day-over-day comparison.
        assert!(d.database_time.is_none() && d.day.is_none());
    }

    #[test]
    fn findings_about_the_same_query_are_one_item() {
        let mut r = report();
        let active: Vec<usize> = (0..r.findings.len()).filter(|&i| !r.findings[i].inactive).collect();
        let (a, b) = (active[0], active[2]);
        for i in [a, b] {
            r.findings[i].subject = culprit_model::finding::Subject { kind: SubjectKind::Query, name: "42".into() };
        }
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 3, 5).unwrap()
        };
        assert_eq!(d.top.len(), 3);
        assert_eq!(d.top[0].id, r.findings[a].id.as_str());
        assert_eq!(d.top[0].also, [r.findings[b].title.clone()]);
        assert!(d.top.iter().all(|f| *f.id != *r.findings[b].id));
        // Every finding is still kept for the next comparison.
        assert!(d.findings.iter().any(|f| *f.id == *r.findings[b].id));
    }

    #[test]
    fn a_previous_digest_is_as_good_a_baseline_as_its_report() {
        let now = report();
        let mut before = now.clone();
        before.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let gone = before.findings.remove(0);
        let from_report = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(
                &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                Some(&crate::ResolvedReport::resolve(&before, &roster).unwrap()),
                10,
                5,
            )
            .unwrap()
        }
        .since
        .expect("changes");
        let previous = {
            let report: &crate::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 3, 5).unwrap()
        };
        assert_eq!(previous.findings.len(), before.findings.iter().filter(|f| f.is_actionable()).count());
        let from_digest = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_since_in(
                &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                &previous,
                10,
                5,
            )
            .unwrap()
        }
        .since
        .expect("changes");
        assert_eq!(from_digest, from_report);
        assert_eq!(from_digest.new[0].id, gone.id.as_str());
    }

    fn with_escalations(mut r: Report, count: f64) -> Report {
        let mut f = crate::analysis::support::finding(
            "lock-escalations",
            "dbo.orders",
            culprit_model::finding::Category::Indexes,
            crate::analysis::support::subject(SubjectKind::Table, "dbo.orders"),
        );
        f.facts.refine_role = Some(culprit_model::finding::FindingRole::LockEscalations);
        f.title = "Row locks on orders escalated to a lock on the whole table".into();
        f.metrics = vec![culprit_model::Metric::said(
            culprit_mssql::catalog::index_operations::contention::history::events::ESCALATIONS_METRIC,
            count,
            culprit_model::Unit::Count,
        )];
        r.findings.push(f);
        r
    }

    #[test]
    fn native_digest_counts_follow_the_admitted_engine_and_keep_measured_zero() {
        let roster = culprit_portable_roster::builtin_roster();
        for owner in roster.engines() {
            let snapshot = crate::analysis::waits::snapshot_with(owner.id());
            let mut observed = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
            observed.findings.clear();
            let mut observed = with_escalations(observed, 0.0);
            let count = |report: &Report| {
                let source = crate::ResolvedReport::resolve(report, &roster).unwrap();
                let digest = crate::analysis::digest_in(&source, None, 1, 0).unwrap();
                let [item] = digest.findings.as_slice() else { panic!("expected the recorded finding") };
                let raw = &report.findings[0];
                let counted =
                    crate::engines::place::engine_of(&owner.id()).and_then(|owner| owner.event_count(&raw.base));
                assert_eq!(counted, item.count);
                item.count
            };
            let supported = owner.id() == culprit_portable_roster::engine_ids::MSSQL;
            assert_eq!(count(&observed), supported.then_some(0.0), "{}", owner.id());
            observed.findings[0].metrics.clear();
            assert_eq!(count(&observed), None, "{}", owner.id());
        }
    }

    #[test]
    fn a_profile_that_no_engine_registered_has_no_counts_even_if_it_copies_one_that_has() {
        static OTHER: culprit_model::EngineId = culprit_model::EngineId::from_static("other-digest-owner");
        let builtins = culprit_portable_roster::builtin_roster();
        let sql = builtins.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let profile = Box::leak(Box::new(culprit_model::Profile { id: &OTHER, ..*sql.spec() }));
        let roster = culprit_model::Roster::new([&*profile], &[]).unwrap();
        let recorded = with_escalations(report(), 7.0);
        let count = |owner: culprit_model::Engine| {
            crate::engines::place::engine_of(&owner.id())?.event_count(&recorded.findings.last().unwrap().base)
        };
        assert_eq!(count(sql), Some(7.0));
        assert_eq!(count(roster.require(&OTHER).unwrap()), None);
    }

    #[test]
    fn a_digest_looks_up_no_engine_beside_its_advice_and_its_snapshot() {
        use culprit_model::lookup_observer::observe;
        let roster = culprit_portable_roster::builtin_roster();
        let selected = with_escalations(report(), 7.0);
        let mut earlier = selected.clone();
        earlier.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let current = crate::ResolvedReport::resolve(&selected, &roster).unwrap();
        let previous = crate::ResolvedReport::resolve(&earlier, &roster).unwrap();
        let (_, _, supporting_lookups) = observe(|| {
            crate::analysis::index_advice_in(&current);
            selected.snapshot.checked_pair().unwrap();
        });
        let (digest, _, lookups) = observe(|| crate::analysis::digest_in(&current, Some(&previous), 10, 0).unwrap());
        assert!(digest.since.is_some());
        assert_eq!(lookups, supporting_lookups);
    }

    #[test]
    fn raw_escalation_totals_do_not_prove_growth_reset_or_a_quiet_interval() {
        let again = |now: f64, before: f64| {
            let mut previous = with_escalations(report(), before);
            previous.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
            let d = {
                let report: &crate::Report = &with_escalations(report(), now);
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    Some(&crate::ResolvedReport::resolve(&previous, &roster).unwrap()),
                    10,
                    5,
                )
                .unwrap()
            };
            assert_eq!(d.findings.iter().find(|f| f.id == "lock-escalations:dbo.orders").unwrap().count, Some(now));
            // A previous digest carries the count too.
            let from_digest = {
                let report: &crate::Report = &with_escalations(report(), now);
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_since_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    &{
                        let report: &crate::Report = &previous;
                        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(
                            &report.snapshot.server.engine,
                        ))
                        .unwrap();
                        crate::analysis::digest_in(
                            &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                            None,
                            10,
                            5,
                        )
                        .unwrap()
                    },
                    10,
                    5,
                )
                .unwrap()
            };
            assert_eq!(from_digest.since, d.since);
            d.since.expect("changes").again.iter().map(|f| f.count_since).collect::<Vec<_>>()
        };
        assert!(again(7.0, 4.0).is_empty());
        assert!(again(7.0, 7.0).is_empty());
        // Shrinking counts do not establish a native reset or make the smaller total recent.
        assert!(again(2.0, 10.0).is_empty());
        // A finding without a count since startup never shows here.
        assert!(
            {
                let current: &crate::Report = &report();
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&current.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(
                    &crate::ResolvedReport::resolve(current, &roster).unwrap(),
                    Some(&crate::ResolvedReport::resolve(&report(), &roster).unwrap()),
                    10,
                    5,
                )
                .unwrap()
            }
            .since
            .expect("changes")
            .again
            .is_empty()
        );
    }

    fn with_native_escalations(mut report: Report, count: f64) -> Report {
        use culprit_model::identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind};
        let mut index = report.snapshot.indexes[0].clone();
        index.schema = "dbo".into();
        index.table = "orders".into();
        index.native = Some(
            culprit_mssql::catalog::index_operations::contention::IndexContention {
                source_owner: Some(SharedResourceIdentity {
                    engine: culprit_portable_roster::engine_ids::MSSQL,
                    kind: SharedResourceKind::Node,
                    namespace: NativeIdentity::new("controlled-native-cluster"),
                    native: NativeIdentity::new("controlled-native-member"),
                }),
                reset: culprit_model::time::ResetMarker::Generation("controlled-native-index-generation".into()),
                lock_escalations: count,
                ..Default::default()
            }
            .into(),
        );
        let owner = culprit_model::finding::CatalogObjectRef::from(&index.base);
        report.snapshot.indexes = vec![index];
        let mut report = with_escalations(report, count);
        report.findings.last_mut().unwrap().facts.catalog_refs = vec![owner];
        report
    }

    #[test]
    fn escalation_deltas_use_exact_index_members_across_dotted_and_repeated_table_names() {
        use culprit_model::finding::CatalogObjectRef;
        let observed = |count, other| {
            let mut observed = with_native_escalations(report(), count);
            let mut second = observed.snapshot.indexes[0].clone();
            second.schema = "shop".into();
            second.table = "sales.orders".into();
            second.contention_mut().unwrap().lock_escalations = other;
            let first = &mut observed.snapshot.indexes[0];
            first.schema = "shop.sales".into();
            first.table = "orders".into();
            let finding = observed.findings.last_mut().unwrap();
            finding.subject.name = "shop.sales.orders".into();
            finding.facts.catalog_refs = vec![CatalogObjectRef::from(&first.base)];
            observed.snapshot.indexes.push(second);
            observed
        };
        let mut previous = observed(4.0, 2.0);
        previous.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let mut current = observed(7.0, 6.0);
        current.snapshot.indexes.reverse();
        current.snapshot.mssql_mut().unwrap().escalations_before =
            current.snapshot.index_baselines_from(&previous.snapshot).escalations;

        let roster = culprit_portable_roster::builtin_roster();
        let growth = |before: &Report, after: &Report| {
            let current = crate::ResolvedReport::resolve(after, &roster).unwrap();
            let prior = crate::ResolvedReport::resolve(before, &roster).unwrap();
            let digest = crate::analysis::digest_in(&current, Some(&prior), 10, 5).unwrap();
            digest.since.unwrap().again.into_iter().map(|finding| finding.count_since).collect::<Vec<_>>()
        };
        assert_eq!(growth(&previous, &current), [Some(3.0)]);

        let mut crossed = previous.clone();
        let finding = crossed.findings.last_mut().unwrap();
        finding.facts.catalog_refs = vec![CatalogObjectRef::from(&crossed.snapshot.indexes[1].base)];
        finding.metrics[0].value = 2.0;
        assert!(growth(&crossed, &current).is_empty(), "a different table had the same display label");

        let first = CatalogObjectRef::from(&current.snapshot.indexes[1].base);
        let other = CatalogObjectRef::from(&current.snapshot.indexes[0].base);
        for references in [vec![], vec![first.clone(), other], vec![first.clone(), first]] {
            let mut altered = current.clone();
            altered.findings.last_mut().unwrap().facts.catalog_refs = references;
            assert!(growth(&previous, &altered).is_empty());
        }
        let mut unbound = current.clone();
        unbound.findings.last_mut().unwrap().metrics[0].value = 8.0;
        assert!(growth(&previous, &unbound).is_empty(), "the measured total and metric must agree");
    }

    // Native identities and metrics establish the comparison independently of localized wording.
    #[test]
    fn native_event_deltas_require_the_exact_selected_parent_and_survive_localized_metrics() {
        let english_label = culprit_model::i18n::scope("en", || {
            with_native_escalations(report(), 4.0).findings.last().unwrap().metrics[0].label.clone()
        });
        let mut previous = culprit_model::i18n::scope("fr", || with_native_escalations(report(), 4.0));
        assert_ne!(previous.findings.last().unwrap().metrics[0].label, english_label);
        previous.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let mut current = with_native_escalations(report(), 7.0);
        current.snapshot.mssql_mut().unwrap().escalations_before =
            current.snapshot.index_baselines_from(&previous.snapshot).escalations;
        {
            let owner = crate::engines::place::engine_of(&current.snapshot.server.engine).unwrap();
            let events_since = owner.events_since(&current.snapshot);
            let prior = culprit_model::identity::ScanReference::of(&previous.snapshot);
            assert_eq!(
                events_since(&current.findings.last().unwrap().base, &previous.findings.last().unwrap().base, &prior),
                Some(3.0)
            );
        }
        let d = {
            let report: &crate::Report = &current;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(
                &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                Some(&crate::ResolvedReport::resolve(&previous, &roster).unwrap()),
                10,
                5,
            )
            .unwrap()
        };
        assert_eq!(d.since.expect("changes").again.iter().map(|f| f.count_since).collect::<Vec<_>>(), [Some(3.0)]);
        // A digest retains the total, but not the native points/scan identity. It cannot borrow this saved baseline.
        let prior_digest = {
            let report: &crate::Report = &previous;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 10, 5).unwrap()
        };
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_since_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    &prior_digest,
                    10,
                    5,
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
        let mut another_parent = previous.clone();
        another_parent.snapshot.id = "another-scan-at-the-same-clock".into();
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    Some(&crate::ResolvedReport::resolve(&another_parent, &roster).unwrap()),
                    10,
                    5,
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
        current.snapshot.indexes[0].contention_mut().unwrap().source_owner = None;
        assert!(
            {
                let report: &crate::Report = &current;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    Some(&crate::ResolvedReport::resolve(&previous, &roster).unwrap()),
                    10,
                    5,
                )
                .unwrap()
            }
            .since
            .unwrap()
            .again
            .is_empty()
        );
    }

    #[test]
    fn one_line_flattens_and_truncates() {
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let one_line = |text: &str| super::portable::one_line(text, owner.grammar());
        let short = one_line("SELECT\n  a,\n  b\nFROM t");
        assert_eq!(short, "SELECT a, b FROM t");
        let long = one_line(&"a ".repeat(120));
        assert!(long.chars().count() <= STATEMENT_CHARS);
        assert!(long.ends_with('…'));
        let sql = format!("SELECT [kept  name] FROM [{}]", "long_table".repeat(17));
        assert_eq!(one_line(&sql), "SELECT [kept  name] FROM…");
    }

    #[test]
    fn a_digest_lists_the_heaviest_queries_first() {
        let r = report();
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedReport::resolve(&r, &roster).unwrap();
        let d = crate::analysis::digest_in(&source, None, 3, 2).unwrap();
        assert_eq!(d.top_queries.len(), 2);
        assert!(d.top_queries[0].total_ms >= d.top_queries[1].total_ms);
        let heaviest = crate::analysis::support::app_queries_in(&r.snapshot, source.snapshot().access())
            .max_by(|a, b| a.total_time_ms.total_cmp(&b.total_time_ms))
            .expect("a query");
        let first = &d.top_queries[0];
        assert_eq!(first.id, heaviest.id);
        let rules = source.policies().plan_for_engine(source.snapshot().engine());
        assert_eq!(first.label, rules.query_handle_of(heaviest, source.snapshot().engine().grammar()).words());
        assert!(first.db_time_share.is_some_and(|s| s > 0.0 && s <= 1.0));
        assert!(!first.statement.contains('\n') && first.statement.chars().count() <= STATEMENT_CHARS);
        // Every finding about it, by subject or by the queries it names.
        let about: Vec<&str> = r
            .findings
            .iter()
            .filter(|f| f.is_actionable())
            .filter(|f| {
                (f.subject.kind == SubjectKind::Query && f.subject.name == first.id)
                    || f.queries.iter().any(|q| q.id == first.id)
            })
            .map(|f| f.id.as_str())
            .collect();
        assert_eq!(first.findings, about);
        // `--top-queries 0` leaves them out.
        assert!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 3, 0)
                    .unwrap()
            }
            .top_queries
            .is_empty()
        );
    }

    #[test]
    fn index_advice_is_capped_but_counts_everything() {
        let r = report();
        let full = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::index_advice_in(&crate::ResolvedReport::resolve(report, &roster).unwrap())
        };
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 1, 5).unwrap()
        }
        .index_advice
        .expect("advice");
        assert_eq!(d.create_total as usize, full.candidates.len());
        assert_eq!(d.drop_total as usize, full.cleanups.len());
        assert!(full.candidates.len() > 1 && full.cleanups.len() > 1, "the demo needs more than one of each");
        assert_eq!((d.create.len(), d.drop.len()), (1, 1));
        assert_eq!(d.create[0].table, format!("{}.{}", full.candidates[0].schema, full.candidates[0].table));
        assert_eq!(d.create[0].sql, full.candidates[0].sql);
        assert_eq!(d.drop[0].index, full.cleanups[0].index);
    }

    #[test]
    fn azure_index_recommendations_join_the_advice() {
        let mut s = report().snapshot;
        s.mssql_mut().unwrap().tuning = Some(culprit_mssql::workload_advice::TuningAdvice {
            recommendations: vec![culprit_mssql::workload_advice::TuningRecommendation {
                name: "IR_1".into(),
                kind: "CreateIndex".into(),
                state: Some("Active".into()),
                score: Some(64.0),
                script: Some("CREATE NONCLUSTERED INDEX [nci_1] ON [shop].[orders] ([channel], [created_at])".into()),
                index: Some(culprit_mssql::workload_advice::RecommendedIndex {
                    schema: "shop".into(),
                    table: "orders".into(),
                    name: Some("nci_1".into()),
                    columns: vec!["channel".into(), "created_at".into()],
                    include: vec!["total".into()],
                }),
                ..Default::default()
            }],
            ..Default::default()
        });
        let w = s.workload.as_mut().unwrap();
        let q = &mut w.queries[0];
        q.text = "SELECT total FROM shop.orders WHERE channel = 1 AND created_at = @date".into();
        q.plan = None;
        q.executions = 1000.0;
        q.total_time_ms = 100_000.0;
        q.mean_time_ms = 100.0;
        q.first_seen = None;
        q.last_seen = None;
        let mut report = {
            let snapshot = s;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let d = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 10, 5).unwrap()
        }
        .index_advice
        .expect("advice");
        let azure = d.create.iter().find(|c| c.source == "azure").expect("Azure's recommendation");
        {
            let owner = crate::engines::place::engine_of(&report.snapshot.server.engine).unwrap();
            let paired = report.snapshot.checked_pair().unwrap();
            let indexes = owner.digest_indexes(&report.snapshot, &paired.base().fields().indexes, &report.findings);
            assert_eq!(indexes.creates.as_slice(), std::slice::from_ref(azure));
            assert!(indexes.drops.is_empty());
        }
        assert_eq!(azure.table, "shop.orders");
        assert_eq!(azure.keys, ["channel", "created_at"]);
        assert!(azure.reason.contains("64 out of 100"), "{}", azure.reason);
        assert!(
            crate::test_support::granted_suggested(
                crate::test_support::engine(&culprit_portable_roster::builtin_roster(), &report.snapshot.server.engine)
                    .spec(),
                azure.sql.as_ref()
            )
            .as_deref()
            .is_some_and(|q| q.starts_with("CREATE NONCLUSTERED INDEX [nci_1]"))
        );
        assert_eq!(azure.finding.as_deref(), Some("tuning-advice:create-index:shop.orders(channel,created_at)"));
        // A caller may withhold executable advice after analysis, for example for archived schema evidence. The
        // digest must honor that final permission even while the original native script remains inspectable.
        let finding =
            report.findings.iter_mut().find(|finding| Some(finding.id.as_str()) == azure.finding.as_deref()).unwrap();
        finding.fix.as_mut().unwrap().sql = None;
        assert!(report.snapshot.mssql().unwrap().tuning.as_ref().unwrap().recommendations[0].script.is_some());
        let reduced = {
            let report: &crate::Report = &report;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 10, 5).unwrap()
        }
        .index_advice
        .unwrap();
        let native = reduced.create.iter().find(|entry| entry.source == "azure").unwrap();
        assert!(native.sql.is_none(), "raw native scripts cannot restore withheld executable advice");

        let recommendation = report.snapshot.mssql().unwrap().tuning.as_ref().unwrap();
        let paired = report.snapshot.checked_pair().unwrap();
        let linked = report.findings.iter_mut().find(|f| Some(f.id.as_str()) == native.finding.as_deref()).unwrap();
        linked.inactive = true;
        let indexes =
            recommendation.digest_indexes(&paired.base().fields().indexes, report.findings.iter().map(|f| &f.base));
        assert!(
            indexes.creates.is_empty() && indexes.drops.is_empty(),
            "inactive findings cannot authorize native recommendations"
        );
    }

    fn deadlock(at: &str, pattern: &str, objects: &[&str]) -> culprit_model::deadlock::Deadlock {
        serde_json::from_value(serde_json::json!({
            "id": format!("dl-{at}"), "at": at, "source": "system_health", "pattern": pattern, "objects": objects,
            "processes": [
                {"id": "p1", "victim": true, "statement": "UPDATE shop.orders SET total = ? WHERE id = ?", "wait_mode": "U"},
                {"id": "p2", "victim": false, "statement": "SELECT  total\n FROM shop.orders WHERE id = ?", "wait_mode": "S"},
            ],
            "resources": [], "headline": "Two sessions waited on each other.", "explanation": "",
            "fixes": [{"title": "Touch rows in the same order", "detail": ""}],
        }))
        .expect("deadlock")
    }

    fn with_deadlocks(deadlocks: Vec<culprit_model::deadlock::Deadlock>) -> Report {
        let mut r = report();
        r.snapshot.deadlocks = Some(culprit_model::deadlock::DeadlockReport {
            scope: Some(culprit_model::MeasurementScope::Database),
            deadlocks,
            source: "system_health".into(),
            since_hours: 48.0,
            ..Default::default()
        });
        r
    }

    #[test]
    fn digest_maintenance_labels_require_the_admitted_engine_policy() {
        let mut report = report();
        let workload = report.snapshot.workload.as_mut().unwrap();
        workload.queries.truncate(1);
        let query = &mut workload.queries[0];
        query.text = "UPDATE STATISTICS dbo.[Orders]".into();
        query.object_name = None;
        query.resolved_write_target = None;
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
        let label = |source: crate::ResolvedReport<'_>| {
            let view = super::DigestView::original(&source);
            super::heaviest_queries(&view, &[], 1).unwrap().remove(0).label
        };
        let portable = culprit_check_kit::engine_policy::AnalysisPolicies::default();
        assert_eq!(label(source), "a statistics refresh on Orders");
        assert_ne!(label(source.with_policies(&portable)), "a statistics refresh on Orders");
    }

    #[test]
    fn digest_rejects_late_display_substitutions_before_selecting_the_top_query() {
        let mut report = report();
        let rows = &mut report.snapshot.workload.as_mut().unwrap().queries;
        rows.truncate(3);
        for (position, row) in rows.iter_mut().enumerate() {
            row.id = "same native label".into();
            row.query_hash = Some(format!("observed-{position}"));
            row.text = "SELECT * FROM shop.orders".into();
        }
        let roster = culprit_portable_roster::builtin_roster();
        let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
        let mut view = super::DigestView::for_publication(&source).unwrap();
        let top = |view: &super::DigestView<'_>| super::heaviest_queries(view, &[], 1);
        let ranked = top(&view).unwrap();
        assert_eq!(ranked.len(), 1);
        for query in &mut view.snapshot.to_mut().workload.as_mut().unwrap().queries {
            query.total_time_ms = 0.0;
            query.executions = 1.0;
            query.text = "SELECT * FROM public.displayed".into();
        }
        let masked = top(&view).unwrap();
        assert_eq!(masked[0].total_ms, ranked[0].total_ms);
        assert_eq!(masked[0].runs, ranked[0].runs);
        assert!(masked[0].statement.contains("displayed"));
        assert!(!masked[0].statement.contains("orders"));
        view.snapshot.to_mut().workload.as_mut().unwrap().queries.swap(1, 2);
        assert!(top(&view).is_err(), "A shared label cannot prove the identity of a displayed statement");
    }

    #[test]
    fn monitoring_queries_keep_application_evidence_at_its_original_positions() {
        let mut report = report();
        let workload = report.snapshot.workload.as_mut().unwrap();
        workload.queries.truncate(4);
        for (index, query) in workload.queries.iter_mut().enumerate() {
            query.text =
                if index % 2 == 0 { "SELECT * FROM sys.objects".into() } else { "SELECT * FROM shop.orders".into() };
        }
        let roster =
            culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
        let source = crate::ResolvedReport::resolve(&report, &roster).unwrap();
        let inputs = crate::analysis::portable::ScanInputs::new(*source.snapshot()).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let scan = inputs.scan(&contributions).unwrap();
        assert_eq!(scan.application_queries().map(|(position, _)| position).collect::<Vec<_>>(), [1, 3]);
        let view = super::DigestView::for_publication(&source).unwrap();
        let top = super::heaviest_queries(&view, &[], 4).unwrap();
        assert_eq!(top.len(), 2);
        for position in [1, 3] {
            assert!(top.iter().any(|q| q.id == report.snapshot.queries()[position].id));
        }
    }

    #[test]
    fn deadlocks_are_grouped_by_pattern_and_counted_since_the_previous_digest() {
        let r = with_deadlocks(vec![
            deadlock("2026-10-11T11:00:00Z", "opposite-order", &["shop.orders", "shop.customers"]),
            deadlock("2026-10-11T09:00:00Z", "opposite-order", &["shop.customers", "shop.orders"]),
            deadlock("2026-10-10T20:00:00Z", "key-lookup", &["shop.customers"]),
        ]);
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 5, 5).unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.since_hours, d.new_since), (Some(3), Some(48.0), None));
        assert_eq!(d.latest_at.as_deref(), Some("2026-10-11T11:00:00Z"));
        assert_eq!(d.patterns.len(), 2);
        let first = &d.patterns[0];
        assert_eq!((first.pattern.as_str(), first.count), ("opposite-order", 2));
        assert_eq!(first.tables, ["shop.customers", "shop.orders"]);
        assert_eq!(first.latest_at.as_deref(), Some("2026-10-11T11:00:00Z"));
        assert_eq!(
            first.statements,
            ["UPDATE shop.orders SET total = ? WHERE id = ?", "SELECT total FROM shop.orders WHERE id = ?"]
        );
        assert_eq!(first.lock_modes, ["U", "S"]);
        assert_eq!(first.fix.as_deref(), Some("Touch rows in the same order"));
        // Compared with a previous digest taken at 10:00: one came after it.
        let mut previous = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 5, 5).unwrap()
        };
        previous.taken_at = "2026-10-11T10:00:00Z".into();
        assert_eq!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_since_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    &previous,
                    5,
                    5,
                )
                .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .new_since,
            Some(1)
        );
        // Capped like the findings.
        assert_eq!(
            {
                let report: &crate::Report = &r;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 1, 5)
                    .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .patterns
            .len(),
            1
        );
    }

    #[test]
    fn deadlocks_that_cant_be_read_are_not_reported_as_none() {
        // No deadlocks collected: the collector's note says why.
        let mut r = report();
        r.snapshot.deadlocks = None;
        r.snapshot.notes.push(culprit_model::CollectorNote {
            collector: "deadlocks".into(),
            message: culprit_model::LocalizedText::engine("Reading deadlocks needs VIEW SERVER STATE."),
            table: None,
        });
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 5, 5).unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.note.as_deref()), (None, Some("Reading deadlocks needs VIEW SERVER STATE.")));
        // A counter without graphs (Postgres): counted, but no count of graphs.
        let mut r = with_deadlocks(Vec::new());
        if let Some(d) = r.snapshot.deadlocks.as_mut() {
            d.counted = Some(3.0);
            d.note = Some(culprit_model::LocalizedText::engine("Postgres counts deadlocks."));
        }
        let d = {
            let report: &crate::Report = &r;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 5, 5).unwrap()
        }
        .deadlocks
        .expect("deadlocks");
        assert_eq!((d.count, d.counted), (None, Some(3.0)));
        assert!(d.note.is_some());
        // Read, and none: zero.
        assert_eq!(
            {
                let report: &crate::Report = &with_deadlocks(Vec::new());
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 5, 5)
                    .unwrap()
            }
            .deadlocks
            .expect("deadlocks")
            .count,
            Some(0)
        );
    }

    #[test]
    fn a_digest_reports_what_is_new_fixed_and_worse_since_the_previous_one() {
        let mut now = report();
        let mut before = now.clone();
        before.snapshot.taken_at = "2026-10-10T06:00:00Z".into();
        let gone = before.findings.remove(0);
        let mut old = now.findings[1].clone();
        old.id = culprit_model::FindingId::parse("unused-index:shop.old_table").expect("valid fixture identifier");
        before.findings.push(old.clone());
        let assessed = now.assessments.iter_mut().find(|a| a.check == "unused-index").unwrap();
        assessed.status = culprit_model::check_evidence::CheckStatus::Assessed;
        assessed.reason = None;
        // A finding that is medium or high now was low before.
        let rising = before.findings.iter().position(|f| f.is_actionable() && f.severity > Severity::Low).expect("one");
        before.findings[rising].severity = Severity::Low;
        let rising = before.findings[rising].id.to_string();

        let changes = {
            let report: &crate::Report = &now;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(
                &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                Some(&crate::ResolvedReport::resolve(&before, &roster).unwrap()),
                10,
                5,
            )
            .unwrap()
        }
        .since
        .expect("changes");
        assert_eq!(changes.taken_at, "2026-10-10T06:00:00Z");
        assert_eq!(changes.new.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), [gone.id.as_str()]);
        assert_eq!(changes.fixed.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), [old.id.as_str()]);
        assert_eq!(changes.worse.len(), 1);
        assert_eq!(changes.worse[0].id, rising);
        assert_eq!(changes.worse[0].was, Some(Severity::Low));
    }

    #[test]
    fn saved_digests_compare_by_the_check_they_recorded_even_when_ids_share_its_colons() {
        let mut before = report();
        before.findings.truncate(1);
        let f = &mut before.findings[0];
        f.id = culprit_model::FindingId::parse("team:policy:one").expect("valid fixture identifier");
        f.check = culprit_model::CheckId::parse("team:policy").expect("valid fixture identifier");
        f.verification_basis = culprit_model::finding::VerificationBasis::Rescan;
        let previous = {
            let report: &crate::Report = &before;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine)).unwrap();
            crate::analysis::digest_in(&crate::ResolvedReport::resolve(report, &roster).unwrap(), None, 100, 0).unwrap()
        };
        assert_eq!(previous.findings[0].check, "team:policy");
        let mut after = before.clone();
        after.findings.clear();
        after.assessments = vec![
            culprit_model::check_evidence::CheckAssessment {
                check: culprit_model::CheckId::from_static("team"),
                title: String::new(),
                status: culprit_model::check_evidence::CheckStatus::Assessed,
                reason: None,
                reason_about: Vec::new(),
                assessed_queries: Vec::new(),
                unlisted: Vec::new(),
                limits: Vec::new(),
            },
            culprit_model::check_evidence::CheckAssessment {
                check: culprit_model::CheckId::from_static("team:policy"),
                title: String::new(),
                status: culprit_model::check_evidence::CheckStatus::Unavailable,
                reason: Some(culprit_model::LocalizedText::engine("The policy source was unavailable.")),
                reason_about: Vec::new(),
                assessed_queries: Vec::new(),
                unlisted: Vec::new(),
                limits: Vec::new(),
            },
        ];
        assert!(
            {
                let report: &crate::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_since_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    &previous,
                    100,
                    0,
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .is_empty()
        );
        after.assessments[1].status = culprit_model::check_evidence::CheckStatus::Assessed;
        after.assessments[1].reason = None;
        assert_eq!(
            {
                let report: &crate::Report = &after;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&report.snapshot.server.engine))
                        .unwrap();
                crate::analysis::digest_since_in(
                    &crate::ResolvedReport::resolve(report, &roster).unwrap(),
                    &previous,
                    100,
                    0,
                )
                .unwrap()
            }
            .since
            .unwrap()
            .fixed
            .len(),
            1
        );
    }
}
