//! Which indexes the advisor proposes for a small catalog, which it leaves out, and what it says about the rest.
use super::*;
use crate::{
    indexes::{
        catalog::{SearchIndex, Usage},
        filter_groups::MatchedScan,
        filtered_scan::filtered_scan_finding_id,
        foreign_keys::unindexed_fk_finding_id,
    },
    refine::test_support::{finding, subject},
};
use culprit_check_kit::index_definition::KeyLayout;
use culprit_check_kit::test_support::{
    FixtureScan, ScanFixture, plan_of,
    profile::{ID, PROFILE},
    step,
};
use culprit_model::{
    AdviceSql, IndexState, IndexStep, MissingCapability, NewIndexSpec, Profile, ResolvedServer,
    UnfinishedIndexOperation,
    catalog::{IndexUsageScope, TableStat},
    dialect::{Dialect, EmptyIdentifier},
    finding::{Actionability, CatalogObjectRef, Category, Finding, FindingCause, QueryRef},
    plan::{NodeKind, PlanAutomaticIndex, PlanNode},
    profile::{CatalogProfile, PlanProfile},
    reports::advice::{AdviceQuery, CandidateSource, CleanupKind, TableAdvice, TableAdviceKind},
};

const BY_DAY: &str = "SELECT id FROM app.orders WHERE day = 1";

/// A step that builds its own index on these columns of `orders`.
fn builds(columns: &[&str]) -> PlanNode {
    let mut node = step(NodeKind::Seek, 1.0);
    let columns = columns.iter().map(|&column| column.into()).collect();
    node.facts_mut().automatic_index = Some(PlanAutomaticIndex { on_catalog_table: Some(true), columns });
    node
}

/// A statement that takes a second per run, with this plan step on `orders`.
fn busy(scan: ScanFixture, id: &str, node: Option<PlanNode>) -> ScanFixture {
    scan.query(id, BY_DAY, |query| {
        (query.total_time_ms, query.mean_time_ms) = (1_000_000.0, 1_000.0);
        query.plan = node.map(|node| plan_of(ID, node, "app", "orders"));
    })
}

fn orders() -> ScanFixture {
    ScanFixture::healthy().table("orders", |table| table.rows = Some(50_000.0))
}

fn asked(id: &str) -> AdviceQuery {
    AdviceQuery { id: id.into(), text: BY_DAY.into(), share: None, runs_per_day: None }
}

/// An index on `orders` that the optimizer asked for, with the statements behind it.
fn optimizer(keys: &[&str], queries: &[&str]) -> IndexCandidate {
    IndexCandidate {
        schema: "app".into(),
        table: "orders".into(),
        keys: keys.iter().map(|&key| key.into()).collect(),
        include: Vec::new(),
        source: CandidateSource::Optimizer,
        reason: "asked".into(),
        sql: None,
        filter: None,
        widens: None,
        queries: queries.iter().map(|id| asked(id)).collect(),
        requests: Vec::new(),
        db_time_share: None,
        lookups: None,
        estimated_improvement: None,
        table_rows: None,
        writes_per_day: None,
        write_cost: None,
        verify: Vec::new(),
        finding_id: None,
    }
}

/// The advice for a scan whose index reads were counted for these days.
struct Case<'a> {
    fixture: &'a FixtureScan,
    findings: Vec<Finding>,
    optimizer: Vec<IndexCandidate>,
    scans: Vec<ScanGroup<'a>>,
    days: f64,
    scope: Option<IndexUsageScope>,
    /// The counters may have started over since the server started.
    may_have_reset: bool,
}

impl<'a> Case<'a> {
    fn of(fixture: &'a FixtureScan) -> Self {
        Self {
            fixture,
            findings: Vec::new(),
            optimizer: Vec::new(),
            scans: Vec::new(),
            days: 10.0,
            scope: Some(IndexUsageScope::AllReadMembers),
            may_have_reset: false,
        }
    }

    fn advice(self) -> IndexAdvice {
        let fields = self.fixture.base().fields();
        let engine = self.fixture.engine();
        let rows = fields.indexes.iter().map(|index| SearchIndex::from_catalog(index, KeyLayout::Ordered)).collect();
        let usage = Usage { scope: self.scope, watched_days: Some(self.days), every_index_matters: false };
        let taken_at = fields.taken_at.as_str();
        let catalog = CatalogReview::new(rows, &fields.foreign_keys, usage, taken_at, engine.spec());
        let mut reading = CounterWindow::on_scan(&self.fixture.scan());
        if self.may_have_reset {
            (reading.may_have_reset, reading.say_per_day) = (true, false);
        }
        let sources = CandidateSources {
            scans: self.scans,
            constraints: &fields.constraints,
            catalog_for_key: |_: &ForeignKey| true,
            plans: self.fixture.plans(),
        };
        Advisor {
            catalog: &catalog,
            connection: &fields.connection,
            server: ResolvedServer::open(&fields.server, engine).unwrap(),
            policies: self.fixture.policies(),
            tables: tables::ObservedTables::new(&fields.tables),
            findings: &self.findings,
            workload: fields.workload.as_ref(),
            sources: &fields.sources,
            settings: &fields.settings,
            reading,
        }
        .compose(sources, |_| self.optimizer)
    }

    /// Each proposed index: where it comes from, its keys and the statements it is for.
    fn proposed(self) -> Vec<(CandidateSource, String, Vec<String>)> {
        let told = |candidate: IndexCandidate| {
            let queries = candidate.queries.into_iter().map(|query| query.id).collect();
            (candidate.source, candidate.keys.join(","), queries)
        };
        self.advice().candidates.into_iter().map(told).collect()
    }
}

fn proposed(source: CandidateSource, keys: &str, queries: &[&str]) -> (CandidateSource, String, Vec<String>) {
    (source, keys.into(), queries.iter().map(|&id| id.into()).collect())
}

/// A finding with this role about `orders`.
fn about(check: &str, key: &str, role: FindingRole) -> Finding {
    let mut finding = finding(check, key, Category::Indexes, subject(SubjectKind::Table, "app.orders"));
    finding.facts.refine_role = Some(role);
    finding.facts.catalog_refs = vec![CatalogObjectRef::Table { schema: "app".into(), table: "orders".into() }];
    finding
}

#[test]
fn an_index_the_engine_keeps_building_is_proposed_once() {
    use CandidateSource::EngineBuilt;
    let two = busy(busy(orders(), "one", Some(builds(&["day"]))), "two", Some(builds(&["Day"]))).admit();
    assert_eq!(Case::of(&two).advice().totals.needed_share, Some(1.0), "both statements are all of the workload");
    assert_eq!(Case::of(&two).proposed(), [proposed(EngineBuilt, "day", &["one", "two"])]);

    let mut again = builds(&["day"]);
    let mut inner = builds(&["day"]);
    inner.id = 2;
    inner.names.relation = plan_of(ID, builds(&["day"]), "app", "orders").root.names.relation;
    again.children.push(inner);
    let twice = busy(orders(), "one", Some(again)).admit();
    assert_eq!(Case::of(&twice).proposed(), [proposed(EngineBuilt, "day", &["one"])]);

    let unnamed = busy(orders(), "one", Some(builds(&[]))).admit();
    assert_eq!(Case::of(&unnamed).proposed(), []);
    let indexed = |disabled| {
        let scan = busy(orders(), "one", Some(builds(&["day"])));
        let scan = scan.index("orders", "ix_day", &["day"], |index| index.is_disabled = disabled).admit();
        Case::of(&scan).proposed().len()
    };
    assert_eq!((indexed(false), indexed(true)), (0, 1), "an enabled index already leads with the key");
}

/// An empty list says that all is well only when the scan had what it takes to fill it.
#[test]
fn each_list_says_when_the_scan_had_too_little_to_judge_it() {
    use AdviceGap::{NoPlans, NoQueryHistory, NoUsageCounters, YoungUsageCounters};
    use AdviceList::{Candidates, Cleanups, Tables};
    let without = |scan: ScanFixture, capability| {
        let why = message!("health.label.whole_server", label = "No right.");
        scan.with(|fields| fields.server.missing.push(MissingCapability::new(capability, why)))
    };
    let gaps = |scan: ScanFixture, days: f64| {
        let scan = scan.admit();
        let unjudged = Case { days, ..Case::of(&scan) }.advice().unjudged;
        assert!(unjudged.iter().all(|unjudged| !unjudged.why.is_empty()));
        unjudged.into_iter().map(|unjudged| (unjudged.list, unjudged.gap)).collect::<Vec<_>>()
    };
    let read = || busy(orders(), "one", Some(step(NodeKind::Seek, 1.0)));
    assert_eq!(gaps(read(), 10.0), []);
    assert_eq!(gaps(without(read(), Capability::IndexUsage), 10.0), [(Cleanups, NoUsageCounters)]);
    let uncounted = || {
        read().with(|fields| {
            fields.tables.iter_mut().for_each(|table| (table.seq_scans, table.inserts) = (None, None));
        })
    };
    let neither = [(Cleanups, NoUsageCounters), (Tables, NoUsageCounters)];
    assert_eq!(gaps(without(uncounted(), Capability::IndexUsage), 10.0), neither);
    assert_eq!(gaps(uncounted(), 10.0), [], "an engine may count full scans nowhere but in plans");
    for (scans, inserts) in [(Some(1.0), None), (None, Some(1.0))] {
        let one = read().with(|fields| {
            fields.tables.iter_mut().for_each(|table| (table.seq_scans, table.inserts) = (scans, inserts));
        });
        let judged = gaps(without(one, Capability::IndexUsage), 10.0);
        assert_eq!(judged, [(Cleanups, NoUsageCounters)], "either counter tells of the table");
    }
    assert_eq!(gaps(read(), 2.0), [(Cleanups, YoungUsageCounters)]);
    let nobody_knows = read().admit();
    let unjudged = Case { scope: None, ..Case::of(&nobody_knows) }.advice().unjudged;
    assert_eq!(unjudged.iter().map(|it| (it.list, it.gap)).collect::<Vec<_>>(), [(Cleanups, AdviceGap::OtherServers)]);
    let started = read().counted_for(0.5);
    let half_an_hour = [(Cleanups, YoungUsageCounters), (Tables, YoungUsageCounters)];
    assert_eq!(gaps(started, 0.02), half_an_hour, "no rate comes from less than an hour");
    let no_plan = || busy(orders(), "one", None);
    assert_eq!(gaps(no_plan(), 10.0), [], "the optimizer says what it misses");
    assert_eq!(gaps(without(no_plan(), Capability::MissingIndexes), 10.0), [(Candidates, NoPlans)]);
    let without_history = orders().with(|fields| fields.workload = None);
    assert_eq!(gaps(without_history, 10.0), [(Candidates, NoQueryHistory)]);
}

/// The list names what one server never read, with what to check and nothing to run.
#[test]
fn an_index_unread_on_one_server_is_listed_without_a_statement() {
    let scan = ScanFixture::of(&crate::tests::writing::WRITES_INDEXES)
        .table("orders", |_| {})
        .index("orders", "ix_state", &["state"], |index| (index.reads, index.size_bytes) = (Some(0.0), Some(1.0e6)))
        .index("orders", "ix_day_note", &["day", "note"], |index| index.reads = Some(10.0))
        .index("orders", "ix_day_state_note", &["day", "state", "note"], |_| {})
        .admit();
    let listed = |scope| {
        let advice = Case { scope: Some(scope), ..Case::of(&scan) }.advice();
        assert_eq!(advice.unjudged.iter().filter(|gap| gap.list == AdviceList::Cleanups).count(), 0);
        let mut cleanups = advice.cleanups;
        cleanups.sort_by(|a, b| a.index.cmp(&b.index));
        assert_eq!(cleanups.iter().map(|it| it.kind).collect::<Vec<_>>(), [CleanupKind::Overlap, CleanupKind::Unused]);
        cleanups
    };
    let caveat = "If you have replicas, check them too before you drop it.";
    let here = listed(IndexUsageScope::ConnectedMember);
    assert!(here.iter().all(|it| it.sql.is_none() && it.reason.ends_with(caveat)));
    assert!(here[0].reason.contains(" times on this server next to "), "{}", here[0].reason);
    assert!(here[1].reason.starts_with("Not read once on this server "), "{}", here[1].reason);
    let everywhere = listed(IndexUsageScope::AllReadMembers);
    assert!(everywhere.iter().all(|it| it.sql.is_some() && !it.reason.contains("replicas")));
    assert!(everywhere.iter().all(|it| !it.reason.contains("this server")), "{}", everywhere[1].reason);
}

/// Only the finding about an index the engine builds is linked to that proposal.
#[test]
fn a_built_index_links_the_finding_about_it() {
    let scan = busy(orders(), "one", Some(builds(&["day"]))).admit();
    let linked = |role: FindingRole, cause: FindingCause| {
        let mut insight = about("plan-insights", "automatic", role);
        insight.facts.cause = Some(cause);
        let advice = Case { findings: vec![insight], ..Case::of(&scan) }.advice();
        advice.candidates[0].finding_id.is_some()
    };
    assert!(linked(FindingRole::PlanInsights, FindingCause::AutomaticIndex));
    assert!(!linked(FindingRole::PlanInsights, FindingCause::Sort));
    assert!(!linked(FindingRole::MissingIndex, FindingCause::AutomaticIndex));
}

/// A proposal that already starts with the built index's columns takes over its statements.
#[test]
fn a_wider_proposal_covers_the_built_index() {
    use CandidateSource::{EngineBuilt, Optimizer};
    let scan = busy(busy(orders(), "one", Some(builds(&["day"]))), "two", None)
        .table("visits", |table| table.rows = Some(50_000.0))
        .admit();
    let with = |candidate: IndexCandidate| Case { optimizer: vec![candidate], ..Case::of(&scan) }.proposed();
    assert_eq!(with(optimizer(&["Day", "state"], &["two"])), [proposed(Optimizer, "Day,state", &["two", "one"])]);
    assert_eq!(with(optimizer(&["day"], &["one"])), [proposed(Optimizer, "day", &["one"])], "it was there already");
    let beside = |candidate: IndexCandidate| {
        let sources: Vec<_> = with(candidate).into_iter().map(|(source, ..)| source).collect();
        assert!(sources.contains(&EngineBuilt) && sources.contains(&Optimizer), "{sources:?}");
    };
    beside(optimizer(&["state", "day"], &["two"]));
    beside(IndexCandidate { table: "visits".into(), ..optimizer(&["day"], &["two"]) });
}

/// A full scan of `orders` by the statement at this position, looking for one day.
fn scan_group(scan: &FixtureScan, position: usize) -> ScanGroup<'_> {
    let query = &scan.base().queries()[position];
    let plan = query.plan.as_ref().unwrap();
    ScanGroup {
        schema: "app".into(),
        table: "orders".into(),
        keys: vec!["day".into()],
        predicate: "day = 1".into(),
        rows: 50_000.0,
        queries: vec![MatchedScan { position, query_id: &query.id, plan, node: &plan.root }],
    }
}

/// A scan that its own finding describes is a proposal. One that an optimizer's finding describes joins that proposal.
#[test]
fn a_full_scan_is_proposed_with_the_finding_about_it() {
    use CandidateSource::{Optimizer, PlanScan};
    let reads = || Some(step(NodeKind::Scan, 10.0));
    let scan = busy(busy(orders(), "one", reads()), "two", None).admit();
    let mut own = about("filtered-scan", "orders", FindingRole::FilteredScan);
    own.id = filtered_scan_finding_id(&scan_group(&scan, 0)).unwrap();
    own.facts.index_keys = vec!["day".into()];
    let alone = Case { findings: vec![own.clone()], scans: vec![scan_group(&scan, 0)], ..Case::of(&scan) };
    assert_eq!(alone.proposed(), [proposed(PlanScan, "day", &["one"])]);
    let mut mistaken = scan_group(&scan, 0);
    mistaken.queries[0].query_id = "two";
    let mistaken = Case { findings: vec![own], scans: vec![mistaken], ..Case::of(&scan) };
    assert_eq!(mistaken.proposed(), [], "the statement at that place is another one");

    let joins = |change: &dyn Fn(&mut Finding)| {
        let mut request = about("missing-index", "orders", FindingRole::MissingIndex);
        request.queries = vec![QueryRef { id: "one".into(), plan_node: Some(1), note: None }];
        let candidate =
            IndexCandidate { finding_id: Some(request.id.as_str().to_owned()), ..optimizer(&["state"], &["two"]) };
        change(&mut request);
        let case = Case {
            findings: vec![request],
            scans: vec![scan_group(&scan, 0)],
            optimizer: vec![candidate],
            ..Case::of(&scan)
        };
        let [found] = <[_; 1]>::try_from(case.proposed()).unwrap();
        assert_eq!((found.0, found.1.as_str()), (Optimizer, "state"));
        found.2.len() == 2
    };
    assert!(joins(&|_| {}));
    assert!(!joins(&|request| request.facts.refine_role = Some(FindingRole::HeavyQuery)));
    assert!(!joins(&|request| request.queries[0].plan_node = Some(2)));
    assert!(!joins(&|request| request.queries[0].id = "two".into()));
    assert!(!joins(&|request| request.id = about("missing-index", "other", FindingRole::MissingIndex).id));
}

/// `orders.customer_id` without an index, beside what a test adds.
fn keyed(scan: ScanFixture) -> ScanFixture {
    scan.table("customers", |table| table.rows = Some(1_000_000.0)).foreign_key(
        "orders",
        "customer_id",
        "customers",
        |_| {},
    )
}

const BY_CUSTOMER: &str = "SELECT id FROM app.orders WHERE customer_id = 7";

#[test]
fn a_foreign_key_joins_the_proposal_that_covers_it() {
    use CandidateSource::{ForeignKey, Optimizer};
    let scan = keyed(busy(orders(), "one", None))
        .query("reads", BY_CUSTOMER, |query| {
            query.total_time_ms = 1_000_000.0;
            query.plan = Some(plan_of(ID, step(NodeKind::Scan, 10.0), "app", "orders"));
        })
        .query("once", BY_DAY, |query| query.executions = 1.0)
        .admit();
    let key = &scan.base().fields().foreign_keys[0];
    let mut unindexed = about("unindexed-fk", "orders", FindingRole::UnindexedForeignKey);
    unindexed.id = unindexed_fk_finding_id(key).unwrap();
    unindexed.facts.index_keys = key.columns.clone();
    unindexed.facts.catalog_refs = vec![CatalogObjectRef::ForeignKey {
        schema: key.schema.clone(),
        table: key.table.clone(),
        name: key.name.clone(),
    }];
    let with = |candidate: IndexCandidate| {
        let findings = vec![unindexed.clone()];
        Case { findings, optimizer: vec![candidate], ..Case::of(&scan) }.advice().candidates
    };
    let by_key = || optimizer(&["customer_id"], &["one"]);
    let covered = with(by_key());
    assert_eq!((covered.len(), covered[0].source, covered[0].queries.len()), (1, Optimizer, 2));
    assert!(covered[0].reason.contains("also the foreign key to customers"), "{}", covered[0].reason);
    assert_eq!(covered[0].finding_id.as_deref(), Some(unindexed.id.as_str()));
    let known = with(IndexCandidate { finding_id: Some("another".into()), ..by_key() });
    assert_eq!(known[0].finding_id.as_deref(), Some("another"));
    let nothing_new = with(optimizer(&["customer_id"], &["one", "reads"]));
    assert_eq!(nothing_new[0].reason, "asked", "no other statement goes through the key");

    let sources = |candidate| with(candidate).iter().map(|found| found.source).collect::<Vec<_>>();
    let filtered = IndexCandidate { filter: Some("customer_id > 7".into()), ..by_key() };
    let beside = sources(filtered);
    assert!(beside.contains(&ForeignKey) && beside.contains(&Optimizer), "a filtered index leaves rows out");
    assert_eq!(sources(optimizer(&["customer_id"], &["once"])), [ForeignKey], "nothing runs that needed it");
}

#[test]
fn a_foreign_key_of_a_partition_is_left_to_its_table() {
    let of = |partition: bool| {
        let scan = keyed(orders()).with(|fields| {
            fields.tables[0].partition_of = partition.then(|| "app.all_orders".into());
        });
        Case::of(&scan.admit()).proposed().len()
    };
    assert_eq!((of(false), of(true)), (1, 0));
}

/// An index is proposed for work that still happens, on a table that is still there, while its finding still holds.
#[test]
fn a_proposal_without_current_work_is_left_out() {
    let scan = busy(busy(orders(), "one", None), "once", None)
        .with(|fields| fields.workload.as_mut().unwrap().queries[1].executions = 1.0)
        .query("light", BY_DAY, |query| (query.total_time_ms, query.mean_time_ms) = (0.001, 0.000_001))
        .admit();
    let kept = |candidate: IndexCandidate, findings: Vec<Finding>| {
        let advice = Case { optimizer: vec![candidate], findings, ..Case::of(&scan) }.advice();
        let said = advice.notes.iter().any(|note| note.starts_with("Left out 1 candidate"));
        assert_eq!(advice.candidates.is_empty(), said);
        advice.candidates.into_iter().next()
    };
    assert!(kept(optimizer(&["day"], &["one"]), Vec::new()).is_some());
    assert!(kept(optimizer(&["day"], &["light"]), Vec::new()).is_none());
    assert!(kept(optimizer(&["day"], &["gone"]), Vec::new()).is_none());
    let elsewhere = IndexCandidate { table: "gone".into(), ..optimizer(&["day"], &["one"]) };
    assert!(kept(elsewhere, Vec::new()).is_none());

    let share = |share: f64| {
        let candidate = optimizer(&["day"], &["one", "once"]);
        kept(IndexCandidate { db_time_share: Some(share), ..candidate }, Vec::new()).unwrap()
    };
    let left = share(1.0);
    assert_eq!(left.queries.len(), 1, "the statement that ran once is history");
    assert!((0.4..0.6).contains(&left.db_time_share.unwrap()), "{:?}", left.db_time_share);
    assert_eq!(share(0.1).db_time_share, None);

    let judged = |source: CandidateSource, change: &dyn Fn(&mut Finding)| {
        let mut finding = about("missing-index", "orders", FindingRole::MissingIndex);
        change(&mut finding);
        let finding_id = Some(finding.id.as_str().to_owned());
        kept(IndexCandidate { source, finding_id, ..optimizer(&["day"], &["one"]) }, vec![finding]).is_some()
    };
    use CandidateSource::{ForeignKey, Optimizer};
    let informs = |finding: &mut Finding| finding.actionability = Actionability::Information;
    let stopped = |finding: &mut Finding| finding.inactive = true;
    assert!(judged(Optimizer, &|_| {}));
    assert_eq!((judged(Optimizer, &informs), judged(ForeignKey, &informs)), (false, true));
    assert_eq!((judged(Optimizer, &stopped), judged(ForeignKey, &stopped)), (false, false));
}

#[test]
fn notes_say_what_the_advice_left_out() {
    fn sources(_: culprit_model::profile::ServerPolicyInput<'_>, workload: bool) -> Option<String> {
        Some(format!("workload: {workload}"))
    }
    static SAYS_SOURCES: Profile =
        Profile { catalog: &CatalogProfile { index_advice_sources: sources, ..*PROFILE.catalog }, ..PROFILE };
    let says = |scan: ScanFixture, findings: Vec<Finding>, words: &str| {
        let scan = scan.admit();
        let notes = Case { findings, ..Case::of(&scan) }.advice().notes;
        notes.iter().any(|note| note.contains(words))
    };
    assert!(says(busy(ScanFixture::of(&SAYS_SOURCES), "one", None), Vec::new(), "workload: true"));
    let unread = ScanFixture::of(&SAYS_SOURCES).with(|fields| fields.workload = None);
    assert!(says(unread, Vec::new(), "workload: false"));

    let copy = |partition: Option<&str>| {
        orders().index("orders", "ix_day", &["day"], |index| index.partition_of = partition.map(Into::into))
    };
    assert!(says(copy(Some("app.ix_day")), Vec::new(), "1 index on partitions"));
    assert!(!says(copy(None), Vec::new(), "on partitions"));
    assert!(!says(orders(), Vec::new(), "Left out"));

    let on_a_replica = || orders().setting(culprit_model::catalog::REPLICA_SETTING, "standby");
    assert!(says(on_a_replica(), Vec::new(), "Make the change on the primary"));
    assert!(!says(orders(), Vec::new(), "Make the change on the primary"));

    let small = |role: FindingRole, kind: SubjectKind| {
        let finding = finding("unindexed-fk", "small", Category::Indexes, subject(kind, "orders"));
        let facts = culprit_model::FindingFacts { refine_role: Some(role), ..finding.facts.clone() };
        says(orders(), vec![Finding { facts, ..finding }], "more foreign keys on tables under")
    };
    assert!(small(FindingRole::UnindexedForeignKey, SubjectKind::Database));
    assert!(!small(FindingRole::UnindexedForeignKey, SubjectKind::Table));
    assert!(!small(FindingRole::MissingIndex, SubjectKind::Database));
}

/// The clean-ups of the indexes on `orders`, each with how it is called and what it says.
fn cleanups(scan: ScanFixture, days: f64, optimizer: Vec<IndexCandidate>) -> Vec<(CleanupKind, String, usize)> {
    let scan = scan.admit();
    let advice = Case { optimizer, days, ..Case::of(&scan) }.advice();
    advice.cleanups.into_iter().map(|row| (row.kind, row.reason.to_string(), row.caveats.len())).collect()
}

fn read(scan: ScanFixture, name: &str, keys: &[&str], reads: f64) -> ScanFixture {
    scan.index("orders", name, keys, |index| (index.reads, index.size_bytes) = (Some(reads), Some(1_048_576.0)))
}

#[test]
fn an_index_that_another_covers_says_whether_anybody_reads_them() {
    let pair = |keys: &[&str], reads: [f64; 2]| {
        let scan = read(read(orders(), "ix_a", keys, reads[0]), "ix_b", &["day", "state"], reads[1]);
        let found = cleanups(scan, 10.0, Vec::new());
        (found[0].0, found[0].2)
    };
    assert_eq!(pair(&["day"], [5.0, 5.0]), (CleanupKind::Prefix, 1));
    assert_eq!(pair(&["day"], [0.0, 5.0]), (CleanupKind::Prefix, 1), "the wider one is read");
    assert_eq!(pair(&["day"], [0.0, 0.0]), (CleanupKind::Unused, 0));
    assert_eq!(pair(&["day", "state"], [5.0, 5.0]), (CleanupKind::Duplicate, 0));
}

#[test]
fn an_unread_index_says_how_often_it_was_maintained() {
    let maintained = |writes: Option<f64>| {
        let scan = read(orders(), "ix_a", &["day"], 0.0).with(|fields| fields.indexes[0].writes = writes);
        let found = cleanups(scan, 10.0, Vec::new());
        assert_eq!((found.len(), found[0].0), (1, CleanupKind::Unused));
        found[0].1.contains("while maintained")
    };
    assert_eq!([Some(1.0), Some(0.0), None].map(maintained), [true, false, false]);
}

/// Its lists have no steps of a finding, so each proposal says itself what has to end or to be looked at first.
#[test]
fn the_advisor_says_what_comes_before_a_change_of_an_index() {
    struct Writes;
    impl Dialect for Writes {
        fn quote(&self, name: &str) -> Result<String, EmptyIdentifier> {
            PROFILE.grammar().quote_strict(name)
        }
        fn create_index_advice(&self, _: &NewIndexSpec<'_>) -> Option<AdviceSql> {
            Some(AdviceSql::builder().build())
        }
        fn drop_index_advice(&self, _: &str, _: &str, _: &str) -> Option<AdviceSql> {
            Some(AdviceSql::builder().build())
        }
    }
    static ASKS: Profile = Profile {
        catalog: &CatalogProfile {
            inactive_index_state: |_| IndexState::Invalid,
            before_an_index_change: |_, step| {
                Some(match step {
                    IndexStep::Create | IndexStep::Rebuild => "Look for a build.".into(),
                    IndexStep::DropInvalid { indexes, .. } => format!("Look for {}.", indexes.join(", ")).into(),
                    IndexStep::Change { unfinished, .. } => format!("End {} first.", unfinished.index).into(),
                })
            },
            ..*PROFILE.catalog
        },
        plan: &PlanProfile { dialect: &Writes, ..*PROFILE.plan },
        ..PROFILE
    };
    let told = |unfinished: bool| {
        let scan = ScanFixture::of(&ASKS).table("orders", |table| {
            let (index, started_at) = ("ix_new".to_owned(), ScanFixture::TAKEN_AT.to_owned());
            let operation = UnfinishedIndexOperation { index, paused: true, started_at, percent_done: 40 };
            (table.rows, table.unfinished_index_operation) = (Some(50_000.0), unfinished.then_some(operation));
        });
        let scan = busy(scan, "one", Some(builds(&["day"]))).index("orders", "ix_note", &["note"], |index| {
            (index.is_disabled, index.state) = (true, Some(IndexState::Invalid));
        });
        let scan = scan.admit();
        let mut advice = Case::of(&scan).advice();
        (advice.candidates.remove(0), advice.cleanups.remove(0).reason)
    };
    let (new, dropped) = told(false);
    assert_eq!(new.verify[0].as_str(), "Look for a build.");
    assert!(dropped.ends_with(" Look for ix_note."), "{dropped}");
    let (new, dropped) = told(true);
    assert!(new.reason.starts_with("End ix_new first. ") && dropped.starts_with("End ix_new first. "));
    assert!(new.verify.iter().all(|step| !step.contains("Look for a build")), "the other build is that one");
}

/// The list shows the statement next to its reason, so the reason begins with who has to wait for it.
#[test]
fn the_advisor_says_first_that_others_wait_for_a_drop() {
    use crate::tests::writing::{LOCKED_BY_A_DROP, WARNING, WRITES_INDEXES};
    let warning = culprit_model::i18n::Message::catalog(WARNING, &[]).render();
    let reasons = |kind: Option<&str>| {
        let scan = ScanFixture::of(&WRITES_INDEXES).table("orders", |table| table.kind = kind.map(Into::into));
        let scan = read(read(scan, "ix_a", &["day"], 5.0), "ix_b", &["day", "state"], 5.0);
        let found = cleanups(read(scan, "ix_unread", &["note"], 0.0), 10.0, Vec::new());
        found.into_iter().map(|(_, reason, _)| reason).collect::<Vec<_>>()
    };
    let expected: Vec<String> = reasons(None).iter().map(|reason| format!("{warning} {reason}")).collect();
    assert_eq!((expected.len(), reasons(Some(LOCKED_BY_A_DROP))), (2, expected));
}

/// A build that never finished leaves an index that nothing reads. Culprit removes it unless it is being rebuilt.
#[test]
fn an_unfinished_index_is_removed_unless_a_proposal_rebuilds_it() {
    static KEEPS_INVALID: Profile = Profile {
        catalog: &CatalogProfile { inactive_index_state: |_| IndexState::Invalid, ..*PROFILE.catalog },
        ..PROFILE
    };
    type Change<'a> = &'a dyn Fn(&mut culprit_model::catalog::IndexStat);
    let with = |profile: &'static Profile, days: f64, change: Change<'_>, optimizer: Vec<IndexCandidate>| {
        let scan = busy(ScanFixture::of(profile).table("orders", |_| {}), "one", None);
        let scan = scan.index("orders", "ix_day", &["day"], |index| {
            (index.is_disabled, index.state) = (true, Some(IndexState::Invalid));
            change(index);
        });
        cleanups(scan, days, optimizer)
    };
    let found = |change: Change<'_>| with(&KEEPS_INVALID, 10.0, change, Vec::new());
    assert_eq!(found(&|_| {}).len(), 1);
    assert_eq!(found(&|index| index.is_disabled = false).len(), 0);
    for building in [IndexState::Building, IndexState::MaybeBuilding] {
        assert_eq!(found(&|index| index.state = Some(building)).len(), 0, "{building:?}");
    }
    assert_eq!(found(&|index| index.is_primary_key = true).len(), 0);
    assert_eq!(found(&|index| index.partition_of = Some("app.ix".into())).len(), 0);
    assert_eq!(with(&KEEPS_INVALID, 6.9, &|_| {}, Vec::new()).len(), 0, "a week hasn't passed");
    assert_eq!(with(&PROFILE, 10.0, &|_| {}, Vec::new()).len(), 0, "this engine calls it disabled");

    let maintained = |kept: Option<bool>| found(&|index| index.maintained = kept)[0].1.contains("still updates it");
    assert_eq!([None, Some(true), Some(false)].map(maintained), [true, true, false]);

    let widened = |table: &str, name: &str| {
        let widens = Some(name.to_owned());
        let candidate = IndexCandidate { widens, table: table.into(), ..optimizer(&["day"], &["one"]) };
        with(&KEEPS_INVALID, 10.0, &|_| {}, vec![candidate]).len()
    };
    assert_eq!((widened("orders", "IX_day"), widened("orders", "ix_other")), (0, 1));
}

#[test]
fn the_same_name_in_another_schema_is_another_table() {
    assert!(same_table("app", "orders", "APP", "Orders"));
    assert!(!same_table("app", "orders", "archive", "orders"));
    assert!(!same_table("app", "orders", "app", "customers"));
}

/// Advice about a table follows the finding that its check made, and repeats what was counted.
#[test]
fn a_table_is_advised_on_only_with_its_finding() {
    let advised = |change: fn(&mut TableStat), finding: (&str, FindingRole)| {
        let scan = orders().with(|fields| change(&mut fields.tables[0])).admit();
        let findings = vec![about(finding.0, "orders", finding.1)];
        let advice = Case { findings, ..Case::of(&scan) }.advice();
        let told =
            |row: TableAdvice| (row.kind, row.full_scans_per_day, row.rows_scanned_per_day, row.forwarded_per_day);
        advice.tables.into_iter().map(told).collect::<Vec<_>>()
    };
    let scanned = |table: &mut TableStat| {
        (table.seq_scans, table.seq_rows_read) = (Some(1_000.0), Some(50_000_000.0));
        (table.is_heap, table.forwarded_fetches) = (Some(true), Some(500.0));
    };
    let (scans, heap) = (("scan-heavy", FindingRole::ScanHeavy), ("heap-table", FindingRole::HeapTable));
    assert_eq!(advised(scanned, scans), [(TableAdviceKind::ScanHeavy, Some(100.0), Some(5_000_000.0), None)]);
    assert_eq!(advised(scanned, heap), [(TableAdviceKind::ForwardedFetches, None, None, Some(50.0))]);
    let unmoved = |table: &mut TableStat| (table.is_heap, table.forwarded_fetches) = (Some(true), Some(0.0));
    assert_eq!(advised(unmoved, heap), []);
    let clustered = |table: &mut TableStat| (table.is_heap, table.forwarded_fetches) = (Some(false), Some(500.0));
    assert_eq!(advised(clustered, heap), []);
}

/// The server's uptime says nothing about counters that may have started over since. Then the advice gives the totals
/// and no number a day, just as its sentences do.
#[test]
fn counters_that_may_have_started_over_give_no_daily_number() {
    let scan = busy(orders(), "one", Some(builds(&["day"]))).with(|fields| {
        let table = &mut fields.tables[0];
        (table.seq_scans, table.seq_rows_read) = (Some(1_000.0), Some(50_000_000.0));
        (table.is_heap, table.forwarded_fetches) = (Some(true), Some(500.0));
        table.inserts = Some(2_000.0);
    });
    let scan = scan.admit();
    let daily = |may_have_reset| {
        let findings = vec![
            about("scan-heavy", "orders", FindingRole::ScanHeavy),
            about("heap-table", "orders", FindingRole::HeapTable),
        ];
        let advice = Case { findings, may_have_reset, ..Case::of(&scan) }.advice();
        let [index] = advice.candidates.as_slice() else { panic!("one index is worth proposing") };
        assert!(index.write_cost.is_some(), "the total is still told");
        let tables = advice
            .tables
            .iter()
            .map(|row| (row.writes_per_day, row.full_scans_per_day, row.rows_scanned_per_day, row.forwarded_per_day));
        (index.writes_per_day, tables.collect::<Vec<_>>())
    };
    let writes = Some(200.0);
    let measured = [(writes, Some(100.0), Some(5_000_000.0), None), (writes, None, None, Some(50.0))];
    assert_eq!(daily(false), (writes, measured.to_vec()));
    assert_eq!(daily(true), (None, vec![(None, None, None, None); 2]));
}
