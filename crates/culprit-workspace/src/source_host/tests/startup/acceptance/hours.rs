//! What the server counted in whole hours, and what comes late.
use super::*;

/// The same statement under three IDs. The third one ran three times in seven hours.
const FOLDERS: &str = "INSERT INTO @folders SELECT child.id FROM dbo.folders child WHERE child.parent_id = 17";
const FOLDERS_HASH: &str = "00000000000000C3";
const EXPANDS_FOLDERS: [Query; 3] = [
    Query { id: 51, plan: 951, hash: FOLDERS_HASH, sql: FOLDERS },
    Query { id: 52, plan: 952, hash: FOLDERS_HASH, sql: FOLDERS },
    Query { id: 53, plan: 953, hash: FOLDERS_HASH, sql: FOLDERS },
];
/// By hour: the runs of the three, their time and the time of the whole database in milliseconds.
const FOLDER_HOURS: [([i64; 3], i64, i64); 7] = [
    ([9_391, 9_389, 2], 710_236, 1_246_205),
    ([7_544, 7_544, 0], 493_746, 881_254),
    ([6_512, 6_511, 1], 664_062, 1_031_863),
    ([4_392, 4_392, 0], 369_220, 601_023),
    ([3_187, 3_187, 0], 124_977, 334_106),
    ([4_732, 4_732, 0], 143_952, 337_289),
    ([6_334, 6_334, 0], 230_476, 538_327),
];
/// By hour: the runs of the update, its lock waits and those of the whole database in milliseconds.
const LOCK_HOURS: [(i64, i64, i64); 7] = [
    (1_014, 4_849, 4_955),
    (975, 6_693, 6_823),
    (723, 3_230, 3_400),
    (999, 3_605, 3_621),
    (1_210, 7_958, 8_588),
    (1_713, 5_865, 5_896),
    (1_050, 6_318, 6_367),
];

/// The statement did most of the work, and no poll ever saw it. Nobody waits, so it's no incident, but whoever asks what
/// costs most here gets it first.
#[tokio::test(start_paused = true)]
async fn a_statement_with_several_ids_is_the_first_answer_with_its_share_of_seven_hours_and_a_hypothesis() {
    let mut server = Server::new(SHOP, vec![]);
    let hours = FOLDER_HOURS.map(|(runs, family_ms, all_ms)| {
        let third_ms = runs[2] * 30;
        let first_ms = (family_ms - third_ms) / 2;
        let elapsed = [first_ms, family_ms - third_ms - first_ms, third_ms];
        let of_the_three = (0..3).map(|at| ran(EXPANDS_FOLDERS[at].id, runs[at], elapsed[at], 0));
        let rest = all_ms - family_ms;
        let others = SMALLER_ONES.iter().zip([rest / 4, rest / 4, rest / 4, rest - 3 * (rest / 4)]);
        let others = others.map(|(query, elapsed_ms)| ran(query.id, 1_000, elapsed_ms, 0));
        of_the_three.chain(others).collect::<Vec<_>>()
    });
    server.hours = Some(history(3, &[&EXPANDS_FOLDERS[..], &SMALLER_ONES].concat(), hours.into()).await);
    let collector = after_seven_hours(server).await;

    assert!(collector.delivered().await.incidents.is_empty(), "nobody waited and nothing changed");
    let pages = collector.told_about(SHOP, 8).await;
    let told = answers(&pages);
    let about = |answer: &&&RankedAnswer| sql(answer).is_some_and(|sql| sql.contains("dbo.folders"));
    let [answer] = told.iter().filter(about).collect::<Vec<_>>()[..] else { panic!("one case, not one of each ID") };
    assert_eq!(answer.kind, DerivedAnswerKind::Finding);
    assert_eq!(answer.case_id, told[0].case_id, "the worst comes first: {told:#?}");
    let finding = opened_finding(&pages, answer);
    let statement = finding.statement.unwrap();
    let queries = statement.queries.iter().map(|query| query.query_id.as_str()).collect::<BTreeSet<_>>();
    assert_eq!(queries, BTreeSet::from(["51", "52", "53"]));
    let plans = statement.plans.iter().map(|plan| plan.plan_id.as_str()).collect::<BTreeSet<_>>();
    assert_eq!(plans, BTreeSet::from(["951", "952", "953"]));
    assert_eq!(over_day(&collector, "dbo.folders", "elapsed").await, (2_736_669.0, 4_970_067.0, 7));
    // Why it takes so long isn't known, so that is only a hypothesis and is called one.
    let hypotheses = finding.case.claims.iter().filter(|claim| claim.kind == DerivedClaimKind::Hypothesis);
    assert_ne!(hypotheses.count(), 0, "{:#?}", finding.case.claims);
    let printed = printed(&pages);
    for said in ["dbo.folders", "55%", "46 min"] {
        assert!(printed.contains(said), "it doesn't say {said:?}:\n{printed}");
    }
}

/// The first of the hours is about to end. The collector works at the end of each one and rests in between, because an
/// idle collector takes most of the time that such a test needs. Nobody waits in any of them, so it misses nothing.
async fn after_seven_hours(server: Server) -> Collector {
    let collector = Collector::new(vec![server]).await;
    let start = tokio::time::Instant::now();
    for hour in 0..7 {
        tokio::time::sleep_until(start + Duration::from_secs(hour * 3_600)).await;
        works(&collector, UNTIL_THE_HOUR_IS_READ).await;
    }
    collector
}

/// What the last finding about this statement says of its work since the first hour: its own, that of all, and of how
/// many hours.
async fn over_day(collector: &Collector, text: &str, measure: &str) -> (f64, f64, u64) {
    let findings = collector.delivered().await.findings;
    let about = findings.iter().filter(|row| row["Sql"].as_str().is_some_and(|sql| sql.contains(text)));
    let shares = about.flat_map(|row| parsed(row, "SharesOverDay").as_array().unwrap().clone());
    let last = shares.filter(|share| share["measure"]["kind"] == measure).max_by_key(|share| share["periods"].as_u64());
    let last = last.unwrap_or_else(|| panic!("no finding says it of {text}: {findings:#?}"));
    (last["own"].as_f64().unwrap(), last["whole"].as_f64().unwrap(), last["periods"].as_u64().unwrap())
}

/// No poll has to see a wait for this. In every hour nearly all waits for locks were in the same update. They were short,
/// so nobody is alarmed, but whoever asks what waits here for locks gets it, with both numbers. In one hour its waits stand
/// out and in another one its time, and it stays one case.
#[tokio::test(start_paused = true)]
async fn an_update_with_nearly_all_waits_for_locks_is_found_with_its_share_of_seven_hours() {
    let mut server = Server::new(SHOP, vec![]);
    // Beside so many runs of others, nobody asks why the update runs so often.
    let hours = LOCK_HOURS.map(|(runs, own_ms, all_ms)| {
        vec![ran(CLOSES_DAYS.id, runs, own_ms + 2_000, own_ms), ran(COUNTS_STOCK.id, 50_000, 60_000, all_ms - own_ms)]
    });
    server.hours = Some(history(3, &[CLOSES_DAYS, COUNTS_STOCK], hours.into()).await);
    let collector = after_seven_hours(server).await;

    assert!(collector.delivered().await.incidents.is_empty(), "every hour is like the one before");
    assert_eq!(over_day(&collector, "dbo.stock_days", "wait").await, (38_518.0, 39_650.0, 7));
    let pages = collector.told_about(SHOP, 8).await;
    let told = answers(&pages);
    let about = |answer: &&&RankedAnswer| sql(answer).is_some_and(|sql| sql.contains("dbo.stock_days"));
    let [answer] = told.iter().filter(about).collect::<Vec<_>>()[..] else { panic!("one case: {told:#?}") };
    // It waited for others, so it isn't called responsible.
    assert_eq!((answer.kind, role(answer)), (DerivedAnswerKind::Finding, Some(AnsweredStatementKind::Suffered)));
}

/// The poll only has a query hash. Query Store later corrects the counters and supplies the plan text for a known
/// query ID. The recorded finding can name that plan, while the incident still cannot say which plan ran.
#[tokio::test(start_paused = true)]
async fn late_numbers_correct_the_incident_but_only_the_recorded_query_can_claim_the_late_plan() {
    let mut server = Server::new(SHOP, vec![]);
    let members = vec![runs(71, CLOSES_DAYS), waits_for(72, 71, COUNTS_STOCK)];
    server.chains = vec![Chain { seen_by: 1, members, holder: Holder::OneStatement, object: "dbo.stock_days" }];
    let work = |lock_ms| {
        let others = ran(COUNTS_STOCK.id, 100, 9_000, 106);
        vec![ran(CLOSES_DAYS.id, 1_014, 9_000, lock_ms), others]
    };
    let mut hours = history(20, &[CLOSES_DAYS, COUNTS_STOCK], vec![work(4_000)]).await;
    hours.shows_plans = false;
    let closes = hours.first_ends;
    server.hours = Some(hours);
    let collector = collected(server, 150).await;
    let left_until = |after: i64| {
        let left = closes + chrono::TimeDelta::seconds(after) - clock::now();
        u64::try_from(left.num_seconds()).expect("the step before this one took longer")
    };

    let first = incident(&collector, "Lock-wait").await;
    assert_eq!(string(&first, "AttributionStatus"), "statement-confirmed");
    assert!(lock_waits(&first).is_empty(), "the hour is still open");
    assert!(collector.local_polls().await.is_empty(), "the collector has let go of the first capture");

    works(&collector, left_until(600)).await;
    let with_the_hour = incident(&collector, "Lock-wait").await;
    assert!(!has_plan_text(&collector, CLOSES_DAYS).await, "only the plan ID is known at first");
    // Make both changes visible before the scheduled reread, 15 minutes after the hour closes.
    {
        let mut servers = collector.servers.lock().unwrap();
        let hours = servers.get_mut(SHOP).unwrap().hours.as_mut().unwrap();
        hours.hours[0] = work(4_849);
        hours.shows_plans = true;
    }
    works(&collector, left_until(2_700)).await;
    let corrected = incident(&collector, "Lock-wait").await;
    // At 45 minutes a known, deferred plan body may still be retried. A server that gave no size or digest at
    // reconciliation left no body to retry. The collector does not poll a settled interval for new definitions.
    assert!(has_plan_text(&collector, CLOSES_DAYS).await, "the plan text reached the warehouse");
    works(&collector, 900).await;
    let after_restart = incident(&collector, "Lock-wait").await;

    let all = [&first, &with_the_hour, &corrected, &after_restart];
    for next in all {
        assert_eq!(next["EpisodeId"], first["EpisodeId"], "one case");
        assert_eq!(string(next, "AttributionStatus"), "statement-confirmed");
        assert!(string(next, "Participants").contains("UPDATE dbo.stock_days"), "{next:?}");
    }
    let [open, closed, right] = [vec![], vec![(4_000.0, 4_106.0)], vec![(4_849.0, 4_955.0)]];
    assert_eq!(all.map(lock_waits), [open, closed, right.clone(), right], "a correction replaces the numbers");
    says_something_new_with_each_revision(&collector).await;

    let pages = collector.told_about(SHOP, 12).await;
    Shown::RESPONSIBLE.is_what_a_person_reads(&pages, "after all of it");
    // Each statement took half of the hour's work, so each has a finding beside the incident, and only one.
    let mut findings = answers(&pages);
    findings.retain(|answer| answer.kind == DerivedAnswerKind::Finding);
    let about = findings.iter().map(|answer| sql(answer).unwrap()).collect::<BTreeSet<_>>();
    assert_eq!((findings.len(), about.len()), (2, 2), "{findings:#?}");
    let update = findings.into_iter().find(|answer| sql(answer).unwrap().contains("dbo.stock_days")).unwrap();
    let recorded = opened_finding(&pages, update).statement.unwrap();
    let [plan] = recorded.plans.as_slice() else { panic!("expected the plan of the update: {recorded:?}") };
    assert_eq!((plan.query.query_id.as_str(), plan.plan_id.as_str()), ("41", "941"));
    let (_, case) = only_incident(&pages);
    let shares = case.case.impact.shares.iter().map(|share| (share.own, share.whole)).collect::<Vec<_>>();
    assert_eq!(shares, [(4_849.0, 4_955.0)], "once, with the last numbers");
    let statement = case.answer().statement.unwrap();
    assert_eq!(statement.queries.iter().map(|query| query.query_id.as_str()).collect::<Vec<_>>(), ["41"]);
    // This server names a running statement only by its query hash, which statements with other constants share. So nobody
    // can say that this one ran with plan 941.
    assert!(statement.plans.is_empty(), "{:?}", statement.plans);
}

/// A plan identity in the counters alone does not establish that the XML reached the warehouse.
async fn has_plan_text(collector: &Collector, query: Query) -> bool {
    let (query_id, plan_id) = (query.id.to_string(), query.plan.to_string());
    let delivered = collector.delivered().await;
    let mut matching = delivered
        .plans
        .iter()
        .filter(|row| {
            string(row, "Database") == SHOP
                && string(row, "NativeQueryId") == query_id
                && string(row, "NativePlanId") == plan_id
        })
        .peekable();
    assert!(matching.peek().is_some(), "no plan identity for query {query_id}, plan {plan_id}");
    matching.any(|row| {
        string(row, "PlanPayloadState") == "available"
            && row["PlanPayloadSha256"].as_str().is_some_and(culprit_model::valid_digest)
    })
}

/// The same answer again under a new number would tell a person of news that there aren't. The collector keeps such a step
/// to itself, so the numbers can have gaps. Each revision names the one that a reader got before it, and none is missing.
async fn says_something_new_with_each_revision(collector: &Collector) {
    let mut revisions = BTreeMap::<u32, (Option<u32>, Row)>::new();
    for mut row in collector.delivered().await.incidents {
        let number = string(&row, "Revision").parse().unwrap();
        let before = row["PreviousRevision"].as_str().map(|before| before.parse().unwrap());
        // What an answer says, and how far its investigation is. Everything else is about the revision and the analysis.
        row.retain(|column, _| SAID.contains(&column.as_str()));
        revisions.insert(number, (before, row));
    }
    let named = revisions.values().map(|(before, _)| *before).collect::<Vec<_>>();
    let mut before = revisions.keys().copied().map(Some).collect::<Vec<_>>();
    before.insert(0, None);
    before.pop();
    assert_eq!(named, before, "none is missing");
    let said = revisions.into_iter().collect::<Vec<_>>();
    let pairs = said.windows(2).filter(|two| two[0].1.1 == two[1].1.1);
    let same = pairs.map(|two| (two[0].0, two[1].0)).collect::<Vec<_>>();
    assert!(same.is_empty(), "these revisions say the same: {same:?}");
}

const SAID: [&str; 16] = [
    "Lifecycle",
    "Phase",
    "EnrichmentStatus",
    "Headline",
    "Score",
    "AttributionStatus",
    "Sql",
    "SqlKind",
    "QueryIds",
    "PlanIds",
    "Shares",
    "Waiting",
    "Claims",
    "Participants",
    "WaitEdges",
    "ResponsibleParts",
];
