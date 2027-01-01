use super::*;
use crate::query_store::reads::reader::Reader;
use crate::query_store::reads::replicas::fixture::row as replica;
use crate::query_store::reads::window_sql::fixture::layout_row;
use crate::row::{NativeRow, Val, replace};
use crate::session::SqlServerSession;
use crate::session::scripted::FakeRead;
use culprit_model::NativeIdentity;
use culprit_protocol::{CollectionStop, SourceShutdown};

fn periods() -> (Period, Period) {
    (
        Period { start: "2026-11-01T00:00:00Z".into(), end: "2026-11-01T01:00:00Z".into() },
        Period { start: "2026-11-01T01:00:00Z".into(), end: "2026-11-01T02:00:00Z".into() },
    )
}

fn layout() -> NativeRow {
    replace(&layout_row(), &[("replicas", Val::Int(1))])
}

fn groups() -> Vec<NativeRow> {
    vec![replica(1, 1, None), replica(7, 2, Some("secondary"))]
}

fn native_row(group: i64) -> NativeRow {
    NativeRow::of(&[("replica_group_id", Val::Int(group))])
}

/// What Query Store recorded of two hours: the whole first one, and this much of the second.
fn coverage(recent_seconds: i64, until: Option<&str>) -> NativeRow {
    NativeRow::of(&[
        ("covered", Val::Int(3600)),
        ("wanted", Val::Int(3600)),
        ("recent_covered", Val::Int(recent_seconds)),
        ("recent_wanted", Val::Int(3600)),
        ("recorded_until", until.map_or(Val::Null, |at| Val::Text(at.into()))),
    ])
}

/// Without its rows for the recent period, Query Store can't tell a query that stopped from one it didn't record.
#[tokio::test]
async fn a_recording_that_ended_says_how_much_of_the_recent_period_it_has() {
    for (row, expected) in [
        (vec![coverage(0, Some("2026-11-01T01:00:00Z"))], (Some(0.0), Some("2026-11-01T01:00:00Z"))),
        (vec![coverage(900, Some("2026-11-01T01:15:00Z"))], (Some(0.25), Some("2026-11-01T01:15:00Z"))),
        (vec![coverage(2700, Some("2026-11-01T02:00:00Z"))], (Some(0.75), None)),
        (vec![], (None, None)),
    ] {
        let mut reader = Reader::new(FakeRead::new(vec![
            Ok(vec![layout()]),
            Ok(groups()),
            Ok(vec![]),
            Ok(row),
            Ok(vec![]),
            Ok(groups()),
        ]));
        reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
        let (baseline, recent) = periods();
        let result = collect(&mut reader, &baseline, &recent).await.unwrap().unwrap();
        assert_eq!((result.recent_coverage, result.recorded_until.as_deref()), expected);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn unconfirmed_period_close_cannot_publish_even_an_empty_result() {
    let mut io = FakeRead::new(Vec::new());
    io.shutdown = SourceShutdown::Unconfirmed;
    let (mut baseline, recent) = periods();
    baseline.start.clear();
    let result = crate::query_store::reads::periods::compare(Reader::new(io), &baseline, &recent, None).await;
    assert_eq!(CollectionStop::from_error(&result.err().unwrap()), CollectionStop::CancellationUnconfirmed);
}

#[tokio::test]
async fn exact_native_population_is_retained_even_when_both_periods_are_empty() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout()]),
        Ok(groups()),
        Ok(vec![]),
        Ok(vec![coverage(3600, Some("2026-11-01T02:00:00Z"))]),
        Ok(vec![]),
        Ok(groups()),
    ]));
    reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
    let (baseline, recent) = periods();
    let result = collect(&mut reader, &baseline, &recent).await.unwrap().unwrap();
    assert_eq!(result.population, Some(NativeIdentity::new("7")));
    assert!(result.queries.is_empty());
    assert_eq!(result.baseline_coverage, 1.0);
    assert_eq!((result.recent_coverage, result.recorded_until), (Some(1.0), None));
    assert_eq!(reader.queries(), 6);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

/// SQL Server 2022 lists no group for a database without a secondary, and 2025 lists one for every role. Nobody has to choose
/// one of them as long as only one wrote in these two periods.
#[tokio::test]
async fn two_periods_belong_to_the_only_group_that_wrote_in_them() {
    let wrote = |group: i64, recent: i64| {
        let total = [("recent", recent), ("executions", 2), ("total_ms", 10 * group)];
        let row = total.map(|(name, value)| (name, Val::Int(value)));
        NativeRow::of(&[&[("replica_group_id", Val::Int(group))], row.as_slice()].concat())
    };
    let four = || (1..=4).map(|id| replica(id, id, None)).collect::<Vec<_>>();
    let compared = async |listed: Vec<NativeRow>, totals: Vec<NativeRow>, asked: Option<&str>| {
        let mut script = vec![vec![layout()], listed.clone(), totals, vec![coverage(3600, None)], vec![]];
        // A listed group is verified with the list alone.
        script.extend(listed.is_empty().then(|| vec![layout()]));
        script.push(listed);
        let mut reader = Reader::new(FakeRead::new(script.into_iter().map(Ok).collect()));
        reader.select_population(asked.map(NativeIdentity::new).as_ref()).unwrap();
        let (baseline, recent) = periods();
        let result = collect(&mut reader, &baseline, &recent).await;
        let of_all = !reader.session().calls[2].sql.contains("rs.replica_group_id=");
        let later = reader.session().calls.get(3).map(|call| call.sql.contains("rs.replica_group_id=1"));
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        (result.map(Option::unwrap), of_all, later)
    };
    for listed in [vec![], four()] {
        let (result, of_all, later) = compared(listed.clone(), vec![wrote(1, 0), wrote(1, 1)], None).await;
        let result = result.unwrap();
        assert_eq!(result.population, Some(NativeIdentity::new("1")));
        assert_eq!((result.baseline_total.total_ms, result.recent_total.total_ms), (Some(10.0), Some(10.0)));
        assert_eq!((of_all, later), (true, Some(true)), "the totals say it, and the rest is read for this group");
        let (result, ..) = compared(listed.clone(), vec![wrote(1, 0), wrote(2, 1)], None).await;
        assert_eq!(result.unwrap_err().code, culprit_model::ErrorCode::Unsupported, "nobody adds two groups up");
        let (result, of_all, _) = compared(listed.clone(), vec![wrote(1, 0), wrote(1, 1)], Some("1")).await;
        assert_eq!(result.unwrap().population, Some(NativeIdentity::new("1")));
        assert_eq!(of_all, listed.is_empty(), "a listed group that somebody names needs no other rows");
    }
    let (result, ..) = compared(four(), vec![], None).await;
    assert_eq!(result.unwrap().population, Some(NativeIdentity::new("1")), "two idle periods are the primary's");
    let (result, ..) = compared(four(), vec![wrote(5, 0)], None).await;
    assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::SourceChanged);
}

#[tokio::test]
async fn both_period_readers_reject_an_unknown_side_and_route_zero_to_the_baseline() {
    for per_plan in [false, true] {
        for recent_flag in [Val::Null, Val::Int(0)] {
            let known = recent_flag != Val::Null;
            let row = NativeRow::of(&[
                ("replica_group_id", Val::Int(7)),
                ("query_id", Val::Int(3)),
                ("plan_id", Val::Int(4)),
                ("recent", recent_flag),
                ("executions", Val::Int(2)),
                ("total_ms", Val::Int(10)),
            ]);
            let mut replies = vec![Ok(vec![layout()]), Ok(groups())];
            if per_plan {
                replies.extend([Ok(vec![]), Ok(vec![]), Ok(vec![row])]);
                replies.extend([
                    Ok(vec![NativeRow::of(&[("id", Val::Int(3)), ("source_bytes", Val::Null)])]),
                    Ok(vec![replace(
                        &crate::query_store::reads::fixture::definition_row(""),
                        &[("source_bytes", Val::Null), ("payload", Val::Null)],
                    )]),
                ]);
            } else {
                replies.push(Ok(vec![row]));
                replies.extend([Ok(vec![]), Ok(vec![])]);
            }
            replies.push(Ok(groups()));
            let (baseline, recent) = periods();
            let mut reader = Reader::new(FakeRead::new(replies));
            reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
            let result = collect(&mut reader, &baseline, &recent).await;
            if known {
                let result = result.unwrap().unwrap();
                if per_plan {
                    let plan = &result.queries[0].plans[0];
                    assert_eq!(plan.baseline.as_ref().unwrap().executions, Some(2.0));
                    assert!(plan.recent.is_none());
                } else {
                    assert_eq!(result.baseline_total.executions, Some(2.0));
                    assert_eq!(result.recent_total.executions, None);
                }
            } else {
                assert_eq!(CollectionStop::from_error(&result.unwrap_err()), CollectionStop::InvalidPage);
            }
            assert_eq!(reader.close().await, SourceShutdown::Quiescent);
        }
    }
}

#[tokio::test]
async fn substituted_period_rows_fence_the_reader_before_definitions_or_later_reads() {
    for wrong_totals in [false, true] {
        let mut replies = vec![Ok(vec![layout()]), Ok(groups())];
        if wrong_totals {
            replies.push(Ok(vec![native_row(1)]));
        } else {
            replies.extend([Ok(vec![]), Ok(vec![]), Ok(vec![native_row(1)])]);
        }
        let mut reader = Reader::new(FakeRead::new(replies));
        reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
        let (baseline, recent) = periods();
        let error = collect(&mut reader, &baseline, &recent).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
        let queries = reader.queries();
        assert_eq!(queries, if wrong_totals { 3 } else { 5 });
        assert!(reader.read_rows("SELECT /* culprit */ 1").await.is_err());
        assert_eq!(reader.queries(), queries);
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}

#[tokio::test]
async fn population_removal_at_final_verification_rejects_the_comparison() {
    let mut reader = Reader::new(FakeRead::new(vec![
        Ok(vec![layout()]),
        Ok(groups()),
        Ok(vec![]),
        Ok(vec![]),
        Ok(vec![]),
        Ok(vec![replica(1, 1, None)]),
    ]));
    reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
    let (baseline, recent) = periods();
    let error = collect(&mut reader, &baseline, &recent).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::SourceChanged);
    assert_eq!(reader.queries(), 6);
    assert_eq!(reader.close().await, SourceShutdown::Quiescent);
}

#[test]
fn timestamps_become_literals_or_nothing() {
    assert_eq!(literal("2026-10-11T14:05:00Z").as_deref(), Some("'2026-10-11T14:05:00+00:00'"));
    assert_eq!(literal("2026-10-11T16:05:00+02:00").as_deref(), Some("'2026-10-11T14:05:00+00:00'"));
    assert!(literal("2026-10-11'; DROP TABLE x; --").is_none());
}

/// An interval counts for the period it started in, and no further than that period's end. The server works this out,
/// so all there is to check here is what it is asked.
#[test]
fn recorded_time_is_counted_for_the_period_an_interval_started_in() {
    let (from, between, until) = ("'2026-11-01'", "'2026-11-02'", "'2026-11-03'");
    let whole = crate::query_store::reads::replicas::Population::Unpartitioned;
    let sql = coverage_sql(from, between, until, whole).unwrap();
    let counted = |started: &str, end: &str, name: &str| {
        format!(
            "SUM(CASE WHEN start_time {started} @r0 THEN CAST(DATEDIFF(second, start_time, \
             CASE WHEN end_time > {end} THEN {end} ELSE end_time END) AS float) ELSE 0 END) AS {name}"
        )
    };
    let mut asked = vec![
        counted("<", "@r0", "covered"),
        counted(">=", "@r1", "recent_covered"),
        "WHERE start_time >= @b0 AND start_time < @r1\n".into(),
    ];
    asked.retain(|part| !sql.contains(part));
    assert_eq!(asked, [""; 0], "not in {sql}");
}

/// A query that the comparison leaves out may have changed as well.
#[tokio::test]
async fn a_comparison_of_the_busiest_queries_says_that_there_are_others() {
    let row = |id: i64| {
        NativeRow::of(&[
            ("replica_group_id", Val::Int(7)),
            ("query_id", Val::Int(id)),
            ("plan_id", Val::Int(id)),
            ("recent", Val::Int(id % 2)),
            ("executions", Val::Int(1)),
            ("total_ms", Val::Int(id)),
        ])
    };
    let without_text = |id: &i64| {
        let row = crate::query_store::reads::fixture::definition_row("");
        let id = Val::Int(*id);
        replace(&row, &[("id", id.clone()), ("query_id", id), ("source_bytes", Val::Null), ("payload", Val::Null)])
    };
    for (count, told) in [(400, false), (401, true)] {
        let rows = (1..=count).map(row).collect();
        let mut replies = vec![Ok(vec![layout()]), Ok(groups()), Ok(vec![]), Ok(vec![]), Ok(rows)];
        let kept: Vec<_> = (1 + i64::from(told)..=count).collect();
        for ids in kept.chunks(128) {
            let page: Vec<_> = ids.iter().map(without_text).collect();
            replies.extend([Ok(page.clone()), Ok(page)]);
        }
        replies.push(Ok(groups()));
        let mut reader = Reader::new(FakeRead::new(replies));
        reader.select_population(Some(&NativeIdentity::new("7"))).unwrap();
        let (baseline, recent) = periods();
        let result = collect(&mut reader, &baseline, &recent).await.unwrap().unwrap();
        assert_eq!(result.queries.len(), 400);
        assert_eq!(result.queries.iter().any(|query| query.query_id == "1"), !told, "the one with the least time");
        let notes: Vec<_> = result.notes.iter().map(|note| note.to_string()).collect();
        let note = "Only the 400 queries that took the most time in these two periods were compared. Others may have \
                    changed too.";
        assert_eq!(notes, if told { vec![note] } else { vec![] });
        assert_eq!(reader.close().await, SourceShutdown::Quiescent);
    }
}
