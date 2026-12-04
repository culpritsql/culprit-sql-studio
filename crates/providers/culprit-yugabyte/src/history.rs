//! QPM's independent, evictable plan cache. These are not pg_stat_statements lifetime totals or measured operators.
use crate::probe::Probe;
use crate::read::{NoticeRead, query_bounded};
use culprit_core::{Coverage, Error, Plan, PlanHistory, PlanHistoryKind, PlanKind, PlanVariant, Result, Workload};
use culprit_yugabyte_knowledge::DocdbRead;
use std::collections::BTreeMap;

fn relation(probe: &Probe) -> String {
    let native = if probe.global { "pg_catalog.\"gv$yb_pg_stat_plans\"" } else { "pg_catalog.yb_pg_stat_plans" };
    guarded_relation(native)
}
pub(crate) fn guarded_relation(native: &str) -> String {
    // Keep the permission check in the same command as the materializing native view. OFFSET 0 preserves
    // the lateral dependency: a revoked role must fail the one-time filter before the view is evaluated.
    format!(
        "(SELECT safe.* FROM (SELECT {} AS allowed OFFSET 0) permission CROSS JOIN LATERAL
        (SELECT native.* FROM {native} native WHERE permission.allowed OFFSET 0) safe) guarded_plans",
        crate::probe::ALL_STATS
    )
}
pub(crate) fn authorize(probe: &Probe) -> Result<()> {
    // The view materializes all entries before SQL filters apply. On verified 2026.1.2, its
    // foreign-role redaction path segfaults even for a count(*) filtered to the caller's userid.
    // pg_read_all_stats avoids that path without requiring a superuser or changing server settings.
    if probe.statement_role.is_some() {
        return Err(Error::new(
            culprit_core::ErrorCode::PermissionDenied,
            culprit_core::message!("provider.yugabyte.error.plan_history_privilege"),
        )
        .with_hint(culprit_core::message!("provider.yugabyte.error.plan_history_privilege_hint")));
    }
    Ok(())
}

pub(crate) async fn collect(
    session: &mut impl NoticeRead,
    probe: &Probe,
    workload: &mut Workload,
    coverage: &mut Coverage,
) {
    let source_message = culprit_core::message!(
        "model.observation.source.ysql",
        relation = "yb_pg_stat_plans",
        scope = if probe.global {
            "cluster"
        } else if probe.node.is_some() {
            "node"
        } else {
            "unknown"
        },
        node = probe.node.as_deref().unwrap_or_default(),
        limited = "no",
        role = ""
    );
    let note_message = culprit_core::message!("provider.yugabyte.plan_history.note");
    for q in &mut workload.queries {
        q.plans.clear();
        q.plan_history = Some(PlanHistory {
            source: culprit_core::LocalizedText::new(source_message.clone()),
            kind: PlanHistoryKind::Cache,
            captured_plan_id: None,
            captured_plan: None,
            note: culprit_core::LocalizedText::new(note_message.clone()),
        });
    }
    let ids: Vec<_> = workload.queries.iter().filter_map(|q| q.id.parse::<i64>().ok()).collect();
    if ids.is_empty() {
        return;
    }
    const LIMIT: usize = 1_000;
    let before = session.notices();
    let result: Result<(Vec<crate::read::Row>, bool)> = match authorize(probe) {
        Ok(()) => {
            async {
                let sql = culprit_yugabyte_knowledge::docdb::plan_history_sql(
                    probe.global,
                    culprit_yugabyte_knowledge::docdb::Visibility::AllStatistics,
                    probe.oid,
                    LIMIT as u32,
                )?;
                let rows =
                    session.query_array_rows(&sql, culprit_pgwire::ArrayParameter::Signed(ids), LIMIT + 1).await?;
                crate::probe::require_all_stats_from(session).await?;
                let truncated = rows.len() > LIMIT;
                Ok((rows.into_iter().take(LIMIT).collect(), truncated))
            }
            .await
        }
        Err(error) => Err(error),
    };
    let truncated = result.as_ref().is_ok_and(|(_, truncated)| *truncated);
    let Some(rows) = coverage.read_rows(&DocdbRead::PlanHistory.source(), result.map(|(rows, _)| rows)) else {
        for q in &mut workload.queries {
            if let Some(history) = &mut q.plan_history {
                let message = culprit_core::message!("provider.yugabyte.plan_history.unreadable");
                history.set_note(message);
            }
        }
        return;
    };
    let mut partial = truncated || session.notices() != before;
    let mut plans: BTreeMap<String, Vec<PlanVariant>> = BTreeMap::new();
    for row in rows {
        let Ok(point) = history_row(&row) else {
            partial = true;
            continue;
        };
        let (Some(ms), Some(mean)) = (point.total_ms, point.mean_ms) else {
            partial = true;
            continue;
        };
        plans.entry(point.query.to_string()).or_default().push(PlanVariant {
            native_identity: None,
            id: point.id.to_string(),
            executions: point.calls.get() as f64,
            total_time_ms: ms,
            mean_time_ms: mean,
            first_seen: point.first.map(Into::into),
            last_seen: point.last.map(Into::into),
            is_forced: None,
            min_time_ms: None,
            max_time_ms: point.max_ms,
            stddev_time_ms: None,
            compiled: None,
            cpu_time_ms: None,
            logical_reads: None,
            page_server_reads: None,
        });
    }
    for q in &mut workload.queries {
        q.plans = plans.remove(&q.id).unwrap_or_default();
    }
    if partial {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_history_partial"),
        );
        let partial = culprit_core::message!("provider.yugabyte.plan_history.partial");
        for q in &mut workload.queries {
            if let Some(history) = &mut q.plan_history {
                history.append_note(partial.clone());
            }
        }
    }
}

fn history_row(row: &crate::read::Row) -> Result<culprit_yugabyte_knowledge::docdb::PlanHistoryRow> {
    use crate::row::{Columns, invalid};
    use culprit_model::{Counter, UtcInstant};
    let c = Columns(row);
    let at = |name| c.value(name)?.map(UtcInstant::parse).transpose();
    let calls = Counter::parse(c.text("calls")?)?;
    if calls.get() == 0 {
        return Err(invalid());
    }
    Ok(culprit_yugabyte_knowledge::docdb::PlanHistoryRow {
        query: c.required("query")?,
        id: c.required("id")?,
        calls: calls,
        total_ms: c.finite("total_ms")?.filter(|value| *value >= 0.0),
        mean_ms: c.finite("mean_ms")?.filter(|value| *value >= 0.0),
        max_ms: c.finite("max_ms")?.filter(|value| *value >= 0.0),
        first: at("first")?,
        last: at("last")?,
    })
}

pub(crate) async fn capture(
    session: &mut impl NoticeRead,
    probe: &Probe,
    workload: &mut Workload,
    requested: usize,
    budget: &mut culprit_core::limits::ResultBudget,
    coverage: &mut Coverage,
) {
    if let Err(error) = authorize(probe) {
        coverage.read::<()>(&DocdbRead::PlanHistory.source(), Err(error));
        return;
    }
    let wanted: Vec<_> = workload
        .queries
        .iter()
        .take(requested)
        .enumerate()
        .filter_map(|(order, q)| Some((q.id.parse::<i64>().ok()?, q.plans.first()?.id.parse::<i64>().ok()?, order)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let pairs = wanted.iter().map(|(q, p, _)| format!("({q}::bigint,{p}::bigint)")).collect::<Vec<_>>().join(",");
    let priority = wanted.iter().map(|(q, _, order)| format!("WHEN {q} THEN {order}")).collect::<Vec<_>>().join(" ");
    // One scan of the native cache, rather than one full get_all_entries() scan for each requested plan.
    let sql = format!(
        "WITH entries AS (SELECT DISTINCT ON (queryid) queryid,planid,plan
        FROM {} WHERE dbid={} AND (queryid,planid) IN ({pairs}) AND {}
        ORDER BY queryid,last_used DESC)
        SELECT queryid::text AS query,planid::text AS id,plan FROM entries
        ORDER BY CASE queryid {priority} END",
        relation(probe),
        probe.oid,
        crate::probe::ALL_STATS
    );
    let result: Result<_> = async {
        let rows = query_bounded(session, &sql, requested).await?;
        crate::probe::require_all_stats_from(session).await?;
        Ok(rows)
    }
    .await;
    let Ok((rows, truncated)) = result else {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_bodies_unfetched"),
        );
        return;
    };
    if truncated {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_bodies_budget"),
        );
    }
    if rows.len() < wanted.len() {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_core::message!("provider.yugabyte.coverage.plan_entries_missing"),
        );
    }
    let mut bodies = BTreeMap::new();
    for row in rows {
        let Some(raw) = row.text("plan") else {
            coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_core::message!("provider.yugabyte.coverage.plan_body_hidden"),
            );
            continue;
        };
        if !budget.retain(raw.len()) {
            coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_core::message!("provider.yugabyte.coverage.plan_bodies_shared_budget"),
            );
            break;
        }
        match decode_stored(&raw) {
            Ok(plan) => {
                bodies.insert((row.string("query"), row.string("id")), plan);
            }
            Err(_) => coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_core::message!("provider.yugabyte.coverage.plan_body_truncated"),
            ),
        }
    }
    for q in workload.queries.iter_mut().take(requested) {
        if let Some(id) = q.plans.first().map(|p| p.id.clone())
            && let (Some(history), Some(plan)) = (&mut q.plan_history, bodies.remove(&(q.id.clone(), id.clone())))
        {
            history.captured_plan_id = Some(id);
            history.captured_plan = Some(plan);
        }
    }
}

fn decode_stored(raw: &str) -> Result<Plan> {
    let mut plan = crate::native_plan::parse(raw, PlanKind::Estimated, None).map_err(|cause| {
        let next_step = culprit_core::message!("provider.yugabyte.error.retained_plan_unreadable_hint");
        let hint = match cause.hint_source() {
            Some(reason) => culprit_core::i18n::Message::sequence(vec![reason, next_step], "\n"),
            None => next_step,
        };
        Error::invalid(culprit_core::message!("provider.yugabyte.error.retained_plan_unreadable")).with_hint(hint)
    })?;
    plan.edit_portable(|plan| {
        crate::native_plan::redacted_constants(plan);
        Ok(())
    })?;
    Ok(plan)
}

pub(crate) async fn stored(
    session: &mut impl NoticeRead,
    probe: &Probe,
    query: &str,
    id: &str,
) -> Result<Option<Plan>> {
    authorize(probe)?;
    let query =
        query.parse::<i64>().map_err(|_| Error::invalid(culprit_core::message!("provider.yugabyte.error.query_id")))?;
    let id =
        id.parse::<i64>().map_err(|_| Error::invalid(culprit_core::message!("provider.yugabyte.error.plan_id")))?;
    let sql = format!(
        "SELECT plan FROM {} WHERE dbid={} AND queryid={query} AND planid={id} AND {}
        ORDER BY last_used DESC LIMIT 1",
        relation(probe),
        probe.oid,
        crate::probe::ALL_STATS
    );
    let (rows, truncated) = query_bounded(session, &sql, 1).await?;
    crate::probe::require_all_stats_from(session).await?;
    if truncated {
        return Err(Error::invalid(culprit_core::message!("provider.yugabyte.error.stored_plan_too_big")));
    }
    let Some(raw) = rows.first().and_then(|r| r.text("plan")) else {
        return Ok(None);
    };
    decode_stored(&raw).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_retained_json_keeps_its_safe_parser_position() {
        let error = decode_stored("{\n  \"private-plan-sample\":}").unwrap_err();
        assert_eq!(error.code, culprit_core::ErrorCode::InvalidInput);
        let hint = error.hint.as_deref().unwrap();
        assert!(hint.starts_with("invalid syntax at line 2, column 25\n"), "{hint}");
        assert!(hint.contains("Review yb_pg_stat_plans_plan_format"));
        assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
    }

    // Why retained plans can't be read, word for word.
    #[test]
    fn refusals_in_english() {
        let error = decode_stored("{\"Plan\":").unwrap_err();
        assert_eq!(
            (error.message.as_str(), error.hint.as_deref()),
            (
                "The retained YSQL plan is truncated, hidden, or not JSON",
                Some(
                    "unexpected end of input at line 1\nQPM must already retain complete JSON plans. Review \
                     yb_pg_stat_plans_plan_format; Culprit does not change it during collection."
                )
            )
        );
        let probe = Probe {
            now: "2026-11-08T10:00:00.000000Z".into(),
            started: None,
            version: "2025.2.0.0".into(),
            compatibility: 150_002,
            database: "shop".into(),
            oid: 16384,
            node: None,
            cluster: false,
            global: false,
            statements: true,
            statement_schema: None,
            statement_info: false,
            metrics: false,
            rpc_metrics: false,
            ash_request_ids: false,
            statement_role: Some(16385),
        };
        let error = authorize(&probe).unwrap_err();
        assert_eq!(
            (error.message.as_str(), error.hint.as_deref()),
            (
                "Retained YSQL plan history requires pg_read_all_stats; the native cache cannot be read safely without it",
                Some(
                    "An administrator can grant pg_read_all_stats to the monitoring login. Culprit skips this source \
                     without that grant."
                )
            )
        );
    }
    #[test]
    fn plan_history_keeps_exact_executions_and_requires_projected_aliases() {
        let fields = [
            ("query", Some("-42")),
            ("id", Some("-7")),
            ("calls", Some("9007199254740993")),
            ("mean_ms", Some("0")),
            ("total_ms", Some("0")),
            ("max_ms", None),
            ("first", None),
            ("last", None),
        ];
        let decode = |values: &[(&str, Option<&str>)]| {
            let row = crate::read::Row::from_fields(
                values.iter().map(|(key, value)| ((*key).into(), value.map(str::to_owned))),
            );
            history_row(&row)
        };
        let history = decode(&fields).unwrap();
        assert_eq!(history.calls.get(), 9_007_199_254_740_993);
        assert_eq!(history.total_ms, Some(0.0));
        assert_eq!(history.max_ms, None);
        assert!(decode(&fields[1..]).is_err());
    }
}
