//! QPM's independent, evictable plan cache. These are not pg_stat_statements lifetime totals or measured operators.
use crate::reads::probe::Probe;
use crate::{
    DocdbRead,
    paged_capture::PLAN_CACHE,
    plan_capture::{authorize_plan_history, decode_stored, plan_bodies_sql, stored_plan_sql},
    scan::YugabyteWorkload as Workload,
};
use culprit_model::{
    Coverage, Error, Result, SourceState, catalog_key,
    error::{SourceRefusal, SwitchOn},
    i18n::{Message, MessageValue},
    message,
    workload::{PlanHistory, PlanHistoryKind, PlanVariant},
};
use culprit_protocol::CollectionStop;
use culprit_protocol::text_query::{ArrayParameter, NoticeRead, query_one};
use std::collections::BTreeMap;

/// What a report calls the plans of one node, or of all nodes together.
pub fn label(scope: &'static str, node: &str) -> Message {
    message!(
        "model.observation.source.ysql",
        relation = MessageValue::keyword(PLAN_CACHE),
        scope = MessageValue::keyword(scope),
        node = node,
        limited = MessageValue::keyword("no"),
        role = ""
    )
}

pub fn note(is_complete: bool) -> Message {
    let note = message!("provider.yugabyte.plan_history.note");
    if is_complete {
        return note;
    }
    Message::paragraph(vec![note, message!("provider.yugabyte.plan_history.partial")])
}

pub fn authorize(probe: &Probe) -> Result<()> {
    authorize_plan_history(probe.statement_role.is_some())
}

pub async fn collect(session: &mut impl NoticeRead, probe: &Probe, workload: &mut Workload, coverage: &mut Coverage) {
    let scope = match &probe.node {
        _ if probe.global => "cluster",
        Some(_) => "node",
        None => "unknown",
    };
    let source_message = label(scope, probe.node.as_deref().unwrap_or_default());
    let note_message = note(true);
    for q in &mut workload.queries {
        q.plans.clear();
        q.plan_history = Some(PlanHistory {
            source: culprit_model::LocalizedText::new(source_message.clone()),
            kind: PlanHistoryKind::Cache,
            captured_plan_id: None,
            captured_plan: None,
            note: culprit_model::LocalizedText::new(note_message.clone()),
        });
    }
    let ids: Vec<_> = workload.queries.iter().filter_map(|q| q.id.parse::<i64>().ok()).collect();
    if ids.is_empty() {
        return;
    }
    const LIMIT: usize = 1_000;
    let before = session.notices();
    let result: Result<(Vec<culprit_protocol::text_query::Row>, bool)> = match authorize(probe) {
        Ok(()) => {
            async {
                let sql = crate::docdb::plan_history_sql(
                    probe.global,
                    crate::docdb::Visibility::AllStatistics,
                    probe.oid,
                    LIMIT as u32,
                )?;
                let rows = session.query_array_rows(&sql, ArrayParameter::Signed(ids), LIMIT + 1).await?;
                crate::reads::probe::require_all_stats_from(session).await?;
                let truncated = rows.len() > LIMIT;
                Ok((rows.into_iter().take(LIMIT).collect(), truncated))
            }
            .await
        }
        Err(error) => Err(error),
    };
    let truncated = result.as_ref().is_ok_and(|(_, truncated)| *truncated);
    let keeps_none = match &result {
        Ok((rows, _)) if rows.is_empty() => keeps_no_plans(session).await,
        _ => Ok(false),
    };
    if matches!(keeps_none, Ok(true)) {
        let why = not_kept().message();
        coverage.recorded(&DocdbRead::PlanHistory.source(), SourceState::Unavailable, why.clone());
        for history in workload.queries.iter_mut().filter_map(|query| query.plan_history.as_mut()) {
            history.set_note(why.clone());
        }
        return;
    }
    let result = keeps_none.and(result);
    let Some(rows) = coverage.read_rows(&DocdbRead::PlanHistory.source(), result.map(|(rows, _)| rows)) else {
        for q in &mut workload.queries {
            if let Some(history) = &mut q.plan_history {
                let message = culprit_model::message!("provider.yugabyte.plan_history.unreadable");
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
        let query = point.query.to_string();
        let Some(plan) = project_plan(point) else {
            partial = true;
            continue;
        };
        plans.entry(query).or_default().push(plan);
    }
    for q in &mut workload.queries {
        q.plans = plans.remove(&q.id).unwrap_or_default();
    }
    if partial {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_history_partial"),
        );
        let partial = culprit_model::message!("provider.yugabyte.plan_history.partial");
        for q in &mut workload.queries {
            if let Some(history) = &mut q.plan_history {
                history.append_note(partial.clone());
            }
        }
    }
}

pub(super) const TRACKED_SQL: &str = "SELECT pg_catalog.current_setting('yb_pg_stat_plans_track',true) AS track";

/// Why nobody knows the earlier plans here. Releases before 2026.1 start like that.
pub fn not_kept() -> SourceRefusal {
    SourceRefusal::switched_off_until(
        "yb_pg_stat_plans_track",
        SwitchOn::new(
            catalog_key!("provider.yugabyte.switched_off.plans"),
            Some("ALTER ROLE ALL SET yb_pg_stat_plans_track='all';"),
            "ysql_pg_conf_csv=yb_pg_stat_plans_track=all",
        ),
    )
}

/// The caller has seen no plan. A server that kept some before still has them.
pub(super) async fn keeps_no_plans(session: &mut impl NoticeRead) -> Result<bool> {
    let row = query_one(session, TRACKED_SQL).await?;
    Ok(row.and_then(|row| row.text("track")).as_deref() == Some("none"))
}

fn project_plan(point: crate::docdb::PlanHistoryRow) -> Option<PlanVariant> {
    Some(PlanVariant {
        native_identity: None,
        id: point.id.to_string(),
        executions: point.calls.exact_count()? as f64,
        total_time_ms: point.total_ms?,
        mean_time_ms: point.mean_ms?,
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
    })
}

fn history_row(row: &culprit_protocol::text_query::Row) -> Result<crate::docdb::PlanHistoryRow> {
    let crate::YugabyteRow::PlanHistory(row) = DocdbRead::PlanHistory.decode(|name| row.value(name))? else {
        return Err(crate::row::invalid());
    };
    Ok(row)
}

pub(crate) async fn capture(
    session: &mut impl NoticeRead,
    probe: &Probe,
    workload: &mut Workload,
    requested: usize,
    budget: &mut culprit_model::limits::ResultBudget,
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
        .filter_map(|q| Some((q.id.parse::<i64>().ok()?, q.plans.first()?.id.parse::<i64>().ok()?)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let mut pairs = Vec::with_capacity(wanted.len() * 2);
    for (q, p) in &wanted {
        pairs.push(*q);
        pairs.push(*p);
    }
    let Ok(sql) = plan_bodies_sql(probe.global, probe.oid) else {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_bodies_unfetched"),
        );
        return;
    };
    let result: Result<_> = async {
        let mut rows =
            session.query_array_rows(&sql, ArrayParameter::Signed(pairs), requested.saturating_add(1)).await?;
        let truncated = rows.len() > requested;
        rows.truncate(requested);
        crate::reads::probe::require_all_stats_from(session).await?;
        Ok((rows, truncated))
    }
    .await;
    let Ok((rows, truncated)) = result else {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_bodies_unfetched"),
        );
        return;
    };
    if truncated {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_bodies_budget"),
        );
    }
    if rows.len() < wanted.len() {
        coverage.partial(
            &DocdbRead::PlanHistory.source(),
            culprit_model::message!("provider.yugabyte.coverage.plan_entries_missing"),
        );
    }
    let mut bodies = BTreeMap::new();
    for row in rows {
        let Some(raw) = row.text("plan") else {
            coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_model::message!("provider.yugabyte.coverage.plan_body_hidden"),
            );
            continue;
        };
        if !budget.retain(raw.len()) {
            coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_model::message!("provider.yugabyte.coverage.plan_bodies_shared_budget"),
            );
            break;
        }
        match decode_stored(&raw) {
            Ok(plan) => {
                bodies.insert((row.string("query"), row.string("id")), plan);
            }
            Err(_) => coverage.partial(
                &DocdbRead::PlanHistory.source(),
                culprit_model::message!("provider.yugabyte.coverage.plan_body_truncated"),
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

/// Parse both native identifiers before the driver begins acquiring a session.
pub struct StoredPlan {
    query: i64,
    plan: i64,
}

impl StoredPlan {
    pub fn parse(query: &str, plan: &str) -> Result<Self> {
        let invalid = || Error::invalid(culprit_model::t!("provider.yugabyte.error.plan_ids"));
        Ok(Self { query: query.parse().map_err(|_| invalid())?, plan: plan.parse().map_err(|_| invalid())? })
    }
    pub async fn read(self, session: &mut impl NoticeRead) -> Result<Option<crate::plan_capture::YugabytePlan>> {
        let probe = super::probe::read_from(session).await?;
        authorize(&probe)?;
        self.read_authorized(session, &probe).await
    }
    async fn read_authorized(
        self,
        session: &mut impl NoticeRead,
        probe: &Probe,
    ) -> Result<Option<crate::plan_capture::YugabytePlan>> {
        let sql = stored_plan_sql(probe.global, probe.oid)?;
        let rows = match session.query_array_rows(&sql, ArrayParameter::Signed(vec![self.query, self.plan]), 2).await {
            Ok(rows) => rows,
            Err(error) if CollectionStop::from_error(&error) == CollectionStop::ByteLimit => {
                return Err(Error::invalid(culprit_model::message!("provider.yugabyte.error.stored_plan_too_big")));
            }
            Err(error) => return Err(error),
        };
        crate::reads::probe::require_all_stats_from(session).await?;
        if rows.len() > 1 {
            return Err(Error::invalid(culprit_model::message!("provider.yugabyte.error.stored_plan_too_big")));
        }
        let Some(raw) = rows.first().and_then(|r| r.text("plan")) else {
            return Ok(None);
        };
        decode_stored(&raw).map(Some)
    }
}

pub async fn stored(
    session: &mut impl NoticeRead,
    probe: &Probe,
    query: &str,
    id: &str,
) -> Result<Option<crate::plan_capture::YugabytePlan>> {
    authorize(probe)?;
    let query = query
        .parse::<i64>()
        .map_err(|_| Error::invalid(culprit_model::message!("provider.yugabyte.error.query_id")))?;
    let id =
        id.parse::<i64>().map_err(|_| Error::invalid(culprit_model::message!("provider.yugabyte.error.plan_id")))?;

    StoredPlan { query, plan: id }.read_authorized(session, probe).await
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let row = culprit_protocol::text_query::Row::from_fields(
                values.iter().map(|(key, value)| ((*key).into(), value.map(str::to_owned))),
            );
            history_row(&row)
        };
        let history = decode(&fields).unwrap();
        assert_eq!(history.calls.get(), 9_007_199_254_740_993);
        assert_eq!(history.total_ms, Some(0.0));
        assert_eq!(history.max_ms, None);
        assert!(project_plan(history).is_none());
        let mut exact = fields;
        exact[2].1 = Some("9007199254740992");
        assert_eq!(project_plan(decode(&exact).unwrap()).unwrap().executions, 9_007_199_254_740_992.0);
        assert!(decode(&fields[1..]).is_err());
    }
}
