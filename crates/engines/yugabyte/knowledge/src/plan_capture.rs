//! Complete acquired plans with the file format and interpretation registered by this engine.
use std::collections::BTreeMap;

use culprit_model::{
    EngineId, Error, ErrorCode, MeasurementScope, NativePlanIdentity, NativeQueryIdentity, Result,
    native_counters::{CounterNature, CounterUnit, MeasurementValue, NativeCounterSample},
    plan::{PayloadUnavailable, PlanKind, PlanRegistration, PlanWire},
    t,
};
use culprit_protocol::NativeRow;
use culprit_yugabyte_portable::plan;
pub use plan::redacted_constants;

use crate::{
    family::QuotedRelation,
    paged_capture::{PLAN_CACHE, PlanBody, RetainedPlanRow},
    probe::{ALL_STATS, timestamp},
    row::{Columns, invalid},
};

pub type YugabytePlan = PlanWire<plan::OwnerFacts>;

fn scope() -> culprit_plans::PlanScope<'static, plan::OwnerFacts, EngineId> {
    static OWNER: &[PlanRegistration<plan::OwnerFacts, EngineId>] = &[PlanRegistration {
        id: &culprit_yugabyte_portable::ID,
        policy: &culprit_yugabyte_portable::PLAN_POLICY,
        codecs: &[plan::CODEC_YUGABYTE_JSON],
        deadlocks: &[],
        events: &[],
        hooks: plan::PLAN_HOOKS,
    }];
    culprit_plans::PlanScope { registrations: OWNER, admission: None }
}

pub fn parse(raw: &str, kind: PlanKind, statement: Option<&str>) -> Result<YugabytePlan> {
    if raw.len() > culprit_model::limits::MAX_RESULT_BYTES {
        return Err(Error::invalid(t!("provider.yugabyte.error.plan_too_big")));
    }
    let value = serde_json::from_str(raw).map_err(|error| {
        Error::invalid(culprit_model::message!("provider.yugabyte.error.malformed_plan"))
            .with_hint(culprit_plans::json_parse_message(&error, Some(raw.as_bytes())))
    })?;
    let parsed = plan::from_value(&value, kind, statement, Some(raw))?;
    culprit_plans::finish_in(YugabytePlan::from_parts(parsed.plan, parsed.native)?, scope())
}

pub fn guarded_plan_relation(native: &QuotedRelation) -> String {
    // Keep the permission check in the same command as the materializing native view. OFFSET 0 preserves
    // the lateral dependency: a revoked role must fail the one-time filter before the view is evaluated.
    format!(
        "(SELECT safe.* FROM (SELECT {ALL_STATS} AS allowed OFFSET 0) permission CROSS JOIN LATERAL
        (SELECT native.* FROM {native} native WHERE permission.allowed OFFSET 0) safe) AS guarded_plans"
    )
}

pub fn plan_relation(global: bool) -> Result<String> {
    let relation = QuotedRelation::pg_catalog(
        &culprit_yugabyte_portable::PROFILE,
        if global { "gv$yb_pg_stat_plans" } else { "yb_pg_stat_plans" },
    )?;
    Ok(guarded_plan_relation(&relation))
}

pub fn authorize_plan_history(restricted_role: bool) -> Result<()> {
    // The view materializes all entries before SQL filters apply. On verified 2026.1.2, its
    // foreign-role redaction path segfaults even for a count(*) filtered to the caller's userid.
    // pg_read_all_stats avoids that path without requiring a superuser or changing server settings.
    if restricted_role {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            culprit_model::message!("provider.yugabyte.error.plan_history_privilege"),
        )
        .with_hint(culprit_model::message!("provider.yugabyte.error.plan_history_privilege_hint")));
    }
    Ok(())
}

/// One scan of the native cache for `(queryid, planid)` pairs bound as interleaved `[q0, p0, q1, p1, ...]` in `$1::bigint[]`.
pub fn plan_bodies_sql(global: bool, database_oid: u32) -> Result<String> {
    Ok(format!(
        "WITH wanted AS (SELECT ord,($1::bigint[])[ord*2-1] AS queryid,($1::bigint[])[ord*2] AS planid \
        FROM pg_catalog.generate_series(1,pg_catalog.array_length($1::bigint[],1)/2) AS ord), \
        entries AS (SELECT DISTINCT ON (guarded_plans.queryid) guarded_plans.queryid,guarded_plans.planid,guarded_plans.plan,w.ord \
        FROM {} JOIN wanted w ON w.queryid=guarded_plans.queryid AND w.planid=guarded_plans.planid \
        WHERE guarded_plans.dbid={database_oid} AND {ALL_STATS} \
        ORDER BY guarded_plans.queryid,guarded_plans.last_used DESC) \
        SELECT queryid::text AS query,planid::text AS id,plan::text AS plan FROM entries ORDER BY ord",
        plan_relation(global)?
    ))
}

/// Lookup one retained plan body with `[queryid, planid]` bound in `$1::bigint[]`.
pub fn stored_plan_sql(global: bool, database_oid: u32) -> Result<String> {
    Ok(format!(
        "SELECT plan::text AS plan FROM {} WHERE dbid={database_oid} \
        AND queryid=($1::bigint[])[1] AND planid=($1::bigint[])[2] AND {ALL_STATS} \
        ORDER BY last_used DESC LIMIT 1",
        plan_relation(global)?
    ))
}

pub fn decode_stored(raw: &str) -> Result<YugabytePlan> {
    let mut plan = parse(raw, PlanKind::Estimated, None).map_err(|cause| {
        let next_step = culprit_model::message!("provider.yugabyte.error.retained_plan_unreadable_hint");
        let hint = match cause.hint_source() {
            Some(reason) => culprit_model::i18n::Message::sequence(vec![reason, next_step], "\n"),
            None => next_step,
        };
        Error::invalid(culprit_model::message!("provider.yugabyte.error.retained_plan_unreadable")).with_hint(hint)
    })?;
    plan.edit_portable(|plan| {
        redacted_constants(plan);
        Ok(())
    })?;
    Ok(plan)
}

pub fn retained_plans_sql(
    database_oid: u32,
    restricted_role: bool,
    limit: usize,
    maximum_bytes: usize,
) -> Result<String> {
    authorize_plan_history(restricted_role)?;
    Ok(format!(
        "SELECT userid::text AS userid,dbid::text AS dbid,queryid::text AS queryid,planid::text AS planid,calls::text AS calls,avg_exec_time::text AS mean_ms,max_exec_time::text AS max_ms,{} AS first_used,{} AS last_used,pg_catalog.octet_length(plan)::text AS plan_bytes,CASE WHEN pg_catalog.octet_length(plan)<={maximum_bytes} THEN plan ELSE NULL END AS plan FROM {} WHERE dbid={database_oid} AND {ALL_STATS} LIMIT {limit}",
        timestamp("first_used"),
        timestamp("last_used"),
        plan_relation(false)?,
    ))
}

pub fn decode_retained_plan(
    row: &impl NativeRow,
    node: &str,
    database_oid: u32,
    maximum_bytes: usize,
) -> Result<RetainedPlanRow> {
    let cols = Columns(row);
    let query_id = cols.text("queryid")?.to_owned();
    query_id.parse::<i64>().map_err(|_| invalid())?;
    let plan_id = cols.text("planid")?.to_owned();
    plan_id.parse::<i64>().map_err(|_| invalid())?;
    if cols.required::<u64>("dbid")? != u64::from(database_oid) {
        return Err(invalid());
    }
    let query = NativeQueryIdentity {
        query_id,
        qualifiers: BTreeMap::from([
            ("node".into(), node.to_owned()),
            ("database_oid".into(), database_oid.to_string()),
            ("userid".into(), cols.required::<u64>("userid")?.to_string()),
        ]),
    };
    let identity = NativePlanIdentity {
        plan_id,
        query,
        qualifiers: BTreeMap::from([("node".into(), node.to_owned()), ("cache".into(), PLAN_CACHE.into())]),
    };
    let bytes = cols.parsed::<u64>("plan_bytes")?;
    let plan = match cols.value("plan")? {
        Some(plan) if plan.len() <= maximum_bytes => PlanBody::Observed(plan.to_owned()),
        Some(_) => return Err(invalid()),
        None => PlanBody::Unavailable(if bytes.is_some_and(|bytes| bytes > maximum_bytes as u64) {
            PayloadUnavailable::Oversized
        } else {
            PayloadUnavailable::Missing
        }),
    };
    let mut counters = vec![NativeCounterSample {
        nature: CounterNature::Cumulative,
        ..NativeCounterSample::gauge(
            "executions",
            cols.required::<u64>("calls")?,
            CounterUnit::Count,
            MeasurementScope::Node,
            PLAN_CACHE,
            "calls",
        )
    }];
    for name in ["mean_ms", "max_ms"] {
        let value = cols.finite(name)?.filter(|value| *value >= 0.0).ok_or_else(invalid)?;
        let mut counter =
            NativeCounterSample::gauge(name, 0, CounterUnit::Milliseconds, MeasurementScope::Node, PLAN_CACHE, name);
        counter.value = MeasurementValue::Real(value);
        counters.push(counter);
    }
    Ok(RetainedPlanRow {
        identity,
        bytes,
        body: plan,
        counters,
        first_used: cols.value("first_used")?.map(str::to_owned),
        last_used: cols.value("last_used")?.map(str::to_owned),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_retained_json_keeps_its_safe_parser_position() {
        let error = decode_stored("{\n  \"private-plan-sample\":}").unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput);
        let hint = error.hint.as_deref().unwrap();
        assert!(hint.starts_with("invalid syntax at line 2, column 25\n"), "{hint}");
        assert!(hint.contains("Review yb_pg_stat_plans_plan_format"));
        assert!(!serde_json::to_string(&error).unwrap().contains("private-plan-sample"));
    }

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
        let error = authorize_plan_history(true).unwrap_err();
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
    fn plan_body_and_stored_plan_queries_bind_ids_and_keep_permission_guard() {
        for global in [false, true] {
            let batch = plan_bodies_sql(global, 16384).unwrap();
            assert!(batch.contains("($1::bigint[])[ord*2-1]"));
            assert!(batch.contains("($1::bigint[])[ord*2]"));
            assert!(batch.contains("OFFSET 0) permission CROSS JOIN LATERAL"));
            assert!(batch.contains(
                "AS guarded_plans JOIN wanted w ON w.queryid=guarded_plans.queryid AND w.planid=guarded_plans.planid"
            ));
            assert!(batch.contains("WHERE guarded_plans.dbid=16384"));
        }
        let single = stored_plan_sql(true, 16384).unwrap();
        assert!(single.contains(r#""pg_catalog"."gv$yb_pg_stat_plans""#));
        assert!(single.contains("queryid=($1::bigint[])[1] AND planid=($1::bigint[])[2]"));
        assert!(retained_plans_sql(16384, true, 10, 1024).is_err());
        let retained = retained_plans_sql(16384, false, 10, 1024).unwrap();
        assert!(retained.contains("pg_catalog.octet_length(plan)<=1024"));
    }
}
