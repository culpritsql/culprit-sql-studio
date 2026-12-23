//! Native QPM cache, guarded before touching the view's known unsafe foreign-role redaction path.
use super::{metadata::Metadata, *};
use crate::{
    paged_capture::RetainedPlanRow,
    plan_capture::{decode_retained_plan, retained_plans_sql},
    probe::Probe,
};

pub fn query(probe: &Probe, limit: usize, maximum_bytes: usize) -> Result<String> {
    retained_plans_sql(probe.oid, probe.statement_role.is_some(), limit, maximum_bytes)
}

pub fn decode(row: &Row, meta: &Metadata, maximum_bytes: usize) -> Result<RetainedPlanRow> {
    decode_retained_plan(row, &meta.node, meta.probe.oid, maximum_bytes)
}
