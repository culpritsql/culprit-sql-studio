//! Native QPM cache, guarded before touching the view's known unsafe foreign-role redaction path.
use super::{metadata::Metadata, *};
use culprit_yugabyte_knowledge::{
    paged_capture::RetainedPlanRow,
    plan_capture::{decode_retained_plan, retained_plans_sql},
};

pub(crate) fn query(meta: &Metadata, limit: usize, maximum_bytes: usize) -> Result<String> {
    retained_plans_sql(meta.probe.oid, meta.probe.statement_role.is_some(), limit, maximum_bytes)
}

pub(crate) fn decode(row: &Row, meta: &Metadata, maximum_bytes: usize) -> Result<RetainedPlanRow> {
    decode_retained_plan(row, &meta.node, meta.probe.oid, maximum_bytes)
}
