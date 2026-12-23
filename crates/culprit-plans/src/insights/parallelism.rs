//! Plan insights about parallel plans: skewed threads, and parallelism a statement didn't need or couldn't get.

use super::*;
use culprit_model::PlanSpillAdvice;
use culprit_model::i18n::recipe;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

/// What a spilling operator wrote to disk, when the plan says: tempdb pages (SQL Server), the sort's or hash
/// aggregate's own disk use, or the temporary blocks the operator itself wrote (PostgreSQL with BUFFERS).
pub(super) fn spilled_bytes(n: &PlanNode) -> Option<f64> {
    let disk_kb = n
        .facts()
        .sort_space_kb
        .filter(|_| n.facts().sort_on_disk == Some(true))
        .or_else(|| n.facts().disk_usage_kb.filter(|kb| *kb > 0.0));
    disk_kb.map(|kb| kb * 1024.0).or_else(|| culprit_model::plan::spill_pages(n).map(|p| p * 8192.0))
}

pub(super) fn spill(cx: &Cx) -> Vec<Draft> {
    let mut out = Vec::new();
    for n in cx.nodes.iter().filter(|n| n.facts().exchange_spill == Some(true)) {
        let mut d = Draft::new(PortablePlanRule::Spill.id(), InsightArea::Parallelism, cx.share(n), vec![n.id]);
        d.title = match spilled_bytes(n) {
            Some(b) => recipe(|| t!("insight.spill.exchange.title_size", op = &n.op, size = format::bytes(b))),
            None => recipe(|| t!("insight.spill.exchange.title", op = &n.op)),
        };
        d.detail = message!("insight.spill.exchange.detail");
        d.fix = message!("insight.spill.exchange.fix");
        d.verify = message!("insight.spill.exchange.verify");
        out.push(d);
    }
    // The shared misestimate threshold establishes an observed mismatch, not the spill's cause.
    let misestimated: HashMap<u32, f64> = cx.plan.root.misestimates().into_iter().collect();
    for n in cx.nodes.iter().filter(|n| n.warnings.contains(&PlanWarning::Spill)) {
        let mut d = Draft::new(PortablePlanRule::Spill.id(), InsightArea::Memory, cx.share(n), vec![n.id]);
        // Native spill size describes temporary work; it does not measure elapsed cost.
        match spilled_bytes(n) {
            Some(bytes) if bytes < SPILL_MATERIAL_BYTES => d.cap = Severity::Low,
            Some(_) => d.floor = Severity::Medium,
            None => {}
        }
        let underestimated = {
            let mut below = Vec::new();
            n.walk(&mut below);
            below.iter().any(|b| misestimated.get(&b.id).is_some_and(|m| *m > 0.0))
        };
        match cx.input.policy().spill_advice() {
            Some(PlanSpillAdvice::PerOperatorMemory) => {
                let disk_kb = n.facts().sort_space_kb.filter(|_| n.facts().sort_on_disk == Some(true));
                let batches = n.facts().hash_batches.map(f64::from).filter(|b| *b > 1.0);
                let agg_batches = n.facts().hash_aggregate_batches.map(f64::from).filter(|b| *b > 1.0);
                d.title = match (disk_kb, batches, agg_batches, spilled_bytes(n)) {
                    (Some(kb), _, _, _) => {
                        recipe(|| t!("insight.spill.work_mem.title_sort", size = format::bytes(kb * 1024.0)))
                    }
                    (None, Some(b), _, _) => {
                        recipe(|| t!("insight.spill.work_mem.title_hash", n = b, batches = format::count(b)))
                    }
                    (None, None, _, Some(bytes)) => {
                        recipe(|| t!("insight.spill.work_mem.title_files", op = &n.op, size = format::bytes(bytes)))
                    }
                    (None, None, Some(b), None) => recipe(|| {
                        t!("insight.spill.work_mem.title_groups", op = &n.op, n = b, batches = format::count(b))
                    }),
                    (None, None, None, None) => recipe(|| t!("insight.spill.work_mem.title", op = &n.op)),
                };
                let mut detail = vec![message!("insight.spill.work_mem.detail")];
                if underestimated {
                    detail.push(message!("insight.spill.work_mem.underestimated"));
                }
                d.detail = Message::paragraph(detail);
                d.fix = message!("insight.spill.work_mem.fix");
                d.verify = message!("insight.spill.work_mem.verify");
            }
            // MariaDB's ANALYZE counts a sort's merge passes: it didn't fit in sort_buffer_size.
            Some(PlanSpillAdvice::SortMergePasses) => {
                let passes = n.facts().sort_merge_passes.filter(|passes| *passes > 0).map(f64::from);
                d.title = match passes {
                    Some(passes) => recipe(|| {
                        t!("insight.spill.sort_buffer.title", n = plural_n(passes), count = rows_text(passes))
                    }),
                    None => recipe(|| t!("insight.spill.sort_buffer.title_unknown", op = &n.op)),
                };
                let mut detail = vec![if passes.is_some() {
                    message!("insight.spill.sort_buffer.detail")
                } else {
                    message!("insight.spill.sort_buffer.detail_unknown")
                }];
                if underestimated {
                    detail.push(message!("insight.spill.sort_buffer.underestimated"));
                }
                d.detail = Message::paragraph(detail);
                d.fix = if passes.is_some() {
                    message!("insight.spill.sort_buffer.fix")
                } else {
                    message!("insight.spill.sort_buffer.fix_unknown")
                };
                d.verify = message!("insight.spill.sort_buffer.verify");
            }
            Some(PlanSpillAdvice::StatementMemoryGrant) => {
                d.title = match culprit_model::plan::spill_pages(n) {
                    Some(pages) => recipe(|| {
                        t!("insight.spill.tempdb.title_size", op = &n.op, size = format::bytes(pages * 8192.0))
                    }),
                    None => recipe(|| t!("insight.spill.tempdb.title", op = &n.op)),
                };
                let mut detail = vec![message!("insight.spill.tempdb.detail", op = &n.op)];
                if underestimated {
                    detail.push(message!("insight.spill.tempdb.underestimated"));
                }
                detail.extend(statement_grant_detail(cx.plan));
                d.detail = Message::paragraph(detail);
                d.fix = message!("insight.spill.tempdb.fix");
                d.verify = message!("insight.spill.tempdb.verify");
            }
            None => continue,
        }
        if n.kind == NodeKind::Sort {
            d.fix = Message::append_paragraph(d.fix, message!("insight.spill.fix.order"));
        }
        out.push(d);
    }
    out
}

/// The selected actual plan owns these statement-level values. Never divide them among spilling operators or use
/// requested/granted equality to infer adequate operator memory or the absence of concurrent demand.
fn statement_grant_detail(plan: &Plan) -> Option<Message> {
    if plan.kind != PlanKind::Actual {
        return None;
    }
    let facts = plan.facts();
    let requested =
        facts.memory_requested_kb.and_then(culprit_model::plan::nonnegative).filter(|value| *value > 0.0)?;
    let granted = facts.memory_granted_kb.and_then(culprit_model::plan::nonnegative)?;
    let comparison = granted.total_cmp(&requested);
    let requested = MessageValue::Bytes(culprit_model::plan::nonnegative(requested * 1024.0)?);
    let granted = MessageValue::Bytes(culprit_model::plan::nonnegative(granted * 1024.0)?);
    let detail = match comparison {
        std::cmp::Ordering::Less => {
            message!("insight.spill.tempdb.grant.below", requested = requested, granted = granted)
        }
        std::cmp::Ordering::Equal => {
            message!("insight.spill.tempdb.grant.equal", requested = requested, granted = granted)
        }
        std::cmp::Ordering::Greater => {
            message!("insight.spill.tempdb.grant.above", requested = requested, granted = granted)
        }
    };
    Some(Message::paragraph(vec![detail, message!("insight.spill.tempdb.grant.scope")]))
}

pub(super) fn parallel_skew(cx: &Cx) -> Vec<Draft> {
    let Some(rows) = cx.parallel_worker_rows else { return Vec::new() };
    let mut out = Vec::new();
    for n in &cx.nodes {
        let Some((workers, total, max)) = culprit_model::plan::parallel_distribution_for(n, Some(rows.includes_leader))
        else {
            continue;
        };
        let avg = total / workers as f64;
        if total < 10_000.0 || avg <= 0.0 || max < 3.0 * avg {
            continue;
        }
        // Skew costs time only in proportion to the work involved, and a TOP makes uneven threads normal.
        let has_top = cx.nodes.iter().any(|x| x.op == "Top" || x.op == "Limit");
        let mut d =
            Draft::new(PortablePlanRule::ParallelSkew.id(), InsightArea::Parallelism, cx.share(n) * 0.3, vec![n.id]);
        d.cap = if has_top || total < 100_000.0 { Severity::Low } else { Severity::Medium };
        if rows.unit == ParallelWorkerUnit::Processes {
            d.title = recipe(|| {
                t!(
                    "insight.parallel_skew.title_process",
                    workers = format::digits(workers.to_string()),
                    share = format::percent(max / total),
                    op = &n.op
                )
            });
            d.detail = message!("insight.parallel_skew.detail_process");
            d.verify = message!("insight.parallel_skew.verify_process");
        } else {
            d.title = recipe(|| {
                t!(
                    "insight.parallel_skew.title_thread",
                    workers = format::digits(workers.to_string()),
                    share = format::percent(max / total),
                    op = &n.op
                )
            });
            d.detail = message!("insight.parallel_skew.detail_thread");
            d.verify = message!("insight.parallel_skew.verify_thread");
        }
        d.fix = message!("insight.parallel_skew.fix");
        out.push(d);
    }
    out.sort_by(|a, b| b.impact.total_cmp(&a.impact));
    out.into_iter().take(1).collect()
}
