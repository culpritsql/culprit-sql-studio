//! Plan insights about parallel plans: skewed threads, and parallelism a statement didn't need or couldn't get.

use super::*;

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
            Some(b) => t!("insight.spill.exchange.title_size", op = &n.op, size = format::bytes(b)),
            None => t!("insight.spill.exchange.title", op = &n.op),
        };
        d.detail = t!("insight.spill.exchange.detail");
        d.fix = t!("insight.spill.exchange.fix");
        d.verify = t!("insight.spill.exchange.verify");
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
        match () {
            // EXPLAIN QUERY PLAN reports no spills.
            () if n.facts().sort_on_disk.is_some()
                || n.facts().hash_batches.is_some()
                || n.facts().hash_aggregate_batches.is_some()
                || n.facts().disk_usage_kb.is_some() =>
            {
                let disk_kb = n.facts().sort_space_kb.filter(|_| n.facts().sort_on_disk == Some(true));
                let batches = n.facts().hash_batches.map(f64::from).filter(|b| *b > 1.0);
                let agg_batches = n.facts().hash_aggregate_batches.map(f64::from).filter(|b| *b > 1.0);
                d.title = match (disk_kb, batches, agg_batches, spilled_bytes(n)) {
                    (Some(kb), _, _, _) => t!("insight.spill.work_mem.title_sort", size = format::bytes(kb * 1024.0)),
                    (None, Some(b), _, _) => {
                        t!("insight.spill.work_mem.title_hash", n = b, batches = format::count(b))
                    }
                    (None, None, _, Some(bytes)) => {
                        t!("insight.spill.work_mem.title_files", op = &n.op, size = format::bytes(bytes))
                    }
                    (None, None, Some(b), None) => {
                        t!("insight.spill.work_mem.title_groups", op = &n.op, n = b, batches = format::count(b))
                    }
                    (None, None, None, None) => t!("insight.spill.work_mem.title", op = &n.op),
                };
                let mut detail = vec![t!("insight.spill.work_mem.detail")];
                if underestimated {
                    detail.push(t!("insight.spill.work_mem.underestimated"));
                }
                d.detail = detail.join(" ");
                d.fix = t!("insight.spill.work_mem.fix");
                d.verify = t!("insight.spill.work_mem.verify");
            }
            // MariaDB's ANALYZE counts a sort's merge passes: it didn't fit in sort_buffer_size.
            () if n.facts().sort_merge_passes.is_some() => {
                let passes = n.facts().sort_merge_passes.filter(|passes| *passes > 0).map(f64::from);
                d.title = match passes {
                    Some(passes) => {
                        t!("insight.spill.sort_buffer.title", n = plural_n(passes), count = rows_text(passes))
                    }
                    None => t!("insight.spill.sort_buffer.title_unknown", op = &n.op),
                };
                let mut detail = vec![if passes.is_some() {
                    t!("insight.spill.sort_buffer.detail")
                } else {
                    t!("insight.spill.sort_buffer.detail_unknown")
                }];
                if underestimated {
                    detail.push(t!("insight.spill.sort_buffer.underestimated"));
                }
                d.detail = detail.join(" ");
                d.fix = if passes.is_some() {
                    t!("insight.spill.sort_buffer.fix")
                } else {
                    t!("insight.spill.sort_buffer.fix_unknown")
                };
                d.verify = t!("insight.spill.sort_buffer.verify");
            }
            () if culprit_model::plan::spill_pages(n).is_some()
                || cx.input.policy().supports_memory_grant_feedback() =>
            {
                d.title = match culprit_model::plan::spill_pages(n) {
                    Some(pages) => {
                        t!("insight.spill.tempdb.title_size", op = &n.op, size = format::bytes(pages * 8192.0))
                    }
                    None => t!("insight.spill.tempdb.title", op = &n.op),
                };
                let mut detail = vec![t!("insight.spill.tempdb.detail", op = &n.op)];
                if underestimated {
                    detail.push(t!("insight.spill.tempdb.underestimated"));
                }
                detail.extend(statement_grant_detail(cx.plan));
                d.detail = detail.join(" ");
                d.fix = t!("insight.spill.tempdb.fix");
                d.verify = t!("insight.spill.tempdb.verify");
            }
            _ => continue,
        }
        if n.kind == NodeKind::Sort {
            d.fix = [d.fix, t!("insight.spill.fix.order")].join(" ");
        }
        out.push(d);
    }
    out
}

/// The selected actual plan owns these statement-level values. Never divide them among spilling operators or use
/// requested/granted equality to infer adequate operator memory or the absence of concurrent demand.
fn statement_grant_detail(plan: &Plan) -> Option<String> {
    if plan.kind != PlanKind::Actual {
        return None;
    }
    let facts = plan.facts();
    let requested =
        facts.memory_requested_kb.and_then(culprit_model::plan::nonnegative).filter(|value| *value > 0.0)?;
    let granted = facts.memory_granted_kb.and_then(culprit_model::plan::nonnegative)?;
    let message = match granted.total_cmp(&requested) {
        std::cmp::Ordering::Less => catalog_key!("insight.spill.tempdb.grant.below"),
        std::cmp::Ordering::Equal => catalog_key!("insight.spill.tempdb.grant.equal"),
        std::cmp::Ordering::Greater => catalog_key!("insight.spill.tempdb.grant.above"),
    };
    let requested = format::bytes(culprit_model::plan::nonnegative(requested * 1024.0)?);
    let granted = format::bytes(culprit_model::plan::nonnegative(granted * 1024.0)?);
    Some(format!(
        "{} {}",
        culprit_model::i18n::t(message, &[("requested", requested.into()), ("granted", granted.into())]),
        t!("insight.spill.tempdb.grant.scope")
    ))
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
        let (workers, share) = (format::digits(workers.to_string()), format::percent(max / total));
        if rows.unit == ParallelWorkerUnit::Processes {
            d.title = t!("insight.parallel_skew.title_process", workers = workers, share = share, op = &n.op);
            d.detail = t!("insight.parallel_skew.detail_process");
            d.verify = t!("insight.parallel_skew.verify_process");
        } else {
            d.title = t!("insight.parallel_skew.title_thread", workers = workers, share = share, op = &n.op);
            d.detail = t!("insight.parallel_skew.detail_thread");
            d.verify = t!("insight.parallel_skew.verify_thread");
        }
        d.fix = t!("insight.parallel_skew.fix");
        out.push(d);
    }
    out.sort_by(|a, b| b.impact.total_cmp(&a.impact));
    out.into_iter().take(1).collect()
}

/// Which setting makes MAXDOP 1 for a plan SQL Server ran serially for that reason.
enum Maxdop {
    /// The statement's own OPTION (MAXDOP 1).
    Hint,
    /// The database's MAXDOP.
    Database,
    /// The server's max degree of parallelism, the database leaving it to the server.
    Server,
    /// Neither, though both are known: a Query Store hint, a workload group, or a setting changed since.
    Elsewhere,
    /// The snapshot doesn't say.
    Unknown,
}
