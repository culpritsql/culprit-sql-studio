use super::*;

pub fn average_metrics<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    q: &culprit_model::workload::QueryStat<P, C, V, W, T>,
) -> Vec<Metric> {
    let Some(w) = workload else {
        return vec![Metric::said(key!("common.metric.average_duration"), q.mean_time_ms, Unit::Ms)];
    };
    match w.scans_of(q) {
        Some(s) => {
            let label = t!("common.metric.average_duration_over_scans");
            let mut out = vec![Metric::new(label, w.statement_mean_ms(q), Unit::Ms)];
            if !s.is_recent(q) && s.mean_differs(q) {
                let label =
                    t!("common.metric.over", label = t!("common.metric.average_duration"), span = w.window_phrase());
                out.push(Metric::new(label, q.mean_time_ms, Unit::Ms));
            }
            out
        }
        None => {
            vec![Metric::said(key!("common.metric.average_duration"), w.statement_mean_ms(q), Unit::Ms)]
        }
    }
}

pub fn describe_node(plan: &Plan, node: &PlanNode, examined_per_run: Option<f64>) -> String {
    // The engine's name for the step, as a noun: "index scan", "seq scan".
    let op = node.op.to_ascii_lowercase();
    // Whether it starts with a vowel, for a language whose article says so ("an index scan", "a seq scan").
    let vowel = if op.starts_with(['a', 'e', 'i', 'o', 'u']) { "yes" } else { "no" };
    let Some(object) = node.object.as_deref() else {
        return t!("queries.step.op", vowel = vowel, op = &op);
    };
    // The rows a statement examined are all this step's when its table is the only one the plan reads.
    let only_table = plan.nodes().into_iter().filter(|n| reads_table(n)).all(|n| n.object.as_deref() == Some(object));
    if let Some(rows) = examined_per_run.filter(|_| only_table) {
        let count = format::count(rows);
        return t!("queries.step.examines", vowel = vowel, op = &op, object = object, n = rows, rows = count);
    }
    // A scan that reads its table in full, once, reads the table's size: a fact of the table, not an estimate.
    let whole_table = node.kind == NodeKind::Scan
        && node.runs() <= 1.0
        && node.rows_read.is_none_or(|read| node.table_rows == Some(read));
    match node.rows_read_total() {
        Some(rows) if node.act_rows.is_some() || whole_table => {
            let count = format::count(rows);
            t!("queries.step.reads", vowel = vowel, op = &op, object = object, n = rows, rows = count)
        }
        Some(rows) => {
            let count = format::count(rows);
            t!("queries.step.estimated", vowel = vowel, op = &op, object = object, n = rows, rows = count)
        }
        None => t!("queries.step.of", vowel = vowel, op = &op, object = object),
    }
}

pub fn reads_table(node: &PlanNode) -> bool {
    matches!(node.kind, NodeKind::Scan | NodeKind::Seek | NodeKind::Lookup)
        && (node.object.is_some() || node.index.is_some())
}
