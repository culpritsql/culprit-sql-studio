use culprit_model::plan::PortablePlan;

// Lightweight profiling keeps row counts for past runs, not time. Withdraw its placeholder zeros in both models.
pub fn clear_unrecorded_times(plan: &mut PortablePlan) {
    if plan.facts.elapsed_ms == Some(0.0) {
        plan.facts.elapsed_ms = None;
    }
    if plan.facts.cpu_ms == Some(0.0) {
        plan.facts.cpu_ms = None;
    }
    for key in ["ElapsedMs", "CpuMs"] {
        if plan.props.get(key).is_some_and(|value| value == "0") {
            plan.props.remove(key);
        }
    }
}
