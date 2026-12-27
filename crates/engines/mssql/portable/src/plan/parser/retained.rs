use culprit_model::plan::PortablePlan;

// Lightweight profiling keeps row counts for past runs, not time. Withdraw its placeholder zeros in both models.
pub fn clear_unrecorded_times(plan: &mut PortablePlan) {
    let facts = &mut plan.facts;
    for time in [&mut facts.elapsed_ms, &mut facts.cpu_ms, &mut facts.udf_elapsed_ms, &mut facts.udf_cpu_ms] {
        if *time == Some(0.0) {
            *time = None;
        }
    }
    for key in ["ElapsedMs", "CpuMs", "UdfElapsedMs", "UdfCpuMs"] {
        if plan.props.get(key).is_some_and(|value| value == "0") {
            plan.props.remove(key);
        }
    }
}
