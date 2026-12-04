use culprit_core::{Plan, Result};

// Lightweight profiling keeps row counts for past runs, not time. Withdraw its placeholder zeros in both models.
pub fn clear_unrecorded_times(plan: &mut Plan) -> Result<()> {
    plan.edit_portable(|portable| {
        if portable.facts.elapsed_ms == Some(0.0) {
            portable.facts.elapsed_ms = None;
        }
        if portable.facts.cpu_ms == Some(0.0) {
            portable.facts.cpu_ms = None;
        }
        for key in ["ElapsedMs", "CpuMs"] {
            if portable.props.get(key).is_some_and(|v| v == "0") {
                portable.props.remove(key);
            }
        }
        Ok(())
    })
}
