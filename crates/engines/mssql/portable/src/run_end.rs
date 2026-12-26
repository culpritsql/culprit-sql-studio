//! What Query Store says about the end of a run.
use culprit_model::statement_metrics::RunEnd;

/// `execution_type` is 0 for runs that ended normally, 3 for those that the client cancelled and 4 for those with an
/// error.
pub fn run_end(execution_type: u8) -> Option<RunEnd> {
    match execution_type {
        0 => Some(RunEnd::Normal),
        3 | 4 => Some(RunEnd::Failed),
        _ => None,
    }
}

pub(crate) fn of_measurement(qualifier: &str, value: &str) -> Option<RunEnd> {
    if qualifier != "execution_type" {
        return None;
    }
    run_end(value.parse().ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_ended_only_as_query_store_says() {
        let of = |ended: &str| of_measurement("execution_type", ended);
        assert_eq!(of("0"), Some(RunEnd::Normal));
        assert_eq!(["3", "4"].map(of), [Some(RunEnd::Failed); 2]);
        assert_eq!(["1", "5", "", "Aborted"].map(of), [None; 4]);
        assert_eq!(of_measurement("plan_id", "0"), None);
    }
}
