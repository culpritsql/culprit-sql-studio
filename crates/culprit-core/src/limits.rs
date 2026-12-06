//! Shared interactive execution limits.
#[cfg(test)]
use std::time::Duration;

pub use culprit_model::limits::{
    MAX_RESULT_BYTES, MAX_RESULT_ROWS, OBSERVE_TIMEOUT, OperationGuard, OperationHandle, PREVIEW_TIMEOUT,
    QUERY_TIMEOUT, ResultBudget, row_bytes, text_bytes, timeout_error,
};

#[cfg(test)]
mod tests {
    use super::{
        Duration, MAX_RESULT_BYTES, MAX_RESULT_ROWS, OperationGuard, QUERY_TIMEOUT, ResultBudget, row_bytes, text_bytes,
    };
    use crate::ErrorCode;

    #[test]
    fn native_work_observes_caller_drop_and_expired_deadlines() {
        let guard = OperationGuard::new(QUERY_TIMEOUT).unwrap();
        let handle = guard.handle();
        assert!(!handle.stopped());
        drop(guard);
        assert_eq!(handle.check().unwrap_err().code, ErrorCode::Timeout);
        assert!(OperationGuard::new(Duration::ZERO).unwrap().handle().stopped());
        assert!(OperationGuard::new(Duration::MAX).is_err());
    }

    #[test]
    fn result_limits_keep_a_prefix_without_overflow_or_resuming_after_rejection() {
        let mut budget = ResultBudget::new(usize::MAX);
        assert!(budget.retain(MAX_RESULT_BYTES));
        assert!(!budget.retain(1));
        assert!(!budget.retain(0));
        assert!(budget.notice().unwrap().contains("8 MiB"));
        let mut budget = ResultBudget::new(usize::MAX);
        for _ in 0..MAX_RESULT_ROWS {
            assert!(budget.retain(0));
        }
        assert!(!budget.retain(0));
        let mut budget = ResultBudget::new(0);
        assert!(!budget.retain(0));
        assert_eq!(row_bytes(usize::MAX, usize::MAX), usize::MAX);
        assert_eq!(text_bytes("hello 🦀".as_bytes()), "hello 🦀".len());
        assert_eq!(text_bytes(&[0xff, 0xff]), 6);
    }
}
