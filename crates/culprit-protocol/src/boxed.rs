use std::pin::Pin;

/// Use it for a future of several kilobytes that is waited for deep below other functions, and for no other one.
///
/// In a build without optimization, like that of the tests, a function keeps room on its stack for each future that it
/// waits for, twice, and also for those of the branches that it doesn't take. That way a collector's read needed the whole
/// 2 MB of a thread. Here the future is built by a function that has returned before anybody waits, so its room is free
/// again.
pub fn boxed<F: Future>(build: impl FnOnce() -> F) -> Pin<Box<F>> {
    Box::pin(build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::ready, pin::pin, task::Waker};

    #[test]
    fn whoever_waits_for_a_large_future_keeps_none_of_it() {
        let large = || async {
            let state = [1_u8; 64 * 1024];
            ready(()).await;
            state.len()
        };
        assert!(size_of_val(&large()) > 64 * 1024, "the future of this test isn't large");
        let waits = async { boxed(large).await };
        assert!(size_of_val(&waits) < 1024, "{} bytes", size_of_val(&waits));
        let poll = pin!(waits).poll(&mut std::task::Context::from_waker(Waker::noop()));
        assert_eq!(poll, std::task::Poll::Ready(64 * 1024));
    }
}
