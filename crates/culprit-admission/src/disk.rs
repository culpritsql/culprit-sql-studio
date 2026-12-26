//! Work on the collector's own disk, away from the runtime that has to stop a read in time.
use tokio::task::JoinError;

/// The work begins at once and goes on to its end, also when nobody waits for it any more. The future is only the way to
/// its result: the work itself isn't part of it, or of any future around it.
pub fn run<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = Result<T, JoinError>> + Send {
    #[cfg(any(test, feature = "test-support"))]
    return slow::run(work);
    #[cfg(not(any(test, feature = "test-support")))]
    tokio::task::spawn_blocking(work)
}

/// The running work has just waited until its data was safe on the disk. Only tests count that.
pub fn written() {
    #[cfg(any(test, feature = "test-support"))]
    slow::WRITES.with(|writes| writes.set(writes.get() + 1));
}

/// A test on a paused clock can have a slow disk. It counts for everything that the test's own thread waits for.
#[cfg(any(test, feature = "test-support"))]
pub mod slow {
    use super::JoinError;
    use std::{cell::Cell, pin::Pin, time::Duration};

    /// How much longer everything takes.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Disk {
        /// Each piece of work, whatever it does.
        pub piece: Duration,
        /// Each wait until data is safe.
        pub write: Duration,
    }

    thread_local! {
        static DISK: Cell<Option<Disk>> = const { Cell::new(None) };
        /// On the worker's thread.
        pub(super) static WRITES: Cell<u32> = const { Cell::new(0) };
    }

    pub fn becomes(disk: Disk) {
        DISK.set(Some(disk));
    }
    pub(super) fn run<W, T>(work: W) -> Pin<Box<dyn Future<Output = Result<T, JoinError>> + Send>>
    where
        W: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let Some(disk) = DISK.get() else { return Box::pin(tokio::task::spawn_blocking(work)) };
        let counted = tokio::task::spawn_blocking(move || {
            WRITES.set(0);
            let result = work();
            (result, WRITES.take())
        });
        Box::pin(async move {
            let (result, writes) = counted.await?;
            tokio::time::sleep(disk.piece + disk.write * writes).await;
            Ok(result)
        })
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn waiting_for_work_costs_the_same_however_much_the_work_carries() {
        let (little, much) = ([1_u8; 1], [1_u8; 4096]);
        let (little, much) = (super::run(move || little.len()), super::run(move || much.len()));
        assert_eq!(std::mem::size_of_val(&little), std::mem::size_of_val(&much));
        assert_eq!((little.await.unwrap(), much.await.unwrap()), (1, 4096));
    }
}
