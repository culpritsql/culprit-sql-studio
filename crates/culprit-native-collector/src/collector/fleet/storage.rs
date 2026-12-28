//! Capture ownership and exact committed-range receipts, independent of provider connections.
use crate::collector::diagnostics::{check_archive_answers, read_in_time};
use crate::collector::{delivery::recovery::RecoveryStore, outbox::Outbox};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_protocol::{CapturedRange, RangeDomain};

pub(super) struct CaptureStorage<'a, D: RangeDomain> {
    pub outbox: &'a mut Outbox,
    pub recovery: Option<&'a dyn RecoveryStore<D>>,
}
impl<'a, D: RangeDomain> CaptureStorage<'a, D> {
    pub fn local(outbox: &'a mut Outbox) -> Self {
        Self { outbox, recovery: None }
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(expected) = self.outbox.recovery_store_id()
            && self.recovery.is_none_or(|store| store.id() != expected)
        {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        Ok(())
    }
    pub async fn captured(&self, range: &CapturedRange) -> Result<bool> {
        if self.outbox.captured_range(range).await?.is_some() {
            return Ok(true);
        }
        let Some(store) = self.recovery else { return Ok(false) };
        // No database is read while this waits.
        check_archive_answers(store)?;
        Ok(read_in_time(store.captured_range(range)).await?.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{
        capture::test_capture_admission,
        delivery::object_store::{NativeRecovery, ObjectRecoveryStore, memory_fixture::MemoryBlobs},
    };
    use culprit_evidence::delivery::contract::Contract;
    use culprit_evidence::delivery::recovery::RecoveryRead as _;
    use culprit_model::{ErrorDetail, plan::digest};
    use culprit_protocol::{OutboxLimits, TelemetryRange};
    use std::{sync::Arc, time::Duration};
    use tokio::time::Instant;

    #[tokio::test(start_paused = true)]
    async fn an_archive_that_never_answers_holds_up_the_polls_once_and_not_for_every_database() {
        let blobs = Arc::new(MemoryBlobs::default());
        let contract =
            Contract::new("pipeline".into(), "one".into(), "file:archive".into(), digest(b"schema")).unwrap();
        let store = ObjectRecoveryStore::create(NativeRecovery::fixture(), blobs.clone(), contract).await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outbox");
        let mut outbox =
            Outbox::create_remote(test_capture_admission(), &path, OutboxLimits::default(), store.id()).unwrap();
        outbox.recover().await.unwrap();
        let storage = CaptureStorage { outbox: &mut outbox, recovery: Some(&store) };
        let hour = |database: &str| CapturedRange {
            scope_id: digest(database.as_bytes()),
            range: TelemetryRange::TimeWindow {
                from: "2020-01-01T06:00:00Z".into(),
                until: "2020-01-01T07:00:00Z".into(),
            },
        };
        assert!(!storage.captured(&hour("shop")).await.unwrap());
        blobs.hang();
        let started = Instant::now();
        for database in ["shop", "store", "kiosk"] {
            let error = storage.captured(&hour(database)).await.unwrap_err();
            assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Transport)));
        }
        assert!(started.elapsed() < Duration::from_secs(35), "{:?}", started.elapsed());
    }
}
