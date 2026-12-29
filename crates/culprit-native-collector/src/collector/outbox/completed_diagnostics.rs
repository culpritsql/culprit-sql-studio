//! A thin selection on the existing canonical worker, never a second journal/decoder/history store.

use super::{
    OutboxDelivery,
    completed_capture::{CaptureLookup, CompletedCapture, CompletedCaptureBudget, CompletedCaptureRead},
};
use culprit_core::telemetry::*;
use culprit_model::{Result, limits::OperationHandle};
use culprit_protocol::DiagnosticCaptureRef;

#[derive(Debug)]
pub struct CompletedDiagnostics {
    completed: CompletedCapture,
}
impl CompletedDiagnostics {
    pub fn connection(&self) -> &str {
        &self.completed.connection
    }
    pub fn source(&self) -> &CollectionDescription {
        &self.completed.source
    }
    pub fn original(&self) -> &DiagnosticCaptureRef {
        &self.completed.capture
    }
    pub fn records(&self) -> &[ExportedRecord] {
        &self.completed.records
    }
    pub fn row_ordinals(&self) -> &[u32] {
        &self.completed.row_ordinals
    }
    pub fn collected_from(&self) -> &str {
        &self.completed.collected_from
    }
    pub fn collected_until(&self) -> &str {
        &self.completed.collected_until
    }
    pub fn bytes_read(&self) -> u64 {
        self.completed.bytes_read
    }
}
impl OutboxDelivery {
    pub async fn with_completed_diagnostics<'a, T: Send + 'static>(
        &self,
        lookup: impl Into<CaptureLookup<'a>>,
        budget: CompletedCaptureBudget,
        operation: OperationHandle,
        worker_guard: impl Send + 'static,
        project: impl FnOnce(CompletedDiagnostics) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let read = CompletedCaptureRead::diagnostics_lookup(lookup.into(), budget, operation)?;
        self.with_completed_capture(
            read,
            worker_guard,
            Box::new(move |completed| project(CompletedDiagnostics { completed })),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::analytical::test_support::{LocalCaptureFixture, fixture_capture_route};
    use crate::collector::outbox::{CaptureRoute, CompletedCaptureLookup, ScopedCaptureLookup};
    use culprit_model::error_detail::OutboxProblem;
    use culprit_model::{ErrorDetail, limits::OperationGuard};

    #[tokio::test]
    async fn derived_capture_owner_intersects_every_original() {
        let baseline = fixture_capture_route("local-evidence");
        let new_generation = "185da8315d3f53df590a4175edb59a52-0000000000000002";
        for (next, scoped, local) in [
            (baseline, true, true),
            (CaptureRoute { id: baseline.id, generation: new_generation }, false, true),
            (CaptureRoute { id: "another-source", generation: baseline.generation }, false, false),
        ] {
            let fixture = LocalCaptureFixture::diagnostic_history_on(true, baseline, next).await;
            let delivery = fixture.outbox.as_ref().unwrap().delivery();
            let observation_id = &fixture.manifest.capture.observation_id;
            let budget = CompletedCaptureBudget::default();
            let guard = OperationGuard::new(budget.timeout).unwrap();
            let scoped = (
                delivery
                    .with_completed_diagnostics(
                        ScopedCaptureLookup { route: baseline, observation_id },
                        budget,
                        guard.handle(),
                        (),
                        |capture| Ok(!capture.records().is_empty()),
                    )
                    .await,
                scoped,
            );
            let local = (
                delivery
                    .with_completed_diagnostics(
                        CompletedCaptureLookup { connection_id: baseline.id, observation_id },
                        budget,
                        guard.handle(),
                        (),
                        |capture| Ok(!capture.records().is_empty()),
                    )
                    .await,
                local,
            );
            for (answer, admitted) in [scoped, local] {
                if admitted {
                    assert!(answer.unwrap());
                } else {
                    assert_eq!(answer.unwrap_err().detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
                }
            }
        }
    }
}

#[cfg(test)]
mod saved_binding_tests {
    use super::*;
    use crate::collector::{
        analytical::test_support::{LocalCaptureFixture, fixture_capture_route},
        outbox::{CaptureLookup, ScopedCaptureLookup, artifacts, is_capture_binding_mismatch},
    };
    use culprit_model::limits::OperationGuard;

    #[tokio::test]
    async fn changing_only_the_journal_association_does_not_authorize_an_original_or_derived_capture() {
        let owner = fixture_capture_route("saved-owner");
        let other = fixture_capture_route("saved-other");
        let fixture = LocalCaptureFixture::diagnostic_history_on(true, owner, owner).await;
        let outbox = fixture.outbox.as_ref().unwrap();
        let CollectionSelection::Diagnostics { parent, .. } = &fixture.manifest.request.selection else {
            panic!("expected a derived capture")
        };
        for (observation, activity) in
            [(&parent.capture.observation_id, true), (&fixture.manifest.capture.observation_id, false)]
        {
            let directory = fixture.directory.join("captures").join(observation);
            let bytes = || {
                std::fs::read_dir(&directory)
                    .unwrap()
                    .map(|file| {
                        let file = file.unwrap();
                        (file.file_name(), std::fs::read(file.path()).unwrap())
                    })
                    .collect::<std::collections::BTreeMap<_, _>>()
            };
            let before = bytes();
            let id = observation.clone();
            outbox
                .files
                .run(|| {
                    move |files| {
                        let generation = files.inherited_binding([id.clone()])?.unwrap();
                        assert_eq!(generation.id, owner.id);
                        let budget = CompletedCaptureBudget::default();
                        let operation = OperationGuard::new(budget.timeout)?;
                        let lookup = |route| CaptureLookup::from(ScopedCaptureLookup { route, observation_id: &id });
                        let prepare = if activity {
                            CompletedCaptureRead::activity_lookup
                        } else {
                            CompletedCaptureRead::diagnostics_lookup
                        };
                        let mut original = prepare(lookup(owner), budget, operation.handle())?;
                        files.completed_capture(&mut original)?;
                        files
                            .journal
                            .test_conn()
                            .execute(
                                "UPDATE captures SET saved_id=?1,saved_generation=?2 WHERE observation_id=?3",
                                rusqlite::params![other.id, other.generation, id],
                            )
                            .unwrap();
                        let mut foreign = prepare(lookup(other), budget, operation.handle())?;
                        let opens = artifacts::ARTIFACT_OPENS.get();
                        let error = files.completed_capture(&mut foreign).err().unwrap();
                        assert!(is_capture_binding_mismatch(&error), "{error}");
                        assert_eq!(artifacts::ARTIFACT_OPENS.get(), opens);
                        let derivation = files.inherited_binding([id]).unwrap_err();
                        assert!(is_capture_binding_mismatch(&derivation));
                        Ok(())
                    }
                })
                .await
                .unwrap();
            let budget = CompletedCaptureBudget::default();
            let operation = OperationGuard::new(budget.timeout).unwrap();
            let error = outbox
                .delivery()
                .with_inspected_manifest(
                    ScopedCaptureLookup { route: other, observation_id: observation },
                    budget,
                    operation.handle(),
                    (),
                    |_| -> Result<()> { panic!("manifest was projected") },
                )
                .await
                .unwrap_err();
            assert!(is_capture_binding_mismatch(&error));
            assert_eq!(bytes(), before);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn a_revoked_capture_read_rechecks_on_the_worker_before_opening_the_original() {
    use crate::collector::{
        analytical::test_support::{LocalCaptureFixture, fixture_capture_route},
        outbox::ScopedCaptureLookup,
    };
    use culprit_model::limits::OperationGuard;
    use std::{
        future::{Future, poll_fn},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::Poll,
    };

    let fixture = LocalCaptureFixture::diagnostic_history(false).await;
    let delivery = fixture.outbox.as_ref().unwrap().delivery();
    let block = delivery.acquire_files().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let lookup = CaptureLookup::from(ScopedCaptureLookup {
        route: fixture_capture_route("local-evidence"),
        observation_id: &fixture.manifest.capture.observation_id,
    })
    .with_authority(Arc::new({
        let revoked = revoked.clone();
        move || {
            if revoked.load(Ordering::Acquire) {
                Err(culprit_model::Error::not_found("revoked fixture grant"))
            } else {
                Ok(())
            }
        }
    }));
    let budget = CompletedCaptureBudget::default();
    let owner = OperationGuard::new(budget.timeout).unwrap();
    let reading = delivery.with_completed_diagnostics(lookup, budget, owner.handle(), (), Ok);
    tokio::pin!(reading);
    poll_fn(|cx| {
        assert!(reading.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    revoked.store(true, Ordering::Release);
    std::fs::remove_file(fixture.capture_directory.join("manifest.json")).unwrap();
    drop(block);
    assert_eq!(reading.await.unwrap_err().message, "revoked fixture grant");
}
