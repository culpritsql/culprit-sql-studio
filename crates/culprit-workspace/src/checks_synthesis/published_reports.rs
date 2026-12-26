//! What the collector publishes for captures that it saved one after the other. It chooses by itself what each analysis
//! reads beside its own capture, so a test that hands them over would miss a capture that is never chosen.
use super::*;
use culprit_model::limits::OperationGuard;
use culprit_native_collector::collector::{
    analytical::test_support::LocalCaptureFixture,
    outbox::CompletedCaptureBudget,
    synthesis::{AutomaticSynthesis, SynthesisTurn},
};
use std::sync::Mutex;

pub(super) type Saved = (CollectionDescription, Vec<TelemetryRecord>);

/// Keeps the reports that the collector publishes.
struct Published {
    checks: ChecksSynthesizer,
    reports: Arc<Mutex<Vec<DerivedDiagnosis>>>,
}

impl Synthesizer for Published {
    fn analyzer(&self) -> ComponentVersion {
        self.checks.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.checks.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let synthesis = self.checks.synthesize(input)?;
        self.reports.lock().unwrap().push(synthesis.diagnosis.clone());
        Ok(synthesis)
    }
}

/// Each capture a minute after the one before it. An analysis never reads a catalog that is newer than its own capture.
pub(super) fn in_turn(captures: impl IntoIterator<Item = Saved>) -> Vec<Saved> {
    let one_minute_later = |(minute, (mut source, rows)): (usize, Saved)| {
        let SourceObservation::Snapshot { snapshot, header, .. } = &mut source.observation else { panic!() };
        snapshot.observed_from = format!("2020-01-01T10:{minute:02}:00Z");
        snapshot.observed_until = format!("2020-01-01T10:{minute:02}:01Z");
        if let Some(SnapshotCaptureHeader::Acquisition { execution, .. }) = header {
            execution.observed_from = snapshot.observed_from.clone();
            execution.observed_until = snapshot.observed_until.clone();
        }
        (source, rows)
    };
    captures.into_iter().enumerate().map(one_minute_later).collect()
}

/// One report for each capture that says something new, in their order.
pub(super) async fn reports(captures: impl IntoIterator<Item = Saved>) -> Vec<DerivedDiagnosis> {
    let reports = Arc::new(Mutex::new(Vec::new()));
    let checks = super::operational_tests::policy();
    let published = Arc::new(Published { checks, reports: reports.clone() });
    let automatic = AutomaticSynthesis::new(published, CompletedCaptureBudget::default()).unwrap();
    let mut captures = captures.into_iter();
    let (source, records) = captures.next().expect("at least one capture");
    let mut kept = Box::pin(LocalCaptureFixture::with_automatic_synthesis(source, records, &automatic)).await;
    for (source, records) in captures {
        drop(Box::pin(kept.append_original(source, records)).await);
    }
    let outbox = kept.outbox.take().unwrap();
    loop {
        let guard = OperationGuard::new(CompletedCaptureBudget::default().timeout).unwrap();
        let turn = outbox.delivery().synthesize_pending(&automatic, guard.handle(), ()).await.unwrap();
        match turn {
            SynthesisTurn::Committed { queue_retired, .. } => assert!(queue_retired),
            SynthesisTurn::NothingNew { .. } => {}
            SynthesisTurn::Idle => break,
            other => panic!("{other:?}"),
        }
    }
    let reports = std::mem::take(&mut *reports.lock().unwrap());
    for report in &reports {
        report.validate().unwrap();
    }
    reports
}
