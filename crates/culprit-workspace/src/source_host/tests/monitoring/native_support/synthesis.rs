//! Observe the installed default pure analyzer, then verify its actual queued output through the raw archive.

use super::archive::{ArchivedCapture, NativeArchive};
use super::*;
use crate::checks_synthesis::case_reading::{Claimed, TakingPart};
use culprit_model::{
    CaptureIdentity, NativeActivityIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedParticipantRole as Role},
    error::Result,
    error_detail::DeliveryProblem,
    plan::digest,
};
use culprit_model::{ComponentVersion, serialization::json_size};
use culprit_native_collector::collector::synthesis::{
    AutomaticSynthesis, Synthesis, SynthesisInput, SynthesisTurn, Synthesizer,
};
use culprit_protocol::{
    CollectionStatus, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DERIVED_OUTPUT_BYTES,
    derived_diagnosis::{
        DerivedDiagnosisDescription,
        participants::{DerivedActor, DerivedParticipant, DerivedStatementIdentity},
    },
};
use std::sync::Mutex;

const MAX_EXPECTED_OUTPUTS: usize = 16;
struct ExpectedOutput {
    primary: DiagnosticCaptureRef,
    description: DerivedDiagnosisDescription,
    digests: DerivedDigests,
}
#[derive(Clone)]
struct DerivedDigests {
    incidents: Vec<String>,
    findings: Vec<String>,
    changes: Vec<String>,
}
struct ObservingSynthesizer {
    real: Arc<dyn Synthesizer>,
    expected: Arc<Mutex<Vec<ExpectedOutput>>>,
}
impl Synthesizer for ObservingSynthesizer {
    fn analyzer(&self) -> ComponentVersion {
        self.real.analyzer()
    }
    fn rules_version(&self) -> &str {
        self.real.rules_version()
    }
    fn synthesize(&self, input: &SynthesisInput) -> Result<Synthesis> {
        let synthesis = self.real.synthesize(input).inspect_err(|error| {
            eprintln!("native fixture default synthesis failed: {:?} {:?}", error.code, error.detail);
        })?;
        let output = &synthesis.diagnosis;
        json_size(output, MAX_DERIVED_OUTPUT_BYTES).map_err(|_| DeliveryProblem::Capacity.error())?;
        // A capture can contain distinct attention and mechanism episodes for one original row.
        // Preserve every output under the same production byte limit and archive row allowance.
        let owner = culprit_portable_roster::builtin_roster().require(&input.primary().source().target.engine())?;
        let incident_digests = output
            .incidents
            .iter()
            .map(|incident| {
                // The public Core operation is also used by canonical export; stored identity is
                // checked independently by the real writer and BatchManifest validator below.
                let mut incident = incident.clone();
                incident.redact_for_grammar(owner.grammar())?;
                let record = TelemetryRecord::DerivedIncident(Box::new(incident));
                serde_json::to_vec(&record).map(|bytes| digest(&bytes)).map_err(|_| DeliveryProblem::Integrity.error())
            })
            .collect::<Result<Vec<_>>>()?;
        let finding_digests = output
            .findings
            .iter()
            .map(|finding| {
                let mut finding = finding.clone();
                finding.redact_for_profile(owner.spec())?;
                serde_json::to_vec(&TelemetryRecord::DerivedFinding(Box::new(finding)))
                    .map(|bytes| digest(&bytes))
                    .map_err(|_| DeliveryProblem::Integrity.error())
            })
            .collect::<Result<Vec<_>>>()?;
        let change_digests = output
            .changes
            .iter()
            .map(|change| {
                let mut change = change.clone();
                change.redact_for_grammar(owner.grammar());
                serde_json::to_vec(&TelemetryRecord::DerivedChange(Box::new(change)))
                    .map(|bytes| digest(&bytes))
                    .map_err(|_| DeliveryProblem::Integrity.error())
            })
            .collect::<Result<Vec<_>>>()?;
        let mut expected = self.expected.lock().map_err(|_| DeliveryProblem::Storage.error())?;
        if expected.len() >= MAX_EXPECTED_OUTPUTS {
            return Err(DeliveryProblem::Capacity.error());
        }
        expected.push(ExpectedOutput {
            primary: input.primary().original().clone(),
            description: output.description.clone(),
            digests: DerivedDigests { incidents: incident_digests, findings: finding_digests, changes: change_digests },
        });
        Ok(synthesis)
    }
}
pub(in crate::source_host::tests::monitoring) struct NativeSynthesis {
    automatic: AutomaticSynthesis,
    expected: Arc<Mutex<Vec<ExpectedOutput>>>,
}
struct NativeDerivedOutput {
    incidents: Vec<DerivedIncident>,
    findings: Vec<DerivedFinding>,
}
impl NativeSynthesis {
    pub async fn install(outbox: &mut Outbox, workspace: &Workspace, cancellation: &CancellationToken) -> Result<Self> {
        case::require_active(cancellation)?;
        let runtime = crate::CollectorRuntime::new(std::sync::Arc::new(culprit_portable_roster::builtin_roster()));
        let real = workspace.synthesizer()?;
        let expected = Arc::new(Mutex::new(vec![]));
        let runtime =
            runtime.with_synthesizer(Arc::new(ObservingSynthesizer { real, expected: expected.clone() })).unwrap();
        let automatic = culprit_native_collector::collector_service::test_support::configured(&runtime, workspace)?;
        culprit_native_collector::collector_service::test_support::install(outbox, &automatic, cancellation).await?;
        Ok(Self { automatic, expected })
    }
    pub async fn drain(
        &self,
        outbox: &mut Outbox,
        archive: &mut NativeArchive,
        cancellation: &CancellationToken,
    ) -> Result<Vec<DerivedIncident>> {
        Ok(self.drain_output(outbox, archive, cancellation).await?.incidents)
    }
    #[cfg(any(feature = "postgres-native-tests", feature = "mysql-native-tests"))]
    pub async fn drain_findings(
        &self,
        outbox: &mut Outbox,
        archive: &mut NativeArchive,
        cancellation: &CancellationToken,
    ) -> Result<Vec<DerivedFinding>> {
        Ok(self.drain_output(outbox, archive, cancellation).await?.findings)
    }
    async fn drain_output(
        &self,
        outbox: &mut Outbox,
        archive: &mut NativeArchive,
        cancellation: &CancellationToken,
    ) -> Result<NativeDerivedOutput> {
        let mut output_rows = NativeDerivedOutput { incidents: vec![], findings: vec![] };
        for _ in 0..=MAX_EXPECTED_OUTPUTS {
            case::require_active(cancellation)?;
            let turn = case::admitted(
                cancellation,
                outbox.delivery().synthesize_pending(&self.automatic, archive.operation(), ()),
            )
            .await?;
            let (primary, output) = match turn {
                SynthesisTurn::Committed { primary, output, queue_retired: true, .. } => (primary, output),
                SynthesisTurn::NothingNew { .. } => continue,
                SynthesisTurn::Idle => {
                    let backlog =
                        case::admitted(cancellation, outbox.delivery().synthesis_backlog(archive.operation(), ()))
                            .await?;
                    if backlog.pending != 0 || backlog.failed != 0 || backlog.failure_watermark.total != 0 {
                        return Err(DeliveryProblem::Integrity.error());
                    }
                    return Ok(output_rows);
                }
                _ => return Err(DeliveryProblem::Integrity.error()),
            };
            let manifest = case::admitted(cancellation, outbox.verify(&output.capture.observation_id)).await?;
            if manifest.source_queries != 0
                || manifest.status != CollectionStatus::Complete
                || manifest.request.collection() != TelemetryCollection::DerivedDiagnosis
            {
                return Err(DeliveryProblem::Integrity.error());
            }
            let SourceObservation::DerivedDiagnosis(header) =
                &manifest.description.as_ref().ok_or_else(|| DeliveryProblem::Integrity.error())?.observation
            else {
                return Err(DeliveryProblem::Integrity.error());
            };
            let expected_digests = {
                let expected = self.expected.lock().map_err(|_| DeliveryProblem::Storage.error())?;
                let matching = expected
                    .iter()
                    .filter(|expected| {
                        expected.primary == primary && expected.description.analysis_id == header.analysis_id
                    })
                    .collect::<Vec<_>>();
                let [expected] = matching.as_slice() else { return Err(DeliveryProblem::Integrity.error()) };
                if expected.description != **header {
                    return Err(DeliveryProblem::Integrity.error());
                }
                expected.digests.clone()
            };
            let entry = super::archive::retained(outbox, cancellation)
                .await?
                .into_iter()
                .find(|entry| entry.capture == output.capture)
                .ok_or_else(|| DeliveryProblem::Integrity.error())?;
            let stored = archive.capture(outbox, &entry, cancellation).await?;
            if stored.original != output || !stored.revisions.is_empty() {
                return Err(DeliveryProblem::Integrity.error());
            }
            verify_stored(&stored, &expected_digests)?;
            output_rows.incidents.extend(stored.incidents);
            output_rows.findings.extend(stored.findings);
        }
        Err(DeliveryProblem::Capacity.error())
    }
}
fn verify_stored(stored: &ArchivedCapture, expected: &DerivedDigests) -> Result<()> {
    let actual = stored
        .incidents
        .iter()
        .map(|incident| {
            serde_json::to_vec(&TelemetryRecord::DerivedIncident(Box::new(incident.clone())))
                .map(|bytes| digest(&bytes))
                .map_err(|_| DeliveryProblem::Integrity.error())
        })
        .collect::<Result<Vec<_>>>()?;
    let findings = stored
        .findings
        .iter()
        .map(|finding| {
            serde_json::to_vec(&TelemetryRecord::DerivedFinding(Box::new(finding.clone())))
                .map(|bytes| digest(&bytes))
                .map_err(|_| DeliveryProblem::Integrity.error())
        })
        .collect::<Result<Vec<_>>>()?;
    let changes = stored
        .changes
        .iter()
        .map(|change| {
            serde_json::to_vec(&TelemetryRecord::DerivedChange(Box::new(change.clone())))
                .map(|bytes| digest(&bytes))
                .map_err(|_| DeliveryProblem::Integrity.error())
        })
        .collect::<Result<Vec<_>>>()?;
    if actual != expected.incidents || findings != expected.findings || changes != expected.changes {
        return Err(DeliveryProblem::Integrity.error());
    }
    Ok(())
}

/// Whether it is this request, with the statement that it ran.
pub(in crate::source_host::tests::monitoring) fn ran(one: &DerivedParticipant, request: &ActivityObservation) -> bool {
    let statement = request.statement_identity.clone().map(DerivedStatementIdentity::Native);
    one.actor.as_ref().and_then(DerivedActor::key) == Some(&request.key)
        && one.statements.iter().any(|known| known.statement().identity == statement)
}

pub(in crate::source_host::tests::monitoring) fn verify_incident(
    incident: &DerivedIncident,
    episode: &DiagnosticEpisode,
    revision: &DiagnosticEvidenceRef,
    victim: &ActivityObservation,
    owner: &NativeActivityIdentity,
    focused: &CaptureIdentity,
) {
    assert_eq!(incident.entry.episode_id, episode.id);
    assert_eq!(incident.entry.revision, episode.revision);
    assert_eq!(incident.entry.lifecycle, episode.lifecycle);
    assert_eq!(incident.entry.analysis, episode.analysis);
    assert_eq!(&incident.revision_reference, revision);
    assert_eq!(incident.entry.original.as_ref(), Some(revision));
    assert!(incident.entry.evidence.iter().any(|item| item.reference.as_ref() == Some(&episode.first)));
    let affected = incident.only(Role::Affected);
    assert!(ran(affected, victim));
    assert!(affected.receipts().any(|receipt| *receipt == episode.first));
    assert_eq!(incident.case.status, DerivedAttributionStatus::ActorOnly);
    let blocker = incident.only(Role::HeadBlocker);
    assert_eq!(blocker.actor.as_ref().and_then(DerivedActor::session).as_ref(), Some(owner));
    assert!(incident.blames_no_statement(), "an idle owner's previous SQL never becomes acquiring-query proof");
    assert!(blocker.receipts().any(|receipt| receipt.capture == *focused));
    assert!(!incident.victim_summary.is_empty());
    assert!(!incident.claimed().is_empty());
    assert!(!incident.developer_action.is_empty() && !incident.verification.is_empty());
}
