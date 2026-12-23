use super::{Snapshot, SnapshotShare};
use crate::ObservationBody;
use crate::observation::PROVIDER_ACQUISITION;
use crate::redact::statement_work;
use culprit_model::i18n::Message;
use culprit_protocol::redact::FactShareDisposition;

/// Each pass preserves the owners' publication order, including ties.
#[derive(Default)]
struct Withdrawals(Vec<(u8, &'static str, Message)>);

impl Withdrawals {
    fn retain(&mut self, disposition: FactShareDisposition) -> bool {
        match disposition {
            FactShareDisposition::Keep => true,
            FactShareDisposition::OutsideSnapshot => false,
            FactShareDisposition::DropAndRecordUnavailable { order, source, message } => {
                self.0.push((order, source, message));
                false
            }
        }
    }

    fn record(mut self, shared: &mut Snapshot) {
        self.0.sort_by_key(|(order, _, _)| *order);
        for (_, source, message) in self.0 {
            shared.record_unavailable_evidence(source, message);
        }
    }
}

impl SnapshotShare<'_, '_> {
    pub(super) fn withdraw_observations(&mut self, shared: &mut Snapshot) {
        let mut withheld = Withdrawals::default();
        let mut invalid_progress = Vec::new();
        shared.observations.retain_mut(|obs| match &mut obs.body {
            ObservationBody::Engine(fact) => {
                if !withheld.retain(fact.withdraw_for_sharing(self.lookup)) {
                    return false;
                }
                if fact
                    .redact_maintenance_progress_for_sharing(
                        &obs.source,
                        self.profile.grammar(),
                        self.lookup,
                        &mut self.labels,
                    )
                    .is_err()
                {
                    invalid_progress.push(obs.source.clone());
                    return false;
                }
                true
            }
            ObservationBody::Posture(posture) => {
                // Control-plane coverage can include a provider error and a hint.
                if !posture.coverage_notes.is_empty() {
                    posture.coverage_notes.fill(culprit_model::message!("core.redact.collection_omitted").into());
                }
                true
            }
            ObservationBody::Space(_)
            | ObservationBody::Counter(_)
            | ObservationBody::Sequence(_)
            | ObservationBody::LogFailure(_)
            | ObservationBody::IndexUsageScope(_)
            | ObservationBody::StatementWork(_) => true,
            // What a read cost holds counts and clocks. Its statements were left out when it was saved.
            ObservationBody::ProviderAcquisition(summary) => {
                summary.is_valid()
                    || withheld.retain(FactShareDisposition::DropAndRecordUnavailable {
                        order: 6,
                        source: PROVIDER_ACQUISITION,
                        message: culprit_model::message!("view.provider_acquisition.invalid"),
                    })
            }
            ObservationBody::SourceAcquisition(recorded) => {
                recorded
                    .prepare_for_sharing(culprit_model::message!("view.source_overhead.invalid_saved"), self.lookup);
                true
            }
            // A bare sample has no enclosing read to establish its publication
            // policy. Classify by payload, independent of source, key or validity.
            ObservationBody::OperationalSpace(_)
            | ObservationBody::CounterSample(_)
            | ObservationBody::CounterSet(_)
            | ObservationBody::CatalogCounters(_)
            | ObservationBody::StatementCounters(_)
            | ObservationBody::RuntimeDistribution(_)
            | ObservationBody::DiagnosticRevision(_)
            | ObservationBody::DeclaredSample(_) => false,
        });

        withheld.record(shared);
        for source in invalid_progress {
            shared.record_unavailable_evidence(&source, culprit_model::message!("view.maintenance_progress.invalid"));
        }
    }

    pub(super) fn observations(&mut self, shared: &mut Snapshot) {
        // The statement roster owns its outer observation label and publishes it with the native rows below.
        let statement_work = shared.take_statement_work();

        self.observation_rows(shared);
        self.log_rates_and_connections(shared);
        let redacted_statement_work = statement_work.map(|read| {
            // Invalid original evidence must remain an explicit gap after masking, also when it names no source.
            let source = match read.source.as_str() {
                "" => culprit_model::REDACTED_PLACEHOLDER.to_owned(),
                source => self.labels.name(source),
            };
            self.labels.try_read(|labels| statement_work::redact(read, self.lookup, labels)).unwrap_or_else(|error| {
                Box::new(crate::telemetry::StatementCounterSnapshot::unavailable(
                    &source,
                    error.code,
                    Some(culprit_model::error_detail::CollectionStop::InvalidPage),
                ))
            })
        });
        shared.set_statement_work(redacted_statement_work);
        if let Some(baseline) = shared.mssql_mut().and_then(|facts| facts.compilations_before.as_mut()) {
            baseline.source = self.labels.name(&baseline.source);
        }
        shared.render_observation_messages();
    }

    fn observation_rows(&mut self, shared: &mut Snapshot) {
        let mut withheld = Withdrawals::default();
        let database = self.original.database_identity();
        shared.observations.retain_mut(|observation| match &mut observation.body {
            ObservationBody::Engine(fact) => withheld.retain(fact.redact_for_sharing(
                self.profile.grammar(),
                &database,
                &mut observation.source,
                &mut self.labels,
                self.lookup,
            )),
            _ => true,
        });
        // Row projections allocate source ordinals before their observation envelopes.
        for observation in &mut shared.observations {
            self.labels.observation(observation);
        }
        withheld.record(shared);
    }
}
