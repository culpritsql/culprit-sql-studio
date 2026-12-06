//! Attach SQL Server session work and both paid qualification phases to captured client metrics.
use crate::telemetry::{MssqlQualificationReadWork, NativeSessionReadWork, ReadPhaseAccounting, ReadWorkMetrics};
use culprit_mssql::resources::session_read::qualification::{CapturedRead, Phase, Qualification};
use culprit_read::ClientReadMetrics;

pub fn bind_reader_work(metrics: CapturedRead<ClientReadMetrics>) -> ReadWorkMetrics {
    ReadWorkMetrics {
        native_session_work: metrics
            .session
            .map(|session| Box::new(NativeSessionReadWork::mssql(session.map_qualification(bind_qualification)))),
        ..metrics.client.into()
    }
}
fn bind_qualification(proof: Qualification<ClientReadMetrics>) -> MssqlQualificationReadWork {
    MssqlQualificationReadWork {
        aggregate_budget: proof.aggregate_budget,
        preparation: bind_phase(proof.preparation),
        observer: bind_phase(proof.observer),
    }
}
fn bind_phase(phase: Phase<ClientReadMetrics>) -> ReadPhaseAccounting {
    ReadPhaseAccounting {
        queries: phase.queries,
        metrics: Box::new(ReadWorkMetrics::from_mssql_session(phase.client, phase.session)),
        session_setup: Box::new(phase.session_setup.into()),
    }
}

/// Apply the archive's original size and preview rules before the held reader transfers to the source phase.
pub fn admit_qualification_phase(phase: Phase<ClientReadMetrics>) -> Option<Phase<ClientReadMetrics>> {
    phase.admit(ClientReadMetrics::is_valid, ClientReadMetrics::restricted, |session| {
        NativeSessionReadWork::mssql(session.clone().into_unqualified()).summary(None).is_ok()
    })
}
