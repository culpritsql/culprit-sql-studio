//! Attach SQL Server session work and both paid qualification phases to captured client metrics.
use crate::telemetry::{MssqlQualificationReadWork, NativeSessionReadWork, ReadPhaseAccounting, ReadWorkMetrics};
use culprit_mssql::resources::session_read::{
    SourceSessionWork,
    qualification::{CapturedRead, Phase, Qualification},
};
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
pub fn admit_qualification_phase(mut phase: Phase<ClientReadMetrics>) -> Option<Phase<ClientReadMetrics>> {
    restrict_templates(&mut phase.client, phase.session.clone())?;
    restrict_templates(&mut phase.session_setup, None)?;
    Some(phase)
}
fn restrict_templates(client: &mut ClientReadMetrics, session: Option<SourceSessionWork>) -> Option<()> {
    let source = ReadWorkMetrics::from_mssql_session(client.clone(), session);
    client.templates = source.summary(None).ok()?.templates;
    client.is_valid().then_some(())
}
