use culprit_core::{
    CommitPipelineFact, CommitPipelineOriginal, FileKind,
    facts::{EngineFact, MssqlFact},
    telemetry::{FileIoCounters, MssqlCleanupTransaction},
};
use culprit_model::t;

pub(crate) fn commit_fact(
    origin: CommitPipelineOriginal,
    fact: &culprit_core::ObservationBody,
) -> Option<CommitPipelineFact> {
    match fact {
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(point)))
            if point.kind == FileKind::Log =>
        {
            Some(CommitPipelineFact::FileIo { original: origin, point: point.clone() })
        }
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::ConfiguredLogRateLimits(point))) => {
            Some(CommitPipelineFact::ConfiguredRates { original: origin, point: point.clone() })
        }
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(point)))
            if point.native_type == "1" =>
        {
            Some(CommitPipelineFact::Engine {
                original: origin,
                fact: EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(point.clone())),
            })
        }
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(point))) => point
            .oldest_confirmed
            .as_deref()
            .filter(|transaction| {
                transaction
                    .log_record_count
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_some_and(|value| value > 0)
            })
            .map(|transaction| CommitPipelineFact::Engine {
                original: origin,
                fact: EngineFact::Mssql(MssqlFact::MssqlCleanupTransaction(Box::new(transaction.clone()))),
            }),
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::HyperscaleLogComponent(point))) => {
            Some(CommitPipelineFact::Engine {
                original: origin,
                fact: EngineFact::Mssql(MssqlFact::HyperscaleLogComponent(point.clone())),
            })
        }
        _ => None,
    }
}

pub(crate) fn log_file_io(fact: &culprit_core::ObservationBody) -> Option<&FileIoCounters> {
    match fact {
        culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::FileIo(file)))
            if file.kind == FileKind::Log =>
        {
            Some(file.as_ref())
        }
        _ => None,
    }
}

pub(crate) fn confirmed_log_transaction(fact: &culprit_core::ObservationBody) -> Option<&MssqlCleanupTransaction> {
    let culprit_core::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlCleanupHorizon(horizon))) = fact else {
        return None;
    };
    horizon.oldest_confirmed.as_deref().filter(|point| point.log_bytes_used.is_some())
}

pub(crate) fn fact_summary(fact: &EngineFact) -> Option<String> {
    match fact {
        EngineFact::Mssql(MssqlFact::MssqlCleanupTransaction(_)) => {
            Some(t!("view.commit_pipeline.context.transaction"))
        }
        EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(_)) => Some(t!("view.commit_pipeline.context.allocation")),
        EngineFact::Mssql(MssqlFact::HyperscaleLogComponent(_)) => Some(t!("view.commit_pipeline.context.hyperscale")),
        _ => None,
    }
}
