use culprit_core::{
    CommitPipelineFact, CommitPipelineOriginal, MssqlCommitPipelineFact,
    telemetry::{MssqlCleanupTransaction, MssqlOperationalFact, OperationalFact},
};

pub(crate) fn commit_fact(origin: CommitPipelineOriginal, fact: &OperationalFact) -> Option<CommitPipelineFact> {
    match fact {
        OperationalFact::Mssql(MssqlOperationalFact::MssqlDatabaseFile(point)) if point.native_type == "1" => {
            Some(CommitPipelineFact::Mssql(MssqlCommitPipelineFact::CatalogLogFile {
                original: origin,
                point: point.clone(),
            }))
        }
        OperationalFact::Mssql(MssqlOperationalFact::MssqlCleanupHorizon(point)) => point
            .oldest_confirmed
            .as_deref()
            .filter(|transaction| {
                transaction
                    .log_record_count
                    .as_deref()
                    .and_then(|value| value.parse::<u64>().ok())
                    .is_some_and(|value| value > 0)
            })
            .map(|transaction| {
                CommitPipelineFact::Mssql(MssqlCommitPipelineFact::Transaction {
                    original: origin,
                    point: Box::new(transaction.clone()),
                })
            }),
        OperationalFact::Mssql(MssqlOperationalFact::HyperscaleLogComponent(point)) => {
            Some(CommitPipelineFact::Mssql(MssqlCommitPipelineFact::HyperscaleComponent {
                original: origin,
                point: point.clone(),
            }))
        }
        _ => None,
    }
}

pub(crate) fn confirmed_log_transaction(fact: &OperationalFact) -> Option<&MssqlCleanupTransaction> {
    let OperationalFact::Mssql(MssqlOperationalFact::MssqlCleanupHorizon(horizon)) = fact else {
        return None;
    };
    horizon.oldest_confirmed.as_deref().filter(|point| point.log_bytes_used.is_some())
}
