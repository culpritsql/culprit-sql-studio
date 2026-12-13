//! Settle one compiler gateway read before projecting a scan signal.
use crate::read::ReadSession;
use culprit_model::{Coverage, Result, resources::Signal};
pub(crate) use culprit_mssql_knowledge::request_work::compiler::reads::read;
use culprit_mssql_knowledge::request_work::compiler::{
    Gateway, GatewaySample, MAX_COMPILER_GATEWAYS, gateways_available,
};
use culprit_protocol::CollectionBudget;
pub(crate) struct CollectedGateways {
    pub signals: Vec<Signal>,
    pub samples: Vec<GatewaySample>,
}

pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    coverage: &mut Coverage,
) -> Option<CollectedGateways> {
    if !gateways_available(probe.major, probe.is_azure_sql_database()) {
        coverage.not_applicable(
            &crate::sources::COMPILATION_GATEWAYS,
            culprit_model::message!("provider.mssql.compiler_gateways.unavailable_version"),
        );
        return None;
    }
    let mut reader = ReadSession::new(pool, CollectionBudget::default());
    let result = read(&mut reader, MAX_COMPILER_GATEWAYS).await;
    let result = reader.finish(result).await.map_err(|error| {
        if error.code == culprit_model::ErrorCode::PermissionDenied {
            error.with_hint(probe.grant_hint())
        } else {
            error
        }
    });
    let gateways = coverage.read_rows(&crate::sources::COMPILATION_GATEWAYS, result)?;
    let signals = gateways.iter().filter_map(|sample| sample.waiting_signal().transpose()).collect::<Result<Vec<_>>>();
    match signals {
        Ok(signals) => {
            let samples = match gateways.iter().map(Gateway::sample).collect::<Result<Vec<_>>>() {
                Ok(rows) => rows,
                Err(error) => {
                    coverage.source_failed(&crate::sources::COMPILATION_GATEWAYS, &error);
                    return None;
                }
            };
            Some(CollectedGateways { signals, samples })
        }
        Err(error) => {
            coverage.source_failed(&crate::sources::COMPILATION_GATEWAYS, &error);
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
