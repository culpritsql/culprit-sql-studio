//! Compiler admission is shared resource-pool context. A request can hold an earlier gate while waiting for another;
//! neither active counts across gates nor retained per-query memory peaks establish simultaneous allocations.
use crate::read::{NativeRead, Parameter, ReadError, ReadSession};
use culprit_core::{Coverage, Result, Signal, telemetry::*};
use culprit_mssql_knowledge::request_work::compiler::{GATEWAY_SQL, Gateway, decode_gateways, gateways_available};

pub(crate) fn gateway_observation(gateway: &Gateway) -> Result<culprit_core::Observation> {
    let counters = gateway.counters();
    Ok(culprit_core::Observation::sample(
        crate::sources::COMPILATION_GATEWAYS.name,
        counters.key()?,
        culprit_core::ObservationBody::CounterSet(Box::new(counters)),
    ))
}

pub(crate) async fn read<R: NativeRead>(reader: &mut R, limit: usize) -> Result<Vec<Gateway>> {
    let limit = limit.min(MAX_COMPILER_GATEWAYS);
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let rows = reader
        .query(GATEWAY_SQL, vec![Parameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    decode_gateways(rows.iter().map(|row| &**row))
}

pub(crate) struct CollectedGateways {
    pub signals: Vec<Signal>,
    pub snapshot: CompilerAdmissionSnapshot,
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
            let observations = match gateways.iter().map(gateway_observation).collect::<Result<Vec<_>>>() {
                Ok(rows) => rows,
                Err(error) => {
                    coverage.source_failed(&crate::sources::COMPILATION_GATEWAYS, &error);
                    return None;
                }
            };
            Some(CollectedGateways {
                signals,
                snapshot: CompilerAdmissionSnapshot {
                    source: crate::sources::COMPILATION_GATEWAYS.name.into(),
                    context: None,
                    observations,
                },
            })
        }
        Err(error) => {
            coverage.source_failed(&crate::sources::COMPILATION_GATEWAYS, &error);
            None
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
