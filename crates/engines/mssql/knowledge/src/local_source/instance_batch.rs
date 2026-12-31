//! Once the edition is known, the instance, its start and the database can be checked in one round trip.
//! The proof has three separate, single-row results even when a detail shares the same call.
use super::{Address, Context, Detail, IdentityDetail, instance, observe_context_result, projection, query};
use crate::activity::FRAME_CLOCK_AGAIN;
use crate::row::{NativeRow, invalid_data};
use crate::session::{ReadError, SqlServerSession, results};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub(crate) fn proof(detail: Detail) -> String {
    let database = query(IdentityDetail::Endpoint, detail);
    format!("{};\n{};\n{database}", instance::IDENTITY, instance::EPOCH)
}

/// The proof uses @P1 for the one database row. The detail's parameters start at @P2.
pub(crate) fn sql(detail: &str) -> String {
    format!("{detail};\n{}", proof(Detail::Activity))
}

/// The proof first and then a question that belongs to the same moment. It can use `@at`, and its parameters start at @P2.
pub(crate) fn with_a_question(detail: Detail, question: &str) -> String {
    format!("{};\n{FRAME_CLOCK_AGAIN}{question}", proof(detail))
}

pub(crate) async fn recheck<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    detail: Detail,
) -> Result<(Context, NativeRow)> {
    reader.observe_session_work(crate::session_work::Observation::Started);
    let parameters = vec![SqlParameter::Integer(1)];
    let response = results(reader, &proof(detail), parameters, [1, 1, 1]).await.map_err(ReadError::into_error);
    finish(reader, host, port, response)
}

/// The proof and the answer of [`with_a_question`].
pub(crate) async fn recheck_and_ask<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    statement: &str,
    parameter: SqlParameter,
    limit: usize,
) -> Result<((Context, NativeRow), Vec<NativeRow>)> {
    reader.observe_session_work(crate::session_work::Observation::Started);
    let parameters = vec![SqlParameter::Integer(1), parameter];
    let response = results(reader, statement, parameters, [1, 1, 1, limit]).await.map_err(ReadError::into_error);
    let (proof, answer) = match response {
        Ok([platform, epoch, database, answer]) => (Ok([platform, epoch, database]), answer),
        Err(error) => (Err(error), Vec::new()),
    };
    Ok((finish(reader, host, port, proof)?, answer))
}

pub(crate) async fn read<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    statement: &str,
    mut parameters: Vec<SqlParameter>,
    limit: usize,
) -> Result<(Vec<NativeRow>, Context)> {
    parameters.insert(0, SqlParameter::Integer(1));
    reader.observe_session_work(crate::session_work::Observation::Started);
    let response = results(reader, statement, parameters, [limit, 1, 1, 1]).await.map_err(ReadError::into_error);
    let (detail, proof) = match response {
        Ok([detail, platform, epoch, database]) => (detail, Ok([platform, epoch, database])),
        Err(error) => (Vec::new(), Err(error)),
    };
    Ok((detail, finish(reader, host, port, proof)?.0))
}

fn finish<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    proof: Result<[Vec<NativeRow>; 3]>,
) -> Result<(Context, NativeRow)> {
    let owner = proof
        .and_then(|[platform, epoch, database]| decode(reader, Address { host, port }, &platform, &epoch, database));
    observe_context_result(reader, owner)
}

fn decode<R: SqlServerSession>(
    reader: &R,
    address: Address<'_>,
    platform: &[NativeRow],
    epoch: &[NativeRow],
    database: Vec<NativeRow>,
) -> Result<(Context, NativeRow)> {
    let ([platform], [epoch]) = (platform, epoch) else { return Err(invalid_data()) };
    let observed = instance::observation(platform)?;
    let instance = observed.context_from_epoch(epoch)?.ok_or_else(|| CollectionStop::SourceChanged.error())?;
    let projection = projection(reader, address, IdentityDetail::Endpoint, Some(instance), None, database)?;
    super::validate_platform(&observed, &projection.0)?;
    Ok(projection)
}
