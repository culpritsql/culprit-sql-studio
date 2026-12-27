//! Optional details that extend a completed observation must prove the same instance and
//! database at their own end. The proof shares the detail's statement and all its limits.
use super::{Address, Context, Detail, IdentityDetail, instance, observe_context_result, projection, query};
use crate::row::{NativeRow, invalid_data};
use crate::session::{ReadError, SqlServerSession, results};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::CollectionStop;

/// The proof uses @P1 for the one database row. The detail's parameters start at @P2.
pub(crate) fn sql(detail: &str) -> String {
    format!(
        "{detail};\n{};\n{};\n{}",
        instance::IDENTITY,
        instance::EPOCH,
        query(IdentityDetail::Endpoint, Detail::Activity),
    )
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
        Ok([detail, platform, epoch, database]) => {
            (detail, decode(reader, Address { host, port }, &platform, &epoch, database))
        }
        Err(error) => (Vec::new(), Err(error)),
    };
    let (owner, _) = observe_context_result(reader, proof)?;
    Ok((detail, owner))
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
