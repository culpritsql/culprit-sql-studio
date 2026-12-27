//! What the server calls a transaction that somebody prepared for a two-phase commit (XA) and that no session works in.
use crate::reads::{
    Flavor, NativeEvidenceRow,
    session::{QueryRead, missing_reason},
};
use culprit_model::Result;
use culprit_protocol::CollectionStop;

/// A server with more of them says no more than one with two: nobody knows which of them has the lock.
const MAX_LISTED: usize = 100;

/// What the server says about its prepared transactions.
#[derive(Debug, PartialEq, Eq)]
pub enum Prepared {
    /// There is only this one, by the name that `XA COMMIT` and `XA ROLLBACK` take.
    Only(String),
    Several,
    None,
    /// MySQL from 8.0 on tells it only a login with `XA_RECOVER_ADMIN`.
    NotTold,
}

/// A name can be any bytes, and each server has its own way to write them down.
pub fn list_sql(flavor: Flavor) -> &'static str {
    match flavor {
        Flavor::Mysql => "XA RECOVER CONVERT XID",
        Flavor::Mariadb => "XA RECOVER FORMAT='SQL'",
    }
}

/// Ask this last: the answer only adds to what is known already.
pub async fn read<R: QueryRead>(reader: &mut R, flavor: Flavor) -> Result<Prepared> {
    let rows = match reader.read(list_sql(flavor), vec![], MAX_LISTED).await {
        Ok(rows) => rows,
        Err(error) if CollectionStop::from_error(&error) == CollectionStop::RowLimit => return Ok(Prepared::Several),
        Err(error) => return missing_reason(error).map(|_| Prepared::NotTold),
    };
    Ok(match rows.as_slice() {
        [] => Prepared::None,
        [row] => name(row, flavor)?.map_or(Prepared::NotTold, Prepared::Only),
        _ => Prepared::Several,
    })
}

/// `None` if the name isn't written the way that this flavor writes it.
fn name(row: &impl NativeEvidenceRow, flavor: Flavor) -> Result<Option<String>> {
    let Some(data) = row.native_text("data")?.filter(|data| !data.is_empty()) else { return Ok(None) };
    if flavor == Flavor::Mariadb {
        return Ok(Some(data));
    }
    let (Some(format), Some(global), Some(branch)) =
        (row.unsigned("formatID")?, row.unsigned("gtrid_length")?, row.unsigned("bqual_length")?)
    else {
        return Ok(None);
    };
    let Some(bytes) = bytes_of(&data).filter(|bytes| bytes.len() as u64 == global.saturating_add(branch)) else {
        return Ok(None);
    };
    let (global, branch) = bytes.split_at(global as usize);
    let parts = [Some(literal(global)), Some(literal(branch)), Some(format.to_string())];
    // The branch is empty and the format is 1 unless somebody says otherwise.
    let said = if format != 1 { 3 } else { 1 + usize::from(!branch.is_empty()) };
    Ok(Some(parts.into_iter().take(said).flatten().collect::<Vec<_>>().join(",")))
}

fn bytes_of(hex: &str) -> Option<Vec<u8>> {
    let digits = hex.strip_prefix("0x")?.as_bytes();
    let pairs = digits.chunks(2).map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok());
    digits.len().is_multiple_of(2).then(|| pairs.collect()).flatten()
}

/// Whatever isn't plain text stays in hexadecimal digits. The server takes both.
fn literal(bytes: &[u8]) -> String {
    let is_plain = bytes.iter().all(|byte| matches!(byte, b' '..=b'~') && !matches!(byte, b'\'' | b'\\'));
    match std::str::from_utf8(bytes) {
        Ok(text) if is_plain => format!("'{text}'"),
        _ => format!("X'{}'", bytes.iter().map(|byte| format!("{byte:02X}")).collect::<String>()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::{
        session::{Rec, Value},
        testing::{Read, complete},
    };
    use culprit_model::{
        Error, ErrorCode,
        error::{DatabaseCode, DatabaseFailure as Kind},
    };

    fn listed(format: u64, lengths: [u64; 2], data: &str) -> Rec {
        Rec::from_values(vec![
            ("formatID", format.into()),
            ("gtrid_length", lengths[0].into()),
            ("bqual_length", lengths[1].into()),
            ("data", data.into()),
        ])
    }

    fn told(flavor: Flavor, answer: Result<Vec<Rec>>) -> Prepared {
        complete(read(&mut Read::with(vec![answer]), flavor)).unwrap()
    }

    #[test]
    fn the_only_prepared_transaction_is_named_as_the_server_takes_it() {
        let only = |name: &str| Prepared::Only(name.into());
        for (format, lengths, data, name) in [
            (1, [4, 0], "0x6C656674", "'left'"),
            (1, [4, 1], "0x6C6566742D", "'left','-'"),
            (7, [4, 0], "0x6C656674", "'left','',7"),
            (1, [2, 0], "0x00FF", "X'00FF'"),
            (1, [3, 0], "0x612762", "X'612762'"),
        ] {
            assert_eq!(told(Flavor::Mysql, Ok(vec![listed(format, lengths, data)])), only(name));
        }
        assert_eq!(told(Flavor::Mariadb, Ok(vec![listed(1, [4, 0], "'left'")])), only("'left'"));
        let cut_short = listed(1, [4, 0], "0x6C65");
        assert_eq!(told(Flavor::Mysql, Ok(vec![cut_short])), Prepared::NotTold);
    }

    #[test]
    fn a_name_is_given_only_if_it_can_be_no_other_transaction() {
        let one = || listed(1, [4, 0], "0x6C656674");
        assert_eq!(told(Flavor::Mysql, Ok(vec![one(), one()])), Prepared::Several);
        assert_eq!(told(Flavor::Mysql, Err(CollectionStop::RowLimit.error())), Prepared::Several);
        assert_eq!(told(Flavor::Mysql, Ok(vec![])), Prepared::None);
        // What MySQL 8 answers a login without the right.
        let denied = Error::database(ErrorCode::QueryFailed, Kind::Other, Some(DatabaseCode::Number(1401)));
        assert_eq!(told(Flavor::Mysql, Err(denied)), Prepared::NotTold);
        let lost = Error::database(ErrorCode::ConnectionFailed, Kind::Unavailable, None);
        assert!(complete(read(&mut Read::with(vec![Err(lost)]), Flavor::Mysql)).is_err());
        let value = Value::Null;
        assert_eq!(told(Flavor::Mysql, Ok(vec![one().with_fields(&[("data", value)])])), Prepared::NotTold);
    }
}
