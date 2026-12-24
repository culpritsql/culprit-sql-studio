//! SQL Server statement locators are encoded once for baseline and guarded detail reads.
use super::RequestLocator;
use crate::request_work::{decode_statement_identity, mssql_request_statement_identity};
use culprit_model::NativeIdentity;

impl RequestLocator {
    pub fn from_native(handle: String, start: i32, end: i32, database: i32) -> Option<Self> {
        mssql_request_statement_identity(&handle, u32::try_from(start).ok()?, end, u32::try_from(database).ok()?)?;
        Some(Self { handle: handle.to_ascii_uppercase(), start, end, database })
    }

    pub fn identity(&self) -> NativeIdentity {
        NativeIdentity::new(&self.handle)
            .qualified("native_object", "sys.dm_exec_requests.sql_handle")
            .qualified("statement_start_offset", self.start.to_string())
            .qualified("statement_end_offset", self.end.to_string())
            .qualified("database_id", self.database.to_string())
    }

    pub fn from_identity(identity: &NativeIdentity) -> Option<Self> {
        let locator = decode_statement_identity(identity)?;
        Some(Self {
            handle: locator.handle.to_ascii_uppercase(),
            start: locator.start as i32,
            end: locator.end,
            database: locator.database as i32,
        })
    }

    /// A request recorded without an active statement needs no locator. Any recorded statement must be readable.
    pub fn accepts(recorded: Option<&NativeIdentity>) -> bool {
        recorded.is_none_or(|identity| Self::from_identity(identity).is_some())
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.handle.eq_ignore_ascii_case(&other.handle)
            && self.start == other.start
            && self.end == other.end
            && self.database == other.database
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_token_roundtrips_native_database_and_byte_offsets() {
        let locator = RequestLocator::from_native("aB12".into(), 4, -1, 7).unwrap();
        let identity = locator.identity();
        assert_eq!(identity.id, "AB12");
        assert_eq!(identity.qualifiers["database_id"], "7");
        assert!(locator.matches(&RequestLocator::from_identity(&identity).unwrap()));
        for qualifier in ["database_id", "statement_start_offset", "statement_end_offset"] {
            let mut other = identity.clone();
            other
                .qualifiers
                .insert(qualifier.into(), if qualifier == "statement_start_offset" { "6" } else { "8" }.into());
            assert!(!locator.matches(&RequestLocator::from_identity(&other).unwrap()));
        }
    }

    #[test]
    fn absent_or_malformed_native_tokens_cannot_authorize_a_focused_read() {
        for (handle, start, end, database) in [
            ("", 0, -1, 7),
            ("0000", 0, -1, 7),
            ("ABC", 0, -1, 7),
            ("GG", 0, -1, 7),
            ("AB", -1, -1, 7),
            ("AB", 1, -1, 7),
            ("AB", 4, 2, 7),
            ("AB", 0, 3, 7),
            ("AB", 0, -1, 0),
            ("AB", 0, -1, i32::MAX),
        ] {
            assert!(RequestLocator::from_native(handle.into(), start, end, database).is_none());
        }
        let mut identity = RequestLocator::from_native("AB".into(), 0, -1, 7).unwrap().identity();
        identity.qualifiers.insert("unexpected".into(), "authority".into());
        assert!(RequestLocator::from_identity(&identity).is_none());
        identity.qualifiers.remove("unexpected");
        identity.qualifiers.insert("database_id".into(), "07".into());
        assert!(RequestLocator::from_identity(&identity).is_none());
    }
}
