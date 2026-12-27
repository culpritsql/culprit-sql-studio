//! SQL Server's locators of a statement, or of the text around it, are encoded once for baseline and guarded detail reads.
use super::RequestLocator;
use crate::request_work::{
    decode_statement_identity, mssql_module_around, mssql_request_code, mssql_request_code_identity,
    mssql_request_statement_identity,
};
use culprit_model::NativeIdentity;
use culprit_protocol::activity::{RequestCode, RequestWork};

/// Both offsets of a request that has a text, but no current statement in it.
const NO_STATEMENT: i32 = -1;

impl RequestLocator {
    pub fn from_native(handle: String, start: i32, end: i32, database: i32) -> Option<Self> {
        let id = u32::try_from(database).ok()?;
        if (start, end) == (NO_STATEMENT, NO_STATEMENT) {
            mssql_request_code_identity(&handle, id)?;
        } else {
            mssql_request_statement_identity(&handle, u32::try_from(start).ok()?, end, id)?;
        }
        Some(Self { handle: handle.to_ascii_uppercase(), start, end, database })
    }

    pub fn has_statement(&self) -> bool {
        self.start != NO_STATEMENT
    }

    pub fn statement(&self) -> Option<NativeIdentity> {
        let start = u32::try_from(self.start).ok()?;
        mssql_request_statement_identity(&self.handle, start, self.end, u32::try_from(self.database).ok()?)
    }

    /// What a request without a current statement ran, as far as its handle says it.
    pub fn code(&self) -> Option<RequestCode> {
        if self.has_statement() {
            return None;
        }
        mssql_request_code(&self.handle, u32::try_from(self.database).ok()?)
    }

    pub fn from_identity(identity: &NativeIdentity) -> Option<Self> {
        let locator = decode_statement_identity(identity)?;
        Some(Self {
            handle: locator.handle.for_the_server()?.to_ascii_uppercase(),
            start: locator.start as i32,
            end: locator.end,
            database: locator.database as i32,
        })
    }

    /// The procedure that the statement at this place belongs to.
    pub fn module_around(&self, name: Option<String>) -> Option<RequestCode> {
        mssql_module_around(&self.handle, u32::try_from(self.database).ok()?, name)
    }

    /// Where a later read has to look for this work, if SQL Server named any.
    pub fn of(work: RequestWork<'_>) -> Option<Self> {
        match work {
            RequestWork::Statement(identity) => Self::from_identity(identity),
            RequestWork::Code(code) => {
                let database = code.qualifier("database_id")?.parse().ok()?;
                Self::from_native(code.for_the_server()?.into(), NO_STATEMENT, NO_STATEMENT, database)
            }
            RequestWork::Unnamed => None,
        }
    }

    /// A request that was recorded without any text needs no locator. Whatever it recorded must be readable.
    pub fn accepts(recorded: RequestWork<'_>) -> bool {
        recorded == RequestWork::Unnamed || Self::of(recorded).is_some()
    }

    /// The handle of another database must never reach a statement lookup for this database.
    pub(super) fn belongs_to(work: RequestWork<'_>, database: u32) -> bool {
        work == RequestWork::Unnamed
            || Self::of(work).is_some_and(|locator| u32::try_from(locator.database) == Ok(database))
    }

    /// Whether the request still does what was recorded: it runs the same statement, or one of the recorded text if it
    /// had none then.
    pub fn continues(&self, recorded: &Self) -> bool {
        self.handle.eq_ignore_ascii_case(&recorded.handle)
            && self.database == recorded.database
            && (!recorded.has_statement() || (self.start, self.end) == (recorded.start, recorded.end))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::activity::CodeIdentity;

    #[test]
    fn statement_token_roundtrips_native_database_and_byte_offsets() {
        let locator = RequestLocator::from_native("aB12".into(), 4, -1, 7).unwrap();
        let identity = locator.statement().unwrap();
        assert_eq!(locator.code(), None);
        assert_eq!(identity.for_the_server(), Some("AB12"));
        assert_eq!(identity.qualifiers["database_id"], "7");
        assert!(locator.continues(&RequestLocator::from_identity(&identity).unwrap()));
        for qualifier in ["database_id", "statement_start_offset", "statement_end_offset"] {
            let mut other = identity.clone();
            other
                .qualifiers
                .insert(qualifier.into(), if qualifier == "statement_start_offset" { "6" } else { "8" }.into());
            assert!(!locator.continues(&RequestLocator::from_identity(&other).unwrap()));
        }
    }

    #[test]
    fn absent_or_malformed_native_tokens_cannot_authorize_a_focused_read() {
        for (handle, start, end, database) in [
            ("", 0, -1, 7),
            ("0000", 0, -1, 7),
            ("ABC", 0, -1, 7),
            ("GG", 0, -1, 7),
            ("AB", -1, 0, 7),
            ("AB", -2, -1, 7),
            ("", -1, -1, 7),
            ("AB", -1, -1, 0),
            ("AB", 1, -1, 7),
            ("AB", 4, 2, 7),
            ("AB", 0, 3, 7),
            ("AB", 0, -1, 0),
            ("AB", 0, -1, i32::MAX),
        ] {
            assert!(RequestLocator::from_native(handle.into(), start, end, database).is_none());
        }
        let mut identity = RequestLocator::from_native("AB".into(), 0, -1, 7).unwrap().statement().unwrap();
        identity.qualifiers.insert("unexpected".into(), "authority".into());
        assert!(RequestLocator::from_identity(&identity).is_none());
        identity.qualifiers.remove("unexpected");
        identity.qualifiers.insert("database_id".into(), "07".into());
        assert!(RequestLocator::from_identity(&identity).is_none());
    }

    /// The text of a request says nothing about a statement, and a statement of this text is the same request going on.
    #[test]
    fn a_request_without_a_statement_keeps_its_text_and_goes_on_to_a_statement_of_it() {
        let of =
            |handle: &str, start, database| RequestLocator::from_native(handle.into(), start, -1, database).unwrap();
        let batch = of("aB12", -1, 7);
        let code = batch.code().unwrap().identity;
        assert_eq!((code.for_the_server(), code.qualifier("database_id")), (Some("AB12"), Some("7")));
        assert_eq!(batch.statement(), None);
        let again = RequestLocator::of(RequestWork::Code(&code)).unwrap();
        assert!(again.continues(&batch) && batch.continues(&again) && !again.has_statement());
        for start in [0, 4] {
            let statement = of("AB12", start, 7);
            assert!(statement.continues(&batch) && !batch.continues(&statement));
            assert!(code.contains(&statement.statement().unwrap()));
        }
        assert!(!of("CD", 0, 7).continues(&batch) && !of("AB12", 0, 8).continues(&batch));
    }

    #[test]
    fn a_recorded_text_or_statement_must_be_readable_and_a_missing_one_needs_no_locator() {
        let known = RequestLocator::from_native("AB".into(), 0, -1, 7).unwrap().statement().unwrap();
        let foreign = NativeIdentity::new("statement-of-another-engine");
        let code = CodeIdentity::new(foreign.clone());
        assert!(RequestLocator::accepts(RequestWork::Unnamed) && RequestLocator::of(RequestWork::Unnamed).is_none());
        assert!(RequestLocator::accepts(RequestWork::Statement(&known)));
        assert!(!RequestLocator::accepts(RequestWork::Statement(&foreign)));
        assert!(!RequestLocator::accepts(RequestWork::Code(&code)));
    }
}
