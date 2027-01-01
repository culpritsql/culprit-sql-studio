//! A held file session supplies bounded rows. Knowledge selects statements and interprets their cells.

use culprit_model::{Counter, Result};

pub type NativeRow = Vec<Option<String>>;

pub trait Session {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>>;
}

/// The session of a host that also knows the files beside the database file.
pub trait FileSession: Session {
    /// How large the write-ahead log is. A log that doesn't exist has no bytes.
    fn wal_bytes(&self) -> Result<Counter>;
}

/// What a file answers to one statement after the other.
#[cfg(test)]
pub(crate) struct Answers(pub Vec<Vec<NativeRow>>);

#[cfg(test)]
impl Session for Answers {
    fn query(&mut self, _: &str, _: &[&str]) -> Result<Vec<NativeRow>> {
        Ok(self.0.remove(0))
    }
}

#[cfg(test)]
impl FileSession for Answers {
    fn wal_bytes(&self) -> Result<Counter> {
        panic!("only the read of the file's size may ask for its log")
    }
}
