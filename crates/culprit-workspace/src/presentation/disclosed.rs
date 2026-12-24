//! What a reader gets, once somebody decided what that reader may see.

use culprit_model::disclosure::SqlDisclosure;
use culprit_model::error::Result;
use serde::Serialize;
use std::ops::Deref;

/// A value that is fit for its reader. MCP answers and shared files accept nothing else, so one that nobody masked
/// doesn't compile there. Each way to make one names its reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Disclosed<T>(T);

/// The right to read an archive. An operator gives it, and can take it back while a read runs.
pub trait ArchiveAccess {
    /// Fails once the right is gone.
    fn confirm(&self) -> Result<()>;
}

impl<T> Disclosed<T> {
    /// What `mask` leaves under a reader's access. Take `policy` from the last check of that access, after the read.
    pub fn under(policy: SqlDisclosure, mask: impl FnOnce(SqlDisclosure) -> Result<T>) -> Result<Self> {
        mask(policy).map(Self)
    }

    /// An archive holds what its collector was allowed to send, so the right to read it covers all of it.
    pub fn from_archive(access: &impl ArchiveAccess, value: T) -> Result<Self> {
        access.confirm()?;
        Ok(Self(value))
    }

    /// An answer that holds nothing of a database, only what its reader sent or what Culprit did.
    pub fn without_evidence(value: T) -> Self {
        Self(value)
    }

    /// A file whose [`ExportOptions`](culprit_model::plan::export::ExportOptions) said who reads it when it was made.
    pub(crate) fn exported(file: T) -> Self {
        Self(file)
    }

    /// Another form of what the reader may see already.
    pub fn map<U>(self, form: impl FnOnce(T) -> U) -> Disclosed<U> {
        Disclosed(form(self.0))
    }

    /// One answer made of several.
    pub fn all(values: Vec<Self>) -> Disclosed<Vec<T>> {
        Disclosed(values.into_iter().map(Self::into_inner).collect())
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> Deref for Disclosed<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}
