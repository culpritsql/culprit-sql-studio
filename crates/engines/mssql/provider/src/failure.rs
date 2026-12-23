//! What a failed statement proves about the server.
use crate::{conn::map_error, read::ReadError};
use culprit_model::Error;

/// Why a statement has no result, and whether it can still run on the server.
#[derive(Debug)]
pub(crate) enum Failure<E = Error> {
    /// SQL Server answered with an error, and the driver read that answer to its end. Nothing runs any more.
    Refused(Error),
    /// A lost or incomplete answer, or a stop of our own. Only a confirmed stop proves that nothing runs.
    Unsettled(E),
}
pub(crate) type Answer<T> = std::result::Result<T, Failure>;

impl<E: From<Error>> From<tiberius::error::Error> for Failure<E> {
    /// The driver keeps a server error back until the last packet of the answer, whatever its severity.
    fn from(error: tiberius::error::Error) -> Self {
        match error {
            tiberius::error::Error::Server(_) => Self::Refused(map_error(error)),
            error => Self::Unsettled(map_error(error).into()),
        }
    }
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Unsettled(error)
    }
}
impl From<ReadError> for Failure<ReadError> {
    fn from(error: ReadError) -> Self {
        Self::Unsettled(error)
    }
}

impl Failure {
    pub(crate) fn into_error(self) -> Error {
        let (Self::Refused(error) | Self::Unsettled(error)) = self;
        error
    }
    pub(crate) fn map(self, describe: impl FnOnce(Error) -> Error) -> Self {
        match self {
            Self::Refused(error) => Self::Refused(describe(error)),
            Self::Unsettled(error) => Self::Unsettled(describe(error)),
        }
    }
}

/// The first failure is the one to report, but a later request that got no complete answer can still run.
pub(crate) fn then<T>(first: Answer<T>, later: tiberius::Result<()>) -> Answer<T> {
    match (first, later.map_err(Failure::from)) {
        (Ok(value), later) => later.map(|()| value),
        (Err(first), Err(Failure::Unsettled(_))) => Err(Failure::Unsettled(first.into_error())),
        (first, _) => first,
    }
}
