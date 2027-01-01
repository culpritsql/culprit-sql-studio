//! What the collection path and the checks have to know about a dataset. The read that fills it says so.
use super::{DatabaseAnalysis, LocalResourceRead, UnscopedRead};
use culprit_model::SharedResourceKind;
use culprit_protocol::{CollectionSubject, TelemetryStream, recipes::RecipeSubject, saved_scan::ScanUse};

/// Every column is required, so a new dataset answers each question before it compiles.
pub struct DatasetFacts {
    /// The first stream carries the counted rows.
    pub streams: &'static [TelemetryStream],
    /// Whom a request may name that says no more than the dataset.
    pub plain_subject: PlainSubject,
    /// Whether a capture is complete that recorded no request, no question and no scope.
    pub complete_without_scope: bool,
    /// What such a capture has to prove instead.
    pub unscoped: Unscoped,
    /// Which process may answer for a database, so that the capture names both.
    pub answered_by: Option<LocalResourceRead>,
    /// What the checks do with a capture of it.
    pub read_by: ScanUse<DatabaseAnalysis>,
}

impl DatasetFacts {
    /// The facts of a read whose rows say everything themselves, so its capture records no scope.
    pub(crate) fn of_plain_rows(
        subjects: &[RecipeSubject],
        answered_by: Option<LocalResourceRead>,
        read_by: ScanUse<DatabaseAnalysis>,
    ) -> Self {
        Self {
            streams: SAMPLES,
            plain_subject: PlainSubject::among(subjects),
            complete_without_scope: true,
            unscoped: Unscoped::Always(UnscopedRead::NativeMeasurement),
            answered_by,
            read_by,
        }
    }
}

#[derive(Clone, Copy)]
pub enum PlainSubject {
    Any,
    Database,
    Instance,
    Nobody,
}

impl PlainSubject {
    pub fn admits(self, subject: &CollectionSubject) -> bool {
        match self {
            Self::Any => true,
            Self::Nobody => false,
            Self::Database => subject.require_database().is_ok(),
            Self::Instance => {
                matches!(subject, CollectionSubject::Shared { resource }
                    if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance)
            }
        }
    }

    fn among(subjects: &[RecipeSubject]) -> Self {
        match subjects {
            [RecipeSubject::Database] => Self::Database,
            [RecipeSubject::Shared(SharedResourceKind::Instance)] => Self::Instance,
            _ => Self::Any,
        }
    }
}

pub enum Unscoped {
    Always(UnscopedRead),
    /// The read answers one question, so a plain snapshot of it is refused.
    NeedsInput,
    /// A pool's counters come with the authority that proves the pool.
    RefusedForPool,
}

pub const SAMPLES: &[TelemetryStream] = &[TelemetryStream::OperationalSamples];
