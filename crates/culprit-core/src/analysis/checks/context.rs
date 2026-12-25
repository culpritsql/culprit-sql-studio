//! The scan and lazy projections shared by all checks in one run.
use std::cell::{OnceCell, RefCell};

use culprit_check_kit::{Check, Findings, Scan};
use culprit_checks::{
    AdmittedScan,
    indexes::{AdmittedCatalog, filter_groups::PreparedScans},
    posture::PostureInput,
};
use culprit_model::{EngineRefusal, FindingId, Result};

use super::{indexes::diagnosis, mssql};
use crate::{Finding, ResolvedSnapshot};

/// Each binding borrows one immutable acquisition. A missing capability or an unrelated
/// engine must not cause another check's evidence to be projected or diagnosed.
pub(crate) struct CheckContext<'s> {
    pub(crate) source: ResolvedSnapshot<'s>,
    admitted: AdmittedScan<'s>,
    catalog: OnceCell<Result<AdmittedCatalog<'s>>>,
    scans: OnceCell<Result<PreparedScans<'s>>>,
    posture: OnceCell<PostureInput<'s>>,
    pub(super) mssql: mssql::prepared::Inputs<'s>,
    pub(super) own: crate::engines::place::EnginePrepared<'s>,
    unlisted: RefCell<Vec<FindingId>>,
}

impl<'s> CheckContext<'s> {
    pub(crate) fn new(source: ResolvedSnapshot<'s>, scan: &'s Scan<'s>) -> Result<Self> {
        if !std::ptr::eq(scan.engine().spec(), source.engine().spec()) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        Ok(Self {
            source,
            admitted: AdmittedScan::open(scan, source.roster())?,
            catalog: OnceCell::new(),
            scans: OnceCell::new(),
            posture: OnceCell::new(),
            mssql: mssql::prepared::Inputs::default(),
            own: crate::engines::place::EnginePrepared::default(),
            unlisted: RefCell::default(),
        })
    }

    pub(super) fn scan(&self) -> &'s Scan<'s> {
        self.admitted.scan()
    }

    pub(super) fn base(&self) -> &'s culprit_model::SnapshotBase {
        self.scan().base()
    }

    pub(super) fn catalog(&self) -> Result<AdmittedCatalog<'s>> {
        self.catalog.get_or_init(|| diagnosis::admitted_catalog(self.source, self.scan())).clone()
    }

    pub(super) fn scans(&self) -> Result<&PreparedScans<'s>> {
        self.scans
            .get_or_init(|| {
                let policy = crate::native_spec(self.source.engine()).catalog();
                PreparedScans::admit(self.catalog()?, self.scan(), self.source.roster(), |schema, table| {
                    policy.permits_table_index_advice(self.source.wire(), schema, table)
                })
            })
            .as_ref()
            .map_err(Clone::clone)
    }

    pub(super) fn posture(&self) -> PostureInput<'s> {
        *self.posture.get_or_init(|| PostureInput::bind(self.base(), self.source.wire().posture()))
    }

    pub(crate) fn evaluate(&self, check: &dyn Check) -> Result<Vec<Finding>> {
        Ok(self.list(self.admitted.evaluate(check)?.map(Finding::from)))
    }

    /// Set the findings aside that the report has no room for, until [`Self::with_unlisted`] asks for them.
    pub(super) fn list<T>(&self, found: Findings<T>) -> Vec<T> {
        self.unlisted.borrow_mut().extend(found.unlisted);
        found.listed
    }

    pub(crate) fn with_unlisted<T>(&self, listed: Vec<T>) -> Findings<T> {
        Findings { listed, unlisted: self.unlisted.take() }
    }

    pub(in crate::analysis) fn extensions<'c>(
        &self,
        checks: &[&'c dyn Check],
        claimed: std::collections::BTreeSet<&'c culprit_model::CheckId>,
    ) -> Result<Findings> {
        self.admitted.evaluate_extensions(checks, claimed)
    }
}
