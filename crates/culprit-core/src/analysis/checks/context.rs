//! The scan and lazy projections shared by all checks in one run.
use std::cell::OnceCell;

use culprit_check_kit::{Check, Scan};
use culprit_checks::{
    AdmittedScan,
    indexes::{AdmittedCatalog, filter_groups::PreparedScans},
    posture::PostureInput,
};
use culprit_model::{EngineRefusal, Result};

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
        Ok(self.admitted.evaluate(check)?.into_iter().map(Finding::from).collect())
    }

    pub(in crate::analysis) fn extensions<'c>(
        &self,
        checks: &[&'c dyn Check],
        claimed: std::collections::BTreeSet<&'c culprit_model::CheckId>,
    ) -> Result<Vec<culprit_check_kit::Finding>> {
        self.admitted.evaluate_extensions(checks, claimed)
    }
}
