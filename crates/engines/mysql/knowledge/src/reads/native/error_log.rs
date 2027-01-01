//! Retained native diagnostics, never a complete event history or a link to a currently running connection.

use crate::native_failures::error_log::MysqlErrorLogObservation;
pub use crate::native_failures::error_log::{Availability, MAX_ROWS, availability, decode, query, unavailable};
use crate::reads::{
    Approval, DatasetRead, DeclaredRecipe, Flavor, Found, OnStandby, PointRead, ReadId, Recipe, Repeats, Saved,
    at_most,
    capture::{profile::Approved, recipes::rights::INSTRUMENTS},
    native::instance::Platform,
    one_statement,
    session::QueryRead,
    sources,
};
use culprit_model::{
    Error, ErrorCode, ObservationBounds, Result, SharedResourceIdentity, derived_diagnosis::EvidenceUse,
};
use culprit_protocol::{RecipePurpose, saved_scan::ScanUse};

pub mod context;

pub struct NativeFailures;

impl DeclaredRecipe for NativeFailures {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.native-failures"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::MYSQL_ERROR_LOG),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: at_most::<{ MAX_ROWS as u32 }>,
        statements: |_| Ok(vec![query()]),
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![crate::reads::Recording::on("8.4.6")]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "priority": "Error", "error_code": "MY-010584" })
    }
}

impl DatasetRead for NativeFailures {
    type Row = MysqlErrorLogObservation;
    const SAVED: Saved = Saved { source: sources::NATIVE_FAILURES.name, capture: "mysql-error-log" };
    const READ_BY: ScanUse<crate::own_scans::ServerAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);
}

impl PointRead for NativeFailures {
    type Proof = context::Context;
    const PRODUCTS: &'static [Flavor] = &[Flavor::Mysql];

    fn require(platform: &Platform) -> Result<()> {
        require(platform)
    }

    async fn rows(
        reader: &mut impl QueryRead,
        _: &context::Context,
        limit: usize,
    ) -> Result<Found<MysqlErrorLogObservation>> {
        read(reader, limit).await.map_err(with_hint)
    }

    /// An entry can be older than the run of the server that answers, and doesn't say which server wrote it.
    fn belongs(_: &MysqlErrorLogObservation, _: &SharedResourceIdentity, _: &ObservationBounds) -> bool {
        true
    }
}

pub(crate) fn require(platform: &Platform) -> Result<()> {
    match availability(platform.flavor, &platform.version, platform.performance_schema) {
        Availability::Available => Ok(()),
        support => Err(unavailable(support)),
    }
}

pub(crate) fn with_hint(error: Error) -> Error {
    if error.code == ErrorCode::PermissionDenied && error.detail.is_none() {
        error.with_hint(culprit_model::message!("provider.mysql.native_failures.permissions"))
    } else {
        error
    }
}

async fn read(reader: &mut impl QueryRead, limit: usize) -> Result<Found<MysqlErrorLogObservation>> {
    let mut found = one_statement(reader, &query(), limit, |row| decode(row, 0)).await?;
    // The server chose them by what they say. In the answer they follow each other as in the log.
    found.rows.sort_by(|one, other| one.logged_at.cmp(&other.logged_at));
    (0..).zip(&mut found.rows).for_each(|(position, row)| row.position = position);
    Ok(found)
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
