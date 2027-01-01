use super::MssqlCatalogAvailability;
use crate::rights::{DEFINITION, database_right};
use crate::row::{NativeRow, integer, invalid_data};
use culprit_model::{Result, error::SourceRefusal};

pub const DATABASE_METADATA: &str = concat!("SELECT ", database_right!("'VIEW DEFINITION'"), " AS metadata_visibility");

pub fn unavailable() -> culprit_model::Error {
    culprit_model::Error::new(
        culprit_model::ErrorCode::PermissionDenied,
        culprit_model::t!("provider.mssql.catalog.metadata_unavailable"),
    )
    .with_refusal(SourceRefusal::missing_right(DEFINITION.named))
    .with_hint("GRANT VIEW DEFINITION TO [<user>];")
}

/// The selected native catalog projection owns these status codes; NULL data is a separate value.
pub fn availability(row: &NativeRow, column: &str) -> Result<MssqlCatalogAvailability> {
    match integer(row, column)? {
        0 => Ok(MssqlCatalogAvailability::Available),
        1 => Ok(MssqlCatalogAvailability::Unsupported),
        2 => Ok(MssqlCatalogAvailability::PermissionDenied),
        3 => Ok(MssqlCatalogAvailability::Unknown),
        _ => Err(invalid_data()),
    }
}

/// The code that [`availability`] reads back. A statement sends it beside the column.
pub fn code(availability: MssqlCatalogAvailability) -> u8 {
    match availability {
        MssqlCatalogAvailability::Available => 0,
        MssqlCatalogAvailability::Unsupported => 1,
        MssqlCatalogAvailability::PermissionDenied => 2,
        MssqlCatalogAvailability::Unknown => 3,
    }
}
