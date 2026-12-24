//! What one interval of a managed instance says about its resources.
use crate::test_support::managed_instance::{layout, measurement};
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;

#[test]
fn optional_layout_and_native_null_do_not_supply_an_observed_zero_or_a_denominator() {
    let mut row = measurement();
    let mut native_layout = layout();
    row.avg_cpu_percent = None;
    row.virtual_core_count = None;
    row.io_bytes_written = None;
    native_layout.io_bytes_written = MssqlCatalogAvailability::Unsupported;
    assert!(row.is_valid());
    assert!(row.fits_layout(&native_layout));
    assert_eq!(row.cpu_metric().value, None);
    row.io_bytes_written = Some("0".into());
    assert!(!row.fits_layout(&native_layout));
    native_layout.io_bytes_written = MssqlCatalogAvailability::Available;
    assert!(row.fits_layout(&native_layout));
    row.avg_cpu_percent = Some("0.00".into());
    assert_eq!(row.cpu_metric().value, Some(0.0));
}
