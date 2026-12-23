use crate::row::NativeRow;

pub fn platform() -> NativeRow {
    crate::instance::fixture::azure_metadata()
}
