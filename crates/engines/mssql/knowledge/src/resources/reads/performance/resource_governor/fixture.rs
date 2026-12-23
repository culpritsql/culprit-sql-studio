use crate::instance;
use crate::row::NativeRow;

pub fn expected() -> instance::Context {
    instance::observation(&instance::fixture::metadata())
        .unwrap()
        .context_from_epoch(&instance::fixture::epoch(100))
        .unwrap()
        .unwrap()
}

pub fn base() -> NativeRow {
    crate::resources::reads::performance::fixture::instance_row("2020-01-01T12:00:00.5Z")
}
