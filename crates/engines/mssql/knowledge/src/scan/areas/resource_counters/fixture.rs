use crate::resources::reads::memory_clerks::fixture::row as memory_row;
use crate::resources::reads::schedulers::fixture::{fixture_columns, schedulers_row as scheduler_row};
use crate::session::scripted::FakeRead;
use culprit_model::{Coverage, SourceState};

pub fn successful() -> FakeRead {
    FakeRead::new(vec![Ok(vec![memory_row()]), Ok(fixture_columns()), Ok(vec![scheduler_row()])])
}

pub fn state(coverage: &Coverage, name: &str) -> SourceState {
    coverage.outcomes().into_iter().find(|source| source.source == name).unwrap().state
}
