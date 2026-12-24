use crate::plan_cache::reads::cached_statements;
use crate::plan_cache::reads::retained_definitions::{Layout, select_projection};

pub fn select_sql(layout: &Layout) -> String {
    select_projection(layout, cached_statements::acquisition_frame::Projection::Statement, false)
}
