//! Export pagination owns stream position and receipt counts; native resources are already decoded and validated.
use culprit_model::Result;
use culprit_mssql_knowledge::resources::history::{ResourceHistoryPage, ResourceHistorySample};
use culprit_mssql_knowledge::row::invalid_data;
#[derive(Default)]
pub(super) struct ResourcePager {
    position: Option<String>,
    rows: u32,
    finished: bool,
}
impl ResourcePager {
    pub(super) fn check_cursor(&self, cursor: Option<&str>) -> Result<()> {
        if self.finished || cursor != self.position.as_deref() {
            return Err(invalid_data());
        }
        Ok(())
    }
    pub(super) fn accept(&mut self, mut rows: Vec<ResourceHistorySample>, limit: u32) -> Result<ResourceHistoryPage> {
        if limit == 0 || rows.len() > limit as usize + 1 {
            return Err(invalid_data());
        }
        let more = rows.len() > limit as usize;
        if !rows.iter().all(ResourceHistorySample::is_valid) {
            return Err(invalid_data());
        }
        rows.truncate(limit as usize);
        self.rows = self.rows.checked_add(rows.len() as u32).ok_or_else(invalid_data)?;
        self.position = rows.last().map(|sample| sample.at().to_owned());
        self.finished = !more;
        Ok(ResourceHistoryPage::Page { records: rows, next_cursor: if more { self.position.clone() } else { None } })
    }
    pub(super) fn complete(&self, expected: u32) -> bool {
        self.finished && self.rows == expected
    }
}
