//! A held file session supplies bounded rows. Knowledge selects statements and interprets their cells.

use culprit_model::Result;

pub type NativeRow = Vec<Option<String>>;

pub trait Session {
    fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>>;
}
