//! Two copies of one range, or of one row of it, that differ in a single column. Nobody knows which of them is right, so
//! no view shows either. Both stores are asked for every column, because the ID beside a row is only a text that its
//! writer chose, and it doesn't change with the rest of the row.
use super::arrivals::key;
use culprit_evidence::analytical::schema::{OutputColumn, control::PUBLICATIONS};

/// Each table, with the view that shows its rows.
pub const TABLES: [(&str, &str); 4] = [
    (PUBLICATIONS, "Published"),
    ("CulpritIncidentsV1", "IncidentRows"),
    ("CulpritFindingsV1", "FindingRows"),
    ("CulpritChangesV1", "ChangeRows"),
];
/// A row with another of these belongs to another archive, so it says nothing about a range of this one.
const ELSEWHERE: [&str; 3] = ["ContractId", "RecoveryStoreId", "SchemaDigest"];

/// A range that is written twice. The second time `changed` has another value, or nothing has.
pub struct Written<'a> {
    pub range_id: String,
    pub changed: Option<&'a OutputColumn>,
}
impl Written<'_> {
    fn name(&self) -> &str {
        self.changed.map_or("nothing: it was delivered again", |column| &column.name)
    }
}

pub fn written<'a>(table: &str, columns: &'a [OutputColumn]) -> Vec<Written<'a>> {
    let changed = columns.iter().filter(|column| column.name != "RangeId" && !ELSEWHERE.contains(&&*column.name));
    let changed = changed.map(|column| (key(&["contradiction", table, &column.name]), Some(column)));
    let again = (key(&["contradiction", table, "delivered again"]), None);
    changed.chain([again]).map(|(range_id, changed)| Written { range_id, changed }).collect()
}

/// `shown` are the ranges that a view still shows. Of those written here, that is only the one that is the same twice.
pub fn assert_withheld(view: &str, written: &[Written<'_>], shown: &[String]) {
    let shown = written.iter().filter(|range| shown.contains(&range.range_id)).map(Written::name).collect::<Vec<_>>();
    assert_eq!(shown, ["nothing: it was delivered again"], "what {view} still shows, by what differs");
}
