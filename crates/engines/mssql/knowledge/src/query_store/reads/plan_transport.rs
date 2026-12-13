//! The layout selects the plan projection. The wire driver handles gzip decoding.
use super::layout::NativeLayout;
pub const COMPRESS_FROM_BYTES: usize = 32 * 1024;
pub const ENCODED_COLUMN: &str = "culprit_plan_bytes";

pub enum Transfer {
    Text,
    GzipLargePlans,
}
impl Transfer {
    pub fn for_layout(layout: Option<NativeLayout>) -> Self {
        // Boxed SQL Server with Query Store is 2016+. Azure SQL Database and Managed Instance also support COMPRESS.
        match layout.map(|layout| layout.edition) {
            Some(2..=5 | 8) => Self::GzipLargePlans,
            _ => Self::Text,
        }
    }
    pub fn projection(self) -> (String, &'static str) {
        match self {
            Self::Text => ("p.query_plan".into(), "payload"),
            Self::GzipLargePlans => (
                format!(
                    "CASE WHEN DATALENGTH(p.query_plan)>={COMPRESS_FROM_BYTES} THEN COMPRESS(p.query_plan) ELSE CONVERT(varbinary(max),p.query_plan) END"
                ),
                ENCODED_COLUMN,
            ),
        }
    }
}
