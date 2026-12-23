//! Native column discovery keeps optional completed-execution counters out of older view projections.
use super::*;
use crate::row::text;
use crate::session::SqlServerSession;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default)]
pub struct Layout {
    spilled_pages: bool,
}

impl Layout {
    #[cfg(feature = "native-reads")]
    pub(crate) const ALL: [Self; 2] = [Self { spilled_pages: false }, Self { spilled_pages: true }];

    fn spill_columns() -> [String; STATISTICS.len()] {
        STATISTICS.map(|statistic| format!("{statistic}_spills"))
    }

    pub(crate) fn sql() -> String {
        let names = Self::spill_columns();
        let selected = names.iter().map(|name| format!("N'{name}'")).collect::<Vec<_>>().join(",");
        format!(
            "SELECT name FROM sys.all_columns WHERE object_id=OBJECT_ID(N'sys.dm_exec_query_stats') AND name IN ({selected}) OPTION(MAXDOP 1)"
        )
    }

    pub async fn read<R: SqlServerSession>(reader: &mut R) -> Result<Self> {
        let names = Self::spill_columns();
        let rows = reader
            .query(&Self::sql(), vec![], STATISTICS.len() + 1)
            .await
            .map_err(crate::session::ReadError::into_error)?;
        let mut found = BTreeSet::new();
        for row in &rows {
            let name = text(row, "name")?;
            if !names.contains(&name) || !found.insert(name) {
                return Err(invalid_data());
            }
        }
        if !found.is_empty() && found.len() != STATISTICS.len() {
            return Err(invalid_data());
        }
        Ok(Self { spilled_pages: !found.is_empty() })
    }

    pub fn supports(&self, metric: CachedRuntimeMetric) -> bool {
        metric.is_required() || self.spilled_pages
    }
}
