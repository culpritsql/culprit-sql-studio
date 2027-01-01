//! Columns of the catalog that not every server has, or that a login may not read. One question before a list tells which
//! of them its statements may name. A statement that found it out for itself spent more time on that than on its rows.
use crate::catalog::visibility::code;
use crate::rights::HAS_DEFINITION;
use crate::row::{NativeRow, invalid_data, optional_boolean, optional_integer, optional_text, text};
use crate::session::{ReadError, SqlServerSession};
use culprit_model::Result;
use culprit_mssql_portable::reports::catalog::MssqlCatalogAvailability;
use std::collections::BTreeMap;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

/// The releases that still get fixes: 2017, 2019, 2022 and 2025.
const RELEASES: [i64; 4] = [14, 15, 16, 17];
/// Azure SQL Database and Managed Instance. They have the columns of the newest version, whatever number they say.
const ALWAYS_NEWEST: [i64; 2] = [5, 8];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OptionalColumn {
    pub view: &'static str,
    pub name: &'static str,
    /// As a statement writes it, for the value that stands in for a column that it may not name.
    pub kind: &'static str,
    /// The first version with it.
    pub since: i64,
    /// Whether a service in Azure may have it. Otherwise only its version counts.
    pub in_azure: bool,
}

impl OptionalColumn {
    pub const fn new(view: &'static str, name: &'static str, kind: &'static str, since: i64) -> Self {
        Self { view, name, kind, since, in_azure: true }
    }

    pub const fn only_by_version(self) -> Self {
        Self { in_azure: false, ..self }
    }

    /// What stands in the place of a column that a statement may not name.
    pub fn absent(self) -> String {
        format!("CAST(NULL AS {})", self.kind)
    }

    fn native_type(self) -> &'static str {
        self.kind.split_once('(').map_or(self.kind, |(name, _)| name)
    }
}

/// What the server says about one of them.
struct Fact {
    may_read_view: Option<bool>,
    may_read_column: Option<bool>,
    native_type: Option<String>,
}

/// What this server lets the login read.
pub struct OptionalColumns {
    metadata_visible: Option<bool>,
    major: Option<i64>,
    edition: Option<i64>,
    facts: BTreeMap<(String, String), Fact>,
}

impl OptionalColumns {
    /// One row for each column, whether the server has it or not. In Azure the names of the catalog may have another
    /// collation than the database, so the comparison names one.
    pub fn sql(columns: &[OptionalColumn]) -> String {
        let listed = columns.iter().map(|OptionalColumn { view, name, .. }| {
            format!(
                "(N'{view}',N'{name}',OBJECT_ID(N'{view}'),HAS_PERMS_BY_NAME(N'{view}',N'OBJECT',N'SELECT'),HAS_PERMS_BY_NAME(N'{view}',N'OBJECT',N'SELECT',N'{name}',N'COLUMN'))"
            )
        });
        format!(
            "SELECT {HAS_DEFINITION} AS metadata_visibility,
 TRY_CONVERT(int,SERVERPROPERTY('ProductMajorVersion')) AS product_major,TRY_CONVERT(int,SERVERPROPERTY('EngineEdition')) AS engine_edition,
 v.view_name,v.column_name,v.may_read_view,v.may_read_column,TYPE_NAME(c.system_type_id) AS native_type
FROM (VALUES {}) v(view_name,column_name,view_id,may_read_view,may_read_column)
LEFT JOIN sys.system_columns c ON c.object_id=v.view_id AND c.name=v.column_name COLLATE Latin1_General_100_BIN2
OPTION(MAXDOP 1,LOOP JOIN)",
            listed.collect::<Vec<_>>().join(",\n ")
        )
    }

    pub async fn read<R: SqlServerSession>(reader: &mut R, columns: &[OptionalColumn]) -> Result<Self> {
        let rows = reader.query(&Self::sql(columns), vec![], columns.len() + 1).await.map_err(ReadError::into_error)?;
        let found = Self::decode(&rows)?;
        let all_answered = columns.iter().all(|column| found.fact(*column).is_some());
        (all_answered && rows.len() == columns.len()).then_some(found).ok_or_else(invalid_data)
    }

    pub(crate) fn decode(rows: &[NativeRow]) -> Result<Self> {
        let first = rows.first().ok_or_else(invalid_data)?;
        let mut facts = BTreeMap::new();
        for row in rows {
            let fact = Fact {
                may_read_view: optional_boolean(row, "may_read_view")?,
                may_read_column: optional_boolean(row, "may_read_column")?,
                native_type: optional_text(row, "native_type")?,
            };
            facts.insert((text(row, "view_name")?, text(row, "column_name")?), fact);
        }
        Ok(Self {
            metadata_visible: optional_boolean(first, "metadata_visibility")?,
            major: optional_integer(first, "product_major")?,
            edition: optional_integer(first, "engine_edition")?,
            facts,
        })
    }

    /// As a server of this version answers a login with every right.
    pub fn of_release(major: i64, columns: impl IntoIterator<Item = OptionalColumn>) -> Self {
        let fact = |column: OptionalColumn| Fact {
            may_read_view: Some(true),
            may_read_column: Some(true),
            native_type: (major >= column.since).then(|| column.native_type().to_owned()),
        };
        let facts = columns
            .into_iter()
            .map(|column| ((column.view.to_owned(), column.name.to_owned()), fact(column)))
            .collect();
        Self { metadata_visible: Some(true), major: Some(major), edition: Some(3), facts }
    }

    /// The same for each release that has other ones of them than the release before it.
    pub fn of_releases(columns: &[OptionalColumn]) -> Vec<Self> {
        let first_with_a_new_one =
            |major: &i64| *major == RELEASES[0] || columns.iter().any(|column| column.since == *major);
        let of_release = |major| Self::of_release(major, columns.iter().copied());
        RELEASES.into_iter().filter(first_with_a_new_one).map(of_release).collect()
    }

    fn fact(&self, column: OptionalColumn) -> Option<&Fact> {
        self.facts.get(&(column.view.to_owned(), column.name.to_owned()))
    }

    pub fn availability(&self, column: OptionalColumn) -> MssqlCatalogAvailability {
        use MssqlCatalogAvailability::{Available, PermissionDenied, Unknown, Unsupported};
        let Some(fact) = self.fact(column) else { return Unknown };
        if self.metadata_visible == Some(false) || fact.may_read_view == Some(false) {
            return PermissionDenied;
        }
        let (Some(true), Some(major), Some(edition), Some(true)) =
            (self.metadata_visible, self.major, self.edition, fact.may_read_view)
        else {
            return Unknown;
        };
        if major < column.since && !(column.in_azure && ALWAYS_NEWEST.contains(&edition)) {
            return Unsupported;
        }
        match (fact.native_type.as_deref(), fact.may_read_column) {
            (None, _) => Unsupported,
            (Some(found), _) if found != column.native_type() => Unknown,
            (_, Some(true)) => Available,
            (_, Some(false)) => PermissionDenied,
            (_, None) => Unknown,
        }
    }

    /// For what needs all of them.
    pub fn availability_of_all(&self, columns: &[OptionalColumn]) -> MssqlCatalogAvailability {
        use MssqlCatalogAvailability::{Available, PermissionDenied, Unknown, Unsupported};
        let all: Vec<_> = columns.iter().map(|column| self.availability(*column)).collect();
        [PermissionDenied, Unknown, Unsupported].into_iter().find(|gap| all.contains(gap)).unwrap_or(Available)
    }

    /// The column, or a NULL of its type in its place.
    pub fn value(&self, column: OptionalColumn, alias: &str) -> String {
        match self.availability(column) {
            MssqlCatalogAvailability::Available => format!("{alias}.{}", column.name),
            _ => column.absent(),
        }
    }

    /// The code that says why a value is missing.
    pub fn code(&self, column: OptionalColumn) -> u8 {
        code(self.availability(column))
    }
}

#[cfg(test)]
mod tests;
