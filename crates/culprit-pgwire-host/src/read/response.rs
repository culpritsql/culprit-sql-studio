//! Closed response modes of the same native read owner. Values never become interpolated SQL.
use super::*;
use tokio_postgres::{
    SimpleQueryRow,
    types::{FromSql, Type},
};

pub(super) enum ReadRows {
    Text(Vec<Row>),
    Native(Vec<tokio_postgres::Row>),
}
pub(super) enum ReadRow {
    Text(SimpleQueryRow),
    Native(tokio_postgres::Row),
}
pub(super) enum ReadOutput {
    Text(RowOutput<Row>),
    Native(RowOutput<tokio_postgres::Row>),
}
impl ReadOutput {
    pub(super) fn retention_control(&self) -> culprit_driver_stream::RetentionControl {
        match self {
            Self::Text(output) => output.retention_control(),
            Self::Native(output) => output.retention_control(),
        }
    }
    pub(super) fn discard(&mut self) {
        match self {
            Self::Text(output) => output.discard(),
            Self::Native(output) => output.discard(),
        }
    }
    pub(super) fn discarding(&self) -> bool {
        match self {
            Self::Text(output) => output.discarding(),
            Self::Native(output) => output.discarding(),
        }
    }
    pub(super) async fn push(&mut self, row: ReadRow, bytes: usize) -> Result<()> {
        match (self, row) {
            (Self::Text(output), ReadRow::Text(row)) => {
                output.push(culprit_pgwire::rows::from_native(row), bytes).await
            }
            (Self::Native(output), ReadRow::Native(row)) => output.push(row, bytes).await,
            (Self::Text(output), ReadRow::Native(row)) => output.push(project_text_row(&row)?, bytes).await,
            _ => Err(CollectionStop::InvalidPage.error()),
        }
    }
    pub(super) async fn finish(self) -> ReadRows {
        match self {
            Self::Text(output) => ReadRows::Text(output.finish().await),
            Self::Native(output) => ReadRows::Native(output.finish().await),
        }
    }
}
impl ReadRow {
    pub(super) fn value_bytes(&self) -> Result<usize> {
        match self {
            Self::Text(row) => (0..row.len()).try_fold(0usize, |sum, index| {
                sum.checked_add(row.get(index).map_or(0, str::len)).ok_or_else(|| CollectionStop::ByteLimit.error())
            }),
            Self::Native(row) => native_value_bytes(row),
        }
    }
}
// Only payload length is inspected here. The original native Row and its existing typed decoder are unchanged.
struct NativeBytes<'a>(&'a [u8]);
impl<'a> FromSql<'a> for NativeBytes<'a> {
    fn from_sql(_kind: &Type, bytes: &'a [u8]) -> std::result::Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self(bytes))
    }
    fn accepts(_kind: &Type) -> bool {
        true
    }
}

fn native_value_bytes(row: &tokio_postgres::Row) -> Result<usize> {
    (0..row.len()).try_fold(0usize, |sum, index| {
        let bytes = row.try_get::<_, Option<NativeBytes<'_>>>(index).map_err(crate::connect::map_read_error)?;
        sum.checked_add(bytes.map_or(0, |value| value.0.len())).ok_or_else(|| CollectionStop::ByteLimit.error())
    })
}

pub(crate) async fn text_projection(
    stream: impl futures_util::Stream<Item = std::result::Result<tokio_postgres::Row, tokio_postgres::Error>>,
    limit: usize,
) -> Result<Vec<Row>> {
    use futures_util::TryStreamExt;
    tokio::pin!(stream);
    let mut budget = culprit_protocol::ReadBudget::new(limit, culprit_model::limits::MAX_RESULT_BYTES);
    let mut retained = Ok(Vec::new());
    while let Some(row) = stream.try_next().await.map_err(crate::connect::map_read_error)? {
        if let Ok(rows) = &mut retained {
            let item = budget
                .row_started()
                .and_then(|_| budget.charge_values(native_value_bytes(&row)?))
                .and_then(|_| project_text_row(&row));
            match item {
                Ok(row) => rows.push(row),
                Err(error) => retained = Err(error),
            }
        }
    }
    retained
}

pub(crate) fn project_text_row(row: &tokio_postgres::Row) -> Result<Row> {
    let columns = row
        .columns()
        .iter()
        .enumerate()
        .map(|(index, column)| {
            let kind = column.type_();
            let value = if *kind == Type::BOOL {
                row.try_get::<_, Option<bool>>(index)
                    .map(|value| value.map(|value| if value { "t" } else { "f" }.to_owned()))
            } else if *kind == Type::OID {
                row.try_get::<_, Option<u32>>(index).map(|value| value.map(|value| value.to_string()))
            } else if *kind == Type::FLOAT8 {
                row.try_get::<_, Option<f64>>(index).map(|value| value.map(|value| value.to_string()))
            } else {
                row.try_get::<_, Option<String>>(index)
            }
            .map_err(crate::connect::map_read_error)?;
            Ok((column.name().to_owned(), value))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(Row::from_fields(columns))
}
