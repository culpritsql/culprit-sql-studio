//! Bounded result display. Writes are drained through command completion so truncation cannot hide a late error
//! or report a committed write before PostgreSQL finishes it.
use culprit_core::{
    Result, ResultSet,
    format::digits,
    limits::{MAX_RESULT_ROWS, ResultBudget, row_bytes},
    t,
};
use futures_util::TryStreamExt;
use serde_json::Value;
use tokio_postgres::{Client, SimpleQueryMessage, types::Type};

use crate::connect::map_error;

pub const MAX_ROWS: usize = MAX_RESULT_ROWS;

pub fn json_value(text: Option<String>, kind: Option<&Type>) -> Value {
    let Some(text) = text else { return Value::Null };
    match kind {
        Some(t) if *t == Type::BOOL => Value::Bool(text == "t"),
        Some(t) if [Type::INT2, Type::INT4, Type::INT8, Type::OID].contains(t) => {
            text.parse::<i64>().map(Value::from).unwrap_or(Value::String(text))
        }
        Some(t) if [Type::FLOAT4, Type::FLOAT8].contains(t) => text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or(Value::String(text)),
        _ => Value::String(text),
    }
}

pub async fn collect(
    client: &Client,
    sql: &str,
    columns: Vec<String>,
    types: &[Type],
    limit: usize,
) -> Result<ResultSet> {
    let stream = client.simple_query_raw(sql).await.map_err(map_error)?;
    futures_util::pin_mut!(stream);
    let mut budget = ResultBudget::new(limit);
    let mut rows = Vec::new();
    let mut affected = 0;
    while let Some(message) = stream.try_next().await.map_err(map_error)? {
        match message {
            SimpleQueryMessage::Row(row) => {
                if budget.truncated() {
                    continue;
                }
                let values = (0..columns.len())
                    .map(|i| row.try_get(i))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(map_error)?;
                let size = row_bytes(values.len(), values.iter().map(|v| v.map_or(0, str::len)).sum());
                if !budget.retain(size) {
                    continue;
                }
                rows.push(
                    values
                        .into_iter()
                        .enumerate()
                        .map(|(i, v)| json_value(v.map(str::to_string), types.get(i)))
                        .collect(),
                );
            }
            SimpleQueryMessage::CommandComplete(count) => affected = count,
            _ => {}
        }
    }
    let count = if columns.is_empty() { affected } else { rows.len() as u64 };
    let message = match budget.notice() {
        Some(notice) => {
            t!("provider.postgres.result.rows_limited", n = count, count = digits(count.to_string()), notice = notice)
        }
        None => t!("provider.postgres.result.rows", n = count, count = digits(count.to_string())),
    };
    Ok(ResultSet { columns, rows, truncated: budget.truncated(), elapsed_ms: 0.0, messages: vec![message] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::limits::MAX_RESULT_BYTES as MAX_BYTES;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn message(socket: &mut tokio::io::DuplexStream, tag: u8, body: &[u8]) {
        socket.write_u8(tag).await.unwrap();
        socket.write_u32((body.len() + 4) as u32).await.unwrap();
        socket.write_all(body).await.unwrap();
    }

    // A protocol peer exercises the real streaming driver without needing a live database or executing SQL.
    async fn connected_peer() -> (Client, tokio::task::JoinHandle<()>, tokio::io::DuplexStream) {
        let (client_io, mut socket) = tokio::io::duplex(64 * 1024);
        let startup = async {
            let length = socket.read_u32().await.unwrap() as usize;
            socket.read_exact(&mut vec![0; length - 4]).await.unwrap();
            message(&mut socket, b'R', &0u32.to_be_bytes()).await;
            message(&mut socket, b'Z', b"I").await;
        };
        let mut config = tokio_postgres::Config::new();
        config.user("test").ssl_mode(tokio_postgres::config::SslMode::Disable);
        let (connected, ()) = tokio::join!(config.connect_raw(client_io, tokio_postgres::NoTls), startup);
        let (client, connection) = connected.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        (client, driver, socket)
    }

    async fn peer(values: Vec<String>, late_error: bool) -> (Client, tokio::task::JoinHandle<()>) {
        let (client, _driver, mut socket) = connected_peer().await;
        let server = tokio::spawn(async move {
            assert_eq!(socket.read_u8().await.unwrap(), b'Q');
            let length = socket.read_u32().await.unwrap() as usize;
            let mut query = vec![0; length - 4];
            socket.read_exact(&mut query).await.unwrap();
            let mut description = vec![0, 1, b'v', 0];
            description.extend_from_slice(&[0; 6]); // table and attribute
            description.extend_from_slice(&25u32.to_be_bytes()); // text
            description.extend_from_slice(&[255; 6]); // variable length and type modifier
            description.extend_from_slice(&[0; 2]); // text format
            message(&mut socket, b'T', &description).await;
            let count = values.len();
            for value in values {
                let mut body = vec![0, 1];
                body.extend_from_slice(&(value.len() as u32).to_be_bytes());
                body.extend_from_slice(value.as_bytes());
                message(&mut socket, b'D', &body).await;
            }
            if late_error {
                let query = std::str::from_utf8(query.strip_suffix(&[0]).unwrap()).unwrap();
                let marker = query.split_once('\'').unwrap().1.split_once('\'').unwrap().0;
                let error = format!("SERROR\0CXX000\0Mlate failure: {marker}\0Dvalue: {marker}\0Hcheck: {marker}\0\0");
                message(&mut socket, b'E', error.as_bytes()).await;
            } else {
                message(&mut socket, b'C', format!("SELECT {count}\0").as_bytes()).await;
            }
            message(&mut socket, b'Z', b"I").await;
        });
        (client, server)
    }

    #[tokio::test]
    async fn abandoning_an_in_flight_read_fences_the_connection_even_during_finish() {
        use crate::connect::{ObservedSession, SettledClient};

        for finishing in [false, true] {
            let (client, connection, mut socket) = connected_peer().await;
            let fence = culprit_read::ReadFence::default();
            let client = SettledClient::from_observed(ObservedSession {
                client,
                notices: Default::default(),
                connection,
                fence: fence.clone(),
            });
            let mut query = Box::pin(client.simple_query("SELECT 1"));
            // Confirm the query reached the peer before dropping the caller without its response.
            tokio::select! {
                result = &mut query => panic!("query returned before the peer replied: {result:?}"),
                tag = socket.read_u8() => assert_eq!(tag.unwrap(), b'Q'),
            }
            drop(query);
            assert!(fence.ensure_available().is_ok());
            if finishing {
                let mut finish = Box::pin(client.finish(Ok(())));
                assert!(futures_util::poll!(&mut finish).is_pending());
                drop(finish);
            } else {
                drop(client);
            }
            assert!(fence.ensure_available().is_err());
        }
    }

    #[tokio::test]
    async fn display_limits_do_not_skip_command_completion_or_late_errors() {
        const MARKER: &str = "private_value_canary";
        for late_error in [false, true] {
            let (client, server) = peer((0..100).map(|i| i.to_string()).collect(), late_error).await;
            let sql = format!("SELECT v WHERE v::text = '{MARKER}'");
            let result = collect(&client, &sql, vec!["v".into()], &[Type::INT8], 1).await;
            if late_error {
                let error = result.unwrap_err();
                assert_eq!(error.code, culprit_core::ErrorCode::QueryFailed);
                assert!(!error.to_string().contains(MARKER));
                assert!(!format!("{error:?}").contains(MARKER));
                assert!(!serde_json::to_string(&error).unwrap().contains(MARKER));
                assert!(error.hint.is_none());
                assert_eq!(
                    culprit_core::error::local_operation_error_detail(&error).unwrap().matches(MARKER).count(),
                    3
                );
                assert!(culprit_core::error::local_operation_error_detail(&error.clone()).is_none());
            } else {
                let result = result.unwrap();
                assert_eq!(result.rows, vec![vec![Value::from(0)]]);
                assert!(result.truncated);
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_single_large_value_cannot_exceed_the_display_budget() {
        let (client, server) = peer(vec!["x".repeat(MAX_BYTES + 1)], false).await;
        let result = collect(&client, "SELECT v", vec!["v".into()], &[Type::TEXT], 100).await.unwrap();
        assert!(result.rows.is_empty() && result.truncated);
        assert!(result.messages[0].contains("8 MiB"));
        server.await.unwrap();
    }

    // How many rows a result has, word for word.
    #[tokio::test]
    async fn row_counts_in_english() {
        for (values, limit, said) in [
            (1, 100, "1 row"),
            (3, 100, "3 rows"),
            (0, 100, "0 rows"),
            (3, 2, "2 rows (stopped at 2)"),
            (3, 1, "1 row (stopped at 1)"),
        ] {
            let (client, server) = peer((0..values).map(|i| i.to_string()).collect(), false).await;
            let result = collect(&client, "SELECT v", vec!["v".into()], &[Type::INT8], limit).await.unwrap();
            assert_eq!(result.messages, [said]);
            server.await.unwrap();
        }
    }
}
