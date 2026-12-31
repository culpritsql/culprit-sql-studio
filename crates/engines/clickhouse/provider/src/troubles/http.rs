//! One statement after another over a connection, as ClickHouse takes them.
//! <https://clickhouse.com/docs/interfaces/http>
use serde_json::{Value, json};
use std::{collections::BTreeMap, io};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufStream},
    net::TcpStream,
};

const SYNTAX_ERROR: u32 = 62;

pub(super) struct Statement {
    pub(super) sql: String,
    /// The settings, and with `param_` in front of its name each value of the statement.
    parameters: BTreeMap<String, String>,
}

impl Statement {
    pub(super) fn setting(&self, name: &str) -> &str {
        self.parameters.get(name).map_or("", String::as_str)
    }

    pub(super) fn value(&self, name: &str) -> &str {
        self.setting(&format!("param_{name}"))
    }

    pub(super) fn values(&self) -> BTreeMap<String, String> {
        let values = self.parameters.iter().filter_map(|(name, value)| Some((name.strip_prefix("param_")?, value)));
        values.map(|(name, value)| (name.to_owned(), value.clone())).collect()
    }
}

/// `answer` gives no rows for a statement that nobody has an answer to.
pub(super) async fn serve(
    socket: TcpStream,
    answer: impl Fn(&Statement) -> Option<Vec<Value>> + Send,
) -> io::Result<()> {
    let mut wire = BufStream::new(socket);
    while let Some(statement) = asked(&mut wire).await? {
        let id = statement.setting("query_id");
        let (status, refused, body) = match answer(&statement) {
            Some(rows) => ("200 OK", String::new(), json!({ "rows": rows.len(), "data": rows }).to_string()),
            None => {
                let code = format!("X-ClickHouse-Exception-Code: {SYNTAX_ERROR}\r\n");
                ("400 Bad Request", code, format!("Code: {SYNTAX_ERROR}. DB::Exception: Syntax error"))
            }
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nX-ClickHouse-Query-Id: {id}\r\n{refused}Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        wire.write_all(head.as_bytes()).await?;
        wire.write_all(body.as_bytes()).await?;
        wire.flush().await?;
    }
    Ok(())
}

/// `None` when the client has left.
async fn asked(wire: &mut BufStream<TcpStream>) -> io::Result<Option<Statement>> {
    let mut request = String::new();
    if wire.read_line(&mut request).await? == 0 {
        return Ok(None);
    }
    let target = request.split(' ').nth(1).unwrap_or_default();
    let query = target.split_once('?').map_or("", |(_, query)| query);
    let pairs = query.split('&').filter_map(|pair| pair.split_once('='));
    let parameters = pairs.map(|(name, value)| (decoded(name), decoded(value))).collect();
    let mut length = 0;
    loop {
        let mut line = String::new();
        if wire.read_line(&mut line).await? <= "\r\n".len() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().map_err(io::Error::other)?;
        }
    }
    let mut body = vec![0; length];
    wire.read_exact(&mut body).await?;
    Ok(Some(Statement { sql: String::from_utf8(body).map_err(io::Error::other)?, parameters }))
}

fn decoded(text: &str) -> String {
    let mut parts = text.split('%');
    let mut bytes = parts.next().unwrap_or_default().replace('+', " ").into_bytes();
    for part in parts {
        let (byte, rest) = part.split_at(2);
        bytes.push(u8::from_str_radix(byte, 16).unwrap());
        bytes.extend(rest.replace('+', " ").bytes());
    }
    String::from_utf8(bytes).unwrap()
}
