//! The server's side of MySQL's protocol, as far as a test needs it: a login, and the result of a statement, whether it's
//! prepared or not. Whoever uses it says what the server answers.
use culprit_mysql_knowledge::reads::session::{Rec, Value};
use mysql_async::consts::{ColumnFlags, ColumnType};
use std::future::Future;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// What a server does with the statements of one session.
pub(crate) trait Session: Send {
    fn answer(
        &mut self,
        wire: &mut Wire,
        sql: &str,
        prepared: bool,
    ) -> impl Future<Output = std::io::Result<()>> + Send;
    /// Whether the connection is still there when the client asks to prepare this.
    fn prepares(&self, _sql: &str) -> bool {
        true
    }
}

pub(crate) async fn serve(socket: TcpStream, id: u32, version: &str, mut session: impl Session) -> std::io::Result<()> {
    let mut wire = Wire { socket, sequence: 0 };
    wire.greet(id, version).await?;
    wire.read().await?;
    wire.ok().await?;
    let mut prepared = String::new();
    loop {
        let command = wire.read().await?;
        let text = || String::from_utf8_lossy(&command[1..]).into_owned();
        match command[0] {
            0x01 => return Ok(()),
            0x03 => session.answer(&mut wire, &text(), false).await?,
            0x16 => {
                prepared = text();
                if !session.prepares(&prepared) {
                    return Ok(());
                }
                let parameters = prepared.matches('?').count() as u8;
                wire.write(&[0, 1, 0, 0, 0, 1, 0, parameters, 0, 0, 0, 0]).await?;
                if parameters > 0 {
                    wire.text_columns(&vec!["?"; parameters.into()]).await?;
                }
                wire.text_columns(&["value"]).await?;
            }
            0x17 => session.answer(&mut wire, &prepared, true).await?,
            0x19 => {}
            other => panic!("the scripted server doesn't know command {other:#x}"),
        }
    }
}

pub(crate) struct Wire {
    socket: TcpStream,
    sequence: u8,
}

impl Wire {
    async fn read(&mut self) -> std::io::Result<Vec<u8>> {
        let mut header = [0; 4];
        self.socket.read_exact(&mut header).await?;
        let mut payload = vec![0; u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize];
        self.socket.read_exact(&mut payload).await?;
        self.sequence = header[3].wrapping_add(1);
        Ok(payload)
    }
    pub(crate) async fn write(&mut self, payload: &[u8]) -> std::io::Result<()> {
        let mut packet = (payload.len() as u32).to_le_bytes();
        packet[3] = self.sequence;
        self.sequence = self.sequence.wrapping_add(1);
        self.socket.write_all(&packet).await?;
        self.socket.write_all(payload).await
    }
    pub(crate) async fn ok(&mut self) -> std::io::Result<()> {
        self.write(&[0, 0, 0, 2, 0, 0, 0]).await
    }
    async fn end(&mut self) -> std::io::Result<()> {
        self.write(&[0xfe, 0, 0, 2, 0]).await
    }
    pub(crate) async fn error(&mut self, code: u16) -> std::io::Result<()> {
        let mut packet = vec![0xff];
        packet.extend(code.to_le_bytes());
        packet.extend(b"#HY000scripted refusal");
        self.write(&packet).await
    }
    pub(crate) async fn text_columns(&mut self, names: &[&str]) -> std::io::Result<()> {
        for name in names {
            self.write(&column(name, TEXT)).await?;
        }
        self.end().await
    }
    /// One row holding one text value. A prepared statement's row has a binary header first.
    pub(crate) async fn text_row(&mut self, column: &str, value: Option<&str>, prepared: bool) -> std::io::Result<()> {
        self.open_row(column, value, prepared).await?;
        self.end().await
    }
    #[cfg(test)]
    pub(crate) async fn fields(&mut self, fields: &[(&str, &str)], prepared: bool) -> std::io::Result<()> {
        self.write(&[fields.len() as u8]).await?;
        self.text_columns(&fields.iter().map(|(name, _)| *name).collect::<Vec<_>>()).await?;
        let mut row = if prepared { vec![0; 1 + (fields.len() + 9) / 8] } else { Vec::new() };
        for (_, value) in fields {
            row.push(value.len() as u8);
            row.extend(value.as_bytes());
        }
        self.write(&row).await?;
        self.end().await
    }
    /// A result that goes on after this row.
    pub(crate) async fn open_row(&mut self, column: &str, value: Option<&str>, prepared: bool) -> std::io::Result<()> {
        self.write(&[1]).await?;
        self.text_columns(&[column]).await?;
        if let Some(value) = value {
            let mut row = if prepared { vec![0, 0] } else { Vec::new() };
            row.push(0xfc);
            row.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
            row.extend(value.as_bytes());
            self.write(&row).await?;
        }
        Ok(())
    }
    async fn greet(&mut self, id: u32, version: &str) -> std::io::Result<()> {
        const CAPABILITIES: u32 = 0x0008_a20b;
        let [low, middle, high, top] = CAPABILITIES.to_le_bytes();
        let mut packet = format!("\x0a{}-scripted\0", version).into_bytes();
        packet.extend(id.to_le_bytes());
        packet.extend(b"scramble\0");
        packet.extend([low, middle, 45, 2, 0, high, top, 21]);
        packet.extend([0; 10]);
        packet.extend(b"morescramble\0mysql_native_password\0");
        self.write(&packet).await
    }

    /// Everything that a script answers. A prepared statement's numbers aren't text.
    pub(crate) async fn rows(&mut self, rows: &[Rec], prepared: bool) -> std::io::Result<()> {
        let Some(first) = rows.first() else { return self.text_row("nothing", None, prepared).await };
        let columns: Vec<_> = first.cells().map(|(name, _)| name.to_owned()).collect();
        let kind_of = |name: &String| {
            let mut values =
                rows.iter().flat_map(Rec::cells).filter(|(column, _)| column == name).map(|(_, value)| value);
            values.find_map(column_type).unwrap_or(TEXT)
        };
        self.write(&[u8::try_from(columns.len()).unwrap()]).await?;
        for name in &columns {
            self.write(&column(name, kind_of(name))).await?;
        }
        self.end().await?;
        for row in rows {
            let values: Vec<_> = row.cells().map(|(_, value)| value).collect();
            assert_eq!(values.len(), columns.len(), "every row has the same columns");
            self.write(&if prepared { binary(&values) } else { text(&values) }).await?;
        }
        self.end().await
    }
}

/// A column's type and its flags.
type Kind = (ColumnType, ColumnFlags);
const TEXT: Kind = (ColumnType::MYSQL_TYPE_VAR_STRING, ColumnFlags::empty());

fn column(name: &str, (kind, flags): Kind) -> Vec<u8> {
    let mut packet = Vec::new();
    for part in ["def", "", "", "", name, ""] {
        packet.push(part.len() as u8);
        packet.extend(part.as_bytes());
    }
    packet.extend([0x0c, 45, 0, 0xff, 0xff, 0, 0, kind as u8]);
    packet.extend(flags.bits().to_le_bytes());
    packet.extend([0; 3]);
    packet
}

/// `None` if the value doesn't show it.
fn column_type(value: &Value) -> Option<Kind> {
    match value {
        Value::Null => None,
        Value::Int(_) => Some((ColumnType::MYSQL_TYPE_LONGLONG, ColumnFlags::empty())),
        Value::UInt(_) => Some((ColumnType::MYSQL_TYPE_LONGLONG, ColumnFlags::UNSIGNED_FLAG)),
        Value::Double(_) => Some((ColumnType::MYSQL_TYPE_DOUBLE, ColumnFlags::empty())),
        Value::Bytes(_) => Some(TEXT),
        other => panic!("no script has a {other:?} yet"),
    }
}

fn text(values: &[&Value]) -> Vec<u8> {
    let mut row = vec![];
    for value in values {
        match value {
            Value::Null => row.push(0xfb),
            Value::Bytes(bytes) => counted(&mut row, bytes),
            Value::Int(number) => counted(&mut row, number.to_string().as_bytes()),
            Value::UInt(number) => counted(&mut row, number.to_string().as_bytes()),
            Value::Double(number) => counted(&mut row, number.to_string().as_bytes()),
            other => panic!("no script has a {other:?} yet"),
        }
    }
    row
}

fn binary(values: &[&Value]) -> Vec<u8> {
    let mut row = vec![0; 1 + (values.len() + 9) / 8];
    for (at, value) in values.iter().enumerate() {
        match value {
            Value::Null => row[1 + (at + 2) / 8] |= 1 << ((at + 2) % 8),
            Value::Bytes(bytes) => counted(&mut row, bytes),
            Value::Int(number) => row.extend(number.to_le_bytes()),
            Value::UInt(number) => row.extend(number.to_le_bytes()),
            Value::Double(number) => row.extend(number.to_le_bytes()),
            other => panic!("no script has a {other:?} yet"),
        }
    }
    row
}

/// Bytes with their number in front.
fn counted(row: &mut Vec<u8>, bytes: &[u8]) {
    match u16::try_from(bytes.len()) {
        Ok(length @ 0..=250) => row.push(length as u8),
        Ok(length) => {
            row.push(0xfc);
            row.extend(length.to_le_bytes());
        }
        Err(_) => {
            row.push(0xfd);
            row.extend(&u32::try_from(bytes.len()).unwrap().to_le_bytes()[..3]);
        }
    }
    row.extend(bytes);
}
