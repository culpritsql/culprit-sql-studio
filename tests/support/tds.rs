//! Minimal TDS peer for the provider's fake login and SQL-batch tests.
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub(crate) const DONE: [u8; 13] = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// The last answer of a request that the client asked to stop: SQL Server confirms that nothing runs any more.
// The provider's tests stop a request. The other tests that use this file don't.
#[allow(dead_code)]
pub(crate) const STOPPED: [u8; 13] = [0xfd, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub(crate) async fn packet(client: &mut TcpStream, expected: u8) -> Vec<u8> {
    let mut body = Vec::new();
    loop {
        let mut header = [0; 8];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], expected);
        let size = u16::from_be_bytes([header[2], header[3]]) as usize;
        let offset = body.len();
        body.resize(offset + size - header.len(), 0);
        client.read_exact(&mut body[offset..]).await.unwrap();
        if header[1] & 1 != 0 {
            return body;
        }
    }
}

pub(crate) async fn batch(client: &mut TcpStream) -> String {
    let bytes = packet(client, 0x01).await;
    let header = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let (pairs, remainder) = bytes[header..].as_chunks::<2>();
    assert!(remainder.is_empty(), "a TDS batch is UTF-16");
    let sql: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    String::from_utf16(&sql).unwrap()
}

pub(crate) async fn reply(client: &mut TcpStream, body: &[u8]) {
    let size = u16::try_from(8 + body.len()).unwrap().to_be_bytes();
    client.write_all(&[0x04, 1, size[0], size[1], 0, 0, 1, 0]).await.unwrap();
    client.write_all(body).await.unwrap();
}

pub(crate) fn rejection(code: u32, text: &str) -> Vec<u8> {
    let mut body = code.to_le_bytes().to_vec();
    body.extend([1, 14]); // Error state and severity.
    let message: Vec<u16> = text.encode_utf16().collect();
    body.extend(u16::try_from(message.len()).unwrap().to_le_bytes());
    body.extend(message.into_iter().flat_map(u16::to_le_bytes));
    body.extend([0; 6]); // Empty server/procedure names and line number.
    let mut tokens = vec![0xaa]; // TDS ERROR, followed by DONE with the error flag.
    tokens.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
    tokens.extend(body);
    let mut done = DONE;
    done[1] = 2;
    tokens.extend(done);
    tokens
}

pub(crate) async fn login(listener: &TcpListener) -> TcpStream {
    let (mut client, _) = listener.accept().await.unwrap();
    packet(&mut client, 0x12).await;
    // The loopback fixture explicitly negotiates no encryption.
    reply(&mut client, &[1, 0, 6, 0, 1, 0xff, 2]).await;
    packet(&mut client, 0x10).await;
    client
}
