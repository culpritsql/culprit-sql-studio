//! A client that asks for rows and then stops reading them, for the tests of everybody who has such a server.

/// The buffers between a server and its client go on filling after the client has stopped. A server that gets rid of all its
/// rows that way is done, and no longer waits for anybody. So a test that needs it to wait asks for at least this many bytes.
///
/// Through the published port of a container the rows go over two connections. On each of them a current Linux lets the receiver
/// take up to 32 MiB (`net.ipv4.tcp_rmem`) and the sender keep up to 4 MiB (`net.ipv4.tcp_wmem`), which is 72 MiB together.
const MORE_THAN_BUFFERS_HOLD: u64 = 256 * 1024 * 1024;

/// The bytes that each of `rows` needs, so that they can't all disappear in the buffers.
pub const fn row_bytes(rows: u32) -> u32 {
    MORE_THAN_BUFFERS_HOLD.div_ceil(rows as u64) as u32
}

#[cfg(test)]
#[test]
fn the_rows_together_are_more_than_the_buffers_hold() {
    for rows in [1, 500, 4_096, 10_000] {
        assert!(u64::from(rows) * u64::from(row_bytes(rows)) >= MORE_THAN_BUFFERS_HOLD, "{rows}");
    }
}
