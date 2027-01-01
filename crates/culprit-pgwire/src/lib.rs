//! PostgreSQL wire transport. The provider supplies the route, TLS requirements and statement suffix.

mod login;
pub mod rows;
pub mod tls;
mod transport;

pub use transport::{
    Login, ObservedSession, Outcome, READY_AFTER_ERROR, Response, SettledClient, StopRequest, WireClient, cancel,
    connect, send_read,
};

#[cfg(any(test, feature = "native-test-support"))]
pub mod scripted_server;
#[cfg(any(test, feature = "native-test-support"))]
pub mod wire_fixture;
