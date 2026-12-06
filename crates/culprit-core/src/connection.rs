//! Connection inputs and routing shared with the native drivers.
pub use culprit_model::AuthKind;
pub use culprit_model::authentication_endpoint::{
    aws_iam_host_allowed, aws_region_valid, entra_host_allowed_for_suffixes,
};
pub use culprit_protocol::connection::{
    ConnectionAttempt, ConnectionEndpoint, ConnectionSpec, ConnectionTransport, SshConfig, expand_home,
    expand_home_with, is_local_host, transport_error,
};

#[cfg(test)]
mod tests {
    use super::{
        ConnectionAttempt, ConnectionEndpoint, ConnectionSpec, ConnectionTransport, SshConfig, aws_iam_host_allowed,
        entra_host_allowed_for_suffixes, expand_home, expand_home_with, is_local_host, transport_error,
    };

    use crate::{Error, ErrorCode, Result};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    #[test]
    fn expand_home_with_respects_home_empty_home_and_platform_fallback() {
        let custom = PathBuf::from("custom-home");
        assert_eq!(
            expand_home_with("~/shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            custom.join("shop.db")
        );
        assert_eq!(expand_home_with("~/shop.db", Some(OsString::from("")), || unreachable!()), Path::new("shop.db"));
        assert_eq!(
            expand_home_with("~/shop.db", None, || Some(PathBuf::from("platform-home"))),
            PathBuf::from("platform-home").join("shop.db")
        );
        assert_eq!(expand_home_with("~/shop.db", None, || None), Path::new("~/shop.db"));

        // Non-`~/` forms stay verbatim (including bare `~` and `~user/...`), and `..` after `~/` joins verbatim.
        assert_eq!(
            expand_home_with("shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            Path::new("shop.db")
        );
        assert_eq!(expand_home_with("~", Some(OsString::from("custom-home")), || unreachable!()), Path::new("~"));
        assert_eq!(
            expand_home_with("~alice/shop.db", Some(OsString::from("custom-home")), || unreachable!()),
            Path::new("~alice/shop.db")
        );
        assert_eq!(
            expand_home_with("~/../other.db", Some(OsString::from("custom-home")), || unreachable!()),
            custom.join("../other.db")
        );
        assert_eq!(expand_home("shop.db"), Path::new("shop.db"));
        assert_eq!(expand_home("~"), Path::new("~"));
    }

    struct Route;
    #[async_trait::async_trait]
    impl ConnectionTransport for Route {
        async fn endpoint(&self, _: &str, _: u16) -> Result<ConnectionEndpoint> {
            Ok(ConnectionEndpoint::new("127.0.0.1:15432".parse().unwrap()))
        }
    }
    impl ConnectionAttempt for Route {
        fn failure(&self) -> Option<Error> {
            Some(Error::new(ErrorCode::ConnectionFailed, "SSH host key is not trusted"))
        }
    }

    #[test]
    fn serialized_input_cannot_supply_a_forwarding_owner_or_credentials() {
        let loaded: ConnectionSpec = serde_json::from_value(serde_json::json!({
            "engine": null, "host": "db.example.com", "database": null, "auth": "password",
            "environment": "development", "options": {}, "transport": {"address": "other.example:1234"},
            "password": "injected-password", "token": "injected-token"
        }))
        .unwrap();
        assert!(loaded.transport.is_none() && loaded.password.is_none() && loaded.token.is_none());
    }

    #[test]
    fn an_unresolved_ssh_route_cannot_fall_back_to_a_direct_connection() {
        let spec = ConnectionSpec {
            ssh: Some(SshConfig { destination: "bastion".into(), port: None, identity_file: None }),
            ..Default::default()
        };
        assert!(spec.check_transport().is_err());
        assert!(ConnectionSpec { transport: Some(Arc::new(Route)), ..spec }.check_transport().is_ok());
    }

    #[test]
    fn ssh_error_does_not_replace_a_database_authentication_rejection() {
        let endpoint =
            ConnectionEndpoint { address: "127.0.0.1:15432".parse().unwrap(), attempt: Some(Arc::new(Route)) };
        let auth = Error::new(ErrorCode::AuthFailed, "Database password rejected");
        assert_eq!(transport_error(Some(&endpoint), auth).code, ErrorCode::AuthFailed);
        let closed = Error::new(ErrorCode::ConnectionFailed, "Connection closed");
        assert_eq!(transport_error(Some(&endpoint), closed).message, "SSH host key is not trusted");
    }

    #[test]
    fn entra_tokens_only_go_to_azure_database_hosts() {
        let roster = culprit_portable_roster::builtin_roster();
        let allowed = |engine, host| {
            let suffixes = roster.require(&engine).unwrap().spec().entra_allowed_host_suffixes();
            entra_host_allowed_for_suffixes(host, suffixes)
        };
        assert!(allowed(crate::engine_ids::MSSQL, "shop.database.windows.net"));
        assert!(allowed(crate::engine_ids::MSSQL, "tr5.westeurope1-a.worker.database.windows.net."));
        assert!(!allowed(crate::engine_ids::MSSQL, "database.windows.net"));
        assert!(!allowed(crate::engine_ids::MSSQL, "shop.database.windows.net.attacker.example"));
        assert!(!allowed(crate::engine_ids::MSSQL, "evil-database.windows.net.example.com"));
        assert!(!allowed(crate::engine_ids::MSSQL, "127.0.0.1"));
        assert!(allowed(crate::engine_ids::POSTGRES, "shop.postgres.database.azure.com"));
        assert!(!allowed(crate::engine_ids::POSTGRES, "shop.database.windows.net"));
        assert!(allowed(crate::engine_ids::MYSQL, "shop.mysql.database.azure.com"));
        assert!(!allowed(crate::engine_ids::MYSQL, "shop.postgres.database.azure.com"));
    }

    #[test]
    fn only_loopback_is_local() {
        for host in
            ["localhost", "127.0.0.1", "127.8.0.1", "::1", "[::1]", "api.localhost", "/var/run/mysqld/mysqld.sock"]
        {
            assert!(is_local_host(host), "{host}");
        }
        for host in ["db.example.com", "10.0.0.5", "192.168.1.10", "localhost.example.com", "0.0.0.0"] {
            assert!(!is_local_host(host), "{host}");
        }
    }

    #[test]
    fn iam_tokens_only_go_to_rds_hosts() {
        assert!(aws_iam_host_allowed("shop.abc123.us-east-1.rds.amazonaws.com"));
        assert!(aws_iam_host_allowed("shop.cluster-ro-abc123.eu-central-1.rds.amazonaws.com."));
        assert!(aws_iam_host_allowed("shop.abc123.cn-north-1.rds.amazonaws.com.cn"));
        assert!(!aws_iam_host_allowed("rds.amazonaws.com"));
        assert!(!aws_iam_host_allowed("shop.rds.amazonaws.com.attacker.example"));
        assert!(!aws_iam_host_allowed("evilrds.amazonaws.com.example"));
        assert!(!aws_iam_host_allowed("shop.database.windows.net"));
    }
}
