//! Requests that wait until their client takes its rows.
use culprit_model::{ClientName, NativeIdentity, identity::valid_activity_label, plan::ActivityClient};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// The wait for one client. A server doesn't say that a client has stopped. Its requests are recognized by what they have
/// in common.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ClientWait {
    /// What the server calls it. Only its engine knows which of its waits is the one for a client.
    pub wait_type: String,
    pub client: KnownClient,
}

/// Whose requests they are.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum KnownClient {
    /// See [`ActivityClient::program`]. It can have many statements open at once, so none of them is a part of it.
    Program { login: ClientName, application: ClientName },
    /// The server doesn't name the application. All of these requests run the same statement.
    Statement { id: NativeIdentity },
}

impl ClientWait {
    pub fn is_valid(&self) -> bool {
        valid_activity_label(&self.wait_type) && self.client.is_valid()
    }
}

impl KnownClient {
    /// `None` if a request says neither, because nothing then shows that another one has the same client.
    pub fn of(client: Option<&ActivityClient>, statement: Option<&NativeIdentity>) -> Option<Self> {
        let program = client.and_then(ActivityClient::program);
        let program = program
            .map(|(login, application)| Self::Program { login: login.shown(), application: application.shown() });
        program.or_else(|| Some(Self::Statement { id: statement?.clone() }))
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Program { login, application } => {
                let named =
                    ActivityClient { application: Some(application.clone()), user: Some(login.clone()), host: None };
                named.is_valid() && named.program().is_some()
            }
            Self::Statement { id } => id.is_valid(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(user: &str, application: &str, host: &str) -> ActivityClient {
        let name = |name: &str| (!name.is_empty()).then(|| name.into());
        ActivityClient { application: name(application), user: name(user), host: name(host) }
    }

    #[test]
    fn a_client_is_its_login_and_its_application_on_whatever_host_and_whatever_it_runs() {
        let of = |client: &ActivityClient, statement: &str| {
            KnownClient::of(Some(client), Some(&NativeIdentity::new(statement))).unwrap()
        };
        let shop = of(&client("shop", "shop-api", "app-1"), "A");
        assert_eq!(shop, of(&client("shop", "shop-api", "app-2"), "B"));
        for other in [client("jobs", "shop-api", "app-1"), client("shop", "reports", "app-1")] {
            assert_ne!(shop, of(&other, "A"));
        }
    }

    #[test]
    fn without_an_application_the_same_statement_is_the_same_client_and_without_both_nobody_is() {
        let (one, other) = (NativeIdentity::new("A"), NativeIdentity::new("B"));
        for unnamed in [None, Some(client("shop", "", "app-1")), Some(client("", "shop-api", "app-1"))] {
            let of = |statement| KnownClient::of(unnamed.as_ref(), statement);
            assert_eq!(of(Some(&one)), Some(KnownClient::Statement { id: one.clone() }));
            assert_ne!(of(Some(&one)), of(Some(&other)));
            assert_eq!(of(None), None);
        }
    }

    #[test]
    fn a_wait_for_a_client_needs_the_name_of_the_wait_and_of_the_client() {
        let known = KnownClient::of(Some(&client("shop", "shop-api", "")), None).unwrap();
        let wait = ClientWait { wait_type: "SENDS_ROWS".into(), client: known };
        assert!(wait.is_valid());
        assert!(!ClientWait { wait_type: String::new(), ..wait.clone() }.is_valid());
        let nobody = KnownClient::Program { login: "shop".into(), application: "".into() };
        assert!(!ClientWait { client: nobody, ..wait }.is_valid());
    }
}
