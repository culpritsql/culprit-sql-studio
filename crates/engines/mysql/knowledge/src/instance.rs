//! MySQL server UUIDs and MariaDB server UIDs qualify different native instance identities.
use crate::{galera::MARIADB_SERVER_UID_NAMESPACE, invalid, reads::Flavor};
use culprit_model::{NativeIdentity, Result, SharedResourceIdentity, SharedResourceKind};

/// Decode the native member independently of a process/read; callers must retain their own native bounds.
pub fn resource(flavor: Flavor, value: &str) -> Result<SharedResourceIdentity> {
    let resource = match flavor {
        Flavor::Mysql => {
            let uuid = value.to_ascii_lowercase();
            if !valid_uuid(&uuid) {
                return Err(invalid());
            }
            SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("mysql-server").qualified("server_uuid", &uuid),
                native: NativeIdentity::new(uuid),
            }
        }
        Flavor::Mariadb => {
            if value.len() != 28
                || !value.ends_with('=')
                || !value[..27].bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            {
                return Err(invalid());
            }
            SharedResourceIdentity {
                engine: crate::ID,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE),
                native: NativeIdentity::new(value),
            }
        }
    };
    if !resource.is_valid() {
        return Err(invalid());
    }
    Ok(resource)
}

pub(crate) fn valid_uuid(uuid: &str) -> bool {
    uuid.len() == 36
        && uuid.bytes().any(|value| value.is_ascii_hexdigit() && value != b'0')
        && uuid.bytes().enumerate().all(|(offset, value)| {
            if matches!(offset, 8 | 13 | 18 | 23) { value == b'-' } else { value.is_ascii_hexdigit() }
        })
}

pub fn identifies(flavor: Flavor, member: &SharedResourceIdentity) -> bool {
    resource(flavor, &member.native.id).is_ok_and(|identity| &identity == member)
}
