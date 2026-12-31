//! SQL Server's page coordinates remain independent of its mutable diagnostic latch fields.
use super::*;

const MAX_DECIMAL_DIGITS: usize = 10;
const MAX_DIAGNOSTIC_COUNTER_DIGITS: usize = 20;
const POINTER_HEX_DIGITS: usize = 16;
const PAGES_OF_A_PFS_PAGE: u32 = 8_088;
const PAGES_OF_A_GAM_PAGE: u32 = 511_232;

impl PageWaitAddress {
    /// Writer and holder follow-ups require the original memory wait and the local
    /// catalog mapping to identify the same page. Unresolved samples remain evidence.
    pub fn matches_focused_target(&self, resource: &ObservedWaitResource, target: &MappedPageTarget) -> bool {
        self.is_of(resource) && self.matches_header(&target.header) && target.is_identified()
    }

    /// Whether this is the page in memory that somebody waits for.
    pub fn is_of(&self, resource: &ObservedWaitResource) -> bool {
        resource.is_valid()
            && resource.kind == WaitResourceKind::MemoryPage
            && Self::parse_sql_server_resource(&resource.native.id) == Some(*self)
    }

    /// Only the coordinates identify the physical page within its separately qualified native source.
    /// Diagnostic task addresses and flags are syntax, never holder, generation or absence evidence.
    pub fn parse_sql_server_resource(native: &str) -> Option<Self> {
        if !valid_key(native) || !native.is_ascii() {
            return None;
        }
        let coordinates = match native.split_once(" (LATCH ") {
            Some((coordinates, diagnostic)) => {
                if !valid_latch_diagnostic(diagnostic) {
                    return None;
                }
                coordinates
            }
            None => native,
        };
        let mut parts = coordinates.split(':');
        let database_id = decimal(parts.next()?, i16::MAX as u32).filter(|value| *value > 0)?;
        let file_id = decimal(parts.next()?, i32::MAX as u32).filter(|value| *value > 0)?;
        let page_id = decimal(parts.next()?, i32::MAX as u32)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self { database_id, file_id, page_id })
    }
}

/// What a page is that records the free space of its data file. Such pages lie at the same place in every file, so the
/// number is enough and nobody has to read the page. Microsoft gives the interval of GAM and SGAM pages only as about
/// 64,000 extents. On SQL Server 2022 the second pair was at 511,232 and 511,233.
/// https://learn.microsoft.com/sql/relational-databases/pages-and-extents-architecture-guide#gam-and-pfs-intervals
pub fn space_page(page_id: u32) -> Option<PageWaitTargetKind> {
    match page_id {
        0 => None,
        2 => Some(PageWaitTargetKind::Gam),
        3 => Some(PageWaitTargetKind::Sgam),
        page if page == 1 || page.is_multiple_of(PAGES_OF_A_PFS_PAGE) => Some(PageWaitTargetKind::Pfs),
        page => match page % PAGES_OF_A_GAM_PAGE {
            0 => Some(PageWaitTargetKind::Gam),
            1 => Some(PageWaitTargetKind::Sgam),
            _ => None,
        },
    }
}

/// Physical coordinates only. Native qualifier equality preserves provenance; callers still own
/// source/member/epoch, request and point-clock qualification. Unsupported text never falls back to equality.
pub fn same_sql_server_page(resource: &ObservedWaitResource, other: &ObservedWaitResource) -> bool {
    resource.is_valid()
        && other.is_valid()
        && matches!(resource.kind, WaitResourceKind::MemoryPage | WaitResourceKind::PageIo)
        && resource.kind == other.kind
        && resource.native.qualifiers == other.native.qualifiers
        && PageWaitAddress::parse_sql_server_resource(&resource.native.id)
            .zip(PageWaitAddress::parse_sql_server_resource(&other.native.id))
            .is_some_and(|(left, right)| left == right)
}

fn decimal(value: &str, maximum: u32) -> Option<u32> {
    if value.is_empty() || value.len() > MAX_DECIMAL_DIGITS || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().filter(|value| *value <= maximum)
}

fn valid_latch_diagnostic(value: &str) -> bool {
    let Some(value) = value.strip_suffix(')') else { return false };
    let Some((address, fields)) = value.split_once(": Class: BUFFER ") else { return false };
    if !valid_pointer(address) {
        return false;
    }
    let mut fields = fields.split(' ');
    for label in ["KP:", "SH:", "UP:", "EX:", "DT:", "Sublatch:", "HasWaiters:"] {
        if fields.next() != Some(label) || !fields.next().is_some_and(valid_diagnostic_counter) {
            return false;
        }
    }
    fields.next() == Some("Task:")
        && fields.next().is_some_and(valid_pointer)
        && fields.next() == Some("AnyReleasor:")
        && fields.next().is_some_and(valid_diagnostic_counter)
        && fields.next().is_none()
}

fn valid_pointer(value: &str) -> bool {
    value
        .strip_prefix("0x")
        .is_some_and(|value| value.len() == POINTER_HEX_DIGITS && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn valid_diagnostic_counter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_DIAGNOSTIC_COUNTER_DIGITS
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

#[cfg(test)]
mod tests;
