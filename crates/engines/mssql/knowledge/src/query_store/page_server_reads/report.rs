//! Pure explanation policy for SQL Server Hyperscale page-server-read statistics.
use culprit_model::{Error, Metric, Result, format, key, locate_error, t};

use super::{PageServerReadAvailability, PageServerReadStatistics};

#[derive(Clone, Debug)]
pub struct PageServerReadPresentation {
    pub availability: PageServerReadAvailability,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
    pub investigate: String,
    pub verify: String,
}

pub fn explain_statistics(
    statistics: &PageServerReadStatistics,
    derived: Option<(&str, bool)>,
) -> Result<PageServerReadPresentation> {
    if !statistics.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let mut limitations = common_limitations();
    let mut metrics = Vec::new();
    if statistics.availability == PageServerReadAvailability::Available {
        for (label, value) in [
            (
                if derived.is_some() {
                    key!("view.page_server_reads.metric.derived_average")
                } else {
                    key!("view.page_server_reads.metric.average")
                },
                statistics.average_pages.map(|value| value.to_string()),
            ),
            (key!("view.page_server_reads.metric.last"), statistics.last_pages.clone()),
            (key!("view.page_server_reads.metric.minimum"), statistics.minimum_pages.clone()),
            (key!("view.page_server_reads.metric.maximum"), statistics.maximum_pages.clone()),
            (
                key!("view.page_server_reads.metric.deviation"),
                statistics.standard_deviation_pages.map(|value| value.to_string()),
            ),
        ] {
            metrics.push(Metric::said_text(
                label,
                value.map(format::digits).unwrap_or_else(|| t!("view.page_server_reads.unknown")),
            ));
        }
    }
    if let Some((fragments, one_outcome)) = derived {
        limitations.push(t!("view.page_server_reads.limit.derived", fragments = format::digits(fragments.into())));
        if !one_outcome {
            limitations.push(t!("view.page_server_reads.limit.outcomes"));
        }
    }
    Ok(PageServerReadPresentation {
        availability: statistics.availability,
        title: t!("view.page_server_reads.title"),
        summary: match statistics.availability {
            PageServerReadAvailability::Available if statistics.has_values() => t!("view.page_server_reads.observed"),
            PageServerReadAvailability::Available => t!("view.page_server_reads.native_null"),
            PageServerReadAvailability::NotApplicable => t!("view.page_server_reads.not_applicable"),
            PageServerReadAvailability::Unavailable => t!("view.page_server_reads.unavailable"),
            PageServerReadAvailability::Unknown => t!("view.page_server_reads.profile_unknown"),
        },
        metrics,
        limitations,
        investigate: t!("view.page_server_reads.investigate"),
        verify: t!("view.page_server_reads.verify"),
    })
}

pub fn common_limitations() -> Vec<String> {
    vec![
        t!("view.page_server_reads.limit.lifetime"),
        t!("view.page_server_reads.limit.storage"),
        t!("view.page_server_reads.limit.population"),
        t!("view.page_server_reads.limit.precision"),
        t!("view.page_server_reads.limit.origin"),
    ]
}

pub fn availability_qualification(availability: Option<PageServerReadAvailability>) -> Option<String> {
    match availability {
        Some(PageServerReadAvailability::Available) => None,
        Some(PageServerReadAvailability::NotApplicable) => Some(t!("view.page_server_reads.not_applicable")),
        Some(PageServerReadAvailability::Unavailable) => Some(t!("view.page_server_reads.unavailable")),
        Some(PageServerReadAvailability::Unknown) | None => Some(t!("view.page_server_reads.profile_unknown")),
    }
}

pub fn explain_request(pages: &str) -> Result<PageServerReadPresentation> {
    if PageServerReadStatistics::native_count(pages).is_none() {
        return Err(locate_error!(invalid()));
    }
    let pages = format::digits(pages.to_owned());
    Ok(PageServerReadPresentation {
        availability: PageServerReadAvailability::Available,
        title: t!("view.page_server_reads.request.title"),
        summary: t!("view.page_server_reads.request.summary", pages = pages.clone()),
        metrics: vec![Metric::said_text(key!("view.page_server_reads.request.count"), pages)],
        limitations: vec![
            t!("view.page_server_reads.request.limit.lifetime"),
            t!("view.page_server_reads.request.limit.measurement"),
            t!("view.page_server_reads.request.limit.point"),
        ],
        investigate: t!("view.page_server_reads.request.investigate"),
        verify: t!("view.page_server_reads.request.verify"),
    })
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_server_reads.invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lifetime_exact_counts_are_informational_and_never_historical_averages() {
        for pages in ["0", "9007199254740993", "9223372036854775807"] {
            let report = explain_request(pages).unwrap();
            assert_eq!(report.availability, PageServerReadAvailability::Available);
            assert_eq!(report.metrics.len(), 1);
            assert_eq!(report.metrics[0].text.as_deref(), Some(format::digits(pages.into()).as_str()));
            assert!(report.limitations.iter().any(|text| text.contains("request")));
            assert!(report.limitations.iter().any(|text| text.contains("statement")));
            assert!(!report.summary.to_lowercase().contains("cache miss"));
        }
        for invalid in ["-1", "00", "1.5", "9223372036854775808", "18446744073709551615", ""] {
            assert!(explain_request(invalid).is_err(), "{invalid}");
        }
    }
}
