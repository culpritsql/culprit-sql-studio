//! Build report cases with the same coverage and provenance rules as a scan.
//! Tests of stale presentation can also change an already bound detail in place.
use culprit_core::{EngineReport, Report, ReportSection, SharedDetail};
use culprit_model::{GenericSection, JobEntryRow, JobsSection};

// An absent optional section must also clear any copy from the loaded demo.
// Use one variant for both operations so a fixture cannot remove a different section.
#[cfg(test)]
macro_rules! set_section {
    ($report:ident, Mssql::$kind:ident, $value:expr $(,)?) => {{
        match $value {
            Some(body) => $report.put_engine_fixture(culprit_mssql::own_reports::MssqlReport::$kind(body)),
            None => $report.sections.retain_mut(|section| {
                !matches!(
                    section,
                    culprit_core::ReportSection::Engine {
                        detail: culprit_core::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::$kind(_)),
                        ..
                    }
                )
            }),
        }
    }};
    ($report:ident, Shared::$kind:ident, $value:expr $(,)?) => {
        set_section!($report, Shared, SharedDetail, put_shared_fixture, $kind, $value)
    };
    ($report:ident, $family:ident, $detail:ident, $put:ident, $kind:ident, $value:expr) => {{
        match $value {
            Some(body) => $report.$put(culprit_core::$detail::$kind(body)),
            None => $report.sections.retain_mut(|section| {
                !matches!(section, culprit_core::ReportSection::$family { detail: culprit_core::$detail::$kind(_), .. })
            }),
        }
    }};
}
#[cfg(test)]
pub(crate) use set_section;

pub trait ReportFixture {
    fn put_shared_fixture(&mut self, detail: SharedDetail);
    fn put_engine_fixture(&mut self, detail: impl Into<EngineReport>);
    fn set_generic(&mut self, values: Vec<GenericSection>);
    fn set_jobs(&mut self, value: Option<Box<JobsSection<JobEntryRow>>>);
    fn rebind_section_provenance(&mut self);
    fn edit_fixture<T: ?Sized>(
        &mut self,
        select: impl Fn(&mut ReportSection) -> Option<&mut T>,
        edit: impl FnOnce(&mut T),
    );
}

fn replace(report: &mut Report, section: ReportSection) {
    report.sections.retain_mut(|other| other.header().id != section.header().id);
    report.sections.insert(section).unwrap();
}

impl ReportFixture for Report {
    fn put_shared_fixture(&mut self, detail: SharedDetail) {
        let section = detail.bind(self.snapshot.section_origin().unwrap()).unwrap();
        replace(self, section);
    }

    fn put_engine_fixture(&mut self, detail: impl Into<EngineReport>) {
        let section = detail.into().bind(self.snapshot.section_origin().unwrap()).unwrap();
        replace(self, section);
    }

    fn set_generic(&mut self, values: Vec<GenericSection>) {
        self.sections.retain_mut(|section| !matches!(section, ReportSection::Generic(_)));
        for value in values {
            self.sections.insert(ReportSection::Generic(Box::new(value))).unwrap();
        }
    }

    fn set_jobs(&mut self, value: Option<Box<JobsSection<JobEntryRow>>>) {
        self.sections.retain_mut(|section| !matches!(section, ReportSection::Jobs(_)));
        if let Some(value) = value {
            self.sections.insert(ReportSection::Jobs(value)).unwrap();
        }
    }

    fn rebind_section_provenance(&mut self) {
        let origin = self.snapshot.section_origin().unwrap();
        self.sections.retain_mut(|section| {
            let header = match section {
                ReportSection::Generic(section) => &mut section.header,
                ReportSection::Jobs(section) => &mut section.header,
                ReportSection::Shared { header, .. } | ReportSection::Engine { header, .. } => header.as_mut(),
            };
            header.provenance.clone_from(&origin);
            true
        });
    }

    fn edit_fixture<T: ?Sized>(
        &mut self,
        select: impl Fn(&mut ReportSection) -> Option<&mut T>,
        edit: impl FnOnce(&mut T),
    ) {
        let mut pending = Some(edit);
        self.sections.retain_mut(|section| {
            if let Some(value) = select(section) {
                let apply = pending.take().expect("duplicate fixture section");
                apply(value);
            }
            true
        });
        assert!(pending.is_none(), "missing fixture section");
    }
}
