//! The original two lock OFDs, obtained only for the actual new Working boot.
//! A decoded Publication is a comparison. The constructor additionally borrows
//! the live BootOwner and retains the original end and exact held source locks.
use super::boot::BootOwner;
use crate::{
    native_source_files::{NativeCurrent, NativeSourceLock, WorkingCurrentCas},
    native_working_contract::current_publication::Publication,
};
use std::{io, time::Instant};
fn require(value: bool, why: &str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, why))
    }
}
pub(super) struct WorkingSourceLocks {
    source: Publication,
    files: Vec<NativeSourceLock>,
    pid: u32,
    end: Instant,
    parents: [[u64; 9]; 2],
    cas_committed: bool,
}
impl WorkingSourceLocks {
    pub(super) fn capture(boot: &BootOwner, end: Instant) -> io::Result<Self> {
        require(
            Instant::now() < end,
            "Working source capture exhausted the original end",
        )?;
        boot.guard()?;
        let config = boot.config();
        config.current_publication.validate(&config.candidate_id)?;
        let source = config.current_publication.clone();
        let parents = [source.nodes[0].f9, source.nodes[1].f9];
        let mut value = Self {
            source,
            files: Vec::new(),
            pid: std::process::id(),
            end,
            parents,
            cas_committed: false,
        };
        for index in 0..2 {
            value
                .files
                .push(NativeSourceLock::open_working(index, &value.source, end)?);
        }
        value.validate()?;
        boot.guard()?;
        require(
            Instant::now() < end,
            "Working source capture exhausted the original end",
        )?;
        Ok(value)
    }
    pub(super) fn validate(&self) -> io::Result<()> {
        require(
            self.pid == std::process::id() && self.files.len() == 2 && Instant::now() < self.end,
            "Working source locks lost their actual process, two OFDs or original end",
        )?;
        self.source.validate(&self.source.candidate_id)?;
        for lock in &self.files {
            lock.guard_working(&self.source, self.end, &self.parents)?;
        }
        require(
            Instant::now() < self.end,
            "Working source lock guard exhausted the original end",
        )
    }
    pub(super) fn accept_current_cas(
        &mut self,
        observed: &WorkingCurrentCas<'_>,
    ) -> io::Result<()> {
        require(
            !self.cas_committed,
            "Working CURRENT directory lineage accepts exactly one actual CAS",
        )?;
        let parents = observed.parent_evolution(&self.source, self.parents, self.end)?;
        self.parents = parents;
        self.cas_committed = true;
        self.validate()
    }
    pub(super) fn capture_current(&self) -> io::Result<NativeCurrent> {
        require(
            self.pid == std::process::id()
                && self.files.len() == 2
                && !self.cas_committed
                && Instant::now() < self.end,
            "Working CURRENT capture requires the original source lease",
        )?;
        // The caller revalidates the two retained locks immediately after this
        // capture, as before. No additional worker windows are introduced.
        NativeCurrent::capture_working(&self.source, self.end)
    }
}
// No LOCK_UN operation: closing the retained files releases only this lease's
// actual open-file descriptions. The legacy source-lock factories are unchanged.
