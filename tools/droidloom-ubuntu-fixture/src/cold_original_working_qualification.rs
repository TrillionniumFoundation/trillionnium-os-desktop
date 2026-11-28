//! The normal read-only successor of an actually completed first once.
//! It does not reopen the old live mutation authority and does not grant a
//! qualification boot, complete App acceptance or permanent publication.
use super::returned_history::ReturnedOnceHistory;
use crate::{
    Result,
    boot_files::FilePin,
    boot_runtime::LabelTools,
    cold_original_data::{PreparedReturnedPair, ReturnedWorkingPair, labels::OriginalLabelSources},
};
use serde_json::{Value, json};
use std::{fs::File, path::Path};

pub(crate) struct ReturnedWorkingCopyObservation {
    history: ReturnedOnceHistory,
    data: ReturnedWorkingPair,
}
impl ReturnedWorkingCopyObservation {
    pub(crate) fn observe(candidate: &str) -> Result<Self> {
        let mut history = ReturnedOnceHistory::open(candidate)?;
        let data = ReturnedWorkingPair::open(&mut history)?;
        let value = Self { history, data };
        value.guard()?;
        Ok(value)
    }
    pub(super) fn observe_working(
        candidate: &str,
        working_candidate: &str,
        input: &FilePin,
    ) -> Result<Self> {
        let mut history = ReturnedOnceHistory::open_working(candidate, working_candidate, input)?;
        let data = ReturnedWorkingPair::open(&mut history)?;
        let value = Self { history, data };
        value.guard()?;
        Ok(value)
    }
    pub(super) fn history(&self) -> &ReturnedOnceHistory {
        &self.history
    }
    pub(super) fn prepare_normal_sources(
        self,
        candidate: &str,
        prepared: &FilePin,
        tools: &LabelTools,
    ) -> Result<(PreparedWorkingCopyObservation, OriginalLabelSources)> {
        self.guard()?;
        let (data, sources) =
            self.data
                .prepare_normal_sources(&self.history, candidate, prepared, tools)?;
        let value = PreparedWorkingCopyObservation {
            history: self.history,
            data,
        };
        value.guard()?;
        Ok((value, sources))
    }
    pub(crate) fn guard(&self) -> Result<()> {
        self.data.guard(&self.history)
    }
    pub(crate) fn summary(&self) -> Result<Value> {
        self.guard()?;
        Ok(
            json!({"schema":"droidloom.returned-working-copy-observation.v1",
            "history":self.history.summary(),"actual_pair":self.data.summary(),
            "observation_scope":"normal-return-history-and-current-retired-copy",
            "old_live_retirement_reconstructed":false,"source_receipts_rewritten":false,
            "qualification_boot_authorized":false,"complete_application_run_observed":false,
            "production_ready":false,"permanent_service_enabled":false}),
        )
    }
}
pub(crate) fn inspect(candidate: &str) -> Result<Value> {
    let observation = ReturnedWorkingCopyObservation::observe(candidate)?;
    let report = observation.summary()?;
    observation.guard()?;
    Ok(report)
}

/// This consumes the cold Returned observation; it cannot be used to reopen the
/// old live retirement authority or as a live-runtime parent metadata guard.
pub(crate) struct PreparedWorkingCopyObservation {
    history: ReturnedOnceHistory,
    data: PreparedReturnedPair,
}

/// A borrow of the actual original owner and, after a live roundtrip, its
/// already restored pair transaction. It never reopens a source or creates an
/// owner from a stored receipt. CURRENT metadata has its own continuously held
/// five-object journal; these checks retain the actual four-image boundary.
pub(crate) struct WorkingCurrentColdOwner<'a> {
    original: &'a PreparedWorkingCopyObservation,
    restored_pair: Option<&'a crate::cold_original_data::WorkingPairTransaction>,
}
impl WorkingCurrentColdOwner<'_> {
    pub(crate) fn guard(&self) -> Result<()> {
        match self.restored_pair {
            Some(pair) => {
                self.original.guard_pair(pair)?;
                crate::ensure(
                    !self.original.pair_exchanged(pair)?,
                    "CURRENT metadata inverse cannot run while the working pair is exchanged",
                )
            }
            None => self.original.guard(),
        }
    }
    pub(crate) fn work(&self) -> &Path {
        self.original.work()
    }
}
impl PreparedWorkingCopyObservation {
    pub(super) fn current_metadata_owner<'a>(
        &'a self,
        restored_pair: Option<&'a crate::cold_original_data::WorkingPairTransaction>,
    ) -> Result<WorkingCurrentColdOwner<'a>> {
        let value = WorkingCurrentColdOwner {
            original: self,
            restored_pair,
        };
        value.guard()?;
        Ok(value)
    }
    pub(super) fn recovery_directory(&self, candidate: &str) -> Result<std::path::PathBuf> {
        self.guard()?;
        self.data.recovery_directory(candidate)
    }
    pub(super) fn prepare_recovery(&mut self, candidate: &str, input: &FilePin) -> Result<FilePin> {
        self.guard()?;
        let receipt = self
            .data
            .prepare_recovery(&self.history, candidate, input)?;
        self.guard()?;
        Ok(receipt)
    }
    pub(crate) fn guard(&self) -> Result<()> {
        self.data.guard(&self.history)
    }
    pub(super) fn history(&self) -> &ReturnedOnceHistory {
        &self.history
    }
    pub(super) fn accept_working_owner_labels(
        &mut self,
        batch: &crate::cold_original_data::labels::WorkingLabelBatch,
    ) -> Result<()> {
        self.history.accept_working_owner_labels(batch)
    }
    pub(crate) fn work(&self) -> &Path {
        self.data.work()
    }
    pub(super) fn work_file(&self) -> &File {
        self.data.work_file()
    }
    pub(super) fn retained_originals(
        &self,
    ) -> Result<crate::cold_working_retained_contract::RetainedOriginalsSpec> {
        self.guard()?;
        let result = self.data.retained_originals(&self.history)?;
        self.guard()?;
        Ok(result)
    }
    pub(super) fn summary(&self) -> Result<Value> {
        self.guard()?;
        Ok(
            json!({"schema":"droidloom.working-qualification-cold-custody.v1",
            "history":self.history.summary(),"actual_pair":self.data.summary(),
            "old_live_retirement_reconstructed":false,"boot_armed":false,
            "private_images_written":false,"runtime_parent_freeze":false}),
        )
    }
}

// These bridges expose only operations of the actual still-owned observation.
// No path, PID, boot ID or deserialized report can manufacture the transaction.
impl PreparedWorkingCopyObservation {
    pub(super) fn prepare_pair(
        &self,
        published: &super::PublishedWorkingRuntime,
    ) -> Result<crate::cold_original_data::WorkingPairTransaction> {
        crate::cold_original_data::WorkingPairTransaction::prepare(
            &self.data,
            &self.history,
            published,
        )
    }
    pub(super) fn prepare_selection(
        &self,
        pair: &crate::cold_original_data::WorkingPairTransaction,
        labels: &crate::cold_original_data::labels::WorkingLabelsApplied,
    ) -> Result<crate::cold_original_data::WorkingSelectionTransaction> {
        pair.prepare_selection(&self.data, &self.history, labels)
    }
    pub(super) fn accept_selection(
        &self,
        pair: &mut crate::cold_original_data::WorkingPairTransaction,
        proof: std::rc::Rc<crate::cold_original_data::WorkingSelectionProof>,
    ) -> Result<()> {
        pair.accept_selection(&self.data, &self.history, proof)
    }

    pub(super) fn begin_pair_label_custody(
        &self,
        pair: &mut crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<()> {
        pair.begin_label_custody(&self.data, &self.history)
    }
    pub(super) fn pair_label_targets(
        &self,
        pair: &crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<Vec<(std::path::PathBuf, File)>> {
        pair.label_targets(&self.data, &self.history)
    }
    pub(super) fn accept_pair_label_batch(
        &self,
        pair: &mut crate::cold_original_data::WorkingPairTransaction,
        batch: &crate::cold_original_data::labels::WorkingLabelBatch,
    ) -> Result<()> {
        pair.accept_working_label_batch(&self.data, &self.history, batch)
    }
    pub(super) fn guard_pair_label_custody(
        &self,
        pair: &crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<()> {
        pair.guard_label_custody(&self.data, &self.history)
    }

    pub(super) fn guard_pair(
        &self,
        pair: &crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<()> {
        pair.guard(&self.data, &self.history)
    }
    pub(super) fn advance_pair(
        &self,
        pair: &mut crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<()> {
        pair.advance(&self.data, &self.history)
    }
    pub(super) fn pair_exchanged(
        &self,
        pair: &crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<bool> {
        pair.exchanged(&self.data, &self.history)
    }
    pub(super) fn restore_pair_cold(
        &self,
        pair: &mut crate::cold_original_data::WorkingPairTransaction,
    ) -> Result<()> {
        pair.restore_cold(&self.data, &self.history)
    }
}
