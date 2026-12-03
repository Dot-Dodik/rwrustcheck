//! Hardware & software inventory DTOs compatible with `cmkagent-rust` Windows & Linux sections.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Installed software entry parsed from `<<<win_reg_uninstall>>>` or `<<<lnx_packages>>>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftwarePackageEntry {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_date: String,
    pub size: String,
    pub path: String,
    pub pkg_type: String,
}

/// Structured host HW/SW inventory snapshot stored in `host_inventory`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInventorySnapshot {
    pub os: BTreeMap<String, String>,
    pub system: BTreeMap<String, String>,
    pub bios: BTreeMap<String, String>,
    pub cpu: BTreeMap<String, String>,
    pub memory: BTreeMap<String, String>,
    pub disks: Vec<BTreeMap<String, String>>,
    pub gpus: Vec<BTreeMap<String, String>>,
    pub software_packages: Vec<SoftwarePackageEntry>,
    pub total_entries: usize,
}

impl HostInventorySnapshot {
    /// Recomputes `total_entries` across hardware maps, block/GPU lists, and software rows.
    pub fn recompute_total_entries(&mut self) {
        let disk_fields: usize = self.disks.iter().map(BTreeMap::len).sum();
        let gpu_fields: usize = self.gpus.iter().map(BTreeMap::len).sum();
        self.total_entries = self.os.len()
            + self.system.len()
            + self.bios.len()
            + self.cpu.len()
            + self.memory.len()
            + disk_fields
            + gpu_fields
            + self.software_packages.len();
    }

    /// Returns true if no inventory items were populated.
    pub fn is_empty(&self) -> bool {
        self.os.is_empty()
            && self.system.is_empty()
            && self.bios.is_empty()
            && self.cpu.is_empty()
            && self.memory.is_empty()
            && self.disks.is_empty()
            && self.gpus.is_empty()
            && self.software_packages.is_empty()
    }
}
