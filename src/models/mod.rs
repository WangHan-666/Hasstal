//! Data models shared by the core, storage, services and UI layers.

pub mod application;
pub mod cleanup_item;
pub mod history;
pub mod quarantine;
pub mod scan_result;
pub mod settings;

pub use application::{AppWarning, Architecture, InstallType, InstalledApp};
pub use cleanup_item::{
    CleanupAction, CleanupItemResult, CleanupMode, CleanupPlan, CleanupReport, ItemOutcome,
    PlannedItem,
};
pub use history::{Activity, OperationKind, OperationStatus, UninstallRecord};
pub use quarantine::{
    ComponentBackup, QuarantineEntry, QuarantineEntryKind, QuarantineSession, RegistryBackup,
};
pub use scan_result::{
    ComponentKind, Confidence, Evidence, ItemDetails, ScanItem, ScanReport, ScanStats, ScanTarget,
    Signal, TargetKind,
};
pub use settings::Settings;
