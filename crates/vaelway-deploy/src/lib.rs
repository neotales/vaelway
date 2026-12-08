//! Blue/Green deployments, canary weight shifting, health gates, auto-rollback, and revision ledger for Vaelway.

pub mod ledger;
pub mod manager;
pub mod recorder;

pub use ledger::{DeploymentLedger, NewRevision, RecoveredLedgerState};
pub use manager::{DeploymentEvent, DeploymentManager};
pub use recorder::{SlotOutcomeRecorder, SlotWindowCounters, SlotWindowKey, SlotWindowSnapshot};
