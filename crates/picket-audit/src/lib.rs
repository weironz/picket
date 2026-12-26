//! Terminal command tracking (`vte`), deterministic risk interception, and `.cast.zst` session recording.

pub mod command_writer;
pub mod recorder;
pub mod risk_matcher;
pub mod storage;
pub mod vte_tracker;

pub use command_writer::AsyncCommandWriter;
pub use recorder::{
    AsciinemaRecorder, FORMAT_ASCIINEMA_V2_ZST, FinalizedRecording, verify_and_decompress_cast,
};
pub use risk_matcher::{
    CommandRiskMatcher, CompiledRuleSet, RiskDisposition, RiskEvaluation, format_block_banner,
};
pub use storage::RecordingStore;
pub use vte_tracker::TerminalCommandTracker;
