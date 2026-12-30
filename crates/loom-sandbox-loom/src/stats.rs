//! Per-session denial counters used by the TUI footer descriptor.

use std::sync::atomic::{AtomicU64, Ordering};

use loom_sandbox_core::{DenialObserver, DenyKind};

/// Atomic counters of sandbox-blocked operations (`read`, `write`, `network`).
#[derive(Debug, Default)]
pub struct SandboxStats {
    read: AtomicU64,
    write: AtomicU64,
    network: AtomicU64,
    other: AtomicU64,
}

impl SandboxStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, kind: DenyKind) {
        match kind {
            DenyKind::Read => self.read.fetch_add(1, Ordering::Relaxed),
            DenyKind::Write => self.write.fetch_add(1, Ordering::Relaxed),
            DenyKind::Network => self.network.fetch_add(1, Ordering::Relaxed),
            DenyKind::Lifetime | DenyKind::Escalation => self.other.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub fn read(&self) -> u64 {
        self.read.load(Ordering::Relaxed)
    }

    pub fn write(&self) -> u64 {
        self.write.load(Ordering::Relaxed)
    }

    pub fn network(&self) -> u64 {
        self.network.load(Ordering::Relaxed)
    }

    pub fn other(&self) -> u64 {
        self.other.load(Ordering::Relaxed)
    }

    pub fn total(&self) -> u64 {
        self.read() + self.write() + self.network() + self.other()
    }

    /// Render footer counter segment: `2 (r:1 w:0 net:1)`.
    pub fn footer_count(&self) -> String {
        if self.other() == 0 {
            return format!(
                "{} (r:{} w:{} net:{})",
                self.read() + self.write() + self.network(),
                self.read(),
                self.write(),
                self.network()
            );
        }
        format!(
            "{} (r:{} w:{} net:{} other:{})",
            self.total(),
            self.read(),
            self.write(),
            self.network(),
            self.other()
        )
    }
}

impl DenialObserver for SandboxStats {
    fn on_denial(&self, kind: DenyKind, _target: &str, _hint: &str) {
        self.record(kind);
    }
}
