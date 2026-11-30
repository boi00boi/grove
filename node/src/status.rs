//! What the node is doing, for the window: where it can be reached, when it last published, how many visitors it punched toward.

use serde::Serialize;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default, Clone, Serialize)]
pub struct Snapshot {
    pub notes: Vec<String>,
    pub addrs: Vec<String>,
    pub published_at: u64,
    pub next_publish_at: u64,
    pub punches: u64,
    pub started_at: u64,
}

/// The snapshot, and a counter that grows with every change anywhere in the node (the window waits on it to update at once).
pub struct Status(Mutex<Snapshot>, tokio::sync::watch::Sender<u64>);

impl Default for Status {
    fn default() -> Self {
        Status(Mutex::new(Snapshot::default()), tokio::sync::watch::channel(0).0)
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Status {
    pub fn new() -> Self {
        let s = Status::default();
        s.0.lock().unwrap().started_at = now();
        s
    }
    /// Something changed: wake whoever waits.
    pub fn bump(&self) {
        self.1.send_modify(|v| *v += 1);
    }
    pub fn version(&self) -> u64 {
        *self.1.borrow()
    }
    pub fn watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.1.subscribe()
    }
    pub fn reach(&self, notes: Vec<String>, addrs: &[std::net::SocketAddr]) {
        let addrs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
        let mut s = self.0.lock().unwrap();
        if s.notes != notes || s.addrs != addrs {
            s.notes = notes;
            s.addrs = addrs;
            drop(s);
            self.bump();
        }
    }
    pub fn published(&self) {
        self.0.lock().unwrap().published_at = now();
        self.bump();
    }
    pub fn next_at(&self, at: u64) {
        let mut s = self.0.lock().unwrap();
        if s.next_publish_at != at {
            s.next_publish_at = at;
            drop(s);
            self.bump();
        }
    }
    pub fn punched(&self) {
        self.0.lock().unwrap().punches += 1;
        self.bump();
    }
    pub fn snapshot(&self) -> Snapshot {
        self.0.lock().unwrap().clone()
    }
}
