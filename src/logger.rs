use std::sync::{Arc, RwLock};

use chrono::Local;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "debug" | "dbg" => Level::Debug,
            "warn" | "warning" => Level::Warn,
            "error" | "err" => Level::Error,
            _ => Level::Info,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

#[derive(Clone)]
pub struct Logger {
    leg: String,
    min_level: Arc<RwLock<Level>>,
}

impl Logger {
    pub fn new(leg: impl Into<String>, level: Level) -> Self {
        Self {
            leg: leg.into(),
            min_level: Arc::new(RwLock::new(level)),
        }
    }

    #[allow(dead_code)]
    pub fn set_level(&self, level: Level) {
        if let Ok(mut g) = self.min_level.write() {
            *g = level;
        }
    }

    pub fn debug(&self, msg: impl AsRef<str>) {
        self.emit(Level::Debug, msg.as_ref());
    }

    pub fn info(&self, msg: impl AsRef<str>) {
        self.emit(Level::Info, msg.as_ref());
    }

    pub fn warn(&self, msg: impl AsRef<str>) {
        self.emit(Level::Warn, msg.as_ref());
    }

    pub fn error(&self, msg: impl AsRef<str>) {
        self.emit(Level::Error, msg.as_ref());
    }

    fn emit(&self, level: Level, msg: &str) {
        let min = self.min_level.read().map(|g| *g).unwrap_or(Level::Info);
        if level < min {
            return;
        }
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
        eprintln!("[{ts}] [esurfing-dialer:{}] [{}] {msg}", self.leg, level.label());
    }
}
