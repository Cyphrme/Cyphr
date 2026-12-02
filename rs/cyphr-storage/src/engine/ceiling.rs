//! # The storage ceiling
//!
//! The most bytes a write may leave stored: a fixed figure the operator
//! sets, or a fraction of the filesystem the data directory lives on, read
//! again every so many writes since the figure moves with the disk.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::EngineError;

/// The figure of a fraction ceiling not yet read, or whose read failed.
const UNREAD: u64 = u64::MAX;

/// How the engine's ceiling is set: a fixed figure wins over a fraction,
/// whichever was set first.
#[derive(Debug, Default)]
pub(super) struct Ceiling {
    fixed: Option<u64>,
    fraction: Option<Fraction>,
}

/// A ceiling that is `fraction` of the filesystem holding `dir`.
#[derive(Debug)]
struct Fraction {
    dir: PathBuf,
    fraction: f64,
    every_writes: u64,
    /// Writes counted since the engine was built.
    writes: AtomicU64,
    /// The ceiling in bytes as last read, or [`UNREAD`].
    figure: AtomicU64,
    reads: AtomicU64,
}

impl Fraction {
    /// Read the filesystem and keep the figure it gives.
    fn read(&self) -> Result<u64, EngineError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let total = fs4::total_space(&self.dir).map_err(|e| {
            EngineError::Storage(format!(
                "reading the size of the filesystem of {}: {e}",
                self.dir.display()
            ))
        })?;
        // A float-to-int cast saturates, and a NaN fraction casts to 0: a
        // ceiling that refuses every write, never one that allows all.
        let figure = (total as f64 * self.fraction) as u64;
        self.figure.store(figure, Ordering::SeqCst);
        Ok(figure)
    }
}

impl Ceiling {
    /// Set the fixed ceiling; `None` leaves only a fraction, if one is set.
    pub(super) fn set_fixed(&mut self, ceiling: Option<u64>) {
        self.fixed = ceiling;
    }

    /// Set a ceiling of `fraction` (clamped to 0 through 1) of the
    /// filesystem holding `dir`, read again every `every_writes` writes (a
    /// 0 reads at every write). A first read that fails is logged and
    /// retried by the first write, which fails if it fails too.
    pub(super) fn set_fraction(&mut self, dir: &Path, fraction: f64, every_writes: u32) {
        let held = Fraction {
            dir: dir.to_owned(),
            fraction: fraction.clamp(0.0, 1.0),
            every_writes: u64::from(every_writes.max(1)),
            writes: AtomicU64::new(0),
            figure: AtomicU64::new(UNREAD),
            reads: AtomicU64::new(0),
        };
        if let Err(why) = held.read() {
            tracing::warn!(error = %why, "the storage ceiling is not known yet");
        }
        self.fraction = Some(held);
    }

    /// The ceiling in force as last read: no read of its own.
    pub(super) fn bytes(&self) -> Option<u64> {
        self.fixed.or_else(|| {
            self.fraction
                .as_ref()
                .map(|f| f.figure.load(Ordering::SeqCst))
                .filter(|figure| *figure != UNREAD)
        })
    }

    /// The ceiling a write is judged against, counting the write: a
    /// fraction is read again every `every_writes` writes, and when it was
    /// never read.
    ///
    /// # Errors
    ///
    /// The filesystem cannot be read and no figure is held: a write is not
    /// allowed against a ceiling nobody knows.
    pub(super) fn for_write(&self) -> Result<Option<u64>, EngineError> {
        if let Some(fixed) = self.fixed {
            return Ok(Some(fixed));
        }
        let Some(fraction) = &self.fraction else {
            return Ok(None);
        };
        let n = fraction.writes.fetch_add(1, Ordering::SeqCst) + 1;
        let held = fraction.figure.load(Ordering::SeqCst);
        if held != UNREAD && n % fraction.every_writes != 0 {
            return Ok(Some(held));
        }
        match fraction.read() {
            Ok(figure) => Ok(Some(figure)),
            // A figure read earlier stands until the next read succeeds.
            Err(_) if held != UNREAD => Ok(Some(held)),
            Err(why) => Err(why),
        }
    }

    /// How often the filesystem was read.
    #[cfg(any(test, feature = "test-utils"))]
    pub(super) fn reads(&self) -> u64 {
        self.fraction
            .as_ref()
            .map_or(0, |f| f.reads.load(Ordering::SeqCst))
    }
}
