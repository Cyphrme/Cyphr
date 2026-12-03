//! # The storage ceiling
//!
//! When a write is refused for want of room: past a fixed byte figure the
//! operator sets, or, by default, when it would leave less than a fraction
//! of the data directory's filesystem free. A fixed figure overrides the
//! floor.
//!
//! The floor reads the filesystem once when set and again every so many
//! writes, not on every write. Between reads the figure held is stale, so
//! the store may overshoot the floor by what those writes add together. The
//! interval times the largest write bounds the blob bytes admitted between
//! reads; the log, tree records and index grow beside the blobs and are not
//! counted, so the real growth is larger by that write amplification.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::EngineError;

/// The fraction of the filesystem that must stay free by default.
pub const DEFAULT_MIN_FREE_FRACTION: f64 = 0.10;

/// How many writes pass between reads of the filesystem by default. With
/// pushes capped at 2 MiB, at most 128 MiB of blobs are admitted between
/// reads; the index and logs written beside them are not counted.
pub const DEFAULT_RECHECK_EVERY_WRITES: u32 = 64;

/// The figure of a floor not yet read, or whose read failed.
const UNREAD: u64 = u64::MAX;

/// A filesystem's size and what is free on it, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeSpace {
    pub total: u64,
    pub free: u64,
}

/// Where the engine reads free space from: the data directory's
/// filesystem in production, a fake in tests.
pub trait FreeSpaceSource: Send + Sync {
    /// The filesystem's size and free bytes now.
    ///
    /// # Errors
    ///
    /// [`EngineError::Storage`] when the filesystem cannot be read.
    fn read(&self) -> Result<FreeSpace, EngineError>;
}

/// A filesystem of a fixed size and free space: what a test or a bench
/// reads in place of the machine's disk.
#[derive(Debug, Clone, Copy)]
pub struct FixedSpace(pub FreeSpace);

impl FixedSpace {
    /// A disk with room to spare: 1 TiB, half of it free.
    pub fn roomy() -> Self {
        Self(FreeSpace {
            total: 1 << 40,
    #[cfg(any(test, feature = "test-utils"))]
            free: 1 << 39,
        })
    }
}

impl FreeSpaceSource for FixedSpace {
    fn read(&self) -> Result<FreeSpace, EngineError> {
        Ok(self.0)
    }
}

/// The filesystem that holds a directory, read from the operating system.
#[derive(Debug, Clone)]
pub struct FilesystemSpace {
    dir: PathBuf,
}

impl FilesystemSpace {
    /// The filesystem holding `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

impl FreeSpaceSource for FilesystemSpace {
    fn read(&self) -> Result<FreeSpace, EngineError> {
        let fault = |what: &str, e: std::io::Error| {
            EngineError::Storage(format!(
                "reading the {what} of the filesystem of {}: {e}",
                self.dir.display()
            ))
        };
        Ok(FreeSpace {
            total: fs4::total_space(&self.dir).map_err(|e| fault("size", e))?,
            free: fs4::available_space(&self.dir).map_err(|e| fault("free space", e))?,
        })
    }
}

/// How the engine's ceiling is set: a fixed figure wins over the floor,
/// whichever was set first.
#[derive(Default)]
pub(super) struct Ceiling {
    fixed: Option<u64>,
    floor: Option<Floor>,
}

/// Writes are refused once they would leave under `min_free_fraction` of
/// the filesystem free, as last read.
struct Floor {
    source: Arc<dyn FreeSpaceSource>,
    min_free_fraction: f64,
    every_writes: u32,
    /// Writes counted since the floor was set.
    writes: AtomicU64,
    /// The size and free bytes as last read; `total` is [`UNREAD`] before
    /// the first successful read.
    total: AtomicU64,
    free: AtomicU64,
}

impl Floor {
    /// Read the filesystem and keep what it says.
    fn read(&self) -> Result<FreeSpace, EngineError> {
        let space = self.source.read()?;
        self.free.store(space.free, Ordering::SeqCst);
        self.total.store(space.total, Ordering::SeqCst);
        Ok(space)
    }

    /// The space as last read, if ever.
    fn held(&self) -> Option<FreeSpace> {
        let total = self.total.load(Ordering::SeqCst);
        (total != UNREAD).then(|| FreeSpace {
            total,
            free: self.free.load(Ordering::SeqCst),
        })
    }

    /// The space to judge a write against, counting the write: read again
    /// every `every_writes` writes, and when never read. A failed re-read
    /// leaves the figure held standing.
    fn for_write(&self) -> Result<FreeSpace, EngineError> {
        let n = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
        match self.held() {
            Some(space) if !n.is_multiple_of(u64::from(self.every_writes)) => Ok(space),
            Some(space) => Ok(self.read().unwrap_or_else(|why| {
                tracing::warn!(
                    error = %why,
                    "re-reading the free space failed; judging writes by the figure last read"
                );
                space
            })),
            None => self.read(),
        }
    }

    /// Free bytes that must remain, as of a read of `total`. A float-to-int
    /// cast saturates, so the fraction can only raise the line.
    fn line(&self, total: u64) -> u64 {
        (total as f64 * self.min_free_fraction) as u64
    }
}

impl Ceiling {
    /// Set the fixed ceiling; `None` leaves only the floor, if one is set.
    pub(super) fn set_fixed(&mut self, ceiling: Option<u64>) {
        self.fixed = ceiling;
    }

    /// Set a floor of `min_free_fraction` (clamped to 0 through 1; a NaN
    /// refuses every write) of the filesystem free, re-read every
    /// `every_writes` writes (a 0 reads at every write). A first read that
    /// fails is logged and retried by the first write, which fails if it
    /// fails too.
    pub(super) fn set_floor(
        &mut self,
        source: Arc<dyn FreeSpaceSource>,
        min_free_fraction: f64,
        every_writes: u32,
    ) {
        let floor = Floor {
            source,
            min_free_fraction: if min_free_fraction.is_nan() {
                1.0
            } else {
                min_free_fraction.clamp(0.0, 1.0)
            },
            every_writes: every_writes.max(1),
            writes: AtomicU64::new(0),
            total: AtomicU64::new(UNREAD),
            free: AtomicU64::new(0),
        };
        if let Err(why) = floor.read() {
            tracing::warn!(error = %why, "the free space of the data directory is not known yet");
        }
        self.floor = Some(floor);
    }

    /// The floor's fraction and re-read interval, if one is set.
    pub(super) fn floor(&self) -> Option<(f64, u32)> {
        self.floor
            .as_ref()
            .map(|f| (f.min_free_fraction, f.every_writes))
    }

    /// Allow a write of `incoming` bytes onto `stored`, counting it.
    ///
    /// # Errors
    ///
    /// [`EngineError::StorageFull`] when it would pass the fixed ceiling or
    /// leave the filesystem under the floor; the error from the source when
    /// the floor has never been read: a write is not allowed against a
    /// limit nobody knows.
    pub(super) fn admit(&self, stored: u64, incoming: u64) -> Result<(), EngineError> {
        if let Some(fixed) = self.fixed {
            return if stored.saturating_add(incoming) <= fixed {
                Ok(())
            } else {
                Err(EngineError::StorageFull {
                    ceiling: fixed,
                    stored,
                    incoming,
                })
            };
        }
        let Some(floor) = &self.floor else {
            return Ok(());
        };
        let space = floor.for_write()?;
        let line = floor.line(space.total);
        if incoming <= space.free.saturating_sub(line) {
            Ok(())
        } else {
            Err(EngineError::FreeSpaceFloor {
                free: space.free,
                line,
                incoming,
            })
        }
    }
}
