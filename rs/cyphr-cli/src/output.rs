//! The command's standard output: one writer that never panics.
//!
//! `println!` panics when stdout is closed, which a reader that has seen
//! enough (`| head -1`) does. Every line goes through [`line`] instead, which
//! keeps the first write error; [`finish`] reports it after the command ran:
//! a closed reader is a clean end, any other failure (a full disk) is an
//! error.

use std::io::Write;
use std::sync::Mutex;

/// The first error writing to stdout.
static FIRST_FAULT: Mutex<Option<std::io::Error>> = Mutex::new(None);

fn note(result: std::io::Result<()>) {
    if let Err(e) = result {
        // The mutex guards a slot every step leaves consistent, so a
        // poisoned lock is recovered.
        FIRST_FAULT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(e);
    }
}

/// Write `args` and a newline to stdout. A failure is kept for [`finish`].
pub fn line(args: std::fmt::Arguments<'_>) {
    note(writeln!(std::io::stdout().lock(), "{args}"));
}

/// Flush stdout and report the first write failure, if any. A closed reader
/// (`BrokenPipe`) is not a failure of the command.
///
/// # Errors
///
/// The first write or flush error that was not a closed reader.
pub fn finish() -> std::io::Result<()> {
    note(std::io::stdout().flush());
    let fault = FIRST_FAULT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    match fault {
        Some(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e),
        _ => Ok(()),
    }
}
