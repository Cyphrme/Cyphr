//! Tie a spawned test process to the process that started it.
//!
//! A harness that stops its servers in `Drop`, or with `kill_on_drop`, leaves
//! them running when the test process itself is killed (two servers once
//! lived 4.5 days). Every harness starts its server through here instead, so
//! the kernel stops the child when its parent dies.
//!
//! `PR_SET_PDEATHSIG` fires when the *thread* that spawned the child exits,
//! not only the process, so a child must be spawned from a thread that lives
//! as long as the harness: a test's own thread, or a runtime worker.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};

/// Arrange for `cmd`'s child to receive SIGKILL when its parent dies.
pub fn die_with_parent(cmd: &mut Command) -> &mut Command {
    let parent = std::process::id();
    // SAFETY: the closure runs between fork and exec in the child and calls
    // only `prctl`, `getppid` and `_exit`, which are async-signal-safe and
    // allocate nothing.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            // The parent may have died between fork and prctl, in which case
            // the signal will never come.
            if libc::getppid() as u32 != parent {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    cmd
}

/// `spawn_tied` on a `Command`, so a builder chain ends in it.
pub trait SpawnTied {
    /// Spawn with the child tied to this process (see [`die_with_parent`]).
    ///
    /// # Errors
    ///
    /// The error `Command::spawn` returns, including a failed `prctl`.
    fn spawn_tied(&mut self) -> io::Result<Child>;
}

impl SpawnTied for Command {
    fn spawn_tied(&mut self) -> io::Result<Child> {
        die_with_parent(self).spawn()
    }
}
