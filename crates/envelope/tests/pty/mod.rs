//! A pseudo-terminal (pty) for the tests that run a binary on a terminal.
//!
//! The Go source is `openPTY`, `echoOn` and `readUntil` of
//! `internal/key/tty/tty_pty_unix_test.go`. The test is the user at the
//! master end. The binary gets the slave end as its controlling terminal
//! through `new_session::start_on_terminal`. A second handle of the slave
//! end, the probe, reads the terminal modes. The functions of `rustix` are
//! safe, so the workspace stays free of `unsafe`.

use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use rustix::io::FdFlags;
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{self, LocalModes};

/// The deadline of a wait for the terminal.
pub const DEADLINE: Duration = Duration::from_secs(30);

/// A pty: the master end in non-blocking mode, the path of the slave end,
/// and each byte that the terminal showed.
pub struct Pty {
    master: File,
    path: PathBuf,
    transcript: Mutex<Vec<u8>>,
}

/// Opens a pty. The test process does not get it as its controlling
/// terminal.
pub fn open_pty() -> Pty {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
    rustix::io::fcntl_setfd(&master, FdFlags::CLOEXEC).expect("close-on-exec");
    grantpt(&master).expect("grantpt");
    unlockpt(&master).expect("unlockpt");
    let path = ptsname(&master, Vec::new()).expect("ptsname");
    let flags = rustix::fs::fcntl_getfl(&master).expect("the flags");
    rustix::fs::fcntl_setfl(&master, flags | OFlags::NONBLOCK).expect("non-blocking");
    Pty {
        master: File::from(master),
        path: PathBuf::from(path.into_string().expect("a UTF-8 path")),
        transcript: Mutex::new(Vec::new()),
    }
}

impl Pty {
    /// The path of the slave end.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A new handle of the slave end, the probe. It does not become a
    /// controlling terminal.
    pub fn probe(&self) -> File {
        let fd = rustix::fs::open(
            &self.path,
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("open the slave");
        File::from(fd)
    }

    /// Writes `text` at the master end, as the user types it.
    pub fn type_text(&self, text: &[u8]) {
        (&self.master).write_all(text).expect("type");
    }

    /// Reads each byte that the terminal shows now into the transcript.
    pub fn pump(&self) {
        let mut buf = [0u8; 1024];
        let mut transcript = self.transcript.lock().expect("the lock");
        loop {
            match (&self.master).read(&mut buf) {
                Ok(0) => return,
                Ok(n) => transcript.extend_from_slice(&buf[..n]),
                // EIO: no process has the slave end open.
                Err(error) if error.kind() == ErrorKind::WouldBlock => return,
                Err(_) => return,
            }
        }
    }

    /// Each byte that the terminal showed, as text.
    pub fn transcript(&self) -> String {
        self.pump();
        String::from_utf8_lossy(&self.transcript.lock().expect("the lock")).into_owned()
    }
}

/// Tells if echo is on for the terminal of `probe`.
pub fn echo_on(probe: &File) -> bool {
    termios::tcgetattr(probe)
        .expect("tcgetattr")
        .local_modes
        .contains(LocalModes::ECHO)
}

/// Waits until echo is `on` for the terminal of `probe`.
#[track_caller]
pub fn wait_echo(probe: &File, on: bool) {
    let start = Instant::now();
    while echo_on(probe) != on {
        assert!(start.elapsed() < DEADLINE, "echo never became {on}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Tells if the output of `stty -a` shows the mode `echo` on.
pub fn stty_shows_echo(stty: &str) -> bool {
    let words: Vec<&str> = stty
        .split(|c: char| c.is_whitespace() || c == ';')
        .collect();
    words.contains(&"echo") && !words.contains(&"-echo")
}
