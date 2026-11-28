//! A process stream with no reader, made in a process that has one thread.
//!
//! A pipe that a test makes in its own process can have a second reader.
//! The test process has many threads, and each thread starts processes. On
//! macOS, std makes a pipe with `pipe` and then sets `FD_CLOEXEC` in a
//! second call. A process that another thread starts between the two calls
//! keeps a copy of the read end. A process that another thread forks also
//! keeps a copy until its `exec`. While a copy is open, a write to the pipe
//! succeeds, and a test that expects SIGPIPE fails. This is the probable
//! cause of one failure of
//! `test_status_line_to_a_closed_stderr_stops_with_sigpipe`: the process
//! stopped with SIGPIPE, but `-out` existed. Thus its first status line went
//! into the pipe, and only a later line stopped it. A write to a pipe with
//! no reader always fails, so a second reader was open at that time.
//!
//! The command of this module makes the stream in `/bin/sh`. The shell has
//! one thread and starts no process while the reader is open. It opens a
//! FIFO for reading and writing, opens it again for writing, closes the
//! first descriptor and then runs the program with the second descriptor as
//! the stream. Thus the FIFO has no reader in any process, and the first
//! write of the program gives EPIPE and SIGPIPE.

use std::path::Path;

/// The stream of the program that has no reader.
#[derive(Clone, Copy, Debug)]
pub enum Stream {
    /// fd 1.
    Stdout,
    /// fd 2.
    Stderr,
}

/// The shell text. `$1` is the path of the FIFO, `$2` is the fd of the
/// stream, and the other arguments are the program and its arguments. The
/// exit code 125 shows a failure of the shell before the program starts.
const SCRIPT: &str = r#"fifo=$1 fd=$2
shift 2
mkfifo -m 600 "$fifo" || exit 125
exec 3<>"$fifo" || exit 125
exec 4>"$fifo" || exit 125
exec 3<&-
case $fd in
1) exec "$@" 1>&4 4>&- ;;
2) exec "$@" 2>&4 4>&- ;;
esac
exit 125"#;

/// Gives a command that runs `program` with `stream` on a new FIFO at
/// `fifo` that has no reader. `fifo` must not exist. The caller adds the
/// arguments of the program, and removes the FIFO.
#[expect(
    clippy::disallowed_types,
    reason = "a process test runs the built binary in a shell"
)]
pub fn command(fifo: &Path, stream: Stream, program: &Path) -> std::process::Command {
    let fd = match stream {
        Stream::Stdout => "1",
        Stream::Stderr => "2",
    };
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", SCRIPT, "sh"])
        .arg(fifo)
        .arg(fd)
        .arg(program)
        .stdin(std::process::Stdio::null());
    command
}
