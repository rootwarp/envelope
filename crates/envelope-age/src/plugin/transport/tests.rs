use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};

use super::*;
use crate::{PluginClass, PluginError};

/// The events of one fake connection, in the order that they occur.
type Log = Arc<Mutex<Vec<&'static str>>>;

fn events(log: &Log) -> Vec<&'static str> {
    log.lock().expect("the log lock").clone()
}

/// The stdin of a fake plugin. It keeps the bytes and logs its drop.
struct FakeStdin {
    log: Log,
    bytes: Arc<Mutex<Vec<u8>>>,
}

impl Write for FakeStdin {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes
            .lock()
            .expect("the bytes lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FakeStdin {
    fn drop(&mut self) {
        self.log.lock().expect("the log lock").push("close stdin");
    }
}

/// The stdout of a fake plugin. It gives its bytes and logs its drop.
struct FakeStdout {
    log: Log,
    bytes: io::Cursor<Vec<u8>>,
}

impl Read for FakeStdout {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.bytes.read(buf)
    }
}

impl Drop for FakeStdout {
    fn drop(&mut self) {
        self.log.lock().expect("the log lock").push("close stdout");
    }
}

/// The process of a fake plugin. It logs the shutdown and the drop, and
/// gives `result` from the shutdown.
struct FakeProcess {
    log: Log,
    result: Option<io::Error>,
}

impl Shutdown for FakeProcess {
    fn shutdown(mut self: Box<Self>) -> io::Result<()> {
        self.log.lock().expect("the log lock").push("shutdown");
        match self.result.take() {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Drop for FakeProcess {
    fn drop(&mut self) {
        self.log.lock().expect("the log lock").push("drop process");
    }
}

/// A connection to a fake plugin that sends `stdout`. It gives the log and
/// the bytes that the client wrote.
fn fake(stdout: &[u8], result: Option<io::Error>) -> (Connection, Log, Arc<Mutex<Vec<u8>>>) {
    let log = Log::default();
    let written = Arc::<Mutex<Vec<u8>>>::default();
    let connection = Connection::new(
        Box::new(FakeStdin {
            log: Arc::clone(&log),
            bytes: Arc::clone(&written),
        }),
        Box::new(FakeStdout {
            log: Arc::clone(&log),
            bytes: io::Cursor::new(stdout.to_vec()),
        }),
        Box::new(FakeProcess {
            log: Arc::clone(&log),
            result,
        }),
    );
    (connection, log, written)
}

#[test]
fn test_phase_gives_the_protocol_name() {
    assert_eq!(Phase::Recipient.as_str(), "recipient-v1");
    assert_eq!(Phase::Identity.as_str(), "identity-v1");
}

#[test]
fn test_streams_read_the_stdout_and_write_the_stdin_of_the_plugin() {
    let (mut connection, _, written) = fake(b"-> done\n", None);
    let (from_plugin, to_plugin) = connection.streams();
    to_plugin.write_all(b"-> add-recipient\n").expect("write");
    let mut text = String::new();
    from_plugin.read_to_string(&mut text).expect("read");
    assert_eq!(text, "-> done\n");
    assert_eq!(
        written.lock().expect("the bytes lock").as_slice(),
        b"-> add-recipient\n"
    );
}

#[test]
fn test_close_closes_stdin_then_stdout_then_shuts_the_plugin_down() {
    let (connection, log, _) = fake(b"", None);
    connection.close().expect("close");
    assert_eq!(
        events(&log),
        ["close stdin", "close stdout", "shutdown", "drop process"]
    );
}

#[test]
fn test_drop_closes_stdin_then_stdout_then_drops_the_process() {
    let (connection, log, _) = fake(b"", None);
    drop(connection);
    assert_eq!(
        events(&log),
        ["close stdin", "close stdout", "drop process"]
    );
}

#[test]
fn test_close_gives_the_error_of_the_shutdown() {
    let (connection, log, _) = fake(b"", Some(io::Error::other("wait failed")));
    let error = connection.close().expect_err("the shutdown failed");
    assert_eq!(error.to_string(), "wait failed");
    assert_eq!(
        events(&log),
        ["close stdin", "close stdout", "shutdown", "drop process"]
    );
}

/// A transport that gives a fake connection for one plugin name only.
struct FakeTransport;

impl Transport for FakeTransport {
    fn spawn(&self, name: &str, phase: Phase) -> Result<Connection, PluginError> {
        if name != "envtest" {
            return Err(PluginError::new(PluginClass::NotFound, name, "not found"));
        }
        let (connection, _, _) = fake(phase.as_str().as_bytes(), None);
        Ok(connection)
    }
}

#[test]
fn test_transport_is_object_safe_and_gives_a_connection_or_an_error() {
    let transport: &dyn Transport = &FakeTransport;
    let mut connection = transport
        .spawn("envtest", Phase::Identity)
        .expect("the fake plugin starts");
    let mut text = String::new();
    connection
        .streams()
        .0
        .read_to_string(&mut text)
        .expect("read");
    assert_eq!(text, "identity-v1");
    connection.close().expect("close");
    let error = transport
        .spawn("other", Phase::Recipient)
        .expect_err("no such plugin");
    assert_eq!(error.class(), PluginClass::NotFound);
    assert_eq!(error.line(), "other plugin: not found");
    // A transport that does not implement resolve tells no path.
    assert_eq!(transport.resolve("envtest"), None);
}

#[test]
fn test_connection_debug_shows_no_stream_content() {
    let (connection, _, _) = fake(b"secret", None);
    assert_eq!(format!("{connection:?}"), "Connection { .. }");
}
