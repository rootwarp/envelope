//! Writes an age file with the writer of `envelope-age`, for the interop
//! stage `age` of `scripts/interop.sh`.
//!
//! Usage: `age-write <input> <output> <recipient>...`
//!
//! The program reads the input file, encrypts it to each recipient string,
//! and makes the output file. A string that starts with `age1pq1` is a
//! hybrid recipient, and each other string is an X25519 recipient, as in
//! `ParseRecipients` of Go. A mix of the two types fails with the label
//! error of `seal_header`, and the program then makes no output file. The
//! output file must not exist. The
//! buffer of the file is sized one time with
//! [`SealedHeader::ciphertext_len`](envelope_age::SealedHeader::ciphertext_len).
//! The program fails if the file has a different length or if the buffer
//! grew. It prints one line: the output path and the length.
//!
//! The exit code is 0 for success, 1 for an error and 2 for a usage error.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use envelope_age::{Recipient, hybrid, seal_header, x25519};

const USAGE: &str = "usage: age-write <input> <output> <recipient>...";

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.len() < 3 {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match run(&args) {
        Ok((output, len)) => {
            println!("age-write: {output}: {len} bytes");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("age-write: {message}");
            ExitCode::FAILURE
        }
    }
}

/// The prefix of a hybrid recipient string.
const HYBRID_PREFIX: &str = "age1pq1";

/// Parses one recipient string of either type.
fn parse_recipient(s: &str) -> Result<Box<dyn Recipient>, String> {
    if s.starts_with(HYBRID_PREFIX) {
        let recipient: hybrid::Recipient = s.parse().map_err(|e| format!("{e}"))?;
        Ok(Box::new(recipient))
    } else {
        let recipient: x25519::Recipient = s.parse().map_err(|e| format!("{e}"))?;
        Ok(Box::new(recipient))
    }
}

/// Writes the file and gives the output path and the length.
fn run(args: &[std::ffi::OsString]) -> Result<(String, u64), String> {
    let input = PathBuf::from(&args[0]);
    let output = PathBuf::from(&args[1]);
    let recipients = args[2..]
        .iter()
        .map(|arg| {
            parse_recipient(
                arg.to_str()
                    .ok_or_else(|| "a recipient is not UTF-8".to_owned())?,
            )
        })
        .collect::<Result<Vec<Box<dyn Recipient>>, String>>()?;
    let dyns: Vec<&dyn Recipient> = recipients.iter().map(AsRef::as_ref).collect();

    let data = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let sealed = seal_header(&dyns).map_err(|e| e.to_string())?;
    let want = sealed.ciphertext_len(data.len() as u64);
    let capacity = usize::try_from(want).map_err(|_| "the file is too large".to_owned())?;
    let buffer = Vec::with_capacity(capacity);
    let before = buffer.capacity();
    let file = sealed
        .into_writer(buffer)
        .and_then(|writer| writer.finish_from(data.as_slice()))
        .map_err(|e| e.to_string())?;
    if file.len() as u64 != want {
        return Err(format!(
            "ciphertext_len is {want}, the file has {} bytes",
            file.len()
        ));
    }
    if file.capacity() != before {
        return Err("the buffer grew".to_owned());
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output)
        .map_err(|e| format!("create {}: {e}", output.display()))?;
    out.write_all(&file)
        .and_then(|()| out.sync_all())
        .map_err(|e| format!("write {}: {e}", output.display()))?;
    Ok((output.display().to_string(), want))
}
