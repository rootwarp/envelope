//! Writes an age file with the writer of `envelope-age`, for the interop
//! stage `age` of `scripts/interop.sh`.
//!
//! Usage: `age-write <input> <output> <recipient>...`
//!
//! The program reads the input file, encrypts it to each X25519 recipient
//! string, and makes the output file. The output file must not exist. The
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

use envelope_age::seal_header;
use envelope_age::x25519::Recipient;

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

/// Writes the file and gives the output path and the length.
fn run(args: &[std::ffi::OsString]) -> Result<(String, u64), String> {
    let input = PathBuf::from(&args[0]);
    let output = PathBuf::from(&args[1]);
    let recipients = args[2..]
        .iter()
        .map(|arg| {
            arg.to_str()
                .ok_or_else(|| "a recipient is not UTF-8".to_owned())?
                .parse::<Recipient>()
                .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<Recipient>, String>>()?;
    let dyns: Vec<&dyn envelope_age::Recipient> = recipients
        .iter()
        .map(|r| r as &dyn envelope_age::Recipient)
        .collect();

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
