//! The flag parser.
//!
//! The Go binary parses with `urfave/cli` v3.12.0. That library accepts a long
//! flag with one dash or with two dashes, so the port has its own parser with
//! the same rules (architecture AD-12):
//!
//! - `-f v`, `-f=v`, `--f v` and `--f=v` set a flag. A boolean flag takes no
//!   separate value: `-f`, `-f=true` or `-f=false`.
//! - A repeated list flag adds a value. A repeated flag of one value keeps the
//!   last value. A comma is a plain character.
//! - `--` ends the flags. A lone `-` ends the parse, and the arguments after it
//!   are lost, as in the Go binary.
//! - An argument that starts with one dash and a byte that is not a letter
//!   ends the flags.
//! - A positional argument does not end the flags, but a command name does.
//!
//! The parser has no state between two calls.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::error::{UsageReason, ValueError};
use crate::strconv::{is_letter, parse_bool, parse_int, trim_space};

/// The kind of value that a flag takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagKind {
    /// One path. The value must not be empty.
    Path,
    /// A list of paths. Each value must not be empty.
    PathList,
    /// A list of strings. Each value must not be empty.
    StringList,
    /// A signed 64-bit integer in the syntax of Go `strconv.ParseInt` with
    /// base 0.
    Integer {
        /// The value if the command line does not set the flag.
        default: i64,
    },
    /// A boolean in the syntax of Go `strconv.ParseBool`. The default is false.
    Boolean,
}

/// One row of the flag table of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flag {
    /// The name, without dashes.
    pub name: &'static str,
    /// The kind of value.
    pub kind: FlagKind,
    /// If true, the command line must set the flag.
    pub required: bool,
}

impl Flag {
    /// A flag that the command line must set.
    pub const fn required(name: &'static str, kind: FlagKind) -> Flag {
        Flag {
            name,
            kind,
            required: true,
        }
    }

    /// A flag that the command line can set.
    pub const fn optional(name: &'static str, kind: FlagKind) -> Flag {
        Flag {
            name,
            kind,
            required: false,
        }
    }
}

/// The value of one flag.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(Option<OsString>),
    List(Vec<OsString>),
    Integer(i64),
    Boolean(bool),
}

/// One flag of an [`Invocation`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    flag: Flag,
    set: bool,
    value: Value,
}

/// A parsed command line: the value of each flag and the positional arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    slots: Vec<Slot>,
    positionals: Vec<OsString>,
}

impl Invocation {
    fn new(flags: &[Flag]) -> Invocation {
        let slots = flags
            .iter()
            .map(|&flag| Slot {
                flag,
                set: false,
                value: match flag.kind {
                    FlagKind::Path => Value::Text(None),
                    FlagKind::PathList | FlagKind::StringList => Value::List(Vec::new()),
                    FlagKind::Integer { default } => Value::Integer(default),
                    FlagKind::Boolean => Value::Boolean(false),
                },
            })
            .collect();
        Invocation {
            slots,
            positionals: Vec::new(),
        }
    }

    fn value(&self, name: &str) -> Option<&Value> {
        self.slots
            .iter()
            .find(|slot| slot.flag.name == name)
            .map(|slot| &slot.value)
    }

    /// The value of the path flag `name`. `None` if the command line does not
    /// set it, or if the table has no path flag with that name.
    pub fn path(&self, name: &str) -> Option<&Path> {
        match self.value(name) {
            Some(Value::Text(Some(value))) => Some(Path::new(value)),
            _ => None,
        }
    }

    /// The values of the list flag `name`, in the order of the command line.
    /// `None` if the table has no list flag with that name.
    pub fn list(&self, name: &str) -> Option<&[OsString]> {
        match self.value(name) {
            Some(Value::List(values)) => Some(values),
            _ => None,
        }
    }

    /// The value of the integer flag `name`, or its default. `None` if the
    /// table has no integer flag with that name.
    pub fn integer(&self, name: &str) -> Option<i64> {
        match self.value(name) {
            Some(Value::Integer(value)) => Some(*value),
            _ => None,
        }
    }

    /// The value of the boolean flag `name`. `None` if the table has no
    /// boolean flag with that name.
    pub fn boolean(&self, name: &str) -> Option<bool> {
        match self.value(name) {
            Some(Value::Boolean(value)) => Some(*value),
            _ => None,
        }
    }

    /// The positional arguments, in the order of the command line.
    pub fn positionals(&self) -> &[OsString] {
        &self.positionals
    }

    /// The names of the required flags that the command line does not set, in
    /// the order of the table.
    pub(crate) fn missing_required(&self) -> Vec<&'static str> {
        self.slots
            .iter()
            .filter(|slot| slot.flag.required && !slot.set)
            .map(|slot| slot.flag.name)
            .collect()
    }

    fn slot_mut(&mut self, name: &[u8]) -> Option<&mut Slot> {
        self.slots
            .iter_mut()
            .find(|slot| slot.flag.name.as_bytes() == name)
    }
}

impl Slot {
    /// Sets the value from the command line, as the `Set` method and the
    /// validator of the Go flag do.
    fn set(&mut self, value: &[u8]) -> Result<(), UsageReason> {
        self.set = true;
        let name = self.flag.name;
        let invalid = |cause| UsageReason::InvalidValue {
            value: value.to_vec(),
            flag: name,
            cause,
        };
        match &mut self.value {
            Value::Text(text) => {
                if value.is_empty() {
                    return Err(invalid(ValueError::Empty));
                }
                *text = Some(os_string(value));
            }
            Value::List(values) => {
                if value.is_empty() {
                    return Err(invalid(ValueError::Empty));
                }
                values.push(os_string(value));
            }
            Value::Integer(n) => {
                *n = parse_int(value).map_err(|error| invalid(ValueError::Integer(error)))?;
            }
            Value::Boolean(b) => {
                *b = parse_bool(value).ok_or_else(|| invalid(ValueError::Boolean))?;
            }
        }
        Ok(())
    }
}

fn os_string(bytes: &[u8]) -> OsString {
    OsStr::from_bytes(bytes).to_os_string()
}

/// Parses `args` against `flags`.
///
/// `is_command` tells if an argument names a command. At the root, the parse
/// stops at the first argument that names a command, and that argument and
/// each later argument become positional arguments.
///
/// # Errors
///
/// Returns the reason of the first usage error: an unknown flag, a flag with
/// no value, or a value that is not valid. The parser does not check the
/// required flags and the positional arguments. The caller does that after a
/// parse with no error, in the sequence of the Go binary.
pub(crate) fn parse(
    args: &[OsString],
    flags: &[Flag],
    is_command: impl Fn(&[u8]) -> bool,
) -> Result<Invocation, UsageReason> {
    let mut invocation = Invocation::new(flags);
    let mut rest = args;
    while let Some((arg, after)) = rest.split_first() {
        rest = after;
        let raw = arg.as_bytes();
        // The Go parser classifies the trimmed argument, but keeps the raw
        // argument as a positional argument and as a value.
        let first = trim_space(raw);
        if first.is_empty() {
            invocation.positionals.push(arg.clone());
            continue;
        }
        if first == b"--" {
            invocation.positionals.extend_from_slice(rest);
            break;
        }
        if first[0] != b'-' {
            if is_command(first) {
                invocation.positionals.push(arg.clone());
                invocation.positionals.extend_from_slice(rest);
                break;
            }
            invocation.positionals.push(arg.clone());
            continue;
        }
        if first == b"-" {
            invocation.positionals.push(os_string(first));
            break;
        }
        let name_and_value = if let Some(name) = first.strip_prefix(b"--") {
            name
        } else if is_letter(first[1]) {
            &first[1..]
        } else {
            invocation.positionals.push(arg.clone());
            invocation.positionals.extend_from_slice(rest);
            break;
        };
        let (name, value) = match name_and_value.iter().position(|&b| b == b'=') {
            Some(at) => {
                // The value starts after the first '=' of the raw argument.
                let value_at = raw
                    .iter()
                    .position(|&b| b == b'=')
                    .map_or(raw.len(), |i| i + 1);
                (&name_and_value[..at], Some(&raw[value_at..]))
            }
            None => (name_and_value, None),
        };
        let Some(slot) = invocation.slot_mut(name) else {
            return Err(UsageReason::UnknownFlag(name.to_vec()));
        };
        let value: &[u8] = if slot.flag.kind == FlagKind::Boolean {
            match value {
                Some(value) if !value.is_empty() => value,
                _ => b"true",
            }
        } else if let Some(value) = value {
            value
        } else if let Some((next, after)) = rest.split_first() {
            rest = after;
            next.as_bytes()
        } else {
            return Err(UsageReason::MissingValue(first.to_vec()));
        };
        slot.set(value)?;
    }
    Ok(invocation)
}
