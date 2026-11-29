//! The `sh` blocks of the documents of the repository, for the tests that
//! run the commands that a document quotes.
//!
//! A test reads the blocks of one section and runs each line in a scratch
//! directory. A line that the test does not know fails the test, so the
//! document and the test cannot drift apart. The tests are
//! `test_split_readme_round_trip` in `acceptance.rs` (the section "Round
//! trip" of the README) and `test_usage_hardware_commands_run_with_the_fake`
//! in `plugin_pin.rs` (the hardware sections of `docs/usage.md`).

use std::fs;
use std::path::Path;

/// Reads the file at `relative` from the root of the repository.
pub fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

/// The `sh` blocks of the section of `text` that starts at the line
/// `heading`, for example `## Round trip`. The section ends at the next
/// heading of the same level or of a higher level. Each block is its lines
/// that are not empty, in order.
pub fn sh_blocks(text: &str, heading: &str) -> Vec<Vec<String>> {
    let level = heading.chars().take_while(|c| *c == '#').count();
    assert!(level > 0, "{heading:?} is not a heading");
    let mut lines = text.lines().skip_while(|line| *line != heading);
    assert!(lines.next().is_some(), "no section {heading:?}");
    let mut blocks = Vec::new();
    // In a fenced block: the lines of an sh block, or None for another
    // block. A line in a fenced block is never a heading.
    let mut fence: Option<Option<Vec<String>>> = None;
    for line in lines {
        let fenced = line.trim_start().starts_with("```");
        if let Some(open) = fence.as_mut() {
            if fenced {
                blocks.extend(fence.take().flatten());
            } else if let Some(block) = open
                && !line.trim().is_empty()
            {
                block.push(line.to_owned());
            }
            continue;
        }
        if fenced {
            fence = Some((line.trim() == "```sh").then(Vec::new));
            continue;
        }
        let hashes = line.chars().take_while(|c| *c == '#').count();
        if hashes > 0 && hashes <= level && line[hashes..].starts_with(' ') {
            break;
        }
    }
    assert!(
        fence.is_none(),
        "a fenced block of {heading:?} does not end"
    );
    blocks
}
