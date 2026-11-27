//! The "did you mean" suggestion for an unknown command.

/// The largest edit distance that gives a suggestion.
const MAX_DISTANCE: usize = 2;

/// Gives the name in `names` that is nearest to `token`, if its edit distance
/// is [`MAX_DISTANCE`] or less. If two names have the same distance, the first
/// name wins. The distance counts bytes, as the Go code does.
pub(crate) fn suggest<'a>(
    token: &[u8],
    names: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let mut best = None;
    let mut best_distance = MAX_DISTANCE + 1;
    for name in names {
        let distance = levenshtein(token, name.as_bytes());
        if distance < best_distance {
            best = Some(name);
            best_distance = distance;
        }
    }
    best
}

/// The Levenshtein distance between two byte strings.
fn levenshtein(a: &[u8], b: &[u8]) -> usize {
    // Two rows of the table are enough: the previous row and the current row.
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_levenshtein_counts_edits() {
        let cases: &[(&str, &str, usize)] = &[
            ("", "", 0),
            ("", "split", 5),
            ("split", "", 5),
            ("split", "split", 0),
            ("splt", "split", 1),
            ("spilt", "split", 2),
            ("restor", "restore", 1),
            ("kitten", "sitting", 3),
            ("xyzzy", "keygen", 5),
        ];
        for (a, b, want) in cases {
            assert_eq!(levenshtein(a.as_bytes(), b.as_bytes()), *want, "{a} {b}");
        }
    }

    #[test]
    fn test_levenshtein_counts_bytes_not_characters() {
        // "é" is two bytes, so one character change is two byte edits.
        assert_eq!(levenshtein("é".as_bytes(), b"e"), 2);
    }

    #[test]
    fn test_suggest_gives_nearest_name_within_limit() {
        let names = ["keygen", "split", "restore"];
        assert_eq!(suggest(b"splt", names), Some("split"));
        assert_eq!(suggest(b"spl", names), Some("split"));
        assert_eq!(suggest(b"keygn", names), Some("keygen"));
        assert_eq!(suggest(b"xyzzy", names), None);
        assert_eq!(suggest(b"sp", names), None);
        assert_eq!(suggest(b"", names), None);
    }

    #[test]
    fn test_suggest_first_name_wins_a_tie() {
        assert_eq!(suggest(b"ab", ["ax", "xb"]), Some("ax"));
        assert_eq!(suggest(b"ab", ["xb", "ax"]), Some("xb"));
    }

    #[test]
    fn test_suggest_limit_is_two_edits() {
        assert_eq!(suggest(b"abcxx", ["abcde"]), Some("abcde"));
        assert_eq!(suggest(b"abxxx", ["abcde"]), None);
    }
}
