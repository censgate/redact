use regex::{Match, Regex};
use std::fmt::Write;
use std::sync::LazyLock;

const SEPARATOR: &str = r"[[[\p{Alphabetic}\p{Mark}]&&[\p{scx:Han}\p{scx:Hiragana}\p{scx:Katakana}\p{scx:Hangul}\p{scx:Thai}]]\p{Join_Control}]";
const ASCII_WORD: &str = r"[A-Za-z0-9_]";
const MARKER: &str = "__redact_edge_";

#[allow(
    clippy::expect_used,
    reason = "the word edge expression is fixed and tested"
)]
static RELAXED_EDGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!("{ASCII_WORD}{SEPARATOR}|{SEPARATOR}{ASCII_WORD}"))
        .expect("valid word edge regex")
});

/// Whether the text contains an ASCII word character next to a supported
/// script letter, mark, or join control.
pub fn has_relaxed_word_edge(text: &str) -> bool {
    !text.is_ascii() && RELAXED_EDGE.is_match(text)
}

/// A pattern with separate searches for original and relaxed word edges.
/// Neither search changes the text, offsets, or the pattern's character classes.
/// The relaxed search marks each use of an ASCII-only boundary so it can
/// require a supported neighbor at that exact position. The extra capture
/// slots are not exposed to callers.
#[derive(Debug, Clone)]
pub struct WordEdgeRegex {
    original: Regex,
    relaxed: Option<RelaxedRegex>,
}

#[derive(Debug, Clone)]
struct RelaxedRegex {
    regex: Regex,
    groups: Vec<usize>,
    edges: Vec<usize>,
}

impl WordEdgeRegex {
    /// Compile a pattern, keeping the original regex for the primary search.
    ///
    /// # Errors
    /// Returns an error if the original regex is invalid.
    pub fn new(pattern: &str) -> Result<Self, regex::Error> {
        Ok(Self {
            original: Regex::new(pattern)?,
            relaxed: RelaxedRegex::new(pattern),
        })
    }

    /// The original pattern and capture layout.
    pub fn original(&self) -> &Regex {
        &self.original
    }

    /// Find matches in the original or supplementary search. Group 0 means
    /// the whole match; a missing group is omitted unless `or_whole` is set.
    pub fn matches<'pattern, 'text>(
        &'pattern self,
        text: &'text str,
        group: usize,
        or_whole: bool,
        relaxed: bool,
    ) -> impl Iterator<Item = Match<'text>> + use<'pattern, 'text> {
        let use_captures = group != 0 || or_whole;
        let whole = (!relaxed && !use_captures).then(|| self.original.find_iter(text));
        let captured = (!relaxed && use_captures).then(|| self.original.captures_iter(text));
        let extra = self.relaxed.as_ref().filter(|_| relaxed);
        whole
            .into_iter()
            .flatten()
            .chain(captured.into_iter().flatten().filter_map(move |caps| {
                caps.get(group)
                    .or_else(|| or_whole.then(|| caps.get_match()))
            }))
            .chain(extra.into_iter().flat_map(move |extra| {
                extra.regex.captures_iter(text).filter_map(move |caps| {
                    let mut used_edge = false;
                    for edge in extra.edges.iter().filter_map(|&slot| caps.get(slot)) {
                        let start = text[..edge.start()]
                            .char_indices()
                            .next_back()
                            .map_or(edge.start(), |(start, _)| start);
                        let end = text[edge.end()..]
                            .chars()
                            .next()
                            .map_or(edge.end(), |next| edge.end() + next.len_utf8());
                        if !RELAXED_EDGE.is_match(&text[start..end]) {
                            return None;
                        }
                        used_edge = true;
                    }
                    if !used_edge {
                        return None;
                    }
                    extra
                        .groups
                        .get(group)
                        .and_then(|&slot| caps.get(slot))
                        .or_else(|| or_whole.then(|| caps.get_match()))
                })
            }))
    }
}

impl RelaxedRegex {
    fn new(pattern: &str) -> Option<Self> {
        if !pattern.contains(r"\b") || pattern.contains(MARKER) {
            return None;
        }
        let mut source = String::with_capacity(pattern.len());
        let mut chars = pattern.chars().peekable();
        let mut index = 0;
        while let Some(chr) = chars.next() {
            if chr != '\\' {
                source.push(chr);
                continue;
            }
            let next = chars.next()?;
            if next == 'b' && chars.peek() != Some(&'{') {
                write!(source, r"(?:\b|(?P<{MARKER}{index}>(?-u:\b)))").ok()?;
                index += 1;
            } else {
                source.extend([chr, next]);
            }
        }
        if index == 0 {
            return None;
        }
        let regex = Regex::new(&source).ok()?;
        let mut edges = Vec::new();
        let mut groups = Vec::new();
        for (slot, name) in regex.capture_names().enumerate() {
            if name.is_some_and(|name| name.starts_with(MARKER)) {
                edges.push(slot);
            } else {
                groups.push(slot);
            }
        }
        (!edges.is_empty()).then_some(Self {
            regex,
            edges,
            groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relaxed_matches_keep_capture_numbers_and_unicode_classes() {
        let regex = WordEdgeRegex::new(r"\b(TAX-)(?P<value>\d{2})\b").unwrap();
        let text = "税TAX-１2番号";
        let hit = regex.matches(text, 2, false, true).next().unwrap();
        assert_eq!(hit.as_str(), "１2");
        assert_eq!(hit.start(), "税TAX-".len());
        assert_eq!(regex.matches("税TAX-１２番号", 2, false, false).count(), 0);
    }

    #[test]
    fn relaxed_matches_do_not_split_unrelated_letters_digits_or_marks() {
        let regex = WordEdgeRegex::new(r"\b[0-9]{3}\b").unwrap();
        for text in [
            "前123é",
            "前123١",
            "前123๗",
            "前123１",
            "前123\u{301}",
            "前123_",
            "前1234",
        ] {
            assert!(
                regex.matches(text, 0, false, true).next().is_none(),
                "{text}"
            );
        }
        assert_eq!(regex.matches("前123後456前", 0, false, true).count(), 2);
    }

    #[test]
    fn escaped_and_explicit_boundaries_are_not_rewritten() {
        for pattern in [r"\\b123", r"\b{start}123\b{end}", r"(?x) 123 # \b"] {
            assert!(
                WordEdgeRegex::new(pattern).unwrap().relaxed.is_none(),
                "{pattern}"
            );
        }
    }
}
