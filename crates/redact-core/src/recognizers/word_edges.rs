use regex::Regex;
use regex_automata::{meta, Input, PatternID};
use std::fmt::Write;
use std::ops::Range;
use std::sync::LazyLock;

const SEPARATOR: &str = r"[[[\p{Alphabetic}\p{Mark}]&&[\p{scx:Han}\p{scx:Hiragana}\p{scx:Katakana}\p{scx:Hangul}\p{scx:Thai}\p{scx:Lao}\p{scx:Khmer}\p{scx:Myanmar}\p{scx:Bopomofo}]]\p{Join_Control}]";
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

/// Byte offsets between ASCII word characters and supported script letters,
/// marks, or join controls in one input.
#[derive(Debug, Default)]
pub struct RelaxedWordEdges(Vec<usize>);

impl RelaxedWordEdges {
    /// Collect the supplementary word edges in the input.
    pub fn new(text: &str) -> Self {
        let mut edges = Vec::new();
        if !text.is_ascii() {
            let mut from = 0;
            while let Some(pair) = RELAXED_EDGE.find_at(text, from) {
                let Some((split, _)) = pair.as_str().char_indices().nth(1) else {
                    break;
                };
                from = pair.start() + split;
                edges.push(from);
            }
        }
        Self(edges)
    }

    /// Whether the input has no supplementary word edges.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn ranges(&self, text: &str, max_len: Option<usize>) -> Vec<Range<usize>> {
        let mut ranges: Vec<Range<usize>> = Vec::new();
        if let Some(max_len) = max_len {
            for &edge in &self.0 {
                let start = crate::floor_char_boundary(text, edge.saturating_sub(max_len));
                let end = crate::ceil_char_boundary(text, edge.saturating_add(max_len));
                if let Some(last) = ranges.last_mut().filter(|last| start <= last.end) {
                    last.end = end;
                } else {
                    ranges.push(start..end);
                }
            }
        } else if !self.0.is_empty() {
            ranges.push(0..text.len());
        }
        ranges
    }
}

/// A match and its byte offsets in the original input.
#[derive(Debug, Clone, Copy)]
pub struct WordEdgeMatch<'text> {
    text: &'text str,
    start: usize,
    end: usize,
}

impl<'text> WordEdgeMatch<'text> {
    /// Byte offset of the beginning of the match.
    pub fn start(self) -> usize {
        self.start
    }

    /// Byte offset just past the end of the match.
    pub fn end(self) -> usize {
        self.end
    }

    /// Matched text, without normalization.
    pub fn as_str(self) -> &'text str {
        &self.text[self.start..self.end]
    }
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
    regex: meta::Regex,
    max_len: Option<usize>,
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
    /// Pass the input's collected edges for the supplementary search.
    pub fn matches<'pattern, 'text, 'edges>(
        &'pattern self,
        text: &'text str,
        group: usize,
        or_whole: bool,
        edges: Option<&'edges RelaxedWordEdges>,
    ) -> impl Iterator<Item = WordEdgeMatch<'text>> + use<'pattern, 'text, 'edges> {
        let use_captures = group != 0 || or_whole;
        let whole = (edges.is_none() && !use_captures).then(|| self.original.find_iter(text));
        let captured = (edges.is_none() && use_captures).then(|| self.original.captures_iter(text));
        let extra = self.relaxed.as_ref().zip(edges);
        whole
            .into_iter()
            .flatten()
            .chain(captured.into_iter().flatten().filter_map(move |caps| {
                caps.get(group)
                    .or_else(|| or_whole.then(|| caps.get_match()))
            }))
            .map(move |matched| WordEdgeMatch {
                text,
                start: matched.start(),
                end: matched.end(),
            })
            .chain(extra.into_iter().flat_map(move |(extra, edges)| {
                edges
                    .ranges(text, extra.max_len)
                    .into_iter()
                    .flat_map(move |range| {
                        extra
                            .regex
                            .captures_iter(Input::new(text).span(range))
                            .filter_map(move |caps| {
                                let mut used_edge = false;
                                for edge in
                                    extra.edges.iter().filter_map(|&slot| caps.get_group(slot))
                                {
                                    if edges.0.binary_search(&edge.start).is_err() {
                                        return None;
                                    }
                                    used_edge = true;
                                }
                                if !used_edge {
                                    return None;
                                }
                                let span = extra
                                    .groups
                                    .get(group)
                                    .and_then(|&slot| caps.get_group(slot))
                                    .or_else(|| if or_whole { caps.get_group(0) } else { None })?;
                                Some(WordEdgeMatch {
                                    text,
                                    start: span.start,
                                    end: span.end,
                                })
                            })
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
        let hir = regex_syntax::parse(&source).ok()?;
        let max_len = hir.properties().maximum_len();
        let regex = meta::Regex::builder().build_from_hir(&hir).ok()?;
        let mut edges = Vec::new();
        let mut groups = Vec::new();
        for (slot, name) in regex
            .group_info()
            .pattern_names(PatternID::ZERO)
            .enumerate()
        {
            if name.is_some_and(|name| name.starts_with(MARKER)) {
                edges.push(slot);
            } else {
                groups.push(slot);
            }
        }
        (!edges.is_empty()).then_some(Self {
            regex,
            max_len,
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
        let edges = RelaxedWordEdges::new(text);
        let hit = regex.matches(text, 2, false, Some(&edges)).next().unwrap();
        assert_eq!(hit.as_str(), "１2");
        assert_eq!(hit.start(), "税TAX-".len());
        assert_eq!(regex.matches("税TAX-１２番号", 2, false, None).count(), 0);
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
                regex
                    .matches(text, 0, false, Some(&RelaxedWordEdges::new(text)))
                    .next()
                    .is_none(),
                "{text}"
            );
        }
        let text = "前123後456前";
        assert_eq!(
            regex
                .matches(text, 0, false, Some(&RelaxedWordEdges::new(text)))
                .count(),
            2
        );
    }

    #[test]
    fn search_windows_preserve_input_context() {
        let middle = format!(
            "{}前123。{}前456。{}",
            "x ".repeat(24),
            "x ".repeat(24),
            "x ".repeat(24)
        );
        let edges = RelaxedWordEdges::new(&middle);
        let regex = WordEdgeRegex::new(r"\b\d{3}\b").unwrap();
        assert_eq!(
            edges
                .ranges(&middle, regex.relaxed.as_ref().unwrap().max_len)
                .len(),
            2
        );
        assert_eq!(
            regex
                .matches(&middle, 0, false, Some(&edges))
                .map(WordEdgeMatch::as_str)
                .collect::<Vec<_>>(),
            ["123", "456"]
        );
        let anchored = WordEdgeRegex::new(r"\b\d{3}。x\z").unwrap();
        let text = "start start 前123。xxxxxxxxxxxxxxxxxxxxxxxxxxx";
        assert!(anchored
            .matches(text, 0, false, Some(&RelaxedWordEdges::new(text)))
            .next()
            .is_none());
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
