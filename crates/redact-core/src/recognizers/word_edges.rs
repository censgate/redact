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
    /// Whether a match has a longest length.
    bounded: bool,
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
            bounded: regex_syntax::parse(pattern)
                .is_ok_and(|hir| hir.properties().maximum_len().is_some()),
        })
    }

    /// The original pattern and capture layout.
    pub fn original(&self) -> &Regex {
        &self.original
    }

    /// Find matches in the original or supplementary search. Group 0 means
    /// the whole match; a missing group is omitted unless `or_whole` is set.
    /// Pass the input's collected edges for the supplementary search.
    ///
    /// When only a group is asked for and no more than a delimiter follows it in the
    /// match, the next search starts where that group ended. The same delimiter may
    /// stand before the next value. This is only done for a pattern whose matches have
    /// a longest length: without one, each new search could read the rest of the text.
    pub fn matches<'pattern, 'text, 'edges>(
        &'pattern self,
        text: &'text str,
        group: usize,
        or_whole: bool,
        edges: Option<&'edges RelaxedWordEdges>,
    ) -> impl Iterator<Item = WordEdgeMatch<'text>> + use<'pattern, 'text, 'edges> {
        let use_captures = group != 0 || or_whole;
        let whole = (edges.is_none() && !use_captures).then(|| self.original.find_iter(text));
        let captured = (edges.is_none() && or_whole).then(|| self.original.captures_iter(text));
        let values = (edges.is_none() && group != 0 && !or_whole).then(|| {
            each_value(text, 0..text.len(), self.bounded, move |from| {
                let caps = self.original.captures_at(text, from)?;
                let value = caps.get(group);
                Some((caps.get_match().range(), value.map(|m| m.range()), value))
            })
            .flatten()
        });
        let extra = self.relaxed.as_ref().zip(edges);
        let bounded = self.bounded;
        whole
            .into_iter()
            .flatten()
            .chain(captured.into_iter().flatten().filter_map(move |caps| {
                caps.get(group)
                    .or_else(|| or_whole.then(|| caps.get_match()))
            }))
            .chain(values.into_iter().flatten())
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
                        let only_value = group != 0 && !or_whole;
                        let plain = (!only_value).then(|| {
                            extra
                                .regex
                                .captures_iter(Input::new(text).span(range.clone()))
                        });
                        let values = only_value.then(|| {
                            let mut caps = extra.regex.create_captures();
                            let end = range.end;
                            each_value(text, range, bounded, move |from| {
                                let input = Input::new(text).span(from..end);
                                extra.regex.search_captures(&input, &mut caps);
                                let value = extra
                                    .groups
                                    .get(group)
                                    .and_then(|&slot| caps.get_group(slot));
                                Some((
                                    caps.get_match()?.range(),
                                    value.map(|v| v.range()),
                                    caps.clone(),
                                ))
                            })
                        });
                        plain
                            .into_iter()
                            .flatten()
                            .chain(values.into_iter().flatten())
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

/// The most bytes behind a value that the next match may use again. It is enough
/// for a delimiter, and short, so a long rest of a match is never searched twice.
pub(crate) const SHARED_DELIMITER: usize = 4;

/// Walk the matches in `range`, as the iterators of the regex crates do, but go on
/// where the value ended if only a delimiter follows it and `again` is set. `search` returns the match
/// from an offset on, its value, and what to pass on.
fn each_value<T, S>(
    text: &str,
    range: Range<usize>,
    again: bool,
    mut search: S,
) -> impl Iterator<Item = T> + use<'_, T, S>
where
    S: FnMut(usize) -> Option<(Range<usize>, Option<Range<usize>>, T)>,
{
    let mut from = range.start;
    let mut last_end = None;
    std::iter::from_fn(move || loop {
        if from > range.end {
            return None;
        }
        let (whole, value, item) = search(from)?;
        if whole.is_empty() && last_end == Some(whole.end) {
            // An empty match right behind the last one is none.
            from += text[from..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        last_end = Some(whole.end);
        from = match value {
            Some(value)
                if again && value.end > from && whole.end - value.end <= SHARED_DELIMITER =>
            {
                value.end
            }
            _ => whole.end,
        };
        return Some(item);
    })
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
    fn a_delimiter_after_one_value_may_stand_before_the_next() {
        let values = |pattern: &str, text: &str, relaxed: bool| {
            let edges = relaxed.then(|| RelaxedWordEdges::new(text));
            WordEdgeRegex::new(pattern)
                .unwrap()
                .matches(text, 1, false, edges.as_ref())
                .map(|m| m.as_str().to_string())
                .collect::<Vec<_>>()
        };
        let pattern = r"(?:^|[^a-z0-9])([a-z][0-9]{3})(?:[^a-z0-9]|$)";
        assert_eq!(
            values(pattern, "a123,b456\nc789", false),
            ["a123", "b456", "c789"]
        );
        // The group may be empty or missing, also beside longer characters.
        assert_eq!(values(r"(x*)", "éx", false), ["", "x"]);
        assert_eq!(values(r"é|(x)", "ééx", false), ["x"]);
        assert_eq!(
            values(r"(?:^|,|号)\b([0-9]{3})(?:,|号|$)", "号123号456号", true),
            ["123", "456"]
        );
        // What follows a value is searched again only if it is short.
        assert_eq!(values("(a)a*$", &"a".repeat(1 << 20), false).len(), 1);
        // Nor after a value of a pattern that may read on to the end each time: at
        // every colon this one looks for a `Z`.
        let pattern = r"(?:a|:(?:[ax:]*Z)?a)(x):";
        let text = "ax:".repeat(1 << 18);
        assert_eq!(values(pattern, &text, false).len(), 1 << 18);
    }

    #[test]
    fn whole_matches_are_those_of_the_original_iterator() {
        let text = "前a後";
        let regex = WordEdgeRegex::new(r"(?:\b[ax]|\b)").unwrap();
        let spans: Vec<_> = regex
            .matches(text, 0, false, Some(&RelaxedWordEdges::new(text)))
            .map(|m| (m.start(), m.end()))
            .collect();
        assert_eq!(spans, [(3, 4)]);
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
