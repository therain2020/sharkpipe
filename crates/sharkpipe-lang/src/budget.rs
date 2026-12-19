//! Token-budget estimation and deterministic truncation (v0.6 M39).
//! The token estimate uses the chars/4 heuristic documented in the README.
//!
//! Truncation is purely character-based (never byte-based) so it is
//! deterministic and safe on multi-byte (CJK/emoji) input. When a text does
//! not fit a budget it keeps the largest character prefix that still fits
//! together with the fixed marker
//!
//! ```text
//! \n[truncated: X of Y chars; raise --max-tokens or narrow with filter/select]
//! ```
//!
//! where `X` is the number of original characters kept and `Y` is the total
//! number of characters of the original text.

pub const CHARS_PER_TOKEN: usize = 4;

/// Estimate tokens for `text` using the chars/4 heuristic (rounded up).
pub fn estimate_tokens(text: &str) -> usize {
    let chars = text.chars().count();
    (chars + CHARS_PER_TOKEN - 1) / CHARS_PER_TOKEN
}

/// The truncation marker appended to a cut text. `kept_chars` is the number of
/// original characters kept, `total_chars` the original character count.
pub fn truncation_marker(kept_chars: usize, total_chars: usize) -> String {
    format!(
        "\n[truncated: {} of {} chars; raise --max-tokens or narrow with filter/select]",
        kept_chars, total_chars
    )
}

/// Number of decimal digits of `n` (0 has 1 digit).
fn digits(n: usize) -> usize {
    let mut d = 1usize;
    let mut v = n;
    while v >= 10 {
        v /= 10;
        d += 1;
    }
    d
}

fn too_small_error(n: usize, marker_chars: usize) -> String {
    let need_tokens = (marker_chars + CHARS_PER_TOKEN - 1) / CHARS_PER_TOKEN;
    format!(
        "token budget too small: --max-tokens {} cannot fit the truncation marker (need at least {} tokens)",
        n, need_tokens
    )
}

/// Apply an optional token budget to `text`, returning `(text, truncated)`.
///
/// * `None` or a text whose estimate is `<= n` is returned unchanged
///   (`truncated == false`).
/// * Otherwise the largest character prefix `X` is kept such that
///   `original[..X chars] + marker(X, Y)` still estimates `<= n`, and
///   `truncated == true`. `Y` is the original total character count.
/// * If even `X = 0` (marker only) does not fit `n`, an `Err` with a clear
///   message is returned.
pub fn apply_budget(text: &str, max_tokens: Option<usize>) -> Result<(String, bool), String> {
    let Some(n) = max_tokens else {
        return Ok((text.to_string(), false));
    };
    if estimate_tokens(text) <= n {
        return Ok((text.to_string(), false));
    }
    let chars: Vec<char> = text.chars().collect();
    let total = chars.len();
    // A text estimating <= n tokens has at most n * 4 chars.
    let max_chars = n.saturating_mul(CHARS_PER_TOKEN);
    let total_digits = digits(total);

    // Minimum possible marker (X = 0, 1 digit). If it does not fit, fail.
    let marker0_chars = truncation_marker(0, total).chars().count();
    if max_chars < marker0_chars {
        return Err(too_small_error(n, marker0_chars));
    }

    // The marker length depends only on the number of digits of X. Scan each
    // digit-width segment [lo, hi] of X; within a segment the marker length is
    // constant so the largest fitting X is `min(hi, max_chars - marker_len)`.
    let mut best: Option<usize> = None;
    for d in 1..=total_digits {
        let lo = if d == 1 {
            0
        } else {
            10usize.saturating_pow((d - 1) as u32)
        };
        let hi = if d == total_digits {
            // X < total (the text did not fit, so total > max_chars >= X + marker).
            total.saturating_sub(1)
        } else {
            10usize.saturating_pow(d as u32).saturating_sub(1)
        };
        if lo > hi {
            continue;
        }
        // Marker length for any X with exactly `d` digits.
        let sample_x = if d == 1 { 0 } else { lo };
        let marker_chars = truncation_marker(sample_x, total).chars().count();
        let Some(allowed) = max_chars.checked_sub(marker_chars) else {
            continue;
        };
        let cand = allowed.min(hi);
        if cand >= lo {
            best = Some(best.map_or(cand, |b| b.max(cand)));
        }
    }

    let Some(kept) = best else {
        // Unreachable given the marker0 check above, but stay defensive.
        return Err(too_small_error(n, marker0_chars));
    };

    let mut out: String = chars[..kept].iter().collect();
    out.push_str(&truncation_marker(kept, total));
    debug_assert!(
        estimate_tokens(&out) <= n,
        "budget invariant violated: {} > {}",
        estimate_tokens(&out),
        n
    );
    Ok((out, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_ascii() -> String {
        (0..2000)
            .map(|i| (b'a' + (i % 26) as u8) as char)
            .collect()
    }

    #[test]
    fn estimate_tokens_is_ceil_chars_over_4() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("a"), 1);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        // Chars, not bytes: 3 CJK chars = 9 bytes but 3 chars -> 1 token.
        assert_eq!(estimate_tokens("中文字"), 1);
        assert_eq!(estimate_tokens("中文字中"), 1);
        assert_eq!(estimate_tokens("中文字中文"), 2);
        // Emoji (non-BMP) counts as one char.
        assert_eq!(estimate_tokens("😀😀😀😀"), 1);
    }

    #[test]
    fn no_budget_leaves_text_unchanged() {
        let text = long_ascii();
        let (out, truncated) = apply_budget(&text, None).unwrap();
        assert_eq!(out, text);
        assert!(!truncated);
    }

    #[test]
    fn text_that_fits_is_unchanged() {
        let text = "hello world".to_string();
        let n = estimate_tokens(&text);
        let (out, truncated) = apply_budget(&text, Some(n)).unwrap();
        assert_eq!(out, text);
        assert!(!truncated);
        // Exact boundary: 4*n chars fit, 4*n + 1 does not.
        let exact: String = "x".repeat(40);
        let (out, truncated) = apply_budget(&exact, Some(10)).unwrap();
        assert_eq!(out, exact);
        assert!(!truncated);
    }

    #[test]
    fn truncation_respects_budget_and_marker_format() {
        let text = long_ascii();
        let total = text.chars().count();
        assert_eq!(total, 2000);
        // The marker for a 4-digit Y needs 20 tokens; budgets below that must
        // error instead of truncating.
        assert!(apply_budget(&text, Some(16)).is_err());
        assert!(apply_budget(&text, Some(19)).is_err());
        for n in [24usize, 32, 64, 128, 256] {
            let (out, truncated) = apply_budget(&text, Some(n)).unwrap();
            assert!(truncated, "n={} must truncate", n);
            assert!(
                estimate_tokens(&out) <= n,
                "n={} exceeded: estimate {}",
                n,
                estimate_tokens(&out)
            );
            // Output is a prefix of the original followed by the exact marker.
            let marker_start = out
                .find("\n[truncated: ")
                .unwrap_or_else(|| panic!("n={} missing marker: {:?}", n, out));
            let prefix = &out[..marker_start];
            let kept = prefix.chars().count();
            let expected_marker = format!(
                "\n[truncated: {} of {} chars; raise --max-tokens or narrow with filter/select]",
                kept, total
            );
            assert_eq!(
                &out[marker_start..],
                expected_marker.as_str(),
                "n={} bad marker",
                n
            );
            assert_eq!(prefix, &text[..marker_start], "n={} prefix mismatch", n);
            assert!(kept < total);
        }
    }

    #[test]
    fn truncation_is_deterministic_and_maximal() {
        let text = long_ascii();
        for n in [32usize, 100, 200] {
            let a = apply_budget(&text, Some(n)).unwrap();
            let b = apply_budget(&text, Some(n)).unwrap();
            assert_eq!(a, b, "n={} must be deterministic", n);
            let (out, truncated) = a;
            assert!(truncated);
            let marker_start = out.find("\n[truncated: ").unwrap();
            let kept = out[..marker_start].chars().count();
            // Keeping one more char (with the marker for kept+1) must exceed n.
            let chars: Vec<char> = text.chars().collect();
            let mut one_more: String = chars[..kept + 1].iter().collect();
            one_more.push_str(&truncation_marker(kept + 1, chars.len()));
            assert!(
                estimate_tokens(&one_more) > n,
                "n={}: kept {} is not maximal (kept+1 estimates {})",
                n,
                kept,
                estimate_tokens(&one_more)
            );
        }
    }

    #[test]
    fn truncates_on_char_boundaries_for_multibyte_text() {
        // CJK + emoji mix; each char is 3 or 4 UTF-8 bytes.
        let unit = "中文😀ab";
        let text = unit.repeat(200);
        let total_chars = text.chars().count();
        let total_bytes = text.len();
        assert!(total_bytes > total_chars);
        for n in [24usize, 48, 96, 192] {
            let (out, truncated) = apply_budget(&text, Some(n)).unwrap();
            assert!(truncated, "n={} must truncate", n);
            assert!(
                estimate_tokens(&out) <= n,
                "n={} estimate {} > {}",
                n,
                estimate_tokens(&out),
                n
            );
            let marker_start = out.find("\n[truncated: ").unwrap();
            let prefix = &out[..marker_start];
            let kept = prefix.chars().count();
            // Prefix must be a valid char-boundary slice equal to the original prefix.
            let expected_prefix: String = text.chars().take(kept).collect();
            assert_eq!(prefix, expected_prefix, "n={} char-boundary mismatch", n);
            let expected_marker = format!(
                "\n[truncated: {} of {} chars; raise --max-tokens or narrow with filter/select]",
                kept, total_chars
            );
            assert_eq!(&out[marker_start..], expected_marker.as_str());
            assert!(kept < total_chars);
        }
    }

    #[test]
    fn budget_too_small_errors() {
        let text = long_ascii();
        // n == 0 can never fit the marker.
        let err = apply_budget(&text, Some(0)).unwrap_err();
        assert!(err.contains("token budget too small"), "err: {}", err);
        let err = apply_budget(&text, Some(1)).unwrap_err();
        assert!(err.contains("token budget too small"), "err: {}", err);

        let total = text.chars().count();
        let need = estimate_tokens(&truncation_marker(0, total));
        // One below the minimum fails...
        if need > 0 {
            assert!(apply_budget(&text, Some(need - 1)).is_err());
        }
        // ...and the minimum succeeds (with X = 0 if nothing else fits).
        let (out, truncated) = apply_budget(&text, Some(need)).unwrap();
        assert!(truncated);
        assert!(estimate_tokens(&out) <= need);
        assert!(out.contains("[truncated: "));
    }

    #[test]
    fn empty_text_with_zero_budget_is_unchanged() {
        let (out, truncated) = apply_budget("", Some(0)).unwrap();
        assert_eq!(out, "");
        assert!(!truncated);
    }

    #[test]
    fn marker_digit_width_transition_is_handled() {
        // Total chars = 400 (3-digit Y), exercise budgets that keep 1, 2 and 3
        // digit X values to be sure the digit-width scan picks the maximum.
        let text: String = "a".repeat(400);
        for n in [21usize, 25, 30, 40, 45, 60] {
            let (out, truncated) = apply_budget(&text, Some(n)).unwrap();
            assert!(truncated, "n={}", n);
            assert!(estimate_tokens(&out) <= n, "n={}", n);
            let marker_start = out.find("\n[truncated: ").unwrap();
            let kept = out[..marker_start].chars().count();
            let mut one_more = "a".repeat(kept + 1);
            one_more.push_str(&truncation_marker(kept + 1, 400));
            assert!(estimate_tokens(&one_more) > n, "n={} kept={} not maximal", n, kept);
        }
    }
}
