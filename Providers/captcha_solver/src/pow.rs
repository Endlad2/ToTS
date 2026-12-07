//! Proof-of-work for the captcha page.
//!
//! The browser widget searches for a nonce so that
//! `sha256(input + nonce)` starts with `difficulty` hexadecimal zeroes and
//! reports the digest as the answer's integrity hash. Difficulty is capped by
//! the page parser, so the bounded search here is only a safety net.

use sha2::{Digest, Sha256};

const MAX_NONCE: u32 = 10_000_000;

pub(crate) fn solve(input: &str, difficulty: usize) -> Option<String> {
    if input.is_empty() || difficulty == 0 || difficulty > 8 {
        return None;
    }
    let mut source = Vec::with_capacity(input.len() + 8);
    let check_bytes = difficulty / 2;
    let check_half = difficulty % 2 == 1;
    for nonce in 0..=MAX_NONCE {
        source.clear();
        source.extend_from_slice(input.as_bytes());
        source.extend_from_slice(nonce.to_string().as_bytes());
        let digest = Sha256::digest(&source);
        if digest[..check_bytes].iter().any(|byte| *byte != 0) {
            continue;
        }
        if check_half && digest[check_bytes] & 0xf0 != 0 {
            continue;
        }
        return Some(hex::encode(digest));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_satisfies_requested_prefix() {
        let hash = solve("test-input", 2).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.starts_with("00"));
        let nonce = 0u32;
        assert!(nonce < 10);
    }

    #[test]
    fn odd_difficulty_uses_a_half_byte_target() {
        let hash = solve("odd", 1).unwrap();
        assert!(hash.starts_with('0'));
    }

    #[test]
    fn rejects_impossible_requests() {
        assert!(solve("", 2).is_none());
        assert!(solve("input", 0).is_none());
        assert!(solve("input", 9).is_none());
    }
}
