//! Offline BIP-39 Seed Phrase Validator & Generator.
//!
//! Validates word count (12/15/18/21/24), verifies each word against the
//! official 2048-word English BIP-39 wordlist, and checks the SHA-256 entropy
//! checksum 100% offline.

use bip39::{Language, Mnemonic, MnemonicType};
use serde::Serialize;

use crate::error::{Result, YeCryptError};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bip39ValidationResult {
    pub valid: bool,
    pub word_count: usize,
    pub valid_word_count: bool,
    pub invalid_words: Vec<String>,
    pub checksum_valid: bool,
    pub entropy_bits: usize,
    pub message: String,
}

#[tauri::command]
pub fn validate_bip39_phrase(phrase: String) -> Bip39ValidationResult {
    let words: Vec<String> = phrase
        .split_whitespace()
        .map(|w| w.trim().to_ascii_lowercase())
        .filter(|w| !w.is_empty())
        .collect();
    let word_count = words.len();
    let valid_word_count = matches!(word_count, 12 | 15 | 18 | 21 | 24);
    let entropy_bits = match word_count {
        12 => 128,
        15 => 160,
        18 => 192,
        21 => 224,
        24 => 256,
        _ => 0,
    };

    let wordmap = Language::English.wordmap();
    let mut invalid_words = Vec::new();
    for w in &words {
        if wordmap.get_bits(w).is_none() {
            invalid_words.push(w.clone());
        }
    }

    let normalized = words.join(" ");
    let checksum_valid = if valid_word_count && invalid_words.is_empty() {
        Mnemonic::validate(&normalized, Language::English).is_ok()
    } else {
        false
    };

    let valid = valid_word_count && invalid_words.is_empty() && checksum_valid;
    let message = if valid {
        format!("Valid {word_count}-word BIP-39 mnemonic ({entropy_bits}-bit entropy, SHA-256 checksum verified).")
    } else if !valid_word_count {
        format!("Invalid word count ({word_count}). BIP-39 requires 12, 15, 18, 21, or 24 words.")
    } else if !invalid_words.is_empty() {
        format!(
            "{} word(s) not found in the BIP-39 English wordlist: {}",
            invalid_words.len(),
            invalid_words.join(", ")
        )
    } else {
        "All words are in the BIP-39 wordlist, but the SHA-256 checksum is invalid (check word order or typos).".into()
    };

    Bip39ValidationResult {
        valid,
        word_count,
        valid_word_count,
        invalid_words,
        checksum_valid,
        entropy_bits,
        message,
    }
}

#[tauri::command]
pub fn generate_bip39_phrase(word_count: u8) -> Result<String> {
    let mtype = match word_count {
        12 => MnemonicType::Words12,
        15 => MnemonicType::Words15,
        18 => MnemonicType::Words18,
        21 => MnemonicType::Words21,
        24 => MnemonicType::Words24,
        _ => {
            return Err(YeCryptError::InvalidFormat(
                "Word count must be 12, 15, 18, 21, or 24.".into(),
            ))
        }
    };
    let m = Mnemonic::new(mtype, Language::English);
    Ok(m.phrase().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_known_bip39_vector_and_rejects_bad_checksum() {
        // Official BIP-39 all-"abandon"..."about" 12-word test vector
        let good = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let res = validate_bip39_phrase(good.into());
        assert!(res.valid);
        assert!(res.checksum_valid);
        assert_eq!(res.word_count, 12);

        // Swapping last word breaks checksum
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let res_bad = validate_bip39_phrase(bad.into());
        assert!(!res_bad.valid);
        assert!(res_bad.invalid_words.is_empty());
        assert!(!res_bad.checksum_valid);
    }
}
