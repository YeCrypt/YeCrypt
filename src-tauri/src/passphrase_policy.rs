//! One rule for every passphrase that guards the whole vault: the Master Lock passphrase, the decoy
//! passphrase, a new passphrase set with the recovery key, and the passphrase that wraps the
//! encryption-at-rest key.
//!
//! It applies when a passphrase is created or changed, never when one is typed to unlock, so an
//! older, shorter passphrase keeps working until it is changed. It follows NIST SP 800-63B: length
//! matters, composition rules do not, and well-known or trivially guessable passphrases are refused.
//! The frontend mirrors it in `src/lib/passphrasePolicy.ts` for instant feedback; this check is
//! the one that counts.

use crate::error::{Result, YeCryptError};

/// Minimum length, counted in characters (not bytes).
pub const MIN_MASTER_LEN: usize = 12;
/// Upper bound, so a pasted file cannot make Argon2id hash megabytes.
pub const MAX_MASTER_LEN: usize = 256;

/// Very common passphrases that pass the length check but are among the first ones guessed.
const COMMON: &[&str] = &[
    "123456789012", "1234567890123", "12345678901234", "qwertyuiopas", "qwertyuiop123",
    "password1234", "password12345", "passwordpassword", "iloveyou1234", "administrator",
    "letmein12345", "welcome12345", "changeme1234", "masterpassword", "mypassword123",
    "abcdefghijkl", "abc123abc123", "senha1234567", "senhasenha12", "minhasenha123",
    "trustno1trustno1", "aaaaaaaaaaaa", "yecryptyecrypt", "yecrypt12345",
];

/// Why `passphrase` is not allowed as a master passphrase, or `None` when it is fine.
pub fn problem(passphrase: &str) -> Option<String> {
    let n = passphrase.chars().count();
    if n < MIN_MASTER_LEN {
        return Some(format!(
            "Use at least {MIN_MASTER_LEN} characters ({n} now). A few unrelated words make a long passphrase that is easy to remember."
        ));
    }
    if n > MAX_MASTER_LEN {
        return Some(format!("Use at most {MAX_MASTER_LEN} characters."));
    }
    if passphrase.trim().is_empty() {
        return Some("The passphrase cannot be only spaces.".into());
    }
    let lower = passphrase.to_lowercase();
    let distinct: std::collections::HashSet<char> = lower.chars().collect();
    if distinct.len() < 4 {
        return Some("Use more than three different characters.".into());
    }
    if is_sequence(&lower) {
        return Some("A run of consecutive keys or digits (like 123456… or abcdef…) is guessed first.".into());
    }
    if COMMON.contains(&lower.as_str()) {
        return Some("This passphrase is on lists of common passwords. Choose something less predictable.".into());
    }
    None
}

/// Refuses a passphrase that breaks the rule. `what` names it in the message, e.g. "Master Lock passphrase".
pub fn check(passphrase: &str, what: &str) -> Result<()> {
    match problem(passphrase) {
        Some(why) => Err(YeCryptError::InvalidKey(format!("{what}: {why}"))),
        None => Ok(()),
    }
}

/// True when every character follows the previous one by +1 or -1 (abcdef, 987654) or the whole
/// string is a slice of a keyboard row.
fn is_sequence(s: &str) -> bool {
    let c: Vec<u32> = s.chars().map(|c| c as u32).collect();
    let steps: Vec<i64> = c.windows(2).map(|w| w[1] as i64 - w[0] as i64).collect();
    if !steps.is_empty() && (steps.iter().all(|&d| d == 1) || steps.iter().all(|&d| d == -1)) {
        return true;
    }
    const ROWS: &[&str] = &["1234567890", "qwertyuiopasdfghjklzxcvbnm"];
    ROWS.iter().any(|row| {
        let doubled = row.repeat(4);
        let rev: String = doubled.chars().rev().collect();
        doubled.contains(s) || rev.contains(s)
    })
}

#[tauri::command]
pub fn master_passphrase_rules() -> serde_json::Value {
    serde_json::json!({ "minLength": MIN_MASTER_LEN, "maxLength": MAX_MASTER_LEN })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_is_counted_in_characters() {
        assert!(problem("short").is_some());
        assert!(problem("ççççççççççç").is_some(), "11 chars even though more bytes");
        assert!(problem("çãõ-river-lamp").is_none());
    }

    #[test]
    fn weak_but_long_passphrases_are_refused() {
        for p in ["aaaaaaaaaaaaaaaa", "abababababab", "123456789012", "abcdefghijklmn", "qwertyuiopasdf", "Password1234", "  x  y  x  y  "] {
            assert!(problem(p).is_some(), "{p} should be refused");
        }
    }

    #[test]
    fn ordinary_good_passphrases_pass() {
        for p in ["correct horse battery", "Tr0ub4dor&3xyz", "mesa azul janela 42", "Master-Key-2026!"] {
            assert!(problem(p).is_none(), "{p}: {:?}", problem(p));
        }
        assert!(problem(&"x9".repeat(200)).is_some(), "too long");
    }

    #[test]
    fn the_message_names_the_passphrase() {
        let e = check("abc", "Decoy passphrase").unwrap_err().to_string();
        assert!(e.contains("Decoy passphrase") && e.contains("12"), "{e}");
    }
}
