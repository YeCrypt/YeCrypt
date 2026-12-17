use serde::Serialize;

const COMMON_PASSWORDS: &[&str] = &[
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "password",
    "password123",
    "qwerty",
    "qwerty123",
    "qwertyuiop",
    "abc123",
    "111111",
    "000000",
    "admin",
    "admin123",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "baseball",
    "football",
    "iloveyou",
    "trustno1",
    "sunshine",
    "princess",
    "master",
    "shadow",
    "ashley",
    "bailey",
    "passw0rd",
    "p@ssw0rd",
    "charlie",
    "donald",
    "freedom",
    "whatever",
    "qazwsx",
    "1q2w3e4r",
    "1qaz2wsx",
    "zaq12wsx",
    "asdfgh",
    "zxcvbn",
    "secret",
    "changeme",
    "bitcoin",
    "crypto",
    "yecrypt",
];

const KEYBOARD_WALKS: &[&str] = &[
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "1234567890",
    "0987654321",
    "qazwsxedc",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordCheckReport {
    pub score: u8,
    pub verdict: String,
    pub is_common_breach: bool,
    pub warnings: Vec<String>,
}

fn normalize_leet(s: &str) -> String {
    s.to_ascii_lowercase()
        .chars()
        .map(|c| match c {
            '@' => 'a',
            '4' => 'a',
            '3' => 'e',
            '1' | '!' => 'i',
            '0' => 'o',
            '$' | '5' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

pub fn check_password_offline(password: &str) -> PasswordCheckReport {
    let mut warnings = Vec::new();
    let len = password.chars().count();
    if len == 0 {
        return PasswordCheckReport {
            score: 0,
            verdict: "Empty".into(),
            is_common_breach: false,
            warnings: vec!["Enter a password to evaluate.".into()],
        };
    }

    let lower = password.to_ascii_lowercase();
    let leet = normalize_leet(password);
    let is_common_breach = COMMON_PASSWORDS
        .iter()
        .any(|&w| lower == w || leet == w || (len <= 14 && lower.contains(w) && w.len() >= 6));

    if is_common_breach {
        warnings.push("Matches a commonly leaked password or predictable dictionary pattern.".into());
    }

    if len < 12 {
        warnings.push("Shorter than 12 characters; use 16+ characters for strong protection.".into());
    }

    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());
    let classes = u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit) + u8::from(has_symbol);
    if classes < 3 && len < 20 {
        warnings.push("Low character variety (mix uppercase, lowercase, digits, and symbols).".into());
    }

    if KEYBOARD_WALKS.iter().any(|w| lower.contains(&w[..4])) {
        warnings.push("Contains a sequential keyboard walk (e.g. qwerty, 1234).".into());
    }

    let chars: Vec<char> = password.chars().collect();
    if chars.windows(3).any(|w| w[0] == w[1] && w[1] == w[2]) {
        warnings.push("Contains 3 or more repeated consecutive characters.".into());
    }

    let mut score: i32 = (len.min(24) as i32) * 3 + (classes as i32) * 7;
    if is_common_breach {
        score = score.min(15);
    }
    if warnings.len() >= 2 && !is_common_breach {
        score -= 15;
    }
    let score = score.clamp(0, 100) as u8;

    let verdict = match score {
        0..=34 => "Weak",
        35..=64 => "Fair",
        65..=84 => "Strong",
        _ => "Very Strong",
    }
    .to_string();

    PasswordCheckReport {
        score,
        verdict,
        is_common_breach,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_password_checker_flags_weak_and_accepts_strong() {
        let weak = check_password_offline("P@ssw0rd");
        assert!(weak.is_common_breach);
        assert!(weak.score < 35);

        let strong = check_password_offline("Correct-Horse-84-Quantum!Vault");
        assert!(!strong.is_common_breach);
        assert!(strong.score >= 85);
        assert!(strong.warnings.is_empty());
    }
}
