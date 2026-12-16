use rand::rngs::SysRng;
use rand_core::{Rng as _, UnwrapErr};
use serde::{Deserialize, Serialize};

use crate::error::{Result, YeCryptError};

/// Curated Diceware wordlist (~9.26 bits of entropy per word).
const DICEWARE_WORDS: &[&str] = &[
    "abbey", "acorn", "actor", "adapt", "adobe", "aegis", "agile", "aging",
    "agony", "ahead", "aimed", "aisle", "alarm", "album", "alert", "algae",
    "alias", "alibi", "alien", "align", "alike", "alive", "alloy", "aloft",
    "alone", "alpha", "altar", "alter", "amber", "amble", "amend", "amino",
    "amity", "among", "ample", "angel", "anger", "angle", "angry", "anime",
    "ankle", "annex", "antic", "anvil", "aorta", "apart", "aphid", "apple",
    "apply", "apron", "arena", "argon", "argue", "arise", "armor", "aroma",
    "arose", "array", "arrow", "arson", "artsy", "ascot", "ashen", "aside",
    "asked", "aspen", "asset", "atlas", "atoll", "atoms", "atone", "attic",
    "audio", "audit", "auger", "aunts", "avail", "avert", "avian", "avoid",
    "await", "awake", "award", "aware", "awash", "awful", "awoke", "axial",
    "axiom", "azure", "bacon", "badge", "badly", "bagel", "baggy", "baker",
    "balmy", "banjo", "barge", "baron", "basal", "basic", "basil", "basin",
    "basis", "batch", "baton", "bayou", "beach", "beads", "beamy", "beans",
    "beard", "beast", "beech", "beefy", "began", "begin", "begun", "being",
    "belay", "belch", "belle", "belly", "below", "bench", "beret", "berry",
    "berth", "bevel", "bezel", "bible", "bicep", "biker", "bilge", "binge",
    "biome", "birch", "birds", "birth", "bison", "biter", "black", "blade",
    "blame", "bland", "blank", "blare", "blast", "blaze", "bleak", "bleat",
    "bleed", "blend", "bless", "blimp", "blind", "blink", "bliss", "blitz",
    "bloat", "block", "bloke", "blond", "blood", "bloom", "blown", "blues",
    "bluff", "blunt", "blurb", "blurt", "blush", "board", "boast", "bobby",
    "bogey", "boggy", "boils", "bolted", "bonus", "boost", "booth", "booty",
    "booze", "borax", "borne", "bosom", "bossy", "botch", "bough", "bound",
    "bowel", "bower", "boxer", "brace", "braid", "brain", "brake", "brand",
    "brash", "brass", "brave", "bravo", "brawl", "brawn", "bread", "break",
    "breed", "briar", "bribe", "brick", "bride", "brief", "brier", "brine",
    "bring", "brink", "briny", "brisk", "broad", "broil", "broke", "brood",
    "brook", "broom", "broth", "brown", "brunt", "brush", "brute", "buddy",
    "budge", "buggy", "bugle", "build", "built", "bulge", "bulky", "bully",
    "bunch", "bunny", "burly", "burnt", "burst", "bushel", "bushy", "buyer",
    "bylaw", "bytes", "cabin", "cable", "cacao", "cache", "cacti", "caddy",
    "cadet", "cadre", "caged", "cagey", "cairn", "camel", "cameo", "canal",
    "candy", "caned", "canoe", "canon", "caper", "carat", "cargo", "carol",
    "carry", "carve", "caste", "catch", "cater", "cause", "cedar", "chain",
    "chair", "chalk", "champ", "chant", "chaos", "chard", "charm", "chart",
    "chase", "chasm", "cheap", "cheat", "check", "cheek", "cheer", "chess",
    "chest", "chick", "chief", "child", "chili", "chill", "chimp", "china",
    "chirp", "chive", "choir", "choke", "chord", "chore", "chose", "chuck",
    "chump", "chunk", "churn", "chute", "cider", "cigar", "cinch", "circa",
    "civic", "civil", "clack", "claim", "clamp", "clang", "clank", "clash",
    "clasp", "class", "clean", "clear", "cleat", "cleft", "clerk", "click",
    "cliff", "climb", "cling", "cloak", "clock", "clone", "close", "cloth",
    "cloud", "clout", "clove", "clown", "clubs", "cluck", "clump", "clung",
    "coach", "coast", "cobra", "cocoa", "coded", "coder", "coils", "coins",
    "colon", "color", "comet", "comic", "comma", "conch", "condo", "coral",
    "cords", "corny", "couch", "cough", "could", "count", "coupe", "court",
    "coven", "cover", "covet", "cower", "coyly", "crack", "craft", "cramp",
    "crane", "crank", "crash", "crass", "crate", "crave", "crawl", "craze",
    "crazy", "creak", "cream", "credo", "creed", "creek", "creep", "creme",
    "crepe", "crept", "crest", "crick", "cried", "crime", "crimp", "crisp",
    "croak", "crock", "croft", "crone", "crony", "crook", "cross", "croup",
    "crowd", "crown", "crude", "cruel", "crumb", "crush", "crust", "crypt",
    "cubic", "cubit", "cumin", "cupid", "curio", "curly", "curry", "curse",
    "curve", "curvy", "cushy", "cyber", "cycle", "cynic", "daddy", "daily",
    "dairy", "daisy", "dance", "dandy", "datum", "daunt", "dealt", "death",
    "debar", "debit", "debug", "debut", "decal", "decay", "decor", "decoy",
    "decry", "deity", "delay", "delta", "delve", "demon", "demur", "denim",
    "dense", "depot", "depth", "derby", "deter", "detox", "deuce", "devil",
    "diary", "dicey", "digit", "diner", "dingo", "dingy", "diode", "dirge",
    "dirty", "disco", "ditch", "ditto", "ditty", "diver", "dizzy", "dodge",
    "dodgy", "dogma", "doing", "dolly", "donor", "donut", "dopey", "doubt",
    "dough", "douse", "dowdy", "dowel", "downy", "dowry", "dozen", "draft",
    "drain", "drake", "drama", "drank", "drape", "drawl", "drawn", "dread",
    "dream", "dress", "dried", "drier", "drift", "drill", "drink", "drive",
    "droit", "droll", "drone", "drool", "droop", "dross", "drove", "drown",
    "druid", "drunk", "dryer", "dryly", "duchy", "dully", "dummy", "dumpy",
    "dunce", "dusky", "dusty", "dutch", "duvet", "dwarf", "dwell", "dwelt",
    "dying", "eager", "eagle", "early", "earth", "easel", "eaten", "eater",
    "ebony", "eclat", "edict", "edify", "eerie", "egret", "eight", "eject",
    "eking", "elate", "elbow", "elder", "elect", "elegy", "elfin", "elide",
    "elite", "elope", "elude", "email", "embed", "ember", "emcee", "empty",
    "enact", "endow", "enema", "enemy", "enjoy", "ennui", "ensue", "enter",
    "entry", "envoy", "epoch", "epoxy", "equal", "equip", "erase", "erect",
    "erode", "error", "erupt", "essay", "ether", "ethic", "ethos", "evade",
    "event", "every", "evict", "evoke", "exact", "exalt", "excel", "exert",
    "exile", "exist", "expel", "extol", "extra", "exult", "fable", "facet",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GeneratorMode {
    Diceware,
    Password,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateSecretRequest {
    pub mode: GeneratorMode,
    // Diceware options
    pub word_count: Option<usize>,
    pub separator: Option<String>,
    pub capitalize: Option<bool>,
    pub append_number: Option<bool>,
    // Password options
    pub length: Option<usize>,
    pub uppercase: Option<bool>,
    pub lowercase: Option<bool>,
    pub digits: Option<bool>,
    pub symbols: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedSecret {
    pub secret: String,
    pub entropy_bits: f64,
    pub strength: String,
}

/// Unbiased random index in `0..upper` using rejection sampling from SysRng.
fn random_index(rng: &mut UnwrapErr<SysRng>, upper: usize) -> usize {
    assert!(upper > 0);
    let u = upper as u64;
    let limit = u64::MAX - (u64::MAX % u);
    loop {
        let v = rng.next_u64();
        if v < limit {
            return (v % u) as usize;
        }
    }
}

fn strength_label(bits: f64) -> String {
    if bits >= 128.0 {
        "Quantum-Safe (128+ bit)".into()
    } else if bits >= 80.0 {
        "Very Strong".into()
    } else if bits >= 60.0 {
        "Strong".into()
    } else {
        "Moderate".into()
    }
}

pub fn generate_secret_impl(req: &GenerateSecretRequest) -> Result<GeneratedSecret> {
    let mut rng = UnwrapErr(SysRng);

    match req.mode {
        GeneratorMode::Diceware => {
            let count = req.word_count.unwrap_or(7).clamp(4, 16);
            let sep = req.separator.as_deref().unwrap_or("-");
            let cap = req.capitalize.unwrap_or(true);
            let append_num = req.append_number.unwrap_or(true);

            let mut words = Vec::with_capacity(count);
            for _ in 0..count {
                let w = DICEWARE_WORDS[random_index(&mut rng, DICEWARE_WORDS.len())];
                if cap {
                    let mut chars = w.chars();
                    let first = chars.next().unwrap().to_uppercase().to_string();
                    words.push(format!("{first}{}", chars.as_str()));
                } else {
                    words.push(w.to_string());
                }
            }

            let mut secret = words.join(sep);
            let mut entropy_bits = (count as f64) * (DICEWARE_WORDS.len() as f64).log2();
            if append_num {
                let num = random_index(&mut rng, 100);
                secret.push_str(&format!("{sep}{num:02}"));
                entropy_bits += 100.0_f64.log2();
            }

            Ok(GeneratedSecret {
                secret,
                entropy_bits: (entropy_bits * 10.0).round() / 10.0,
                strength: strength_label(entropy_bits),
            })
        }
        GeneratorMode::Password => {
            let len = req.length.unwrap_or(24).clamp(8, 128);
            let use_upper = req.uppercase.unwrap_or(true);
            let use_lower = req.lowercase.unwrap_or(true);
            let use_digits = req.digits.unwrap_or(true);
            let use_symbols = req.symbols.unwrap_or(true);

            let mut sets: Vec<&[u8]> = Vec::new();
            if use_upper {
                sets.push(b"ABCDEFGHJKLMNPQRSTUVWXYZ");
            }
            if use_lower {
                sets.push(b"abcdefghijkmnopqrstuvwxyz");
            }
            if use_digits {
                sets.push(b"23456789");
            }
            if use_symbols {
                sets.push(b"!@#$%^&*()-_=+[]{}:;,.?");
            }

            if sets.is_empty() {
                return Err(YeCryptError::InvalidKey(
                    "Select at least one character set".into(),
                ));
            }

            let mut pool: Vec<u8> = Vec::new();
            for s in &sets {
                pool.extend_from_slice(s);
            }

            let mut chars: Vec<u8> = Vec::with_capacity(len);
            // Guarantee at least 1 character from each selected set
            for s in &sets {
                if chars.len() < len {
                    chars.push(s[random_index(&mut rng, s.len())]);
                }
            }
            while chars.len() < len {
                chars.push(pool[random_index(&mut rng, pool.len())]);
            }

            // Fisher-Yates shuffle
            for i in (1..chars.len()).rev() {
                let j = random_index(&mut rng, i + 1);
                chars.swap(i, j);
            }

            let secret = String::from_utf8(chars)
                .map_err(|e| YeCryptError::KdfError(e.to_string()))?;
            let entropy_bits = (len as f64) * (pool.len() as f64).log2();

            Ok(GeneratedSecret {
                secret,
                entropy_bits: (entropy_bits * 10.0).round() / 10.0,
                strength: strength_label(entropy_bits),
            })
        }
    }
}
