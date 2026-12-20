// Mirrors src-tauri/src/passphrase_policy.rs so the screen can say what is wrong while typing.
// The backend check is the one that counts; keep both in step.

export const MIN_MASTER_LEN = 12;
export const MAX_MASTER_LEN = 256;

const COMMON = new Set([
  "123456789012", "1234567890123", "12345678901234", "qwertyuiopas", "qwertyuiop123",
  "password1234", "password12345", "passwordpassword", "iloveyou1234", "administrator",
  "letmein12345", "welcome12345", "changeme1234", "masterpassword", "mypassword123",
  "abcdefghijkl", "abc123abc123", "senha1234567", "senhasenha12", "minhasenha123",
  "trustno1trustno1", "aaaaaaaaaaaa", "yecryptyecrypt", "yecrypt12345",
]);

function isSequence(s: string): boolean {
  const c = [...s].map((ch) => ch.codePointAt(0)!);
  const steps = c.slice(1).map((v, i) => v - c[i]);
  if (steps.length > 0 && (steps.every((d) => d === 1) || steps.every((d) => d === -1))) return true;
  return ["1234567890", "qwertyuiopasdfghjklzxcvbnm"].some((row) => {
    const doubled = row.repeat(4);
    return doubled.includes(s) || [...doubled].reverse().join("").includes(s);
  });
}

/** Why `p` cannot be a master passphrase, or null when it is fine. */
export function masterPassphraseProblem(p: string): string | null {
  const n = [...p].length;
  if (n < MIN_MASTER_LEN) {
    return `Use at least ${MIN_MASTER_LEN} characters (${n} now). A few unrelated words make a long passphrase that is easy to remember.`;
  }
  if (n > MAX_MASTER_LEN) return `Use at most ${MAX_MASTER_LEN} characters.`;
  if (p.trim() === "") return "The passphrase cannot be only spaces.";
  const lower = p.toLowerCase();
  if (new Set(lower).size < 4) return "Use more than three different characters.";
  if (isSequence(lower)) return "A run of consecutive keys or digits (like 123456… or abcdef…) is guessed first.";
  if (COMMON.has(lower)) return "This passphrase is on lists of common passwords. Choose something less predictable.";
  return null;
}

export const MASTER_RULE_TEXT = `At least ${MIN_MASTER_LEN} characters, no repeated or consecutive runs, not a common password.`;
