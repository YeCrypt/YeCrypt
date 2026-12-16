export interface EntropyEstimate {
  bits: number;
  label: string;
  percent: number;
  colorClass: string;
}

export function estimateEntropy(secret: string): EntropyEstimate {
  if (!secret) {
    return { bits: 0, label: "Empty", percent: 0, colorClass: "bg-zinc-700" };
  }

  let pool = 0;
  if (/[a-z]/.test(secret)) pool += 26;
  if (/[A-Z]/.test(secret)) pool += 26;
  if (/[0-9]/.test(secret)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(secret)) pool += 32;

  const bits = Math.round(secret.length * Math.log2(Math.max(pool, 1)));
  const percent = Math.min(100, Math.round((bits / 128) * 100));

  if (bits >= 128) {
    return {
      bits,
      label: "Quantum-Safe (128+ bit)",
      percent,
      colorClass: "bg-gradient-to-r from-cyan-400 to-indigo-500",
    };
  }
  if (bits >= 80) {
    return { bits, label: "Very Strong", percent, colorClass: "bg-emerald-400" };
  }
  if (bits >= 60) {
    return { bits, label: "Strong", percent, colorClass: "bg-cyan-400" };
  }
  if (bits >= 40) {
    return { bits, label: "Moderate", percent, colorClass: "bg-amber-400" };
  }
  return { bits, label: "Weak", percent, colorClass: "bg-rose-500" };
}
