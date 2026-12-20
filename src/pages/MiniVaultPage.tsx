import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  Atom,
  Check,
  Copy,
  Dices,
  KeyRound,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  Unlock,
  User,
  X,
} from "lucide-react";
import { useClipboardAutoClear } from "../lib/clipboard";
import { api } from "../lib/tauri";
import type {
  DecryptedPasswordEntry,
  GeneratedSecret,
  GeneratorMode,
  KeyPairSummary,
  MiniVaultLockState,
  OtpCodeView,
  PasswordEntryMetadata,
} from "../types/crypto";

type TabMode = "all" | "passwords" | "totp" | "generator";

type SearchRow =
  | { kind: "password"; entry: DecryptedPasswordEntry }
  | { kind: "otp"; otp: OtpCodeView };

export function MiniVaultPage() {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [tab, setTab] = useState<TabMode>("all");
  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);

  const [lockState, setLockState] = useState<MiniVaultLockState | null>(null);
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [metaList, setMetaList] = useState<PasswordEntryMetadata[]>([]);
  const [decrypted, setDecrypted] = useState<Record<string, DecryptedPasswordEntry>>({});
  const [otps, setOtps] = useState<OtpCodeView[]>([]);

  // Inline unlock for password entries that need a key/entry passphrase
  const [unlockPass, setUnlockPass] = useState("");
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlocking, setUnlocking] = useState(false);
  const [needsPassphrase, setNeedsPassphrase] = useState(false);

  // Generator state
  const [genMode, setGenMode] = useState<GeneratorMode>("password");
  const [genLength, setGenLength] = useState(24);
  const [genUppercase, setGenUppercase] = useState(true);
  const [genLowercase, setGenLowercase] = useState(true);
  const [genDigits, setGenDigits] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [genWords, setGenWords] = useState(7);
  const [genSeparator, setGenSeparator] = useState("-");
  const [genCapitalize, setGenCapitalize] = useState(true);
  const [genAppendNum, setGenAppendNum] = useState(true);
  const [generated, setGenerated] = useState<GeneratedSecret | null>(null);

  const { copiedId: copiedPwId, remaining: pwRemaining, copy: copyPw } =
    useClipboardAutoClear("password");
  const { copiedId: copiedOtpId, remaining: otpRemaining, copy: copyOtp } =
    useClipboardAutoClear("totp");

  const focusSearch = useCallback(() => {
    window.setTimeout(() => inputRef.current?.focus(), 20);
  }, []);

  const refreshGenerator = useCallback(async () => {
    try {
      const res = await api.generateSecret({
        mode: genMode,
        wordCount: genWords,
        separator: genSeparator,
        capitalize: genCapitalize,
        appendNumber: genAppendNum,
        length: genLength,
        uppercase: genUppercase,
        lowercase: genLowercase,
        digits: genDigits,
        symbols: genSymbols,
      });
      setGenerated(res);
    } catch {
      // keep previous value if no charset selected
    }
  }, [
    genMode,
    genWords,
    genSeparator,
    genCapitalize,
    genAppendNum,
    genLength,
    genUppercase,
    genLowercase,
    genDigits,
    genSymbols,
  ]);

  useEffect(() => {
    void refreshGenerator();
  }, [refreshGenerator]);

  const tryAutoDecrypt = useCallback(
    async (kList: KeyPairSummary[], mList: PasswordEntryMetadata[], passAttempt = "") => {
      const keyMap = new Map(kList.map((k) => [k.id, k]));
      let anyFailed = false;
      const next: Record<string, DecryptedPasswordEntry> = {};

      await Promise.all(
        mList.map(async (m) => {
          const k = keyMap.get(m.keyId);
          if (!k) return;
          if (k.hasPassphrase && !passAttempt) {
            anyFailed = true;
            return;
          }
          try {
            const dec = await api.decryptPasswordEntry(
              m.id,
              k.id,
              k.hasPassphrase ? passAttempt : null,
              passAttempt,
              true
            );
            next[m.id] = dec;
          } catch {
            anyFailed = true;
          }
        })
      );

      setDecrypted((prev) => ({ ...prev, ...next }));
      setNeedsPassphrase(anyFailed && Object.keys(next).length < mList.length);
      return Object.keys(next).length;
    },
    []
  );

  const loadData = useCallback(async () => {
    try {
      const ls = await api.getMiniVaultLockState();
      setLockState(ls);
      if (!ls.atRestReady || ls.screenLocked) {
        return;
      }
      const [kList, mList, otpList] = await Promise.all([
        api.listKeys(),
        api.listPasswordMetadata(),
        api.listOtpCodes(),
      ]);
      setKeys(kList);
      setMetaList(mList);
      setOtps(otpList);
      if (mList.length > 0) {
        await tryAutoDecrypt(kList, mList);
      }
    } catch {
      // ignore when locked
    }
  }, [tryAutoDecrypt]);

  useEffect(() => {
    void loadData();
    focusSearch();

    const unlistenOpen = listen("mini-vault://opened", () => {
      setQuery("");
      setSelectedIndex(0);
      void loadData();
      focusSearch();
    });
    return () => {
      void unlistenOpen.then((fn) => fn());
    };
  }, [loadData, refreshGenerator, focusSearch]);

  // Live 1s countdown for TOTP codes
  useEffect(() => {
    if (otps.length === 0) return;
    const timer = window.setInterval(() => {
      setOtps((prev) => {
        const shouldReload = prev.some((o) => o.otpType === "totp" && o.remainingSeconds <= 1);
        if (shouldReload) {
          void api.listOtpCodes().then(setOtps).catch(() => {});
          return prev;
        }
        return prev.map((o) =>
          o.otpType === "totp" ? { ...o, remainingSeconds: Math.max(0, o.remainingSeconds - 1) } : o
        );
      });
    }, 1000);
    return () => window.clearInterval(timer);
  }, [otps.length]);

  const rows = useMemo<SearchRow[]>(() => {
    const q = query.trim().toLowerCase();
    const out: SearchRow[] = [];

    if (tab === "all" || tab === "passwords") {
      const entries = Object.values(decrypted).filter((e) => {
        if (!q) return true;
        return (
          e.service.toLowerCase().includes(q) ||
          e.username.toLowerCase().includes(q) ||
          e.url.toLowerCase().includes(q) ||
          e.category.toLowerCase().includes(q)
        );
      });
      entries.sort((a, b) => a.service.localeCompare(b.service));
      for (const entry of entries) {
        out.push({ kind: "password", entry });
      }
    }

    if (tab === "all" || tab === "totp") {
      const filteredOtps = otps.filter((o) => {
        if (!q) return true;
        return (
          o.issuer.toLowerCase().includes(q) ||
          o.account.toLowerCase().includes(q) ||
          o.category.toLowerCase().includes(q)
        );
      });
      filteredOtps.sort((a, b) => (a.issuer || a.account).localeCompare(b.issuer || b.account));
      for (const otp of filteredOtps) {
        out.push({ kind: "otp", otp });
      }
    }

    return out;
  }, [tab, query, decrypted, otps]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query, tab]);

  const handleCopyRow = useCallback(
    async (row: SearchRow) => {
      if (row.kind === "password") {
        await copyPw(`pw:${row.entry.id}`, row.entry.password);
      } else {
        await copyOtp(`otp:${row.otp.id}`, row.otp.code);
      }
    },
    [copyPw, copyOtp]
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        void api.hideMiniVault();
        return;
      }
      if (tab === "generator") return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelectedIndex((i) => (rows.length > 0 ? Math.min(i + 1, rows.length - 1) : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelectedIndex((i) => Math.max(i - 1, 0));
      } else if (e.key === "Enter" && rows[selectedIndex]) {
        const activeEl = document.activeElement;
        if (activeEl && activeEl.getAttribute("data-unlock-input") === "true") return;
        e.preventDefault();
        void handleCopyRow(rows[selectedIndex]);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [rows, selectedIndex, tab, handleCopyRow]);

  const handleUnlockPasswords = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!unlockPass) return;
    setUnlockError(null);
    setUnlocking(true);
    try {
      const count = await tryAutoDecrypt(keys, metaList, unlockPass);
      if (count === 0) {
        setUnlockError("No passwords unlocked with that passphrase.");
      } else {
        setUnlockPass("");
      }
    } finally {
      setUnlocking(false);
    }
  };

  const isLocked = lockState ? !lockState.atRestReady || lockState.screenLocked : false;
  const unlockedCount = Object.keys(decrypted).length;
  const lockedCount = Math.max(0, metaList.length - unlockedCount);

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden border border-zinc-800 bg-[#07070b] text-zinc-100 select-none">
      {/* Draggable top bar + search */}
      <div
        data-tauri-drag-region
        className="flex items-center gap-2.5 border-b border-zinc-800/80 bg-[#0a0a10] px-4 py-3"
      >
        <Search className="h-4 w-4 shrink-0 text-cyan-400" />
        <input
          ref={inputRef}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search passwords, 2FA codes..."
          disabled={tab === "generator" || isLocked}
          className="flex-1 bg-transparent text-sm text-white placeholder-zinc-500 focus:outline-none disabled:opacity-50"
        />
        <span className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-[10px] text-zinc-500">
          ESC
        </span>
        <button
          type="button"
          onClick={() => void api.hideMiniVault()}
          title="Close (Esc)"
          className="rounded-lg p-1 text-zinc-500 hover:bg-zinc-800 hover:text-zinc-200"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Mode tabs */}
      <div className="flex items-center justify-between border-b border-zinc-800/70 bg-[#09090e] px-3 py-1.5 text-xs">
        <div className="flex items-center gap-1">
          {(
            [
              { id: "all", label: "All" },
              { id: "passwords", label: "Passwords" },
              { id: "totp", label: "2FA" },
              { id: "generator", label: "Generator" },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`rounded-lg px-2.5 py-1 font-medium transition ${
                tab === item.id
                  ? "bg-cyan-500/15 text-cyan-300"
                  : "text-zinc-400 hover:bg-zinc-800/70 hover:text-zinc-200"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        {(pwRemaining !== null || otpRemaining !== null) && (
          <span className="text-[11px] text-emerald-400">
            Copied! Clears in {pwRemaining ?? otpRemaining}s
          </span>
        )}
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-3">
        {tab === "generator" ? (
          <div className="space-y-3 p-1">
            {/* Mode toggle */}
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setGenMode("password")}
                className={`flex items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium transition ${
                  genMode === "password"
                    ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-300"
                    : "border-zinc-800 bg-[#0b0b10] text-zinc-400 hover:text-zinc-200"
                }`}
              >
                <KeyRound className="h-3.5 w-3.5" />
                Password
              </button>
              <button
                type="button"
                onClick={() => setGenMode("diceware")}
                className={`flex items-center justify-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium transition ${
                  genMode === "diceware"
                    ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-300"
                    : "border-zinc-800 bg-[#0b0b10] text-zinc-400 hover:text-zinc-200"
                }`}
              >
                <Dices className="h-3.5 w-3.5" />
                Passphrase
              </button>
            </div>

            {/* Generated secret + Quantum Strength Meter */}
            <div className="rounded-xl border border-zinc-800 bg-[#0c0c12] p-3.5">
              <div className="flex items-center justify-between gap-2">
                <code className="break-all font-mono text-sm text-cyan-300 select-all">
                  {generated?.secret ?? "..."}
                </code>
                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => void refreshGenerator()}
                    title="Regenerate"
                    className="rounded-lg border border-zinc-800 bg-zinc-900 p-2 text-zinc-300 hover:border-cyan-500/40"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => generated && void copyPw("gen", generated.secret)}
                    className="flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-black hover:bg-cyan-400"
                  >
                    {copiedPwId === "gen" ? (
                      <>
                        <Check className="h-3.5 w-3.5" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="h-3.5 w-3.5" />
                        Copy
                      </>
                    )}
                  </button>
                </div>
              </div>

              {generated && (() => {
                const bits = Math.round(generated.entropyBits);
                const quantumBits = Math.round(bits / 2);
                const pct = Math.min(100, Math.round((bits / 256) * 100));
                const barClass =
                  bits >= 256
                    ? "bg-gradient-to-r from-cyan-400 via-indigo-400 to-purple-500"
                    : bits >= 128
                      ? "bg-gradient-to-r from-cyan-400 to-indigo-500"
                      : bits >= 80
                        ? "bg-emerald-400"
                        : bits >= 60
                          ? "bg-cyan-400"
                          : bits >= 40
                            ? "bg-amber-400"
                            : "bg-rose-500";
                const quantumLabel =
                  bits >= 256
                    ? "Post-Quantum Safe (128+ bit Grover)"
                    : bits >= 128
                      ? "Quantum-Resistant (64+ bit Grover)"
                      : bits >= 80
                        ? "Classical Strong"
                        : "Weak vs Quantum";
                return (
                  <div className="mt-3 space-y-1.5">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-800">
                      <div
                        className={`h-full transition-all duration-300 ${barClass}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="flex items-center gap-1.5 font-medium text-cyan-300">
                        <Atom className="h-3.5 w-3.5 text-indigo-400" />
                        {quantumLabel}
                      </span>
                      <span className="font-mono text-zinc-400">
                        {bits}b classical · {quantumBits}b quantum
                      </span>
                    </div>
                  </div>
                );
              })()}
            </div>

            {/* Mode options */}
            {genMode === "password" ? (
              <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-[#0b0b10] p-3.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-zinc-300">Length: {genLength} characters</span>
                  <input
                    type="range"
                    min={12}
                    max={64}
                    value={genLength}
                    onChange={(e) => setGenLength(Number(e.target.value))}
                    className="w-40 accent-cyan-500"
                  />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genUppercase}
                      onChange={(e) => setGenUppercase(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Uppercase (A-Z)
                  </label>
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genLowercase}
                      onChange={(e) => setGenLowercase(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Lowercase (a-z)
                  </label>
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genDigits}
                      onChange={(e) => setGenDigits(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Digits (0-9)
                  </label>
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genSymbols}
                      onChange={(e) => setGenSymbols(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Symbols (!@#$)
                  </label>
                </div>
              </div>
            ) : (
              <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-[#0b0b10] p-3.5 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-zinc-300">Words: {genWords}</span>
                  <input
                    type="range"
                    min={4}
                    max={16}
                    value={genWords}
                    onChange={(e) => setGenWords(Number(e.target.value))}
                    className="w-40 accent-cyan-500"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <span className="text-zinc-400">Separator:</span>
                    {["-", ".", "_", " "].map((sep) => (
                      <button
                        key={sep}
                        type="button"
                        onClick={() => setGenSeparator(sep)}
                        className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                          genSeparator === sep
                            ? "border-cyan-500/60 bg-cyan-500/15 text-cyan-300"
                            : "border-zinc-800 bg-zinc-900 text-zinc-400"
                        }`}
                      >
                        {sep === " " ? "space" : sep}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-4">
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genCapitalize}
                      onChange={(e) => setGenCapitalize(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Capitalize words
                  </label>
                  <label className="flex items-center gap-2 text-zinc-300">
                    <input
                      type="checkbox"
                      checked={genAppendNum}
                      onChange={(e) => setGenAppendNum(e.target.checked)}
                      className="accent-cyan-500"
                    />
                    Append number
                  </label>
                </div>
              </div>
            )}
          </div>
        ) : isLocked ? (
          <div className="flex h-full flex-col items-center justify-center gap-3 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/10 text-amber-400">
              <Lock className="h-6 w-6" />
            </div>
            <div>
              <p className="text-sm font-semibold text-white">Vault locked</p>
              <p className="mt-1 max-w-xs text-xs text-zinc-400">
                Unlock YeCrypt in the main window to access passwords and 2FA codes, or switch to the{" "}
                <button
                  type="button"
                  onClick={() => setTab("generator")}
                  className="text-cyan-400 underline"
                >
                  Generator
                </button>{" "}
                tab.
              </p>
            </div>
          </div>
        ) : (
          <div className="space-y-2">
            {needsPassphrase && lockedCount > 0 && (tab === "all" || tab === "passwords") && (
              <form
                onSubmit={handleUnlockPasswords}
                className="flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/5 px-3 py-2"
              >
                <Unlock className="h-4 w-4 shrink-0 text-amber-400" />
                <input
                  type="password"
                  data-unlock-input="true"
                  value={unlockPass}
                  onChange={(e) => setUnlockPass(e.target.value)}
                  placeholder={`Passphrase to unlock ${lockedCount} password(s)...`}
                  className="flex-1 bg-transparent text-xs text-white placeholder-zinc-400 focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={unlocking || !unlockPass}
                  className="rounded-lg bg-amber-500 px-2.5 py-1 text-[11px] font-semibold text-black hover:bg-amber-400 disabled:opacity-50"
                >
                  {unlocking ? "..." : "Unlock"}
                </button>
              </form>
            )}
            {unlockError && <p className="px-1 text-xs text-rose-400">{unlockError}</p>}

            {rows.length === 0 ? (
              <div className="py-12 text-center text-xs text-zinc-500">
                {metaList.length === 0 && otps.length === 0
                  ? "No passwords or 2FA accounts saved yet."
                  : "No matching results."}
              </div>
            ) : (
              rows.map((row, idx) => {
                const active = idx === selectedIndex;
                if (row.kind === "password") {
                  const e = row.entry;
                  const copied = copiedPwId === `pw:${e.id}`;
                  return (
                    <div
                      key={`pw-${e.id}`}
                      onMouseEnter={() => setSelectedIndex(idx)}
                      onClick={() => void handleCopyRow(row)}
                      className={`flex cursor-pointer items-center justify-between rounded-xl border px-3 py-2.5 transition ${
                        active
                          ? "border-cyan-500/50 bg-cyan-500/10"
                          : "border-zinc-800/70 bg-[#0b0b11] hover:border-zinc-700"
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2.5">
                        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-cyan-500/10 text-cyan-400">
                          <KeyRound className="h-4 w-4" />
                        </div>
                        <div className="min-w-0">
                          <p className="truncate text-xs font-semibold text-white">{e.service}</p>
                          <p className="truncate text-[11px] text-zinc-400">{e.username || e.url || e.category}</p>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {e.username && (
                          <button
                            type="button"
                            title="Copy username"
                            onClick={(ev) => {
                              ev.stopPropagation();
                              void copyPw(`user:${e.id}`, e.username);
                            }}
                            className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:text-white"
                          >
                            {copiedPwId === `user:${e.id}` ? (
                              <Check className="h-3.5 w-3.5 text-emerald-400" />
                            ) : (
                              <User className="h-3.5 w-3.5" />
                            )}
                          </button>
                        )}
                        <span className="flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2 py-1 text-[11px] text-zinc-300">
                          {copied ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-400" />
                              Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" />
                              Password
                            </>
                          )}
                        </span>
                      </div>
                    </div>
                  );
                }

                const o = row.otp;
                const copied = copiedOtpId === `otp:${o.id}`;
                return (
                  <div
                    key={`otp-${o.id}`}
                    onMouseEnter={() => setSelectedIndex(idx)}
                    onClick={() => void handleCopyRow(row)}
                    className={`flex cursor-pointer items-center justify-between rounded-xl border px-3 py-2.5 transition ${
                      active
                        ? "border-emerald-500/50 bg-emerald-500/10"
                        : "border-zinc-800/70 bg-[#0b0b11] hover:border-zinc-700"
                    }`}
                  >
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-500/10 text-emerald-400">
                        <ShieldCheck className="h-4 w-4" />
                      </div>
                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold text-white">
                          {o.issuer || o.account}
                        </p>
                        <p className="truncate text-[11px] text-zinc-400">
                          {o.issuer ? o.account : o.category}
                        </p>
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      {o.otpType === "totp" && (
                        <span className="font-mono text-[11px] text-zinc-500">
                          {o.remainingSeconds}s
                        </span>
                      )}
                      <span className="rounded-lg border border-zinc-800 bg-zinc-950 px-2.5 py-1 font-mono text-sm font-bold tracking-wider text-emerald-300">
                        {copied ? "COPIED" : o.code}
                      </span>
                    </div>
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>

      {/* Footer hints */}
      <div className="flex items-center justify-between border-t border-zinc-800/80 bg-[#09090e] px-3 py-1.5 text-[10px] text-zinc-500">
        <span>↑↓ navigate • Enter copy • Esc close</span>
        <span>YeCrypt Quick Vault</span>
      </div>
    </div>
  );
}
