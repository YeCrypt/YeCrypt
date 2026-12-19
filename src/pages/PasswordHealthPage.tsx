import { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Copy,
  Globe,
  HeartPulse,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
} from "lucide-react";
import Select from "../components/Select";
import { useVaultSession } from "../lib/session";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { KeyPairSummary, PasswordHealthReport } from "../types/crypto";

const AGE_OPTIONS = [
  { value: 90, label: "Older than 90 days" },
  { value: 180, label: "Older than 180 days" },
  { value: 365, label: "Older than 1 year" },
];

function scoreTone(score: number) {
  if (score >= 90) return { text: "text-emerald-400", bar: "bg-emerald-400" };
  if (score >= 75) return { text: "text-cyan-400", bar: "bg-cyan-400" };
  if (score >= 50) return { text: "text-amber-400", bar: "bg-amber-400" };
  return { text: "text-rose-400", bar: "bg-rose-500" };
}

function formatAge(days: number): string {
  if (days >= 365) {
    const years = Math.floor(days / 365);
    return `${years} year${years === 1 ? "" : "s"}`;
  }
  return `${days} days`;
}

function SummaryTile({
  icon: Icon,
  label,
  count,
  tone,
}: {
  icon: typeof ShieldAlert;
  label: string;
  count: number;
  tone: "ok" | "bad";
}) {
  const bad = count > 0 && tone === "bad";
  return (
    <div className="rounded-xl border border-zinc-800/80 bg-black/60 px-4 py-3">
      <div className="flex items-center gap-2 text-[11px] font-medium uppercase tracking-wider text-zinc-500">
        <Icon className={`h-3.5 w-3.5 ${bad ? "text-rose-400" : "text-emerald-400"}`} />
        {label}
      </div>
      <p className={`mt-1 font-mono text-2xl font-bold ${bad ? "text-rose-300" : "text-emerald-300"}`}>
        {count}
      </p>
    </div>
  );
}

function Section({
  title,
  icon: Icon,
  count,
  emptyText,
  children,
}: {
  title: string;
  icon: typeof ShieldAlert;
  count: number;
  emptyText: string;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
        <Icon className="h-4 w-4 text-cyan-400" />
        {title}
        <span className="rounded-md bg-zinc-800 px-1.5 py-0.5 font-mono text-[11px] text-zinc-400">
          {count}
        </span>
      </h3>
      {count === 0 ? (
        <p className="flex items-center gap-2 text-xs text-emerald-300/90">
          <CheckCircle2 className="h-3.5 w-3.5" />
          {emptyText}
        </p>
      ) : (
        <ul className="space-y-2">{children}</ul>
      )}
    </section>
  );
}

function Row({
  title,
  subtitle,
  badge,
  onOpen,
  children,
}: {
  title: string;
  subtitle?: string;
  badge?: string;
  onOpen?: () => void;
  children?: React.ReactNode;
}) {
  return (
    <li className="rounded-xl border border-zinc-800/70 bg-black/60 px-4 py-2.5">
      <div className="flex items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="truncate text-sm font-medium text-white">{title}</p>
          {subtitle && <p className="truncate text-[11px] text-zinc-500">{subtitle}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {badge && (
            <span className="rounded-md bg-zinc-800 px-2 py-0.5 font-mono text-[11px] text-zinc-300">
              {badge}
            </span>
          )}
          {onOpen && (
            <button
              type="button"
              onClick={onOpen}
              className="rounded-lg border border-zinc-800 px-2.5 py-1 text-[11px] font-medium text-cyan-300 transition hover:border-cyan-500/40"
            >
              Open vault
            </button>
          )}
        </div>
      </div>
      {children}
    </li>
  );
}

export function PasswordHealthPage() {
  const navigate = useNavigate();
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");
  const [maxAgeDays, setMaxAgeDays] = useState(180);
  const [checkBreaches, setCheckBreaches] = useState(false);

  const [report, setReport] = useState<PasswordHealthReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 8000);

  useEffect(() => {
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        setSelectedKeyId((cur) => cur || list[0]?.id || "");
      })
      .catch((err) => setError(String(err)));
  }, []);

  useEffect(() => {
    let unlisten: (() => void) | undefined;
    let disposed = false;
    api
      .onHealthProgress(setProgress)
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    const onPanic = () => {
      setReport(null);
      setKeyPassphrase("");
      setEntryPassphrase("");
    };
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, []);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);
  const tone = useMemo(() => scoreTone(report?.score ?? 0), [report]);

  const handleRun = async () => {
    setError(null);
    if (keys.length === 0) {
      setError("Create a PQC keypair in the PQC Key Vault first.");
      return;
    }
    // Session-unlocked keys use their stored passphrase; the typed one covers the selected key.
    const passphrases: Record<string, string> = {};
    for (const k of keys) {
      if (!k.hasPassphrase) continue;
      const pass = getKeyPassphrase(k.id) ?? (k.id === selectedKeyId ? keyPassphrase : "");
      if (pass) passphrases[k.id] = pass;
    }

    setBusy(true);
    setProgress(null);
    setReport(null);
    try {
      const result = await api.analyzePasswordHealth(
        passphrases,
        entryPassphrase,
        maxAgeDays,
        checkBreaches
      );
      if (selectedKey?.hasPassphrase && passphrases[selectedKey.id] && result.analyzed > 0) {
        rememberKeyPassphrase(selectedKey.id, passphrases[selectedKey.id]);
      }
      setReport(result);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
      setProgress(null);
    }
  };

  const openVault = () => navigate("/passwords");

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Password Health</h2>
        <p className="mt-1 text-sm text-zinc-400">
          Find weak, reused and stale passwords, and 2FA accounts that no backup covers. Everything is
          analyzed locally; no password ever leaves your device or appears in the report.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span className="break-words">{error}</span>
        </div>
      )}

      <section className="grid gap-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl md:grid-cols-2">
        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">ML-KEM-1024 Keypair</label>
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            {keys.length === 0 && <option value="">-- No PQC keys in vault --</option>}
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} ({k.fingerprintHex.slice(0, 10)}...)
              </option>
            ))}
          </Select>
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">Key Unlock Passphrase</label>
          {selectedKey?.hasPassphrase && isKeyUnlocked(selectedKey.id) ? (
            <div className="flex h-9.5 items-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 text-xs font-medium text-emerald-300">
              Unlocked for session
            </div>
          ) : (
            <input
              type="password"
              value={keyPassphrase}
              onChange={(e) => setKeyPassphrase(e.target.value)}
              disabled={!selectedKey?.hasPassphrase}
              placeholder={
                selectedKey?.hasPassphrase ? "Passphrase for PQC private key..." : "Key has no passphrase"
              }
              className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-40"
            />
          )}
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">
            Optional Entry Passphrase
          </label>
          <input
            type="password"
            value={entryPassphrase}
            onChange={(e) => setEntryPassphrase(e.target.value)}
            placeholder="Extra Argon2id passphrase, if you set one..."
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-medium text-zinc-400">Flag as stale</label>
          <Select
            value={maxAgeDays}
            onChange={(e) => setMaxAgeDays(Number(e.target.value))}
            className="w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          >
            {AGE_OPTIONS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </Select>
        </div>

        <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-zinc-800/80 bg-black/60 px-3.5 py-3 md:col-span-2">
          <input
            type="checkbox"
            checked={checkBreaches}
            onChange={(e) => setCheckBreaches(e.target.checked)}
            className="mt-0.5 h-4 w-4 shrink-0 accent-cyan-500"
          />
          <div>
            <p className="flex items-center gap-1.5 text-xs font-semibold text-zinc-200">
              <Globe className="h-3.5 w-3.5 text-cyan-400" />
              Also check for known data breaches (uses the internet)
            </p>
            <p className="mt-0.5 text-[11px] leading-snug text-zinc-500">
              Sends only the first 5 characters of each password&apos;s SHA-1 hash to the free
              Pwned Passwords service (k-anonymity). The password and its full hash never leave this
              computer, and no account or key is needed. Everything else in this report stays offline.
            </p>
          </div>
        </label>

        <div className="md:col-span-2">
          <button
            type="button"
            onClick={handleRun}
            disabled={busy || keys.length === 0}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-sm font-semibold text-white shadow-lg transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <HeartPulse className="h-4 w-4" />}
            {busy
              ? progress
                ? `Checking ${progress.done} / ${progress.total}...`
                : "Checking..."
              : "Run health check"}
          </button>
        </div>
      </section>

      {report && (
        <>
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <div className="flex flex-wrap items-center gap-6">
              <div>
                <p className="text-[11px] font-medium uppercase tracking-wider text-zinc-500">
                  Overall score
                </p>
                <p className={`font-mono text-5xl font-bold ${tone.text}`}>{report.score}</p>
                <p className={`text-sm font-semibold ${tone.text}`}>{report.verdict}</p>
              </div>
              <div className="min-w-60 flex-1">
                <div className="h-2 overflow-hidden rounded-full bg-zinc-800">
                  <div className={`h-full rounded-full ${tone.bar}`} style={{ width: `${report.score}%` }} />
                </div>
                <p className="mt-2 text-xs text-zinc-500">
                  {report.analyzed} of {report.totalEntries} password
                  {report.totalEntries === 1 ? "" : "s"} analyzed
                  {report.totp.total > 0 && ` · ${report.totp.total} 2FA account${report.totp.total === 1 ? "" : "s"}`}
                </p>
              </div>
            </div>

            <div
              className={`mt-5 grid grid-cols-2 gap-3 ${
                report.breachCheck.performed ? "md:grid-cols-5" : "md:grid-cols-4"
              }`}
            >
              {report.breachCheck.performed && (
                <SummaryTile icon={Globe} label="Breached" count={report.breached.length} tone="bad" />
              )}
              <SummaryTile icon={ShieldAlert} label="Weak" count={report.weak.length} tone="bad" />
              <SummaryTile
                icon={Copy}
                label="Reused"
                count={report.reused.reduce((n, g) => n + g.entries.length, 0)}
                tone="bad"
              />
              <SummaryTile icon={CalendarClock} label="Stale" count={report.old.length} tone="bad" />
              <SummaryTile icon={Smartphone} label="2FA not backed up" count={report.totp.unbacked.length} tone="bad" />
            </div>

            {report.breachCheck.performed && report.breachCheck.failed > 0 && (
              <p className="mt-4 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {report.breachCheck.failed} password{report.breachCheck.failed === 1 ? "" : "s"} could not
                be checked against known breaches
                {report.breachCheck.error ? ` (${report.breachCheck.error})` : ""}. They are not
                confirmed safe; run the check again when you are online.
              </p>
            )}

            {report.skipped > 0 && (
              <p className="mt-4 flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {report.skipped} entr{report.skipped === 1 ? "y was" : "ies were"} skipped because the
                passphrases above could not decrypt {report.skipped === 1 ? "it" : "them"}. Entries protected
                by a different key or entry passphrase are not counted in this score.
              </p>
            )}
          </section>

          {report.breachCheck.performed && (
            <Section
              title="Found in known data breaches"
              icon={Globe}
              count={report.breached.length}
              emptyText={
                report.breachCheck.failed > 0
                  ? "None found among the passwords that could be checked."
                  : "None of your passwords appear in known breaches."
              }
            >
              {report.breached.map((b) => (
                <Row
                  key={b.id}
                  title={b.service}
                  subtitle={b.username}
                  badge={`Seen ${b.timesSeen.toLocaleString()}×`}
                  onOpen={openVault}
                >
                  <p className="mt-1.5 text-[11px] text-rose-300/90">
                    Change this password everywhere you use it.
                  </p>
                </Row>
              ))}
            </Section>
          )}

          <Section
            title="Weak passwords"
            icon={ShieldAlert}
            count={report.weak.length}
            emptyText="No weak passwords found."
          >
            {report.weak.map((w) => (
              <Row
                key={w.id}
                title={w.service}
                subtitle={w.username}
                badge={`${w.verdict} · ${w.score}`}
                onOpen={openVault}
              >
                {w.warnings[0] && <p className="mt-1.5 text-[11px] text-amber-300/90">{w.warnings[0]}</p>}
              </Row>
            ))}
          </Section>

          <Section
            title="Reused passwords"
            icon={Copy}
            count={report.reused.length}
            emptyText="Every password is unique."
          >
            {report.reused.map((g, i) => (
              <Row
                key={i}
                title={`Shared by ${g.entries.length} accounts`}
                subtitle={g.entries.map((e) => e.service).join(" · ")}
                onOpen={openVault}
              />
            ))}
          </Section>

          <Section
            title={`Not changed in ${report.maxAgeDays}+ days`}
            icon={CalendarClock}
            count={report.old.length}
            emptyText="No stale passwords."
          >
            {report.old.map((o) => (
              <Row
                key={o.id}
                title={o.service}
                subtitle={o.username}
                badge={formatAge(o.ageDays)}
                onOpen={openVault}
              />
            ))}
          </Section>

          <Section
            title="Passkey available"
            icon={KeyRound}
            count={report.passkeyReady.length}
            emptyText="No login here is on a site known to offer passkeys."
          >
            {report.passkeyReady.map((p) => (
              <Row
                key={p.id}
                title={p.service}
                subtitle={`${p.username} · ${p.site} lets you sign in with a passkey`}
                onOpen={openVault}
              />
            ))}
            <li className="text-[11px] leading-relaxed text-zinc-500">
              A suggestion that does not change the score. Create the passkey on the site&apos;s security
              page; with the browser extension on, YeCrypt offers to save it. The list of sites is built
              in and can be out of date, so a site missing here may offer passkeys too.
            </li>
          </Section>

          <Section
            title="2FA codes without backup"
            icon={Smartphone}
            count={report.totp.unbacked.length}
            emptyText={
              report.totp.total === 0
                ? "No 2FA accounts stored."
                : "All 2FA accounts are covered by your last backup."
            }
          >
            {report.totp.unbacked.map((t) => (
              <Row key={t.id} title={t.issuer || "Unknown issuer"} subtitle={t.account} />
            ))}
            <li className="flex flex-wrap items-center justify-between gap-3 pt-1 text-[11px] text-zinc-500">
              <span>
                {report.totp.lastBackupAt
                  ? `Last backup: ${new Date(report.totp.lastBackupAt).toLocaleString()}`
                  : "No backup has been made yet."}{" "}
                Losing this device without a backup means losing these codes.
              </span>
              <button
                type="button"
                onClick={() => navigate("/settings?tab=vault")}
                className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 px-2.5 py-1 font-medium text-cyan-300 transition hover:border-cyan-500/40"
              >
                <ShieldCheck className="h-3.5 w-3.5" />
                Back up now
              </button>
            </li>
          </Section>
        </>
      )}
    </div>
  );
}
