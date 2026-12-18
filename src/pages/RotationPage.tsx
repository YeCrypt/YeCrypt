import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router";
import {
  AlarmClockOff,
  AlertTriangle,
  BellOff,
  CalendarClock,
  CheckCircle2,
  HeartPulse,
  KeyRound,
  Loader2,
  LockKeyhole,
  Save,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { KeyRotationItem, RotationState, RotationStatus } from "../types/crypto";

const STATE_STYLE: Record<RotationState, { label: string; chip: string; bar: string }> = {
  ok: { label: "On schedule", chip: "bg-emerald-500/15 text-emerald-300", bar: "bg-emerald-500" },
  soon: { label: "Due soon", chip: "bg-amber-400/15 text-amber-300", bar: "bg-amber-400" },
  overdue: { label: "Overdue", chip: "bg-rose-500/15 text-rose-300", bar: "bg-rose-500" },
  snoozed: { label: "Snoozed", chip: "bg-zinc-700/40 text-zinc-300", bar: "bg-zinc-500" },
};

const SNOOZE_OPTIONS = [7, 30, 90];

const inputClass =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none";
const ghostBtn =
  "inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-[11px] font-semibold text-zinc-300 transition hover:border-cyan-500/40 disabled:opacity-50";

function describeDue(days: number) {
  if (days < 0) return `${-days} day${days === -1 ? "" : "s"} overdue`;
  if (days === 0) return "due today";
  return `due in ${days} day${days === 1 ? "" : "s"}`;
}

function formatDate(ts: string) {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleDateString();
}

function StateChip({ state }: { state: RotationState }) {
  const s = STATE_STYLE[state];
  return <span className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${s.chip}`}>{s.label}</span>;
}

function SnoozeControl({
  snoozedUntil,
  disabled,
  onSnooze,
}: {
  snoozedUntil: string | null;
  disabled: boolean;
  onSnooze: (days: number) => void;
}) {
  if (snoozedUntil) {
    return (
      <button type="button" disabled={disabled} onClick={() => onSnooze(0)} className={ghostBtn}>
        <AlarmClockOff className="h-3 w-3" /> Snoozed until {formatDate(snoozedUntil)} · Undo
      </button>
    );
  }
  return (
    <div className="flex items-center gap-1.5">
      <BellOff className="h-3 w-3 text-zinc-500" />
      {SNOOZE_OPTIONS.map((d) => (
        <button key={d} type="button" disabled={disabled} onClick={() => onSnooze(d)} className={ghostBtn}>
          {d}d
        </button>
      ))}
    </div>
  );
}

function KeyRow({
  item,
  maxAge,
  busy,
  onSnooze,
}: {
  item: KeyRotationItem;
  maxAge: number;
  busy: boolean;
  onSnooze: (days: number) => void;
}) {
  const pct = Math.min(100, Math.round((item.ageDays / Math.max(1, maxAge)) * 100));
  return (
    <li className="space-y-2.5 rounded-xl border border-zinc-800/80 bg-black/40 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <p className="flex items-center gap-2 text-sm font-semibold text-white">
            <span className="truncate">{item.label}</span>
            <StateChip state={item.state} />
          </p>
          <p className="mt-0.5 text-[11px] text-zinc-500">
            {item.kind === "pqc" ? "Encryption key" : "Signing key"} · {item.algorithm} · created{" "}
            {formatDate(item.createdAt)} · {item.ageDays} days old · {describeDue(item.dueInDays)}
          </p>
        </div>
        <SnoozeControl snoozedUntil={item.snoozedUntil} disabled={busy} onSnooze={onSnooze} />
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-zinc-800">
        <div className={`h-full ${STATE_STYLE[item.state].bar}`} style={{ width: `${pct}%` }} />
      </div>
      {item.state !== "ok" && (
        <p className="text-[11px] leading-relaxed text-zinc-400">
          To rotate: generate a new {item.kind === "pqc" ? "ML-KEM-1024 keypair" : "signing key"} in{" "}
          <Link to={item.kind === "pqc" ? "/keys" : "/signatures"} className="text-cyan-400 hover:underline">
            {item.kind === "pqc" ? "PQC Key Vault" : "Signatures"}
          </Link>
          {item.kind === "pqc" && item.passwordsUsing > 0
            ? `, then re-save the ${item.passwordsUsing} password${item.passwordsUsing === 1 ? "" : "s"} encrypted to this key under the new one`
            : ""}
          . Keep the old key until everything encrypted with it has been re-encrypted.
        </p>
      )}
    </li>
  );
}

export function RotationPage() {
  const [status, setStatus] = useState<RotationStatus | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [pwDays, setPwDays] = useState("180");
  const [keyDays, setKeyDays] = useState("365");
  const [warnDays, setWarnDays] = useState("14");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 6000);

  const apply = useCallback((s: RotationStatus, syncForm: boolean) => {
    setStatus(s);
    if (syncForm) {
      setEnabled(s.policy.enabled);
      setPwDays(String(s.policy.passwordMaxAgeDays));
      setKeyDays(String(s.policy.keyMaxAgeDays));
      setWarnDays(String(s.policy.warnBeforeDays));
    }
  }, []);

  useEffect(() => {
    api
      .getRotationStatus()
      .then((s) => apply(s, true))
      .catch((err) => setError(String(err)));
  }, [apply]);

  const run = async (task: () => Promise<RotationStatus>, syncForm: boolean, done?: string) => {
    setBusy(true);
    setError(null);
    try {
      apply(await task(), syncForm);
      if (done) setNotice(done);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const savePolicy = () => {
    const nums = [pwDays, keyDays, warnDays].map((v) => Number.parseInt(v, 10));
    if (nums.some((n) => !Number.isFinite(n) || n < 0)) {
      setError("Enter whole numbers of days.");
      return;
    }
    void run(() => api.setRotationPolicy(enabled, nums[0], nums[1], nums[2]), true, "Rotation policy saved.");
  };

  const pw = status?.passwords;
  const allClear = status && status.attention === 0;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <CalendarClock className="h-6 w-6 text-cyan-400" />
          <span>Rotation Reminders</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Old passwords and keys are a risk. YeCrypt tracks their age from creation dates only, so
          nothing needs to be unlocked, and reminds you when it is time to change them.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span className="break-words">{error}</span>
        </div>
      )}
      {notice && (
        <div className="flex items-start gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
          <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {!status ? (
        <div className="flex items-center gap-2 text-xs text-zinc-500">
          <Loader2 className="h-4 w-4 animate-spin" /> Loading...
        </div>
      ) : (
        <>
          {allClear && (
            <div className="flex items-center gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-200">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              {status.policy.enabled
                ? "Nothing needs rotating right now."
                : "Reminders are turned off, so nothing is flagged."}
            </div>
          )}

          <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">Policy</h3>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">Reminders</label>
                <Select
                  value={enabled ? "on" : "off"}
                  onChange={(e) => setEnabled(e.target.value === "on")}
                  className={inputClass}
                >
                  <option value="on">Enabled</option>
                  <option value="off">Disabled</option>
                </Select>
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">Change passwords every (days)</label>
                <input type="number" min={1} max={3650} value={pwDays} onChange={(e) => setPwDays(e.target.value)} className={inputClass} />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">Rotate keys every (days)</label>
                <input type="number" min={1} max={3650} value={keyDays} onChange={(e) => setKeyDays(e.target.value)} className={inputClass} />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">Warn this many days before</label>
                <input type="number" min={0} max={365} value={warnDays} onChange={(e) => setWarnDays(e.target.value)} className={inputClass} />
              </div>
            </div>
            <button
              type="button"
              onClick={savePolicy}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-lg transition hover:brightness-110 disabled:opacity-50"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}
              Save policy
            </button>
          </section>

          {pw && (
            <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
                  <LockKeyhole className="h-4 w-4 text-cyan-400" />
                  Passwords
                  <StateChip state={pw.state} />
                </h3>
                <SnoozeControl
                  snoozedUntil={pw.snoozedUntil}
                  disabled={busy}
                  onSnooze={(d) => void run(() => api.snoozeRotation("passwords", d), false)}
                />
              </div>
              {pw.total === 0 ? (
                <p className="text-xs text-zinc-500">No saved passwords yet.</p>
              ) : (
                <>
                  <p className="text-xs text-zinc-400">
                    {pw.overdue} overdue · {pw.soon} due soon · {pw.total} total · oldest unchanged for{" "}
                    {pw.oldestAgeDays} days
                  </p>
                  {(pw.overdue > 0 || pw.soon > 0) && (
                    <p className="text-[11px] leading-relaxed text-zinc-500">
                      Titles are encrypted, so this page cannot name them. Open{" "}
                      <Link to="/health" className="inline-flex items-center gap-1 text-cyan-400 hover:underline">
                        <HeartPulse className="h-3 w-3" /> Password Health
                      </Link>{" "}
                      to see which logins are stale, then edit them in the{" "}
                      <Link to="/passwords" className="text-cyan-400 hover:underline">
                        Password Vault
                      </Link>
                      . Saving a new password resets its age.
                    </p>
                  )}
                </>
              )}
            </section>
          )}

          <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
            <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
              <KeyRound className="h-4 w-4 text-cyan-400" />
              Keys
            </h3>
            {status.keys.length === 0 ? (
              <p className="text-xs text-zinc-500">No keys in the vault yet.</p>
            ) : (
              <ul className="space-y-3">
                {status.keys.map((k) => (
                  <KeyRow
                    key={k.id}
                    item={k}
                    maxAge={status.policy.keyMaxAgeDays}
                    busy={busy}
                    onSnooze={(d) => void run(() => api.snoozeRotation(k.id, d), false)}
                  />
                ))}
              </ul>
            )}
          </section>
        </>
      )}
    </div>
  );
}
