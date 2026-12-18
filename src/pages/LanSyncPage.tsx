import { useCallback, useEffect, useRef, useState } from "react";
import QRCode from "qrcode";
import { Check, Copy, GitMerge, ImageUp, Loader2, MonitorSmartphone, Radio, ShieldAlert, Trash2, Wifi, X } from "lucide-react";
import { Modal } from "../components/Modal";
import { useMasterConfirm } from "../components/MasterConfirm";
import { api } from "../lib/tauri";
import { decodeQrFromImageFile } from "../lib/qrImage";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type { LanFetchResult, LanHostStatus, SyncApplyResult, SyncItem, SyncPreview, TrustStatus } from "../types/crypto";

const cardCls = "space-y-4 rounded-2xl border border-zinc-800/80 bg-zinc-950/60 p-5";
const inputCls =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-indigo-500 focus:outline-none";

const PHASE_TEXT: Record<LanHostStatus["phase"], string> = {
  idle: "",
  waiting: "Waiting for the other computer…",
  done: "Transfer complete. The code is no longer valid.",
  expired: "Time ran out. Start again to get a new code.",
  stopped: "Stopped.",
  locked: "Too many wrong codes. Start again to get a new one.",
};

function mmss(total: number) {
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

export function LanSyncPage() {
  const confirmMaster = useMasterConfirm();
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 8000);

  // ───── host ─────
  const [host, setHost] = useState<LanHostStatus | null>(null);
  const [qr, setQr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [hostTrustHidden, setHostTrustHidden] = useState(false);
  const [showSend, setShowSend] = useState(false);
  const [showReceive, setShowReceive] = useState(false);

  useEffect(() => {
    api.getLanHostStatus().then(setHost).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (host?.phase !== "waiting") return;
    const id = window.setInterval(() => {
      api.getLanHostStatus().then(setHost).catch(() => undefined);
    }, 1000);
    return () => window.clearInterval(id);
  }, [host?.phase]);

  useEffect(() => {
    if (!host?.pairing) {
      setQr(null);
      return;
    }
    QRCode.toDataURL(host.pairing, { errorCorrectionLevel: "M", margin: 3, width: 260 })
      .then(setQr)
      .catch(() => setQr(null));
  }, [host?.pairing]);

  const startHost = async () => {
    const ok = await confirmMaster({
      title: "Share this vault on your network?",
      description:
        "An encrypted copy of the whole vault is offered for 5 minutes to the one computer that enters the code. Only do this on a network you trust, with the other computer in front of you.",
      confirmLabel: "Start",
    });
    if (!ok) return;
    setBusy(true);
    try {
      setHostTrustHidden(false);
      setHost(await api.startLanHost());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  // ───── join ─────
  const [code, setCode] = useState("");
  const [received, setReceived] = useState<LanFetchResult | null>(null);
  const [preview, setPreview] = useState<SyncPreview | null>(null);
  const [choices, setChoices] = useState<Record<string, "local" | "remote">>({});
  const [applied, setApplied] = useState<SyncApplyResult | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const cleanup = useCallback(() => {
    void api.clearLanIncoming().catch(() => undefined);
  }, []);

  useEffect(() => () => cleanup(), [cleanup]);

  // The one-time secret of the pairing code just used, so this computer can be trusted afterwards.
  const [pairSecret, setPairSecret] = useState<string | null>(null);

  const review = async (got: LanFetchResult) => {
    setReceived(got);
    const p = await api.previewSyncConflicts({ kind: "file", path: got.path }, got.passphrase);
    setPreview(p);
    const init: Record<string, "local" | "remote"> = {};
    for (const it of p.items) init[it.key] = (it.defaultChoice ?? it.newer ?? "local") as "local" | "remote";
    setChoices(init);
  };

  const connect = async (pairing: string) => {
    setBusy(true);
    setError(null);
    setApplied(null);
    setPreview(null);
    try {
      const got = await api.fetchLanVault(pairing.trim());
      await review(got);
      setShowReceive(false);
      setPairSecret(got.passphrase);
      setCode("");
    } catch (e) {
      setError(String(e));
      cleanup();
    } finally {
      setBusy(false);
    }
  };

  // ───── trusted computers ─────
  const [trust, setTrust] = useState<TrustStatus | null>(null);
  const [trustName, setTrustName] = useState("");

  useEffect(() => {
    const load = () => api.getLanTrustStatus().then(setTrust).catch(() => undefined);
    void load();
    const id = window.setInterval(load, 5000);
    return () => window.clearInterval(id);
  }, []);

  const syncPeer = async (id: string) => {
    setBusy(true);
    setError(null);
    setApplied(null);
    setPreview(null);
    try {
      await review(await api.syncWithLanPeer(id));
      setPairSecret(null);
    } catch (e) {
      setError(String(e));
      cleanup();
    } finally {
      setBusy(false);
    }
  };

  const trustThis = async (fromHost: boolean) => {
    try {
      setTrust(fromHost ? await api.trustLanHostPeer(trustName) : await api.trustLanPeer(trustName, pairSecret ?? ""));
      setTrustName("");
      setPairSecret(null);
      setHostTrustHidden(true);
      setNotice("Trusted. Turn on trusted sync on both computers to sync without a code.");
    } catch (e) {
      setError(String(e));
    }
  };

  const fromQr = async (file: File | undefined) => {
    if (!file) return;
    try {
      await connect(await decodeQrFromImageFile(file));
    } catch (e) {
      setError(String(e instanceof Error ? e.message : e));
    }
  };

  const apply = async () => {
    if (!received || !preview) return;
    setBusy(true);
    try {
      const res = await api.applySyncResolution({ kind: "file", path: received.path }, received.passphrase, choices);
      setApplied(res);
      setPreview(null);
      setReceived(null);
      cleanup();
      setNotice("Merged. A copy of this computer's vault from before the merge was saved.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const discard = () => {
    setPreview(null);
    setReceived(null);
    cleanup();
  };

  const grouped = new Map<string, SyncItem[]>();
  for (const it of preview?.items ?? []) {
    const list = grouped.get(it.categoryLabel) ?? [];
    list.push(it);
    grouped.set(it.categoryLabel, list);
  }

  const badge = (kind: SyncItem["kind"]) =>
    kind === "conflict"
      ? "bg-amber-500/15 text-amber-300"
      : kind === "remote"
        ? "bg-emerald-500/15 text-emerald-300"
        : "bg-zinc-700/40 text-zinc-300";

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">Direct Sync</h2>
        <p className="mt-1 text-sm text-zinc-500">
          Move changes between two computers on the same network, with no cloud. One shows a code, the other enters
          it, and the differences are merged item by item.
        </p>
      </header>

      {error && <p className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">{error}</p>}
      {notice && <p className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-200">{notice}</p>}

      <div className="flex flex-wrap gap-2">
        <button type="button" onClick={() => setShowSend(true)} className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25">
          <Radio className="h-3.5 w-3.5" /> This computer sends
        </button>
        <button type="button" onClick={() => setShowReceive(true)} className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25">
          <GitMerge className="h-3.5 w-3.5" /> This computer receives
        </button>
      </div>

      {showSend && (
        <Modal title="This computer sends" onClose={() => setShowSend(false)}>
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <Radio className="h-4 w-4 text-emerald-300" /> This computer sends
          </div>
          {host?.phase === "waiting" ? (
            <div className="space-y-3">
              {qr && <img src={qr} alt="Pairing QR code" className="mx-auto h-52 w-52 rounded-xl bg-white p-1" />}
              <p className="break-all rounded-lg bg-black p-2.5 font-mono text-[11px] text-zinc-300">{host.pairing}</p>
              <p className="text-xs text-zinc-400">
                {PHASE_TEXT.waiting} {mmss(host.secondsLeft)} left
                {host.failedAttempts > 0 && ` · ${host.failedAttempts} wrong attempt${host.failedAttempts > 1 ? "s" : ""}`}
              </p>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => void navigator.clipboard.writeText(host.pairing ?? "")}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-indigo-500/40"
                >
                  <Copy className="h-3.5 w-3.5" /> Copy code
                </button>
                <button
                  type="button"
                  onClick={() => void api.stopLanHost().then(setHost).catch((e) => setError(String(e)))}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:border-rose-500/40"
                >
                  <X className="h-3.5 w-3.5" /> Stop
                </button>
              </div>
              <p className="text-[11px] text-zinc-600">
                Windows may ask to allow YeCrypt through the firewall on private networks. Allow it for this to work.
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {host && host.phase !== "idle" && (
                <p className={`flex items-center gap-2 text-xs ${host.phase === "done" ? "text-emerald-300" : "text-amber-300"}`}>
                  {host.phase === "done" ? <Check className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
                  {PHASE_TEXT[host.phase]}
                </p>
              )}
              <button
                type="button"
                disabled={busy}
                onClick={() => void startHost()}
                className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wifi className="h-3.5 w-3.5" />}
                Show a pairing code
              </button>
            </div>
          )}
        </section>
        </Modal>
      )}

      {showReceive && (
        <Modal title="This computer receives" onClose={() => setShowReceive(false)}>
        <section className="space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <GitMerge className="h-4 w-4 text-indigo-300" /> This computer receives
          </div>
          <textarea
            value={code}
            onChange={(e) => setCode(e.target.value)}
            rows={3}
            placeholder="Paste the pairing code (yecrypt-lan:v1:…)"
            className={`${inputCls} resize-none font-mono text-xs`}
          />
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              disabled={busy || !code.trim()}
              onClick={() => void connect(code)}
              className="inline-flex items-center gap-2 rounded-xl border border-indigo-500/40 bg-indigo-500/15 px-4 py-2 text-xs font-semibold text-indigo-200 hover:bg-indigo-500/25 disabled:opacity-40"
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Wifi className="h-3.5 w-3.5" />}
              Connect &amp; compare
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => fileRef.current?.click()}
              className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs text-zinc-300 hover:border-indigo-500/40 disabled:opacity-40"
            >
              <ImageUp className="h-3.5 w-3.5" /> From QR image
            </button>
            <input
              ref={fileRef}
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(e) => {
                void fromQr(e.target.files?.[0]);
                e.target.value = "";
              }}
            />
          </div>
          <p className="text-[11px] text-zinc-600">Nothing changes here until you review the differences and apply them.</p>
        </section>
        </Modal>
      )}

      {(pairSecret || (host?.phase === "done" && !hostTrustHidden)) && (
        <section className={cardCls}>
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <MonitorSmartphone className="h-4 w-4 text-emerald-300" /> Trust this computer for next time?
          </div>
          <p className="text-xs text-zinc-500">
            Next time you can sync with one click, with no code, while YeCrypt is open on both. Do this on both computers.
          </p>
          <div className="flex flex-wrap gap-2">
            <input
              value={trustName}
              onChange={(e) => setTrustName(e.target.value)}
              placeholder="Name, e.g. Office laptop"
              maxLength={60}
              className={`${inputCls} max-w-xs`}
            />
            <button
              type="button"
              disabled={!trustName.trim()}
              onClick={() => void trustThis(!pairSecret)}
              className="rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
            >
              Trust
            </button>
            <button type="button" onClick={() => { setPairSecret(null); setHostTrustHidden(true); }} className="rounded-xl border border-zinc-800 px-4 py-2 text-xs text-zinc-400">
              Not now
            </button>
          </div>
        </section>
      )}

      <section className={cardCls}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-white">
            <MonitorSmartphone className="h-4 w-4 text-emerald-300" /> Trusted computers
          </div>
          <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
            <input
              type="checkbox"
              className="accent-emerald-500"
              checked={trust?.listening ?? false}
              disabled={!trust || trust.peers.length === 0}
              onChange={(e) =>
                void api.setLanTrustListening(e.target.checked).then(setTrust).catch((err) => setError(String(err)))
              }
            />
            Let trusted computers sync with this one
          </label>
        </div>
        <p className="text-xs text-zinc-500">
          While this is on and the screen is unlocked, a trusted computer on your network can fetch an encrypted copy of
          the vault. You still review every difference before anything changes.
        </p>
        {trust && trust.peers.length === 0 ? (
          <p className="text-xs text-zinc-600">None yet. Do a sync with a code, then choose to trust that computer.</p>
        ) : (
          <ul className="space-y-2">
            {trust?.peers.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800 bg-black/40 p-3">
                <div>
                  <p className="flex items-center gap-2 text-sm text-white">
                    {p.name}
                    <span className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${p.online ? "bg-emerald-500/15 text-emerald-300" : "bg-zinc-800 text-zinc-500"}`}>
                      {p.online ? `Online ${p.address ?? ""}` : "Not seen"}
                    </span>
                  </p>
                  <p className="text-[11px] text-zinc-500">
                    {p.lastSync ? `Last sync ${new Date(p.lastSync).toLocaleString()}` : "Never synced"}
                  </p>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={busy || !p.online}
                    onClick={() => void syncPeer(p.id)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-40"
                  >
                    <Wifi className="h-3.5 w-3.5" /> Sync now
                  </button>
                  <button
                    type="button"
                    onClick={() => void api.forgetLanPeer(p.id).then(setTrust).catch((err) => setError(String(err)))}
                    aria-label={`Forget ${p.name}`}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1.5 text-zinc-500 hover:text-rose-300"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
        {trust && trust.peers.length > 0 && !trust.listening && (
          <p className="text-[11px] text-amber-300">
            Turn this on to find your other computers. They show as online only while it is on here.
          </p>
        )}
      </section>

      {preview && (
        <section className={cardCls}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">Differences</h3>
              <p className="text-xs text-zinc-400">
                {preview.items.length === 0
                  ? "Both computers already have the same vault."
                  : `${preview.conflicts} conflict${preview.conflicts === 1 ? "" : "s"}, ${preview.remoteChanges} only on the other computer, ${preview.localChanges} only here.`}{" "}
                Passwords and keys are never shown, only which items differ.
              </p>
            </div>
            <div className="flex gap-2">
              <button type="button" onClick={discard} className="rounded-xl border border-zinc-800 px-4 py-2 text-xs text-zinc-300 hover:bg-zinc-900">
                Discard
              </button>
              <button
                type="button"
                disabled={busy || preview.items.length === 0}
                onClick={() => void apply()}
                className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-40"
              >
                {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <GitMerge className="h-3.5 w-3.5" />}
                Apply choices
              </button>
            </div>
          </div>
          {[...grouped.entries()].map(([label, items]) => (
            <div key={label} className="space-y-2">
              <p className="text-xs font-semibold uppercase tracking-wide text-zinc-500">{label}</p>
              {items.map((it) => (
                <div key={it.key} className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800 bg-black/40 p-3">
                  <div className="min-w-0">
                    <p className="truncate text-sm text-white">{it.label}</p>
                    <span className={`mt-1 inline-block rounded-full px-2 py-0.5 text-[10px] font-semibold ${badge(it.kind)}`}>
                      {it.kind === "conflict" ? "Changed on both" : it.kind === "remote" ? "Only on the other computer" : "Only on this computer"}
                    </span>
                    {it.differences.length > 0 && (
                      <p className="mt-1 text-[11px] text-zinc-500">Differs in: {it.differences.map((d) => d.field).join(", ")}</p>
                    )}
                  </div>
                  <div className="flex gap-1 rounded-lg border border-zinc-800 bg-black p-1">
                    {(["local", "remote"] as const).map((side) => (
                      <button
                        key={side}
                        type="button"
                        onClick={() => setChoices((c) => ({ ...c, [it.key]: side }))}
                        className={`rounded-md px-3 py-1 text-xs font-medium ${
                          choices[it.key] === side ? "bg-indigo-500/20 text-indigo-200" : "text-zinc-500 hover:text-zinc-300"
                        }`}
                      >
                        {side === "local" ? "Keep mine" : "Take theirs"}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ))}
        </section>
      )}

      {applied && (
        <p className="break-all rounded-xl border border-zinc-800 bg-zinc-950/60 p-3 text-xs text-zinc-400">
          Kept {applied.keptLocal} here, took {applied.tookRemote} from the other computer. Safety copy: {applied.safetyBackup}
        </p>
      )}
    </div>
  );
}
