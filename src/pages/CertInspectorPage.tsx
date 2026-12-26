import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle,
  BellPlus,
  CheckCircle2,
  Copy,
  FileKey2,
  Globe,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api } from "../lib/tauri";

type CertInfo = Awaited<ReturnType<typeof api.inspectCertEndpoint>>;
type CertMonitorStatus = Awaited<ReturnType<typeof api.getCertMonitorStatus>>;

export function CertInspectorPage() {
  const [endpoint, setEndpoint] = useState("https://yedawa.com");
  const [pfxPass, setPfxPass] = useState("");
  const [inspected, setInspected] = useState<CertInfo | null>(null);
  const [monitor, setMonitor] = useState<CertMonitorStatus | null>(null);
  const [busy, setBusy] = useState<"https" | "file" | "check" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [copiedFp, setCopiedFp] = useState(false);

  useEffect(() => {
    api.getCertMonitorStatus().then(setMonitor).catch(() => {});
  }, []);

  const handleInspectHttps = async () => {
    setBusy("https");
    setError(null);
    setNotice(null);
    try {
      setInspected(await api.inspectCertEndpoint(endpoint));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleInspectFile = async () => {
    setError(null);
    setNotice(null);
    try {
      const picked = await open({
        title: "Select Certificate File (.pem, .crt, .cer, .der, .pfx, .p12)",
        filters: [
          {
            name: "Certificates",
            extensions: ["pem", "crt", "cer", "der", "pfx", "p12"],
          },
        ],
        multiple: false,
      });
      if (!picked || Array.isArray(picked)) return;
      setBusy("file");
      setInspected(await api.inspectCertFile(picked, pfxPass || undefined));
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleAddMonitor = async (cert: CertInfo) => {
    setError(null);
    setNotice(null);
    try {
      const next = await api.addMonitoredCert(
        cert.target,
        cert.kind,
        cert.target,
        pfxPass || undefined
      );
      setMonitor(next);
      setNotice(`Added '${cert.target}' to Certificate Expiry Monitor & Rotation Reminders.`);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleCheckAll = async () => {
    setBusy("check");
    setError(null);
    try {
      const next = await api.checkMonitoredCerts();
      setMonitor(next);
      setNotice("All monitored certificates re-checked.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleRemoveMonitor = async (id: string) => {
    try {
      setMonitor(await api.removeMonitoredCert(id));
    } catch (e) {
      setError(String(e));
    }
  };

  const expiryBadge = (days: number) => {
    if (days <= 0) {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-rose-300">
          <ShieldAlert className="h-3 w-3" /> Expired ({days}d)
        </span>
      );
    }
    if (days <= 30) {
      return (
        <span className="inline-flex items-center gap-1 rounded-md border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
          <AlertTriangle className="h-3 w-3" /> Expires in {days}d
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
        <CheckCircle2 className="h-3 w-3" /> Valid ({days}d left)
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">
            TLS / SSL Certificate Inspector
          </h1>
          <p className="mt-1 text-sm text-zinc-400">
            Inspect <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.pem</code>,{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.crt</code>,{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.pfx</code> files and live HTTPS endpoints
            (trust chain, algorithm, SHA-256 fingerprint, SANs) and monitor expiration via Rotation Reminders &amp; Notification Center.
          </p>
        </div>

        <button
          type="button"
          disabled={busy !== null || !monitor?.certs.length}
          onClick={() => void handleCheckAll()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-40 cursor-pointer"
        >
          <RefreshCw className={`h-3.5 w-3.5 text-cyan-400 ${busy === "check" ? "animate-spin" : ""}`} />
          Check Monitored Certs
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {notice && (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Inspect Input Bar */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-220px">
            <Globe className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
              placeholder="https://example.com or host:port"
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 pl-9 pr-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleInspectHttps()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
          >
            <Globe className="h-3.5 w-3.5" />
            {busy === "https" ? "Inspecting..." : "Inspect HTTPS"}
          </button>

          <input
            type="password"
            value={pfxPass}
            onChange={(e) => setPfxPass(e.target.value)}
            placeholder=".pfx password (optional)"
            className="w-44 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            disabled={busy !== null}
            onClick={() => void handleInspectFile()}
            className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:bg-zinc-800 disabled:opacity-50 cursor-pointer"
          >
            <FileKey2 className="h-3.5 w-3.5 text-cyan-400" />
            {busy === "file" ? "Reading..." : "Inspect File…"}
          </button>
        </div>
      </section>

      {/* Inspected Certificate Details */}
      {inspected && (
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-white">{inspected.target}</h2>
                {expiryBadge(inspected.daysRemaining)}
                <span
                  className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                    inspected.chainTrusted
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                      : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                  }`}
                >
                  <ShieldCheck className="h-3 w-3" />
                  {inspected.chainTrusted ? "Chain Trusted" : inspected.chainStatus}
                </span>
              </div>
              <p className="font-mono text-xs text-zinc-400">{inspected.subject}</p>
            </div>

            <button
              type="button"
              onClick={() => void handleAddMonitor(inspected)}
              className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 cursor-pointer"
            >
              <BellPlus className="h-3.5 w-3.5" />
              Monitor Expiry
            </button>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3 space-y-1 text-xs">
              <div className="text-[11px] uppercase text-zinc-500">Issuer</div>
              <div className="font-mono text-zinc-200 break-all">{inspected.issuer}</div>
            </div>
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3 space-y-1 text-xs">
              <div className="text-[11px] uppercase text-zinc-500">Algorithm &amp; Key</div>
              <div className="font-mono text-zinc-200">
                {inspected.publicKeyAlgo} ({inspected.keyBits} bits) · {inspected.signatureAlgorithm}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3 space-y-1 text-xs">
              <div className="text-[11px] uppercase text-zinc-500">Validity Window (UTC)</div>
              <div className="font-mono text-zinc-200">
                {inspected.notBefore} → {inspected.notAfter}
              </div>
            </div>
            <div className="rounded-xl border border-zinc-800/80 bg-zinc-950/60 p-3 space-y-1 text-xs">
              <div className="flex items-center justify-between text-[11px] uppercase text-zinc-500">
                <span>SHA-256 Fingerprint</span>
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(inspected.sha256Fingerprint);
                    setCopiedFp(true);
                    setTimeout(() => setCopiedFp(false), 1500);
                  }}
                  className="inline-flex items-center gap-1 text-cyan-400 hover:underline cursor-pointer"
                >
                  <Copy className="h-3 w-3" /> {copiedFp ? "Copied" : "Copy"}
                </button>
              </div>
              <div className="font-mono text-[11px] text-cyan-200 break-all">
                {inspected.sha256Fingerprint}
              </div>
            </div>
          </div>

          {inspected.sans.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold uppercase text-zinc-400">
                Subject Alternative Names ({inspected.sans.length})
              </div>
              <div className="flex flex-wrap gap-1.5">
                {inspected.sans.map((s) => (
                  <span
                    key={s}
                    className="rounded-md border border-zinc-800 bg-zinc-950 px-2 py-0.5 font-mono text-[11px] text-zinc-300"
                  >
                    {s}
                  </span>
                ))}
              </div>
            </div>
          )}

          {inspected.chain.length > 0 && (
            <div className="space-y-1.5">
              <div className="text-[11px] font-semibold uppercase text-zinc-400">
                Trust Chain ({inspected.chain.length} certificate(s))
              </div>
              <div className="space-y-1.5">
                {inspected.chain.map((ch, idx) => (
                  <div
                    key={`${ch.sha256}-${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3 py-2 text-xs"
                  >
                    <span className="font-mono text-zinc-200 truncate">
                      #{idx + 1} {ch.subject}
                    </span>
                    <span className="font-mono text-[11px] text-zinc-500">
                      Exp: {ch.notAfter}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {/* Monitored Watchlist */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Monitored Certificates ({monitor?.certs.length ?? 0})
          </h2>
          <span className="text-[11px] text-zinc-500">
            Synced with Rotation Reminders &amp; Notification Center · Last check:{" "}
            <span className="font-mono text-zinc-300">{monitor?.lastCheckAt ?? "Never"}</span>
          </span>
        </div>

        {!monitor || monitor.certs.length === 0 ? (
          <p className="text-xs text-zinc-500">
            No monitored certificates yet. Inspect an HTTPS endpoint or certificate file and click
            &ldquo;Monitor Expiry&rdquo;.
          </p>
        ) : (
          <div className="space-y-2">
            {monitor.certs.map((c) => (
              <div
                key={c.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/80 bg-zinc-950/60 px-3.5 py-2.5 text-xs"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-white">{c.label}</span>
                    {expiryBadge(c.info.daysRemaining)}
                    <span className="rounded bg-zinc-900 px-1.5 py-0.5 text-[10px] uppercase text-zinc-400">
                      {c.kind}
                    </span>
                  </div>
                  <div className="truncate font-mono text-[11px] text-zinc-500">
                    SHA-256: {c.info.sha256Fingerprint.slice(0, 24)}… · Expires {c.info.notAfter}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setInspected(c.info)}
                    className="rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                  >
                    View
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleRemoveMonitor(c.id)}
                    className="rounded-lg p-1.5 text-zinc-500 hover:text-rose-400 cursor-pointer"
                    title="Stop monitoring"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
