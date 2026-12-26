import Select from "../components/Select";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Check,
  CheckCircle2,
  Clock,
  Copy,
  FileCheck2,
  FileSignature,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { api, formatBytes } from "../lib/tauri";
import { useClipboardAutoClear } from "../lib/clipboard";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useMasterConfirm } from "../components/MasterConfirm";
import { useVaultSession } from "../lib/session";
import { useTauriDrop } from "../hooks/useTauriDrop";
import type {
  SignResult,
  SigningKeySummary,
  VerifySignatureReport,
} from "../types/crypto";

export function SignaturesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const confirmMaster = useMasterConfirm();
  const [keys, setKeys] = useState<SigningKeySummary[]>([]);
  const [label, setLabel] = useState("");
  const [keyPass, setKeyPass] = useState("");

  // Sign state
  const [fileToSign, setFileToSign] = useState("");
  useEffect(() => {
    const t = searchParams.get("target");
    if (t) {
      setFileToSign(t);
      setSearchParams({}, { replace: true });
    }
  }, [searchParams, setSearchParams]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [signKeyPass, setSignKeyPass] = useState("");
  const [signResult, setSignResult] = useState<SignResult | null>(null);

  // Verify state
  const [verifyFile, setVerifyFile] = useState("");
  const [verifySigFile, setVerifySigFile] = useState("");
  const [verifyReport, setVerifyReport] = useState<VerifySignatureReport | null>(null);

  // RFC 3161 Timestamping state
  const [tsaUrl, setTsaUrl] = useState("http://timestamp.digicert.com");
  const [tsInfo, setTsInfo] = useState<{
    tsaUrl: string;
    digestSha256: string;
    stampedAt: string;
    responseSizeBytes: number;
    status: string;
  } | null>(null);
  const [tsVerify, setTsVerify] = useState<{
    validFormat: boolean;
    tsaUrl: string;
    stampedAt: string;
    tsrSizeBytes: number;
    message: string;
  } | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { copiedId, remaining, copy } = useClipboardAutoClear("other");

  useAutoDismiss(error, () => setError(null), 6000);
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const loadKeys = async () => {
    try {
      const list = await api.listSigningKeys();
      setKeys(list);
      if (list.length > 0 && !selectedKeyId) {
        setSelectedKeyId(list[0].id);
      }
    } catch (err) {
      setError(String(err));
    }
  };

  useEffect(() => {
    void loadKeys();
  }, []);

  useTauriDrop((paths) => {
    for (const p of paths) {
      if (/\.yesig$/i.test(p)) {
        setVerifySigFile(p);
        const stripped = p.replace(/\.yesig$/i, "");
        if (!verifyFile) setVerifyFile(stripped);
      } else {
        setFileToSign(p);
        setVerifyFile(p);
      }
    }
  });

  const handleGenerateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!label.trim()) {
      setError("Enter a label for the signing keypair.");
      return;
    }
    setBusy(true);
    try {
      const pw = keyPass.trim() || null;
      const created = await api.generateSigningKey(label.trim(), pw);
      if (pw) rememberKeyPassphrase(`sig:${created.id}`, pw);
      setLabel("");
      setKeyPass("");
      setSelectedKeyId(created.id);
      await loadKeys();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSign = async () => {
    setError(null);
    setSignResult(null);
    if (!fileToSign || !selectedKeyId) {
      setError("Select a file to sign and a signing key.");
      return;
    }
    setBusy(true);
    try {
      const effectivePass = selectedKey?.hasPassphrase
        ? getKeyPassphrase(`sig:${selectedKey.id}`) ?? (signKeyPass || null)
        : null;
      const res = await api.signFile(
        fileToSign,
        `${fileToSign}.yesig`,
        selectedKeyId,
        effectivePass
      );
      if (selectedKey?.hasPassphrase && effectivePass) {
        rememberKeyPassphrase(`sig:${selectedKey.id}`, effectivePass);
      }
      setSignResult(res);
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async () => {
    setError(null);
    setVerifyReport(null);
    if (!verifyFile || !verifySigFile) {
      setError("Select both the target file and the .yesig signature file.");
      return;
    }
    setBusy(true);
    try {
      setVerifyReport(await api.verifySignature(verifyFile, verifySigFile));
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-bold tracking-tight text-white">
          Post-Quantum Digital Signatures (ML-DSA-87 + Ed25519)
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Sign `.yec` containers or any file with NIST FIPS 204 ML-DSA-87 + Ed25519 hybrid keys to prove authorship and integrity.
        </p>
      </header>

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* 1. Sign File */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          1. Sign File or .yec Container
        </h3>

        <div className="flex gap-2">
          <input
            type="text"
            value={fileToSign}
            onChange={(e) => setFileToSign(e.target.value)}
            placeholder="Select or drag & drop a file / .yec binary to sign..."
            className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={async () => {
              const sel = await open({ directory: false, multiple: false });
              if (sel && !Array.isArray(sel)) setFileToSign(sel);
            }}
            className="rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-500/50"
          >
            Select File...
          </button>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <Select
            value={selectedKeyId}
            onChange={(e) => setSelectedKeyId(e.target.value)}
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
          >
            <option value="">-- Select signing key --</option>
            {keys.map((k) => (
              <option key={k.id} value={k.id}>
                {k.label} — FP: {k.fingerprintHex.slice(0, 14)}...
              </option>
            ))}
          </Select>

          {selectedKey?.hasPassphrase && (
            isKeyUnlocked(`sig:${selectedKey.id}`) ? (
              <div className="flex items-center text-xs font-medium text-emerald-400">
                Signing key unlocked for this session.
              </div>
            ) : (
              <input
                type="password"
                value={signKeyPass}
                onChange={(e) => setSignKeyPass(e.target.value)}
                placeholder="Signing key passphrase (remembered for session)..."
                className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 text-sm text-white focus:border-cyan-500 focus:outline-none"
              />
            )
          )}
        </div>

        {signResult && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-xs text-emerald-300">
            <div className="flex items-center gap-2 font-semibold">
              <CheckCircle2 className="h-4 w-4" />
              <span>
                Signed {signResult.fileName} ({formatBytes(signResult.fileSize)})
              </span>
            </div>
            <p className="mt-1 break-all font-mono text-[11px]">
              Signature: {signResult.signaturePath}
            </p>
            <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-emerald-500/20 pt-2.5">
              <input
                type="url"
                value={tsaUrl}
                onChange={(e) => setTsaUrl(e.target.value)}
                placeholder="TSA URL (e.g. http://timestamp.digicert.com)"
                className="min-w-56 flex-1 rounded-lg border border-emerald-500/30 bg-black/70 px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 focus:border-cyan-400 focus:outline-none"
              />
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  setError(null);
                  try {
                    const info = await api.timestampYecsigFile(signResult.signaturePath, tsaUrl);
                    setTsInfo(info);
                  } catch (e) {
                    setError(String(e));
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-[11px] font-semibold text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
              >
                <Clock className="h-3.5 w-3.5" />
                Attach RFC 3161 Timestamp
              </button>
            </div>
            {tsInfo && (
              <p className="mt-2 font-mono text-[11px] text-cyan-200">
                RFC 3161 Token ({tsInfo.status}, {tsInfo.responseSizeBytes} B) stamped at {tsInfo.stampedAt} via {tsInfo.tsaUrl}
              </p>
            )}
          </div>
        )}

        <div className="flex justify-end border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !fileToSign || !selectedKeyId}
            onClick={handleSign}
            className="inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-5 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            <FileSignature className="h-4 w-4" />
            Sign File (.yesig)
          </button>
        </div>
      </section>

      {/* 2. Verify Signature */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          2. Verify Detached Signature (.yesig)
        </h3>

        <div className="grid gap-3 md:grid-cols-2">
          <div className="flex gap-2">
            <input
              type="text"
              value={verifyFile}
              onChange={(e) => setVerifyFile(e.target.value)}
              placeholder="Target file / .yec binary..."
              className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const sel = await open({ directory: false, multiple: false });
                if (sel && !Array.isArray(sel)) setVerifyFile(sel);
              }}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200"
            >
              File...
            </button>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={verifySigFile}
              onChange={(e) => setVerifySigFile(e.target.value)}
              placeholder=".yesig signature file..."
              className="flex-1 rounded-xl border border-zinc-800/80 bg-black px-3 py-2 font-mono text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const sel = await open({
                  directory: false,
                  multiple: false,
                  filters: [{ name: "YeCrypt Signature", extensions: ["yesig"] }],
                });
                if (sel && !Array.isArray(sel)) setVerifySigFile(sel);
              }}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200"
            >
              .yesig...
            </button>
          </div>
        </div>

        {verifyReport && (
          <div
            className={`rounded-xl border p-4 text-xs space-y-2 ${
              verifyReport.valid
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-200"
                : "border-rose-500/40 bg-rose-500/10 text-rose-200"
            }`}
          >
            <div className="flex items-center gap-2 text-sm font-bold">
              {verifyReport.valid ? (
                <>
                  <ShieldCheck className="h-5 w-5 text-emerald-400" />
                  <span>VALID HYBRID POST-QUANTUM SIGNATURE</span>
                </>
              ) : (
                <>
                  <ShieldAlert className="h-5 w-5 text-rose-400" />
                  <span>INVALID OR TAMPERED SIGNATURE</span>
                </>
              )}
            </div>
            <div className="flex flex-wrap gap-3 pt-1 font-mono text-[11px]">
              <span>SHA3-512 Digest: {verifyReport.fileMatches ? "MATCH" : "MISMATCH"}</span>
              <span>ML-DSA-87: {verifyReport.mlDsaValid ? "VALID" : "INVALID"}</span>
              <span>Ed25519: {verifyReport.ed25519Valid ? "VALID" : "INVALID"}</span>
            </div>
            <p className="text-zinc-300">
              Signer: <strong>{verifyReport.signerLabel}</strong> &bull; FP:{" "}
              <span className="font-mono">{verifyReport.signerFingerprintHex}</span>
            </p>
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-zinc-800/60 pt-3">
          <button
            type="button"
            disabled={busy || !verifySigFile}
            onClick={async () => {
              setBusy(true);
              setError(null);
              setTsVerify(null);
              try {
                const res = await api.verifyRfc3161Token(verifySigFile);
                setTsVerify(res);
              } catch (e) {
                setError(String(e));
              } finally {
                setBusy(false);
              }
            }}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <Clock className="h-4 w-4 text-cyan-400" />
            Verify RFC 3161 Timestamp
          </button>
          <button
            type="button"
            disabled={busy || !verifyFile || !verifySigFile}
            onClick={handleVerify}
            className="inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-5 py-2 text-xs font-semibold text-zinc-100 hover:border-cyan-500/50 disabled:opacity-40"
          >
            <FileCheck2 className="h-4 w-4 text-cyan-400" />
            Verify Signature
          </button>
        </div>
        {tsVerify && (
          <div
            className={`rounded-xl border p-3 text-xs ${
              tsVerify.validFormat
                ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"
                : "border-rose-500/40 bg-rose-500/10 text-rose-200"
            }`}
          >
            <p className="font-semibold">{tsVerify.message}</p>
            <p className="mt-1 font-mono text-[11px] text-zinc-300">
              TSA: {tsVerify.tsaUrl} &bull; Stamped: {tsVerify.stampedAt}
            </p>
          </div>
        )}
      </section>

      {/* 3. Signing Key Vault */}
      <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
        <h3 className="text-sm font-semibold uppercase tracking-wider text-zinc-300">
          3. Signing Key Vault (ML-DSA-87 + Ed25519)
        </h3>

        <form onSubmit={handleGenerateKey} className="grid gap-3 md:grid-cols-2">
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="Signing key label (e.g. Release Signer)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="password"
            value={keyPass}
            onChange={(e) => setKeyPass(e.target.value)}
            placeholder="Optional passphrase (Argon2id)"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-white focus:border-cyan-500 focus:outline-none"
          />
          <div className="md:col-span-2 flex justify-end">
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              <Plus className="h-4 w-4" />
              Generate Signing Keypair
            </button>
          </div>
        </form>

        <div className="space-y-2.5">
          {keys.map((k) => (
            <div
              key={k.id}
              className="flex flex-col gap-3 rounded-xl border border-zinc-800/80 bg-black/80 p-4"
            >
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-indigo-500/10 text-indigo-400">
                  <KeyRound className="h-4 w-4" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white">{k.label}</span>
                    {k.hasPassphrase && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-indigo-500/15 px-2 py-0.5 text-[10px] text-indigo-300">
                        <Lock className="h-3 w-3" /> Protected
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-zinc-400">{k.algorithm}</p>
                  <p className="mt-0.5 break-all font-mono text-[11px] text-cyan-300">
                    FP: {k.fingerprintHex}
                  </p>
                </div>
              </div>

              <div className="flex justify-end gap-2 border-t border-zinc-800/60 pt-2.5">
                <button
                  type="button"
                  onClick={() => void copy(k.id, k.publicKeyB64)}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-200 hover:bg-zinc-800"
                >
                  {copiedId === k.id ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-400" />
                      {remaining > 0 ? `Copied (${remaining}s)` : "Copied"}
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5 text-cyan-400" />
                      Copy Public Key
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    if (!(await confirmMaster({ title: "Delete signing key?", description: "This signing key will be permanently deleted. Signatures already made stay valid, but you cannot sign with it again.", confirmLabel: "Delete" }))) return;
                    void api.deleteSigningKey(k.id).then(loadKeys).catch((e) => setError(String(e)));
                  }}
                  className="inline-flex items-center rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-300 hover:bg-rose-500/20"
                  title="Delete signing key"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
