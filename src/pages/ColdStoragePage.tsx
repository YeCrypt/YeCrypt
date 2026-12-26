import { useEffect, useState } from "react";
import QRCode from "qrcode";
import {
  CheckCircle2,
  KeyRound,
  QrCode,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import type { SigningKeySummary } from "../types/crypto";

type FidoReport = Awaited<ReturnType<typeof api.inspectFidoDevices>>;
type AirGapSign = Awaited<ReturnType<typeof api.signAirgapQrPayload>>;
type AirGapVerify = Awaited<ReturnType<typeof api.verifyAirgapQrPayload>>;

export function ColdStoragePage() {
  const [fido, setFido] = useState<FidoReport | null>(null);
  const [sigKeys, setSigKeys] = useState<SigningKeySummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [payloadText, setPayloadText] = useState("");

  const [signedQr, setSignedQr] = useState<AirGapSign | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [verifyInput, setVerifyInput] = useState("");
  const [verifyRes, setVerifyRes] = useState<AirGapVerify | null>(null);

  const [error, setError] = useState<string | null>(null);

  const scanFido = () => {
    api.inspectFidoDevices().then(setFido).catch((e) => setError(String(e)));
  };

  useEffect(() => {
    scanFido();
    api
      .listSigningKeys()
      .then((list) => {
        setSigKeys(list);
        if (list[0]) setSelectedKeyId(list[0].id);
      })
      .catch(() => {});
  }, []);

  const handleSignQr = async () => {
    setError(null);
    setSignedQr(null);
    setQrDataUrl(null);
    try {
      const res = await api.signAirgapQrPayload({
        signingKeyId: selectedKeyId,
        keyPassphrase: keyPass || undefined,
        payloadText,
      });
      setSignedQr(res);
      const url = await QRCode.toDataURL(res.qrJson, {
        errorCorrectionLevel: "L",
        margin: 2,
        width: 300,
      });
      setQrDataUrl(url);
      setVerifyInput(res.qrJson);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleVerifyQr = async () => {
    setError(null);
    setVerifyRes(null);
    try {
      setVerifyRes(await api.verifyAirgapQrPayload(verifyInput));
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Air-Gapped QR Signing &amp; FIDO2 / Hardware Inspector
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Inspect connected YubiKey / FIDO2 / SmartCard security tokens and exchange ML-DSA-87 +
          Ed25519 signed payloads across air-gapped machines using QR codes.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* FIDO2 / Smartcard Inspector */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Connected YubiKey / FIDO2 / SmartCard Devices ({fido?.totalFound ?? 0})
          </h2>
          <button
            type="button"
            onClick={scanFido}
            className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:underline cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Re-scan Hardware
          </button>
        </div>
        {fido && fido.devices.length === 0 ? (
          <p className="text-xs text-zinc-500">
            No YubiKey, FIDO2 token, or CCID SmartCard detected right now. Plug in a hardware key
            and click Re-scan Hardware.
          </p>
        ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {fido?.devices.map((d, i) => (
              <div
                key={`${d.instanceId}-${i}`}
                className="flex items-center justify-between gap-2 rounded-xl border border-zinc-800/70 bg-zinc-950 px-3 py-2 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <KeyRound className="h-4 w-4 text-cyan-400 shrink-0" />
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-white">{d.name}</div>
                    <div className="truncate text-[11px] text-zinc-400">
                      {d.manufacturer} · {d.fidoOrSmartcard}
                    </div>
                  </div>
                </div>
                <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                  {d.status}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Air-Gap QR Sign & Verify */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Offline Sign → Generate Air-Gap QR
          </h2>
          <div className="grid gap-2 sm:grid-cols-2">
            <Select value={selectedKeyId} onChange={(e) => setSelectedKeyId(e.target.value)}>
              {sigKeys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
            <input
              type="password"
              value={keyPass}
              onChange={(e) => setKeyPass(e.target.value)}
              placeholder="Key passphrase (optional)"
              className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
          <textarea
            value={payloadText}
            onChange={(e) => setPayloadText(e.target.value)}
            rows={4}
            placeholder="Message, hash, transaction, or authorization payload to sign offline..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            disabled={!selectedKeyId}
            onClick={() => void handleSignQr()}
            className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 disabled:opacity-40 cursor-pointer"
          >
            <QrCode className="h-3.5 w-3.5" /> Sign &amp; Render QR
          </button>

          {qrDataUrl && signedQr && (
            <div className="flex flex-col items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-950 p-4">
              <img src={qrDataUrl} alt="Air-Gap Signed QR" className="rounded-lg bg-white p-2" />
              <div className="text-[11px] font-mono text-zinc-400">
                {signedQr.algorithm} · {signedQr.signerLabel} ({signedQr.signerFingerprint.slice(0, 12)})
              </div>
            </div>
          )}
        </section>

        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Verify Air-Gap QR JSON Payload
          </h2>
          <textarea
            value={verifyInput}
            onChange={(e) => setVerifyInput(e.target.value)}
            rows={7}
            placeholder="Paste scanned Air-Gap QR JSON here to verify ML-DSA-87 + Ed25519 signature..."
            className="w-full rounded-xl border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-500/50 focus:outline-none"
          />
          <button
            type="button"
            onClick={() => void handleVerifyQr()}
            className="inline-flex items-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-200 hover:bg-emerald-500/25 cursor-pointer"
          >
            <ShieldCheck className="h-3.5 w-3.5" /> Verify Offline Signature
          </button>

          {verifyRes && (
            <div
              className={`rounded-xl border p-3 text-xs space-y-1 ${
                verifyRes.valid
                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-100"
                  : "border-rose-500/40 bg-rose-500/10 text-rose-200"
              }`}
            >
              <div className="flex items-center gap-2 font-semibold">
                <CheckCircle2 className="h-4 w-4" />
                {verifyRes.valid ? "Valid Post-Quantum Signature" : `Invalid: ${verifyRes.reason}`}
              </div>
              <div className="font-mono text-[11px] text-zinc-300">
                Payload: {verifyRes.payloadText}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
