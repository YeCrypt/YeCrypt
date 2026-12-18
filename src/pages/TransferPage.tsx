import { useEffect, useRef, useState } from "react";
import { open, save } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  FileUp,
  ImageUp,
  Loader2,
  QrCode,
  ShieldAlert,
  Upload,
} from "lucide-react";
import Select from "../components/Select";
import { decodeQrFromImageFile } from "../lib/qrImage";
import { useVaultSession } from "../lib/session";
import { useMasterConfirm } from "../components/MasterConfirm";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import type {
  KeyPairSummary,
  MigrationExport,
  PasswordExportFormat,
} from "../types/crypto";

const EXPORT_FORMATS: Array<{ value: PasswordExportFormat; label: string; file: string }> = [
  { value: "bitwarden", label: "Bitwarden (CSV)", file: "bitwarden" },
  { value: "onepassword", label: "1Password (CSV)", file: "1password" },
  { value: "keepass", label: "KeePass / KeePassXC (CSV)", file: "keepass" },
  { value: "generic", label: "Generic CSV (Chrome layout)", file: "generic" },
];

const QR_PER_CODE = [3, 5, 7, 10];

const inputClass =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none disabled:opacity-40";
const selectClass =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3 py-2.5 text-xs text-zinc-200 focus:border-cyan-500 focus:outline-none";
const primaryBtn =
  "inline-flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-500 to-indigo-500 px-4 py-2.5 text-xs font-semibold text-white shadow-lg transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50";
const ghostBtn =
  "inline-flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2.5 text-xs font-semibold text-zinc-200 transition hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-50";

function Card({
  title,
  icon: Icon,
  hint,
  children,
}: {
  title: string;
  icon: typeof Upload;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div>
        <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-zinc-300">
          <Icon className="h-4 w-4 text-cyan-400" />
          {title}
        </h3>
        {hint && <p className="mt-1 text-xs text-zinc-500">{hint}</p>}
      </div>
      {children}
    </section>
  );
}

function Confirm({
  checked,
  onChange,
  children,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  children: React.ReactNode;
}) {
  return (
    <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-3 text-xs text-amber-100">
      <input
        type="checkbox"
        checked={checked}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-3.5 w-3.5 accent-amber-400"
      />
      <span>{children}</span>
    </label>
  );
}

export function TransferPage() {
  const confirmMaster = useMasterConfirm();
  const { getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase } = useVaultSession();

  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [selectedKeyId, setSelectedKeyId] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [entryPassphrase, setEntryPassphrase] = useState("");

  const [shredAfterImport, setShredAfterImport] = useState(true);
  const [exportFormat, setExportFormat] = useState<PasswordExportFormat>("bitwarden");
  const [confirmPwExport, setConfirmPwExport] = useState(false);

  const [otpText, setOtpText] = useState("");
  const [confirmOtpExport, setConfirmOtpExport] = useState(false);
  const [perQr, setPerQr] = useState(5);
  const [migration, setMigration] = useState<MigrationExport | null>(null);
  const [qrImages, setQrImages] = useState<string[]>([]);
  const [qrIndex, setQrIndex] = useState(0);

  const [busy, setBusy] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const imageInput = useRef<HTMLInputElement>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  useAutoDismiss(error, () => setError(null), 8000);
  useAutoDismiss(notice, () => setNotice(null), 8000);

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
      .onTransferProgress(setProgress)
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
      setMigration(null);
      setQrImages([]);
      setKeyPassphrase("");
      setEntryPassphrase("");
      setOtpText("");
    };
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, []);

  const selectedKey = keys.find((k) => k.id === selectedKeyId);

  const keyPassphrases = (): Record<string, string> => {
    const map: Record<string, string> = {};
    for (const k of keys) {
      if (!k.hasPassphrase) continue;
      const pass = getKeyPassphrase(k.id) ?? (k.id === selectedKeyId ? keyPassphrase : "");
      if (pass) map[k.id] = pass;
    }
    return map;
  };

  const run = async (label: string, task: () => Promise<void>) => {
    setError(null);
    setNotice(null);
    setProgress(null);
    setBusy(label);
    try {
      await task();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(null);
      setProgress(null);
    }
  };

  // ───────────── passwords ─────────────

  const handleImportPasswords = () =>
    run("import-pw", async () => {
      if (!selectedKeyId) {
        throw new Error("Create or select an ML-KEM-1024 keypair in PQC Key Vault first.");
      }
      const chosen = await open({
        multiple: false,
        title: "Import passwords (Bitwarden, 1Password, KeePass, Proton Pass, Chrome)",
        filters: [{ name: "Password manager export", extensions: ["csv", "xml"] }],
      });
      if (!chosen || Array.isArray(chosen)) return;
      const res = await api.importPasswordsCsv(
        selectedKeyId,
        entryPassphrase,
        chosen,
        shredAfterImport
      );
      setNotice(
        `Imported ${res.importedCount} login(s) from ${res.detectedFormat}${
          res.skippedCount > 0 ? ` (${res.skippedCount} skipped)` : ""
        }${res.shredded ? ". The original file was shredded (3-pass)." : "."}`
      );
    });

  const handleExportPasswords = () =>
    run("export-pw", async () => {
      const fmt = EXPORT_FORMATS.find((f) => f.value === exportFormat)!;
      const dest = await save({
        title: "Export passwords (unencrypted CSV)",
        defaultPath: `yecrypt-passwords-${fmt.file}.csv`,
        filters: [{ name: "CSV", extensions: ["csv"] }],
      });
      if (!dest) return;
      if (!(await confirmMaster({ title: "Export passwords unencrypted?", description: "The CSV will contain every password in plain text. Anyone who gets the file can read them.", confirmLabel: "Export" }))) return;
      const passphrases = keyPassphrases();
      const res = await api.exportPasswords(passphrases, entryPassphrase, exportFormat, dest);
      if (selectedKey?.hasPassphrase && passphrases[selectedKey.id]) {
        rememberKeyPassphrase(selectedKey.id, passphrases[selectedKey.id]);
      }
      setConfirmPwExport(false);
      setNotice(
        `Exported ${res.exported} login(s) as ${res.format} to ${res.path}${
          res.skipped > 0
            ? `. ${res.skipped} entr${res.skipped === 1 ? "y was" : "ies were"} skipped (different key or passphrase).`
            : "."
        } The file is NOT encrypted: delete or shred it after importing.`
      );
    });

  // ───────────── 2FA import ─────────────

  const reportOtpImport = (res: { importedCount: number; skippedCount: number }) =>
    setNotice(
      `Imported ${res.importedCount} 2FA account(s)${
        res.skippedCount > 0 ? ` (${res.skippedCount} skipped)` : ""
      }.`
    );

  const handleImportQrImage = (file: File) =>
    run("import-qr", async () => {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded.startsWith("otpauth://") && !decoded.startsWith("otpauth-migration://")) {
        throw new Error("The QR code is not a 2FA export (expected otpauth:// or otpauth-migration://).");
      }
      reportOtpImport(await api.importOtpUri(decoded, null));
    });

  const handleImportOtpFile = (file: File) =>
    run("import-otp-file", async () => {
      reportOtpImport(await api.importOtpFile(await file.text(), null));
    });

  const handleImportOtpText = () =>
    run("import-otp-text", async () => {
      const text = otpText.trim();
      if (!text) throw new Error("Paste an otpauth:// or otpauth-migration:// link first.");
      // One link or a list of them (one per line).
      const res = text.includes("\n")
        ? await api.importOtpFile(text, null)
        : await api.importOtpUri(text, null);
      setOtpText("");
      reportOtpImport(res);
    });

  // ───────────── 2FA export ─────────────

  const handleExportOtpUris = () =>
    run("export-otp", async () => {
      const dest = await save({
        title: "Export 2FA accounts (unencrypted otpauth list)",
        defaultPath: "yecrypt-2fa-otpauth.txt",
        filters: [{ name: "Text", extensions: ["txt"] }],
      });
      if (!dest) return;
      if (!(await confirmMaster({ title: "Export 2FA accounts unencrypted?", description: "The file will contain every 2FA secret in plain text. Delete or shred it after importing.", confirmLabel: "Export" }))) return;
      const count = await api.exportOtpUris(dest);
      setConfirmOtpExport(false);
      setNotice(
        `Exported ${count} 2FA account(s) to ${dest}. The file is NOT encrypted: delete or shred it after importing.`
      );
    });

  const handleGenerateQr = () =>
    run("export-qr", async () => {
      if (!(await confirmMaster({ title: "Show 2FA migration QR codes?", description: "The QR codes contain your 2FA secrets. Anyone who scans them can generate your codes.", confirmLabel: "Show" }))) return;
      const result = await api.exportOtpMigration(perQr);
      const images = await Promise.all(
        result.batches.map((b) =>
          QRCode.toDataURL(b.uri, { errorCorrectionLevel: "L", margin: 2, width: 360 })
        )
      );
      setMigration(result);
      setQrImages(images);
      setQrIndex(0);
    });

  const hideQr = () => {
    setMigration(null);
    setQrImages([]);
    setConfirmOtpExport(false);
  };

  const showQr = migration && qrImages.length > 0;
  const isBusy = busy !== null;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="flex items-center gap-2.5 text-2xl font-bold tracking-tight text-white">
          <ArrowLeftRight className="h-6 w-6 text-cyan-400" />
          <span>Import &amp; Export</span>
        </h2>
        <p className="mt-1 text-sm text-zinc-400">
          Move passwords and 2FA accounts between YeCrypt and other managers. Imports are encrypted
          into your vault immediately; exports are plaintext files you should delete after use.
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
          <span className="break-words">{notice}</span>
        </div>
      )}

      <Card
        title="Vault credentials"
        icon={ShieldAlert}
        hint="Used to encrypt imported passwords and to decrypt them for export."
      >
        <div className="grid gap-4 md:grid-cols-3">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">ML-KEM-1024 Keypair</label>
            <Select
              value={selectedKeyId}
              onChange={(e) => setSelectedKeyId(e.target.value)}
              className={selectClass}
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
                placeholder={selectedKey?.hasPassphrase ? "Passphrase for PQC private key..." : "Key has no passphrase"}
                className={inputClass}
              />
            )}
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">Optional Entry Passphrase</label>
            <input
              type="password"
              value={entryPassphrase}
              onChange={(e) => setEntryPassphrase(e.target.value)}
              placeholder="Extra Argon2id passphrase, if any..."
              className={inputClass}
            />
          </div>
        </div>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card
          title="Import passwords"
          icon={Upload}
          hint="Bitwarden, 1Password, KeePass / KeePassXC (CSV or XML), Proton Pass and browser CSV files. The format is detected automatically."
        >
          <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-300">
            <input
              type="checkbox"
              checked={shredAfterImport}
              onChange={(e) => setShredAfterImport(e.target.checked)}
              className="h-3.5 w-3.5 accent-cyan-400"
            />
            Shred the original file after a successful import (3-pass)
          </label>
          <p className="text-[11px] leading-relaxed text-zinc-500">
            For KeePass, use File &rarr; Export as CSV or XML. Encrypted .kdbx databases cannot be read
            directly.
          </p>
          <button type="button" onClick={handleImportPasswords} disabled={isBusy || keys.length === 0} className={primaryBtn}>
            {busy === "import-pw" ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileUp className="h-4 w-4" />}
            Choose file and import
          </button>
        </Card>

        <Card
          title="Export passwords"
          icon={Download}
          hint="Writes every login you can decrypt to an unencrypted CSV that another manager can import."
        >
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">Format</label>
            <Select
              value={exportFormat}
              onChange={(e) => setExportFormat(e.target.value as PasswordExportFormat)}
              className={selectClass}
            >
              {EXPORT_FORMATS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </Select>
          </div>
          <Confirm checked={confirmPwExport} onChange={setConfirmPwExport}>
            I understand the exported file contains every password in <strong>plain text</strong> and I
            will delete it once the other manager has imported it.
          </Confirm>
          <button
            type="button"
            onClick={handleExportPasswords}
            disabled={isBusy || !confirmPwExport || keys.length === 0}
            className={primaryBtn}
          >
            {busy === "export-pw" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
            {busy === "export-pw" && progress
              ? `Decrypting ${progress.done} / ${progress.total}...`
              : "Export to CSV"}
          </button>
        </Card>

        <Card
          title="Import 2FA accounts"
          icon={Upload}
          hint="Google Authenticator (Transfer accounts → Export → QR screenshot), any otpauth:// link, or an export file from Aegis / Proton Authenticator / 2FAS."
        >
          <input
            ref={imageInput}
            type="file"
            accept="image/*"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void handleImportQrImage(f);
            }}
          />
          <input
            ref={fileInput}
            type="file"
            accept=".txt,.json,.csv,.2fas,text/plain,application/json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) void handleImportOtpFile(f);
            }}
          />
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={() => imageInput.current?.click()} disabled={isBusy} className={primaryBtn}>
              {busy === "import-qr" ? <Loader2 className="h-4 w-4 animate-spin" /> : <ImageUp className="h-4 w-4" />}
              Scan QR screenshot
            </button>
            <button type="button" onClick={() => fileInput.current?.click()} disabled={isBusy} className={ghostBtn}>
              {busy === "import-otp-file" ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileUp className="h-4 w-4" />}
              Import file
            </button>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-zinc-400">Or paste a link</label>
            <textarea
              value={otpText}
              onChange={(e) => setOtpText(e.target.value)}
              rows={3}
              placeholder="otpauth-migration://offline?data=...   or   otpauth://totp/..."
              className={`${inputClass} resize-none font-mono`}
            />
            <button
              type="button"
              onClick={handleImportOtpText}
              disabled={isBusy || !otpText.trim()}
              className={`${ghostBtn} mt-2`}
            >
              {busy === "import-otp-text" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Upload className="h-4 w-4" />}
              Import link
            </button>
          </div>
        </Card>

        <Card
          title="Export 2FA accounts"
          icon={QrCode}
          hint="Move your codes to Google Authenticator or any app that reads otpauth:// links."
        >
          <Confirm checked={confirmOtpExport} onChange={setConfirmOtpExport}>
            Exported 2FA secrets give full access to your accounts. I will only show the QR to my own
            device and delete any exported file afterwards.
          </Confirm>

          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-400">Accounts per QR code</label>
              <Select value={perQr} onChange={(e) => setPerQr(Number(e.target.value))} className={selectClass}>
                {QR_PER_CODE.map((n) => (
                  <option key={n} value={n}>
                    {n} accounts per QR
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex items-end">
              <button
                type="button"
                onClick={handleGenerateQr}
                disabled={isBusy || !confirmOtpExport}
                className={`${primaryBtn} w-full justify-center`}
              >
                {busy === "export-qr" ? <Loader2 className="h-4 w-4 animate-spin" /> : <QrCode className="h-4 w-4" />}
                Google Authenticator QR
              </button>
            </div>
          </div>

          <button type="button" onClick={handleExportOtpUris} disabled={isBusy || !confirmOtpExport} className={ghostBtn}>
            {busy === "export-otp" ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
            Save otpauth:// list (.txt)
          </button>

          {showQr && migration && (
            <div className="space-y-3 rounded-xl border border-zinc-800/80 bg-black/60 p-4">
              {migration.warnings.length > 0 && (
                <ul className="space-y-1 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-[11px] text-amber-200">
                  {migration.warnings.map((w) => (
                    <li key={w} className="flex gap-2">
                      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                      <span>{w}</span>
                    </li>
                  ))}
                </ul>
              )}
              <div className="flex justify-center">
                <img
                  src={qrImages[qrIndex]}
                  alt={`Google Authenticator export QR ${qrIndex + 1} of ${qrImages.length}`}
                  className="h-64 w-64 rounded-xl bg-white p-2"
                />
              </div>
              <p className="text-center text-xs text-zinc-300">
                QR {qrIndex + 1} of {qrImages.length}: {migration.batches[qrIndex].accounts.join(", ")}
              </p>
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  onClick={() => setQrIndex((i) => Math.max(0, i - 1))}
                  disabled={qrIndex === 0}
                  className={ghostBtn}
                >
                  <ChevronLeft className="h-4 w-4" /> Prev
                </button>
                <button type="button" onClick={hideQr} className="text-[11px] font-medium text-rose-300 hover:underline">
                  Hide QR codes
                </button>
                <button
                  type="button"
                  onClick={() => setQrIndex((i) => Math.min(qrImages.length - 1, i + 1))}
                  disabled={qrIndex >= qrImages.length - 1}
                  className={ghostBtn}
                >
                  Next <ChevronRight className="h-4 w-4" />
                </button>
              </div>
              <p className="text-[11px] text-zinc-500">
                In Google Authenticator: menu &rarr; Transfer accounts &rarr; Import accounts, then scan each
                QR in order.
              </p>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
