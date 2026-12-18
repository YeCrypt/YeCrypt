import Select from "../components/Select";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import jsQR from "jsqr";
import {
  Check,
  Copy,
  FileUp,
  ImageUp,
  KeyRound,
  Link2,
  Loader2,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { QrCodeModal } from "../components/QrCodeModal";
import { ConfirmClearModal } from "../components/ConfirmClearModal";
import { useClipboardAutoClear } from "../lib/clipboard";
import { api } from "../lib/tauri";
import { useAutoDismiss } from "../lib/useAutoDismiss";
import { useVaultSession } from "../lib/session";
import type { OtpAlgorithm, OtpCodeView, OtpType } from "../types/crypto";

const CATEGORIES = ["All", "General", "Work", "Development", "Finance", "Crypto", "Personal"];

function formatOtpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function decodeQrFromImageFile(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("Failed to read image file."));
    reader.onload = () => {
      const img = new Image();
      img.onerror = () => reject(new Error("Unsupported or corrupted image."));
      img.onload = () => {
        const canvas = document.createElement("canvas");
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext("2d");
        if (!ctx) {
          reject(new Error("Canvas 2D context unavailable."));
          return;
        }
        ctx.drawImage(img, 0, 0);
        const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height);
        if (!decoded?.data) {
          reject(new Error("No QR code detected in the image."));
          return;
        }
        resolve(decoded.data);
      };
      img.src = String(reader.result);
    };
    reader.readAsDataURL(file);
  });
}

export function AuthenticatorPage() {
  const [entries, setEntries] = useState<OtpCodeView[]>([]);
  const [search, setSearch] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("All");
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showAdd, setShowAdd] = useState(false);
  const [addMode, setAddMode] = useState<"uri" | "manual">("uri");
  const [uriInput, setUriInput] = useState("");
  const [issuer, setIssuer] = useState("");
  const [account, setAccount] = useState("");
  const [category, setCategory] = useState("General");
  const [secretB32, setSecretB32] = useState("");
  const [otpType, setOtpType] = useState<OtpType>("totp");
  const [algorithm, setAlgorithm] = useState<OtpAlgorithm>("SHA1");
  const [digits, setDigits] = useState(6);
  const [period, setPeriod] = useState(30);
  const [busy, setBusy] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<OtpCodeView | null>(null);
  const [qrTarget, setQrTarget] = useState<OtpCodeView | null>(null);
  const [dragOverQr, setDragOverQr] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const importFileInputRef = useRef<HTMLInputElement | null>(null);

  const { copiedId, remaining: clipRemaining, copy } = useClipboardAutoClear(30);
  const { privacyBlur } = useVaultSession();

  useAutoDismiss(error, () => setError(null), 6000);
  useAutoDismiss(notice, () => setNotice(null), 5000);

  const refreshCodes = useCallback(async () => {
    try {
      const list = await api.listOtpCodes();
      setEntries(list);
    } catch (err) {
      setError(String(err));
    }
  }, []);

  useEffect(() => {
    let active = true;
    let timerId: number | null = null;

    const scheduleNextTick = () => {
      if (!active) return;
      // Align to ~15ms after each exact UTC second boundary so Rust SystemTime::now()
      // has always crossed the integer second without up to 999ms phase lag.
      const delay = 1000 - (Date.now() % 1000) + 15;
      timerId = window.setTimeout(() => {
        if (!active) return;
        void refreshCodes();
        scheduleNextTick();
      }, delay);
    };

    void refreshCodes();
    scheduleNextTick();

    const onFocusOrVisible = () => {
      if (document.visibilityState === "visible") {
        void refreshCodes();
      }
    };
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);

    return () => {
      active = false;
      if (timerId !== null) window.clearTimeout(timerId);
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
    };
  }, [refreshCodes]);

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase();
    return entries.filter((item) => {
      if (categoryFilter !== "All" && item.category !== categoryFilter) {
        return false;
      }
      if (!q) return true;
      return (
        item.issuer.toLowerCase().includes(q) ||
        item.account.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q)
      );
    });
  }, [entries, search, categoryFilter]);

  const resetForm = () => {
    setUriInput("");
    setIssuer("");
    setAccount("");
    setCategory("General");
    setSecretB32("");
    setOtpType("totp");
    setAlgorithm("SHA1");
    setDigits(6);
    setPeriod(30);
  };

  const handleQrFile = async (file: File) => {
    setError(null);
    setNotice(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      if (
        !decoded.startsWith("otpauth://") &&
        !decoded.startsWith("otpauth-migration://")
      ) {
        setError(
          "QR code decoded, but it is not an otpauth:// or Google Authenticator otpauth-migration:// URI."
        );
        return;
      }
      setAddMode("uri");
      setUriInput(decoded);
      setShowAdd(true);
      setNotice(
        decoded.startsWith("otpauth-migration://")
          ? "Google Authenticator migration QR decoded. Review category and click Import / Add."
          : "QR code decoded from image. Review category and click Add 2FA Account."
      );
    } catch (err) {
      setError(String(err));
    }
  };

  const handleImportExportFile = async (file: File) => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      const content = await file.text();
      const res = await api.importOtpFile(content, category);
      await refreshCodes();
      setNotice(
        `Imported ${res.importedCount} 2FA account(s)${
          res.skippedCount > 0 ? ` (${res.skippedCount} skipped)` : ""
        }.`
      );
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleAddSubmit = async () => {
    setError(null);
    setNotice(null);
    setBusy(true);
    try {
      if (addMode === "uri") {
        const res = await api.importOtpUri(uriInput.trim(), category);
        await refreshCodes();
        resetForm();
        setShowAdd(false);
        setNotice(
          res.importedCount === 1
            ? "2FA account added and sealed in encrypted vault."
            : `Imported ${res.importedCount} 2FA accounts into encrypted vault.`
        );
      } else {
        await api.addOtpEntry({
          issuer,
          account,
          category,
          secretB32,
          otpType,
          algorithm,
          digits,
          period,
        });
        await refreshCodes();
        resetForm();
        setShowAdd(false);
        setNotice("2FA account added and sealed in encrypted vault.");
      }
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleIncrementHotp = async (id: string) => {
    setError(null);
    try {
      await api.incrementHotp(id);
      await refreshCodes();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return;
    setError(null);
    try {
      await api.deleteOtpEntry(deleteTarget.id);
      setDeleteTarget(null);
      await refreshCodes();
    } catch (err) {
      setError(String(err));
    }
  };

  const handleClearVault = async () => {
    setError(null);
    setBusy(true);
    try {
      const removed = await api.clearOtpEntries();
      setConfirmClear(false);
      setNotice(`Cleared ${removed} 2FA token(s) from the authenticator.`);
      await refreshCodes();
    } catch (err) {
      setError(String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <header className="space-y-3">
        <div>
          <h2 className="text-2xl font-bold tracking-tight text-white">
            Authenticator (2FA / OTP)
          </h2>
          <p className="mt-1 text-sm text-zinc-400">
            Offline TOTP &amp; HOTP authenticator sealed with XChaCha20-Poly1305 and included in{" "}
            <code className="text-cyan-400">.yec-backup</code>.
          </p>
        </div>

        <div className="flex w-full flex-wrap items-center gap-2">
          {copiedId && (
            <span className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300">
              Clipboard clears in {clipRemaining}s
            </span>
          )}
          <button
            type="button"
            disabled={busy}
            onClick={() => importFileInputRef.current?.click()}
            className="flex items-center gap-2 rounded-xl border border-zinc-800 bg-zinc-900 px-3.5 py-2 text-xs font-medium text-zinc-200 hover:border-cyan-400/50 hover:text-cyan-300 disabled:opacity-40"
            title="Import Proton Authenticator (.json), Aegis (.json), or otpauth:// (.txt)"
          >
            <FileUp className="h-4 w-4" />
            Import Proton / JSON
          </button>
          <input
            ref={importFileInputRef}
            type="file"
            accept=".json,.txt,application/json,text/plain"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void handleImportExportFile(file);
              e.target.value = "";
            }}
          />
          <button
            type="button"
            onClick={() => {
              setError(null);
              setShowAdd((v) => !v);
            }}
            className="flex items-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110"
          >
            <Plus className="h-4 w-4" />
            {showAdd ? "Close Form" : "Add 2FA Account"}
          </button>
          <button
            type="button"
            disabled={busy || entries.length === 0}
            onClick={() => setConfirmClear(true)}
            className="ml-auto flex items-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-40"
          >
            <Trash2 className="h-4 w-4" />
            Clear All
          </button>
        </div>
      </header>

      {busy && (
        <div className="flex items-center gap-3 rounded-2xl border border-cyan-500/35 bg-cyan-500/10 px-4 py-3 text-xs font-medium text-cyan-200">
          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-cyan-400" />
          <span>Processing 2FA authenticator operation...</span>
        </div>
      )}

      {error && (
        <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {notice && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
          <span>{notice}</span>
        </div>
      )}

      {/* Add 2FA Panel */}
      {showAdd && (
        <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800/60 pb-3">
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setAddMode("uri")}
                className={`flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                  addMode === "uri"
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                    : "bg-zinc-900 text-zinc-400 border border-zinc-800 hover:text-zinc-200"
                }`}
              >
                <Link2 className="h-3.5 w-3.5" />
                otpauth:// URI or QR Image
              </button>
              <button
                type="button"
                onClick={() => setAddMode("manual")}
                className={`flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-xs font-semibold transition ${
                  addMode === "manual"
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                    : "bg-zinc-900 text-zinc-400 border border-zinc-800 hover:text-zinc-200"
                }`}
              >
                <KeyRound className="h-3.5 w-3.5" />
                Manual Secret Key
              </button>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-xs text-zinc-400">Category:</span>
              <Select
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                className="rounded-xl border border-zinc-800 bg-black px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
              >
                {CATEGORIES.filter((c) => c !== "All").map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </Select>
            </div>
          </div>

          {addMode === "uri" ? (
            <div className="space-y-4">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOverQr(true);
                }}
                onDragLeave={() => setDragOverQr(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragOverQr(false);
                  const file = e.dataTransfer.files?.[0];
                  if (file) void handleQrFile(file);
                }}
                onClick={() => fileInputRef.current?.click()}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed p-5 text-center transition ${
                  dragOverQr
                    ? "border-cyan-400 bg-cyan-500/10"
                    : "border-zinc-800 bg-black/60 hover:border-zinc-700"
                }`}
              >
                <ImageUp className="mb-2 h-6 w-6 text-cyan-400" />
                <p className="text-xs font-semibold text-zinc-200">
                  Drop a 2FA or Google Authenticator Export QR image here
                </p>
                <p className="mt-1 text-[11px] text-zinc-500">
                  Supports single otpauth:// &amp; batch otpauth-migration:// (PNG, JPG, WebP)
                </p>
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void handleQrFile(file);
                    e.target.value = "";
                  }}
                />
              </div>

              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  otpauth:// or Google Migration URI (otpauth-migration://)
                </label>
                <input
                  type="text"
                  value={uriInput}
                  onChange={(e) => setUriInput(e.target.value)}
                  placeholder="otpauth://totp/... or otpauth-migration://offline?data=..."
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
                />
              </div>
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Issuer / Service
                </label>
                <input
                  type="text"
                  value={issuer}
                  onChange={(e) => setIssuer(e.target.value)}
                  placeholder="e.g. Proton, GitHub, Cloudflare"
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Account / Email
                </label>
                <input
                  type="text"
                  value={account}
                  onChange={(e) => setAccount(e.target.value)}
                  placeholder="e.g. user@domain.com"
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
                />
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1.5 block text-xs font-medium text-zinc-400">
                  Base32 Secret Key
                </label>
                <input
                  type="password"
                  value={secretB32}
                  onChange={(e) => setSecretB32(e.target.value)}
                  placeholder="JBSW Y3DP EHPK 3PXP"
                  className="w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 font-mono text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
                />
              </div>
              <div className="grid grid-cols-2 gap-3 sm:col-span-2 sm:grid-cols-4">
                <div>
                  <label className="mb-1 block text-xs text-zinc-400">Type</label>
                  <Select
                    value={otpType}
                    onChange={(e) => setOtpType(e.target.value as OtpType)}
                    className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
                  >
                    <option value="totp">TOTP (Time)</option>
                    <option value="hotp">HOTP (Counter)</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-zinc-400">Algorithm</label>
                  <Select
                    value={algorithm}
                    onChange={(e) => setAlgorithm(e.target.value as OtpAlgorithm)}
                    className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
                  >
                    <option value="SHA1">SHA-1</option>
                    <option value="SHA256">SHA-256</option>
                    <option value="SHA512">SHA-512</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-zinc-400">Digits</label>
                  <Select
                    value={digits}
                    onChange={(e) => setDigits(Number(e.target.value))}
                    className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none"
                  >
                    <option value={6}>6 digits</option>
                    <option value={8}>8 digits</option>
                  </Select>
                </div>
                <div>
                  <label className="mb-1 block text-xs text-zinc-400">Period (s)</label>
                  <input
                    type="number"
                    min={10}
                    max={300}
                    disabled={otpType === "hotp"}
                    value={period}
                    onChange={(e) => setPeriod(Number(e.target.value) || 30)}
                    className="w-full rounded-xl border border-zinc-800 bg-black px-3 py-2 text-xs text-zinc-100 focus:border-cyan-400 focus:outline-none disabled:opacity-40"
                  />
                </div>
              </div>
            </div>
          )}

          <div className="flex flex-wrap justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
            <button
              type="button"
              onClick={() => {
                resetForm();
                setShowAdd(false);
              }}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={
                busy ||
                (addMode === "uri"
                  ? !uriInput.trim()
                  : !secretB32.trim() || (!issuer.trim() && !account.trim()))
              }
              onClick={() => void handleAddSubmit()}
              className="rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
            >
              Add 2FA Account
            </button>
          </div>
        </section>
      )}

      {/* Search & Category Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-60 flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search service, account, or category..."
            className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-2 pr-3.5 pl-10 text-sm text-zinc-100 placeholder:text-zinc-600 focus:border-cyan-400 focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              type="button"
              onClick={() => setCategoryFilter(cat)}
              className={`rounded-xl px-3 py-1.5 text-xs font-medium transition ${
                categoryFilter === cat
                  ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/40"
                  : "border border-zinc-800/80 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
              }`}
            >
              {cat}
            </button>
          ))}
        </div>
      </div>

      {/* OTP Cards Grid */}
      {filteredEntries.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-zinc-800 bg-[#09090d]/70 p-10 text-center">
          <KeyRound className="mx-auto mb-3 h-8 w-8 text-zinc-600" />
          <p className="text-sm font-medium text-zinc-300">
            {entries.length === 0
              ? "No 2FA accounts yet"
              : "No accounts match your filter"}
          </p>
          <p className="mt-1 text-xs text-zinc-500">
            Click &ldquo;Add 2FA Account&rdquo; to scan a QR image, paste an otpauth:// URI, or enter a Base32 secret.
          </p>
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {filteredEntries.map((item) => {
            const pct =
              item.otpType === "totp"
                ? Math.max(0, Math.min(100, (item.remainingSeconds / item.period) * 100))
                : 100;
            const urgent = item.otpType === "totp" && item.remainingSeconds <= 5;
            const isCopied = copiedId === item.id;
            const radius = 14;
            const circumference = 2 * Math.PI * radius;
            const strokeDashoffset = circumference * (1 - pct / 100);

            return (
              <div
                key={item.id}
                className="flex flex-col justify-between rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 shadow-lg transition hover:border-zinc-700"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-sm font-semibold text-white">
                        {item.issuer || item.account}
                      </h3>
                      <span className="rounded-md border border-zinc-800 bg-black px-1.5 py-0.5 text-[10px] font-medium text-zinc-400">
                        {item.category}
                      </span>
                    </div>
                    {item.issuer && item.account && (
                      <p className="mt-0.5 truncate text-xs text-zinc-400">
                        {item.account}
                      </p>
                    )}
                  </div>

                  {item.otpType === "totp" ? (
                    <div className="relative flex h-9 w-9 shrink-0 items-center justify-center">
                      <svg className="h-9 w-9 -rotate-90" viewBox="0 0 36 36">
                        <circle
                          cx="18"
                          cy="18"
                          r={radius}
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2.5"
                          className="text-zinc-800"
                        />
                        <circle
                          cx="18"
                          cy="18"
                          r={radius}
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2.5"
                          strokeDasharray={circumference}
                          strokeDashoffset={strokeDashoffset}
                          strokeLinecap="round"
                          className={`transition-all duration-500 ${
                            urgent ? "text-rose-400" : "text-cyan-400"
                          }`}
                        />
                      </svg>
                      <span
                        className={`absolute font-mono text-[10px] font-semibold ${
                          urgent ? "text-rose-300" : "text-zinc-300"
                        }`}
                      >
                        {item.remainingSeconds}
                      </span>
                    </div>
                  ) : (
                    <span className="rounded-lg bg-indigo-500/15 px-2 py-1 font-mono text-[10px] font-semibold text-indigo-300">
                      HOTP #{item.counter}
                    </span>
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => void copy(item.id, item.code)}
                  title="Click to copy code (auto-clears in 30s)"
                  className="my-4 flex items-center justify-between rounded-xl border border-zinc-800/80 bg-black/70 px-4 py-3 text-left transition hover:border-cyan-500/40"
                >
                  <span
                    className={`font-mono text-2xl font-bold tracking-widest transition-[filter] duration-150 ${
                      urgent ? "text-rose-300" : "text-cyan-300"
                    } ${privacyBlur ? "blur-md select-none" : ""}`}
                  >
                    {formatOtpCode(item.code)}
                  </span>
                  <span className="flex items-center gap-1 text-xs text-zinc-400">
                    {isCopied ? (
                      <>
                        <Check className="h-4 w-4 text-emerald-400" />
                        <span className="text-emerald-400">Copied</span>
                      </>
                    ) : (
                      <Copy className="h-4 w-4" />
                    )}
                  </span>
                </button>

                <div className="flex items-center justify-between border-t border-zinc-800/60 pt-2.5 text-[11px] text-zinc-500">
                  <span>
                    {item.algorithm} · {item.digits}d
                  </span>
                  <div className="flex items-center gap-1.5">
                    {item.otpType === "hotp" && (
                      <button
                        type="button"
                        onClick={() => void handleIncrementHotp(item.id)}
                        className="flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2 py-1 text-xs text-zinc-300 hover:border-cyan-400/40 hover:text-cyan-300"
                        title="Generate next HOTP code"
                      >
                        <RefreshCw className="h-3 w-3" />
                        Next
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setQrTarget(item)}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-cyan-400/40 hover:text-cyan-300"
                      title="Export QR Code"
                    >
                      <QrCode className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(item)}
                      className="rounded-lg border border-zinc-800 bg-zinc-900 p-1.5 text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
                      title="Delete 2FA account"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {/* Delete Confirmation Modal */}
      {deleteTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md space-y-4 rounded-2xl border border-zinc-800 bg-[#09090d] p-5 shadow-2xl">
            <div className="flex items-start justify-between">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400">
                  <Trash2 className="h-5 w-5" />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-white">
                    Delete 2FA Account?
                  </h3>
                  <p className="text-xs text-zinc-400">
                    Make sure you have a backup or disabled 2FA on this service first.
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="text-zinc-500 hover:text-zinc-200"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="rounded-xl border border-zinc-800 bg-black p-3 text-xs text-zinc-300">
              <p className="font-semibold text-white">
                {deleteTarget.issuer || deleteTarget.account}
              </p>
              {deleteTarget.issuer && deleteTarget.account && (
                <p className="mt-0.5 text-zinc-400">{deleteTarget.account}</p>
              )}
            </div>

            <div className="flex justify-end gap-2.5 border-t border-zinc-800/60 pt-3">
              <button
                type="button"
                onClick={() => setDeleteTarget(null)}
                className="rounded-xl border border-zinc-800 bg-zinc-900 px-4 py-2 text-xs font-medium text-zinc-300 hover:text-white"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={() => void handleConfirmDelete()}
                className="rounded-xl bg-rose-500 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-400"
              >
                Delete Permanently
              </button>
            </div>
          </div>
        </div>
      )}

      {/* QR Export Modal */}
      <QrCodeModal
        open={Boolean(qrTarget)}
        title={qrTarget ? `2FA QR Code — ${qrTarget.issuer || qrTarget.account}` : ""}
        subtitle={qrTarget?.account || undefined}
        value={qrTarget?.otpauthUri ?? ""}
        onClose={() => setQrTarget(null)}
      />

      <ConfirmClearModal
        open={confirmClear}
        title="Clear Authenticator (2FA)"
        description="This will permanently delete all TOTP and HOTP accounts from the authenticator on the active profile. Make sure you have a .yec-backup or recovery codes."
        itemCount={entries.length}
        busy={busy}
        onCancel={() => setConfirmClear(false)}
        onConfirm={() => void handleClearVault()}
      />
    </div>
  );
}
