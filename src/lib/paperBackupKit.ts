import { save } from "@tauri-apps/plugin-dialog";
import QRCode from "qrcode";
import { api } from "./tauri";
import type { KeyPairSummary } from "../types/crypto";

export interface PaperBackupSheetInput {
  holderLabel: string;
  shareBadge?: string;
  secretText: string;
  qrPayload?: string;
}

export interface PaperBackupKitOptions {
  title: string;
  subtitle: string;
  createdAt: string;
  threshold?: number;
  total?: number;
  sheets: PaperBackupSheetInput[];
  pqcKeys?: KeyPairSummary[];
  instructions: string[];
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export async function generatePaperBackupHtml(opts: PaperBackupKitOptions): Promise<string> {
  const keys = opts.pqcKeys ?? (await api.listKeys().catch(() => []));
  const createdFormatted = new Date(opts.createdAt).toLocaleString();

  const keyRows =
    keys.length > 0
      ? keys
          .map(
            (k) =>
              `<tr><td>${esc(k.label)}</td><td>${esc(k.algorithm)}</td><td class="mono">${esc(k.fingerprintHex)}</td></tr>`
          )
          .join("")
      : `<tr><td colspan="3">No PQC keypairs stored in this vault at export time.</td></tr>`;

  const instructionList = opts.instructions.map((step) => `<li>${esc(step)}</li>`).join("");

  const renderedSheets = await Promise.all(
    opts.sheets.map(async (s, idx) => {
      const qrData = await QRCode.toDataURL(s.qrPayload ?? s.secretText, {
        errorCorrectionLevel: "M",
        margin: 2,
        width: 360,
      });
      const thresholdBadge =
        opts.threshold && opts.total
          ? `<span class="badge">Threshold: ${opts.threshold}-of-${opts.total}</span>`
          : `<span class="badge">Single-Use Recovery Kit</span>`;

      return `
      <section class="sheet">
        <header class="sheet-header">
          <div>
            <p class="eyebrow">YeCrypt Post-Quantum Vault &bull; Physical Emergency Kit</p>
            <h1>${esc(opts.title)}</h1>
            <p class="sub">${esc(opts.subtitle)}</p>
          </div>
          <div class="meta">
            ${thresholdBadge}
            <span class="badge">${esc(s.shareBadge ?? `Sheet ${idx + 1} of ${opts.sheets.length}`)}</span>
          </div>
        </header>

        <div class="holder-box">
          <div><span class="label">Designated Holder / Person</span><strong>${esc(s.holderLabel)}</strong></div>
          <div><span class="label">Generated</span><strong>${esc(createdFormatted)}</strong></div>
        </div>

        <div class="secret-grid">
          <div class="qr-box">
            <img src="${qrData}" alt="Offline Recovery QR Code" />
            <p class="qr-caption">Offline QR Payload</p>
          </div>
          <div class="code-box">
            <p class="label">Recovery / Share Secret</p>
            <pre>${esc(s.secretText)}</pre>
            <p class="warn">
              Store this physical sheet in a locked safe or sealed tamper-evident envelope.
              ${opts.threshold && opts.total ? `Any ${opts.threshold} of ${opts.total} holders together can reconstruct the secret.` : "Anyone with this sheet can reset your Master Lock."}
              Do not photograph or store an unencrypted copy on a connected device.
            </p>
          </div>
        </div>

        <div class="panel">
          <h2>Active PQC Key Fingerprints (Verification)</h2>
          <table>
            <thead><tr><th>Key Label</th><th>Algorithm</th><th>Fingerprint (SHA3-256)</th></tr></thead>
            <tbody>${keyRows}</tbody>
          </table>
        </div>

        <div class="panel">
          <h2>Offline Restoration Instructions</h2>
          <ol>${instructionList}</ol>
        </div>

        <footer class="sheet-footer">
          <span>YeCrypt Offline Paper Backup</span>
          <span>Holder: ${esc(s.holderLabel)} &bull; Page ${idx + 1}/${opts.sheets.length}</span>
        </footer>
      </section>`;
    })
  );

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${esc(opts.title)}</title>
  <style>
    @page { size: A4; margin: 14mm; }
    * { box-sizing: border-box; }
    body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #111827; background: #fff; margin: 0; padding: 0; }
    .sheet { max-width: 780px; margin: 0 auto; padding: 24px; page-break-after: always; }
    .sheet:last-child { page-break-after: auto; }
    .sheet-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #111827; padding-bottom: 12px; }
    .eyebrow { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #4b5563; margin: 0 0 4px; font-weight: 700; }
    h1 { font-size: 22px; margin: 0 0 4px; }
    .sub { font-size: 12px; color: #4b5563; margin: 0; }
    .meta { display: flex; flex-direction: column; align-items: flex-end; gap: 6px; }
    .badge { border: 1px solid #111827; border-radius: 999px; padding: 3px 10px; font-size: 11px; font-weight: 600; white-space: nowrap; }
    .holder-box { display: flex; justify-content: space-between; gap: 16px; background: #f3f4f6; border: 1px solid #d1d5db; border-radius: 8px; padding: 10px 14px; margin: 14px 0; font-size: 12px; }
    .holder-box .label, .code-box .label { display: block; font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: #6b7280; margin-bottom: 2px; font-weight: 700; }
    .secret-grid { display: grid; grid-template-columns: 200px 1fr; gap: 16px; align-items: start; margin: 14px 0; }
    .qr-box { border: 1px solid #d1d5db; border-radius: 8px; padding: 10px; text-align: center; }
    .qr-box img { width: 176px; height: 176px; display: block; margin: 0 auto; }
    .qr-caption { font-size: 10px; color: #6b7280; margin: 6px 0 0; }
    .code-box pre { margin: 4px 0 10px; padding: 10px 12px; border: 1px solid #111827; border-radius: 8px; background: #f9fafb; font: 600 13px/1.5 ui-monospace, Consolas, monospace; white-space: pre-wrap; word-break: break-all; }
    .warn { margin: 0; border-left: 3px solid #111827; background: #f9fafb; padding: 8px 10px; font-size: 11px; color: #374151; }
    .panel { margin-top: 14px; border: 1px solid #d1d5db; border-radius: 8px; padding: 10px 14px; }
    .panel h2 { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; margin: 0 0 8px; color: #111827; }
    table { width: 100%; border-collapse: collapse; font-size: 11px; }
    th, td { text-align: left; padding: 5px 6px; border-top: 1px solid #e5e7eb; }
    th { border-top: none; color: #6b7280; font-size: 10px; text-transform: uppercase; }
    .mono { font-family: ui-monospace, Consolas, monospace; word-break: break-all; }
    ol { margin: 0; padding-left: 18px; font-size: 11.5px; line-height: 1.55; color: #1f2937; }
    .sheet-footer { margin-top: 16px; padding-top: 8px; border-top: 1px solid #e5e7eb; display: flex; justify-content: space-between; font-size: 10px; color: #6b7280; }
  </style>
</head>
<body>${renderedSheets.join("")}</body>
</html>`;
}

export function printPaperBackupHtml(html: string) {
  const frame = document.createElement("iframe");
  frame.style.cssText = "position:fixed;width:0;height:0;border:0;visibility:hidden";
  frame.srcdoc = html;
  frame.onload = () => {
    frame.contentWindow?.focus();
    frame.contentWindow?.print();
    window.setTimeout(() => frame.remove(), 60_000);
  };
  document.body.appendChild(frame);
}

export async function savePaperBackupHtml(html: string, defaultName: string): Promise<string | null> {
  const dest = await save({
    title: "Save Printable Paper Backup Kit (HTML)",
    defaultPath: defaultName,
    filters: [{ name: "Printable HTML Kit", extensions: ["html"] }],
  });
  if (!dest) return null;
  await api.exportChecksums(dest, html);
  return dest;
}
