import { api } from "./tauri";
import type {
  AccessReport,
  HistorySnapshot,
  IntegrityReport,
  RotationStatus,
  SecurityAuditReport,
} from "../types/crypto";

export interface AuditBundle {
  generatedAt: string;
  app: string;
  /** Sections that could not be collected, with the reason. */
  unavailable: Record<string, string>;
  securityAudit: SecurityAuditReport | null;
  rotation: RotationStatus | null;
  accessReport: AccessReport | null;
  vaultIntegrity: IntegrityReport | null;
  operationHistory: HistorySnapshot | null;
}

async function part<T>(
  name: string,
  unavailable: Record<string, string>,
  run: () => Promise<T>
): Promise<T | null> {
  try {
    return await run();
  } catch (err) {
    unavailable[name] = String(err);
    return null;
  }
}

/** Gathers every audit view of the app in one object. No secret is part of any of them. */
export async function collectAuditBundle(days: number): Promise<AuditBundle> {
  const unavailable: Record<string, string> = {};
  const [securityAudit, rotation, accessReport, vaultIntegrity, operationHistory] =
    await Promise.all([
      part("securityAudit", unavailable, () => api.getSecurityAudit()),
      part("rotation", unavailable, () => api.getRotationStatus()),
      part("accessReport", unavailable, () => api.getAccessReport(days)),
      part("vaultIntegrity", unavailable, () => api.verifyVaultIntegrity()),
      part("operationHistory", unavailable, () => api.getHistoryStatus()),
    ]);
  return {
    generatedAt: new Date().toISOString(),
    app: "YeCrypt",
    unavailable,
    securityAudit,
    rotation,
    accessReport,
    vaultIntegrity,
    operationHistory,
  };
}

const cell = (v: unknown) => String(v ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

export function renderAuditMarkdown(b: AuditBundle, days: number): string {
  const L: string[] = [];
  L.push("# YeCrypt audit bundle", "", `Generated: ${b.generatedAt}`, "");

  if (b.securityAudit) {
    const a = b.securityAudit;
    L.push(`## Security audit — ${a.score}/100 (${a.grade})`, "");
    L.push("| Check | Status | Points | Summary |", "|---|---|---|---|");
    for (const c of a.checks) {
      L.push(`| ${cell(c.title)} | ${c.status} | ${c.pointsEarned}/${c.maxPoints} | ${cell(c.summary)} |`);
    }
    const todo = a.checks.filter((c) => c.status !== "pass");
    if (todo.length) {
      L.push("", "Recommendations:");
      for (const c of todo) L.push(`- **${cell(c.title)}**: ${cell(c.recommendation)}`);
    }
    L.push("");
  }

  if (b.rotation) {
    const r = b.rotation;
    L.push(`## Rotation — ${r.overdue} overdue, ${r.attention} needing attention`, "");
    L.push(
      `Passwords: ${r.passwords.total} total, ${r.passwords.overdue} overdue, ${r.passwords.soon} due soon (oldest ${r.passwords.oldestAgeDays} days).`,
      ""
    );
    if (r.keys.length) {
      L.push("| Key | Kind | Algorithm | Age (days) | State |", "|---|---|---|---|---|");
      for (const k of r.keys) {
        L.push(`| ${cell(k.label)} | ${k.kind} | ${cell(k.algorithm)} | ${k.ageDays} | ${k.state} |`);
      }
      L.push("");
    }
  }

  if (b.vaultIntegrity) {
    const i = b.vaultIntegrity;
    L.push(
      `## Vault integrity — ${i.ok} ok, ${i.problems} problem(s), ${i.locked} locked`,
      "",
      `Checked: ${i.checkedAt}. Encryption at rest: ${i.atRestEnabled ? "on" : "off"}.`,
      ""
    );
    L.push("| File | Status | Size | Detail |", "|---|---|---|---|");
    for (const f of i.files) {
      L.push(`| ${cell(f.name)} | ${f.status} | ${f.size} | ${cell(f.detail)} |`);
    }
    if (i.leftovers.length) L.push("", `Leftover files: ${i.leftovers.map(cell).join(", ")}`);
    L.push("");
  }

  if (b.accessReport) {
    const a = b.accessReport;
    L.push(
      `## Access report — last ${days} day(s)`,
      "",
      `${a.totalEvents} events: ${a.reveals} revealed, ${a.copies} copied.`,
      ""
    );
    if (a.alerts.length) {
      L.push("Alerts:");
      for (const x of a.alerts) L.push(`- [${x.severity}] **${cell(x.title)}** — ${cell(x.detail)}`);
      L.push("");
    }
    if (a.failedUnlockCount > 0) {
      L.push(`Failed unlock attempts: ${a.failedUnlockCount}`, "");
      L.push("| Time | Method |", "|---|---|");
      for (const e of a.failedUnlocks) L.push(`| ${e.at} | ${cell(e.label)} |`);
      L.push("");
    }
    if (a.items.length) {
      L.push("| Item | Kind | Revealed | Copied | Last |", "|---|---|---|---|---|");
      for (const it of a.items.slice(0, 50)) {
        L.push(`| ${cell(it.label)} | ${it.kind} | ${it.reveals} | ${it.copies} | ${it.lastAt} |`);
      }
      L.push("");
    }
  }

  if (b.operationHistory) {
    const h = b.operationHistory;
    L.push(`## Operation history — ${h.entries.length} entries`, "");
    if (h.entries.length) {
      L.push("| Time | Operation | Target | SHA3-256 |", "|---|---|---|---|");
      for (const e of h.entries) {
        L.push(`| ${e.timestamp} | ${cell(e.operation)} | ${cell(e.targetName)} | ${cell(e.sha3256)} |`);
      }
      L.push("");
    }
  }

  const missing = Object.entries(b.unavailable);
  if (missing.length) {
    L.push("## Not available", "");
    for (const [k, v] of missing) L.push(`- ${k}: ${cell(v)}`);
    L.push("");
  }
  return L.join("\n");
}
