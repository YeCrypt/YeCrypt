import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  FolderOpen,
  Play,
  Plus,
  Trash2,
  Workflow,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";

type Overview = Awaited<ReturnType<typeof api.getAutomationOverview>>;

export function AutomationPage() {
  const [data, setData] = useState<Overview>({ schedules: [], rules: [] });

  const [schedName, setSchedName] = useState("");
  const [yesPath, setYesPath] = useState("");
  const [cadence, setCadence] = useState("daily");
  const [runPass, setRunPass] = useState("");

  const [ruleName, setRuleName] = useState("");
  const [trigger, setTrigger] = useState("watch_file");
  const [action, setAction] = useState("encrypt_yec");
  const [targetParam, setTargetParam] = useState("r2/watch-sync");

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api.getAutomationOverview().then(setData).catch(() => {});
  }, []);

  const addSchedule = async () => {
    setError(null);
    try {
      const next = await api.addYesSchedule({ name: schedName, yesPath, cadence });
      setData(next);
      setSchedName("");
      setYesPath("");
      setNotice("YeScript schedule added.");
    } catch (e) {
      setError(String(e));
    }
  };

  const runNow = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      const next = await api.runYesScheduleNow({ id, passphrase: runPass || undefined });
      setData(next);
      setNotice("YeScript schedule executed.");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const addRule = async () => {
    setError(null);
    try {
      const next = await api.addAutomationRule({
        name: ruleName,
        trigger,
        action,
        targetParam,
      });
      setData(next);
      setRuleName("");
      setNotice("Automation rule added.");
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Automation, YeScript Scheduler &amp; Rules
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Schedule recurring <code className="text-zinc-300">.yes</code> encryption recipes and
          configure If-This-Then-That pipeline rules across Watch Folder, Cloud Sync, and security
          events.
        </p>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}
      {notice && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-300">
          {notice}
        </div>
      )}

      {/* YeScript Scheduler */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          YeScript (.yes) Scheduler
        </h2>
        <div className="grid gap-3 md:grid-cols-4">
          <input
            type="text"
            value={schedName}
            onChange={(e) => setSchedName(e.target.value)}
            placeholder="Schedule name..."
            className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <div className="flex gap-1.5 md:col-span-2">
            <input
              type="text"
              value={yesPath}
              onChange={(e) => setYesPath(e.target.value)}
              placeholder="Select .yes recipe file..."
              className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              onClick={async () => {
                const p = await open({
                  multiple: false,
                  filters: [{ name: "YeScript", extensions: ["yes"] }],
                });
                if (p && !Array.isArray(p)) setYesPath(p);
              }}
              className="rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:bg-zinc-800 cursor-pointer"
            >
              <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
            </button>
          </div>
          <div className="flex gap-2">
            <Select value={cadence} onChange={(e) => setCadence(e.target.value)}>
              <option value="hourly">Hourly</option>
              <option value="daily">Daily</option>
              <option value="weekly">Weekly</option>
            </Select>
            <button
              type="button"
              onClick={() => void addSchedule()}
              className="inline-flex items-center gap-1 rounded-xl bg-cyan-500 px-3 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Add
            </button>
          </div>
        </div>

        <input
          type="password"
          value={runPass}
          onChange={(e) => setRunPass(e.target.value)}
          placeholder="Optional runtime passphrase when executing Passphrase-mode .yes recipes manually"
          className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-200 focus:border-cyan-500/50 focus:outline-none"
        />

        {data.schedules.length > 0 && (
          <div className="space-y-2">
            {data.schedules.map((s) => (
              <div
                key={s.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-zinc-950 px-3 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-white">{s.name}</span>
                    <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] uppercase text-cyan-300">
                      {s.cadence}
                    </span>
                    <span className="text-[11px] text-zinc-400">
                      {s.lastRunAt ? `Last: ${s.lastRunAt} (${s.lastStatus})` : "Never run"}
                    </span>
                  </div>
                  <div className="truncate font-mono text-[11px] text-zinc-500">{s.yesPath}</div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void runNow(s.id)}
                    className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/40 px-2.5 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/10 cursor-pointer"
                  >
                    <Play className="h-3 w-3" /> Run Now
                  </button>
                  <button
                    type="button"
                    onClick={() => void api.toggleYesSchedule(s.id).then(setData)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] cursor-pointer ${
                      s.enabled
                        ? "border-emerald-500/40 text-emerald-300"
                        : "border-zinc-700 text-zinc-400"
                    }`}
                  >
                    {s.enabled ? "Active" : "Paused"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void api.removeYesSchedule(s.id).then(setData)}
                    className="rounded-lg border border-zinc-800 p-1.5 text-zinc-400 hover:text-rose-300 cursor-pointer"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* If-This-Then-That Rules */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          If-This-Then-That Security Rules
        </h2>
        <div className="grid gap-3 md:grid-cols-4">
          <input
            type="text"
            value={ruleName}
            onChange={(e) => setRuleName(e.target.value)}
            placeholder="Rule name (e.g. Watch → R2)"
            className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
          />
          <Select value={trigger} onChange={(e) => setTrigger(e.target.value)}>
            <option value="watch_file">IF: File added to Watch Folder</option>
            <option value="usb_connected">IF: Removable USB connected</option>
            <option value="threat_detected">IF: Threat / IoC detected</option>
            <option value="schedule_daily">IF: Daily Nightly Trigger</option>
          </Select>
          <Select value={action} onChange={(e) => setAction(e.target.value)}>
            <option value="encrypt_yec">THEN: Encrypt .yec + Upload Cloud</option>
            <option value="upload_cloud">THEN: Replicate Multi-Cloud (3-2-1)</option>
            <option value="quarantine">THEN: Isolate in Quarantine</option>
            <option value="notify">THEN: Alert Notification Center</option>
          </Select>
          <div className="flex gap-2">
            <input
              type="text"
              value={targetParam}
              onChange={(e) => setTargetParam(e.target.value)}
              placeholder="Target (e.g. r2/backups)"
              className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              onClick={() => void addRule()}
              className="inline-flex items-center gap-1 rounded-xl bg-cyan-500 px-3 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Add
            </button>
          </div>
        </div>

        {data.rules.length > 0 && (
          <div className="space-y-2">
            {data.rules.map((r) => (
              <div
                key={r.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-zinc-800/70 bg-zinc-950 px-3 py-2.5 text-xs"
              >
                <div className="flex items-center gap-2.5">
                  <Workflow className="h-4 w-4 text-cyan-400" />
                  <div>
                    <div className="font-semibold text-white">{r.name}</div>
                    <div className="font-mono text-[11px] text-zinc-400">
                      {r.trigger} → {r.action} ({r.targetParam || "default"})
                    </div>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void api.toggleAutomationRule(r.id).then(setData)}
                    className={`rounded-lg border px-2.5 py-1 text-[11px] cursor-pointer ${
                      r.enabled
                        ? "border-emerald-500/40 text-emerald-300"
                        : "border-zinc-700 text-zinc-400"
                    }`}
                  >
                    {r.enabled ? "Enabled" : "Disabled"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void api.removeAutomationRule(r.id).then(setData)}
                    className="rounded-lg border border-zinc-800 p-1.5 text-zinc-400 hover:text-rose-300 cursor-pointer"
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
