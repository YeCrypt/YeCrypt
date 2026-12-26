import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { open } from "@tauri-apps/plugin-dialog";
import {
  FolderOpen,
  Key,
  Play,
  Square,
  Terminal,
  Trash2,
} from "lucide-react";
import { api } from "../lib/tauri";
import type { EnvEntryMetadata, VaultItemMetadata } from "../types/crypto";

interface LogLine {
  stream: "stdout" | "stderr" | "system";
  line: string;
}

export function SecretRunnerPage() {
  const [envEntries, setEnvEntries] = useState<EnvEntryMetadata[]>([]);
  const [apiKeys, setApiKeys] = useState<VaultItemMetadata[]>([]);
  const [selectedEnvIds, setSelectedEnvIds] = useState<string[]>([]);
  const [selectedApiIds, setSelectedApiIds] = useState<string[]>([]);

  const [workingDir, setWorkingDir] = useState(".");
  const [command, setCommand] = useState("npm run dev");
  const [entryPassphrase, setEntryPassphrase] = useState("");
  const [keyPassphrase, setKeyPassphrase] = useState("");
  const [cleanEnv, setCleanEnv] = useState(false);

  const [activeRunId, setActiveRunId] = useState<string | null>(null);
  const [activePid, setActivePid] = useState<number | null>(null);
  const [logs, setLogs] = useState<LogLine[]>([]);
  const [error, setError] = useState<string | null>(null);
  const logEndRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    Promise.all([
      api.listEnvMetadata().catch(() => []),
      api.listVaultItemMetadata().catch(() => []),
    ]).then(([envs, items]) => {
      setEnvEntries(envs);
      setApiKeys(items.filter((i) => i.kind === "api_key"));
    });
  }, []);

  useEffect(() => {
    const unlistenLog = listen<{ runId: string; stream: "stdout" | "stderr" | "system"; line: string }>(
      "secret-runner://log",
      (ev) => {
        if (activeRunId && ev.payload.runId !== activeRunId) return;
        setLogs((prev) => [...prev.slice(-800), { stream: ev.payload.stream, line: ev.payload.line }]);
      }
    );
    const unlistenExit = listen<{ runId: string; code: number }>(
      "secret-runner://exit",
      (ev) => {
        if (activeRunId && ev.payload.runId !== activeRunId) return;
        setLogs((prev) => [
          ...prev,
          { stream: "system", line: `[Process exited with code ${ev.payload.code}]` },
        ]);
        setActiveRunId(null);
        setActivePid(null);
      }
    );
    return () => {
      void unlistenLog.then((f) => f());
      void unlistenExit.then((f) => f());
    };
  }, [activeRunId]);

  useEffect(() => {
    logEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [logs]);

  const handleStart = async () => {
    setError(null);
    setLogs([]);
    try {
      const started = await api.startSecretRunner({
        workingDir,
        command,
        envEntryIds: selectedEnvIds,
        apiKeyIds: selectedApiIds,
        entryPassphrase,
        keyPassphrase: keyPassphrase || undefined,
        cleanEnv,
      });
      setActiveRunId(started.runId);
      setActivePid(started.pid);
      setLogs([
        {
          stream: "system",
          line: `[Started PID ${started.pid}] Injected ${started.injectedCount} secret variable(s) in memory only: ${started.injectedKeys.join(", ") || "(none)"}`,
        },
      ]);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleStop = async () => {
    if (!activeRunId) return;
    try {
      await api.stopSecretRunner(activeRunId);
      setLogs((prev) => [...prev, { stream: "system", line: "[Termination signal sent]" }]);
      setActiveRunId(null);
      setActivePid(null);
    } catch (e) {
      setError(String(e));
    }
  };

  const toggleEnv = (id: string) =>
    setSelectedEnvIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  const toggleApi = (id: string) =>
    setSelectedApiIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-white">Secret Runner</h1>
          <p className="mt-1 text-sm text-zinc-400">
            Run commands (<code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">npm run dev</code>,{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">cargo run</code>,{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">docker compose up</code>)
            with Env Vault &amp; API Key secrets injected strictly in child-process memory — zero plaintext{" "}
            <code className="rounded bg-zinc-900 px-1.5 py-0.5 font-mono text-xs text-zinc-300">.env</code> files on disk.
          </p>
        </div>

        <div className="flex items-center gap-2">
          {activeRunId ? (
            <button
              type="button"
              onClick={() => void handleStop()}
              className="inline-flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-2 text-sm font-semibold text-rose-200 hover:bg-rose-500/25 cursor-pointer"
            >
              <Square className="h-4 w-4" />
              Stop (PID {activePid})
            </button>
          ) : (
            <button
              type="button"
              onClick={() => void handleStart()}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-4 py-2 text-sm font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Play className="h-4 w-4" />
              Run Command
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">
          {error}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-12">
        {/* Left: Secrets & Command Config */}
        <div className="space-y-4 lg:col-span-5">
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Command &amp; Directory
            </h2>
            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">Working Directory</label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={workingDir}
                  onChange={(e) => setWorkingDir(e.target.value)}
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const p = await open({ directory: true, multiple: false });
                    if (p && !Array.isArray(p)) setWorkingDir(p);
                  }}
                  className="inline-flex items-center gap-1 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800 cursor-pointer"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-400" />
                  Browse
                </button>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-[11px] text-zinc-400">Command</label>
              <input
                type="text"
                value={command}
                onChange={(e) => setCommand(e.target.value)}
                placeholder="npm run dev"
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>

            <div className="grid gap-2 sm:grid-cols-2">
              <input
                type="password"
                value={entryPassphrase}
                onChange={(e) => setEntryPassphrase(e.target.value)}
                placeholder="Entry Argon2id passphrase"
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
              <input
                type="password"
                value={keyPassphrase}
                onChange={(e) => setKeyPassphrase(e.target.value)}
                placeholder="PQC key passphrase (if any)"
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
              />
            </div>

            <label className="inline-flex items-center gap-2 text-xs text-zinc-300 cursor-pointer">
              <input
                type="checkbox"
                checked={cleanEnv}
                onChange={(e) => setCleanEnv(e.target.checked)}
                className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
              />
              Clean environment (strip inherited host env vars)
            </label>
          </section>

          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Env Vault Projects ({selectedEnvIds.length} selected)
            </h2>
            {envEntries.length === 0 ? (
              <p className="text-xs text-zinc-500">No encrypted Env Vault entries found.</p>
            ) : (
              <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                {envEntries.map((e) => (
                  <label
                    key={e.id}
                    className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs cursor-pointer ${
                      selectedEnvIds.includes(e.id)
                        ? "border-cyan-500/40 bg-cyan-500/10 text-cyan-200"
                        : "border-zinc-800/80 bg-zinc-950/60 text-zinc-300"
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 truncate">
                      <input
                        type="checkbox"
                        checked={selectedEnvIds.includes(e.id)}
                        onChange={() => toggleEnv(e.id)}
                        className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                      />
                      <span className="font-mono text-[11px] truncate">{e.id}</span>
                    </span>
                    <span className="text-[10px] text-zinc-500">{e.updatedAt.slice(0, 10)}</span>
                  </label>
                ))}
              </div>
            )}

            <h2 className="pt-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              API Keys ({selectedApiIds.length} selected)
            </h2>
            {apiKeys.length === 0 ? (
              <p className="text-xs text-zinc-500">No API Keys found in Developer Tools.</p>
            ) : (
              <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                {apiKeys.map((k) => (
                  <label
                    key={k.id}
                    className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs cursor-pointer ${
                      selectedApiIds.includes(k.id)
                        ? "border-purple-500/40 bg-purple-500/10 text-purple-200"
                        : "border-zinc-800/80 bg-zinc-950/60 text-zinc-300"
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 truncate">
                      <input
                        type="checkbox"
                        checked={selectedApiIds.includes(k.id)}
                        onChange={() => toggleApi(k.id)}
                        className="rounded border-zinc-700 bg-zinc-900 accent-cyan-500"
                      />
                      <Key className="h-3 w-3 text-purple-400 shrink-0" />
                      <span className="font-mono text-[11px] truncate">{k.id}</span>
                    </span>
                    <span className="text-[10px] text-zinc-500">{k.updatedAt.slice(0, 10)}</span>
                  </label>
                ))}
              </div>
            )}
          </section>
        </div>

        {/* Right: Live Log Console */}
        <section className="flex flex-col rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 lg:col-span-7">
          <div className="flex items-center justify-between pb-3 border-b border-zinc-800/80">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-zinc-400">
              <Terminal className="h-4 w-4 text-cyan-400" />
              Live Process Output {activePid ? `(PID ${activePid})` : ""}
            </div>
            <button
              type="button"
              onClick={() => setLogs([])}
              className="inline-flex items-center gap-1 rounded-lg border border-zinc-800 bg-zinc-900 px-2.5 py-1 text-[11px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
            >
              <Trash2 className="h-3 w-3" /> Clear
            </button>
          </div>

          <div className="mt-3 h-96 overflow-y-auto rounded-xl border border-zinc-800/80 bg-zinc-950 p-3 font-mono text-xs leading-relaxed">
            {logs.length === 0 ? (
              <span className="text-zinc-600">
                Select encrypted Env/API secrets, enter your unlock passphrase, and click Run Command.
              </span>
            ) : (
              logs.map((l, idx) => (
                <div
                  key={idx}
                  className={
                    l.stream === "stderr"
                      ? "text-rose-300"
                      : l.stream === "system"
                        ? "text-cyan-400"
                        : "text-zinc-200"
                  }
                >
                  {l.line}
                </div>
              ))
            )}
            <div ref={logEndRef} />
          </div>
        </section>
      </div>
    </div>
  );
}
