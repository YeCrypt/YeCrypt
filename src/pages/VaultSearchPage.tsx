import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router";
import {
  BookSearch,
  FileCode2,
  Loader2,
  LockKeyhole,
  Search,
  ShieldCheck,
  StickyNote,
  XCircle,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import { startBgTask, useBgTasks } from "../lib/bgTasks";
import { useVaultSession } from "../lib/session";
import type { IndexStatus, KeyPairSummary, SearchHit } from "../types/crypto";

const KINDS = [
  { id: "password", label: "Passwords", icon: LockKeyhole, route: "/passwords" },
  { id: "note", label: "Notes", icon: StickyNote, route: "/notes" },
  { id: "env", label: ".env", icon: FileCode2, route: "/env" },
  { id: "otp", label: "2FA", icon: ShieldCheck, route: "/authenticator" },
] as const;

export function VaultSearchPage() {
  const navigate = useNavigate();
  const { getKeyPassphrase } = useVaultSession();
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [status, setStatus] = useState<IndexStatus | null>(null);
  const [entryPass, setEntryPass] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [error, setError] = useState<string | null>(null);
  const buildTask = useBgTasks().find((t) => t.id === "search-index");
  const building = buildTask?.status === "running";

  const [query, setQuery] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);
  const [category, setCategory] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [categories, setCategories] = useState<string[]>([]);
  const [searching, setSearching] = useState(false);

  const refreshStatus = useCallback(() => {
    api.getSearchIndexStatus().then(setStatus).catch(() => {});
  }, []);

  useEffect(() => {
    refreshStatus();
    api.listKeys().then(setKeys).catch(() => {});
  }, [refreshStatus]);

  const needsKeyPass = keys.some((k) => k.hasPassphrase && !getKeyPassphrase(k.id));

  const loadCategories = useCallback(async () => {
    const all = await api.searchVault("", [], undefined, undefined, 5000);
    setCategories([...new Set(all.map((h) => h.category).filter(Boolean))].sort());
  }, []);

  // The build runs in the background store, so it keeps going if you leave this page. When it
  // finishes (or when you come back to a finished index) the page picks the result up.
  useEffect(() => {
    if (buildTask?.status === "done" || (!buildTask && status?.built && categories.length === 0)) {
      refreshStatus();
      void loadCategories().catch(() => {});
    }
    if (buildTask?.status === "failed") setError(buildTask.message ?? "Could not build the index.");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [buildTask?.status, status?.built]);

  const build = () => {
    setError(null);
    const keyPassphrases: Record<string, string> = {};
    for (const k of keys) {
      if (!k.hasPassphrase) continue;
      const known = getKeyPassphrase(k.id) ?? (keyPass || undefined);
      if (known) keyPassphrases[k.id] = known;
    }
    const passphrases: Record<string, string> = entryPass
      ? { password: entryPass, note: entryPass, env: entryPass }
      : {};
    setEntryPass("");
    startBgTask(
      {
        id: "search-index",
        label: "Building the search index",
        route: "/search",
        doneMessage: (s: IndexStatus) => `${s.entries} entries indexed. Open Vault Search to use it.`,
      },
      () => api.buildSearchIndex(passphrases, keyPassphrases)
    )
      .then(setStatus)
      .catch(() => {});
  };

  // Debounced search over the in-memory index.
  useEffect(() => {
    if (!status?.built) {
      setHits([]);
      return;
    }
    let cancelled = false;
    setSearching(true);
    const t = window.setTimeout(() => {
      api
        .searchVault(query, kinds, from || undefined, to || undefined, 300)
        .then((r) => {
          if (!cancelled) setHits(r);
        })
        .catch((e) => {
          if (!cancelled) setError(String(e));
        })
        .finally(() => {
          if (!cancelled) setSearching(false);
        });
    }, 150);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
    };
  }, [query, kinds, from, to, status?.built, status?.builtAt]);

  const shown = useMemo(
    () => (category ? hits.filter((h) => h.category === category) : hits),
    [hits, category]
  );

  const toggleKind = (id: string) =>
    setKinds((cur) => (cur.includes(id) ? cur.filter((k) => k !== id) : [...cur, id]));

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <header className="flex items-start gap-3">
        <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-cyan-500/25 bg-cyan-500/10 text-cyan-300">
          <BookSearch className="h-5 w-5" />
        </div>
        <div>
          <h1 className="text-xl font-semibold text-white">Vault Search</h1>
          <p className="text-xs text-zinc-400">
            Find a login, note, .env or 2FA account by name, user, site or category. Only names are
            kept in memory, never passwords or note contents, and they are dropped when the screen
            locks.
          </p>
        </div>
      </header>

      <section className="space-y-3 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-white">Search index</h2>
          {status?.built && (
            <button
              type="button"
              onClick={() => {
                void api.clearSearchIndex().then(() => {
                  setHits([]);
                  setCategories([]);
                  refreshStatus();
                });
              }}
              className="inline-flex items-center gap-1.5 text-[11px] text-zinc-400 hover:text-rose-300"
            >
              <XCircle className="h-3.5 w-3.5" /> Forget index
            </button>
          )}
        </div>
        {status?.built ? (
          <p className="text-xs text-zinc-300">
            {status.entries} entries indexed ({status.passwords} passwords, {status.notes} notes,{" "}
            {status.envs} .env, {status.otp} 2FA) at {new Date(status.builtAt!).toLocaleTimeString()}.
            {status.skipped > 0 &&
              ` ${status.skipped} could not be opened (different passphrase or key).`}{" "}
            Changes made after this are not included until you rebuild.
          </p>
        ) : (
          <p className="text-xs text-zinc-400">
            Names are encrypted inside the vault, so the entries are opened once to build a search
            index. 2FA accounts are always searchable.
          </p>
        )}
        <div className="grid gap-2 md:grid-cols-[1fr_1fr_auto]">
          <input
            type="password"
            value={entryPass}
            onChange={(e) => setEntryPass(e.target.value)}
            placeholder="Entry passphrase (leave empty for 2FA only)"
            autoComplete="off"
            className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
          />
          {needsKeyPass ? (
            <input
              type="password"
              value={keyPass}
              onChange={(e) => setKeyPass(e.target.value)}
              placeholder="PQC key passphrase"
              autoComplete="off"
              className="rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2 text-xs text-white focus:border-cyan-500 focus:outline-none"
            />
          ) : (
            <span className="self-center text-[11px] text-zinc-500">
              Key passphrases from this session are used automatically.
            </span>
          )}
          <button
            type="button"
            disabled={building}
            onClick={build}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-linear-to-r from-cyan-400 to-indigo-500 px-4 py-2 text-xs font-semibold text-black hover:brightness-110 disabled:opacity-40"
          >
            {building && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            {building ? "Building…" : status?.built ? "Rebuild index" : "Build index"}
          </button>
        </div>
        {error && <p className="text-xs text-rose-300">{error}</p>}
      </section>

      {status?.built && (
        <>
          <section className="space-y-3">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search by name, user, site or category…"
                className="w-full rounded-xl border border-zinc-800/80 bg-[#09090d] py-3 pl-10 pr-4 text-sm text-white placeholder:text-zinc-600 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {KINDS.map((k) => {
                const on = kinds.includes(k.id);
                return (
                  <button
                    key={k.id}
                    type="button"
                    onClick={() => toggleKind(k.id)}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[11px] font-semibold transition ${
                      on
                        ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                        : "border-zinc-800 bg-[#09090d] text-zinc-400 hover:text-zinc-200"
                    }`}
                  >
                    <k.icon className="h-3 w-3" /> {k.label}
                  </button>
                );
              })}
              <div className="ml-auto flex flex-wrap items-center gap-2">
                {categories.length > 0 && (
                  <div className="w-44">
                    <Select value={category} onChange={(e) => setCategory(e.target.value)}>
                      <option value="">All categories</option>
                      {categories.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </Select>
                  </div>
                )}
                <label className="flex items-center gap-1.5 text-[11px] text-zinc-500">
                  Changed
                  <input
                    type="date"
                    value={from}
                    onChange={(e) => setFrom(e.target.value)}
                    className="rounded-lg border border-zinc-800 bg-black px-2 py-1.5 text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                  />
                  to
                  <input
                    type="date"
                    value={to}
                    onChange={(e) => setTo(e.target.value)}
                    className="rounded-lg border border-zinc-800 bg-black px-2 py-1.5 text-[11px] text-zinc-200 focus:border-cyan-500 focus:outline-none"
                  />
                </label>
              </div>
            </div>
          </section>

          <section className="space-y-2">
            <p className="text-xs text-zinc-500">
              {searching ? "Searching…" : `${shown.length} result${shown.length === 1 ? "" : "s"}`}
              {hits.length >= 300 && " (showing the first 300; narrow the search)"}
            </p>
            <div className="overflow-hidden rounded-2xl border border-zinc-800/80 bg-[#09090d]">
              {shown.length === 0 ? (
                <p className="px-4 py-6 text-center text-xs text-zinc-500">Nothing matches.</p>
              ) : (
                <ul className="divide-y divide-zinc-800/60">
                  {shown.map((h) => {
                    const k = KINDS.find((x) => x.id === h.kind)!;
                    return (
                      <li key={`${h.kind}-${h.id}`}>
                        <button
                          type="button"
                          onClick={() => navigate(k.route)}
                          className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-zinc-900/60"
                        >
                          <k.icon className="h-4 w-4 shrink-0 text-cyan-400" />
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-sm font-medium text-white">
                              {h.title || "(untitled)"}
                            </span>
                            {h.subtitle && (
                              <span className="block truncate text-[11px] text-zinc-500">{h.subtitle}</span>
                            )}
                          </span>
                          {h.category && (
                            <span className="rounded-md bg-zinc-900 px-2 py-0.5 text-[10px] text-zinc-400">
                              {h.category}
                            </span>
                          )}
                          <span className="w-24 shrink-0 text-right text-[11px] text-zinc-500">
                            {k.label} · {h.updatedAt.slice(0, 10)}
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </section>
        </>
      )}
    </div>
  );
}
