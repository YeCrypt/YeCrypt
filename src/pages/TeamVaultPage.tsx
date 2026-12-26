import { useEffect, useState } from "react";
import {
  CloudUpload,
  Copy,
  DownloadCloud,
  Eye,
  KeyRound,
  Plus,
  UserMinus,
  Users,
} from "lucide-react";
import Select from "../components/Select";
import { api } from "../lib/tauri";
import type { CloudProvider, Contact, KeyPairSummary } from "../types/crypto";

type TeamVault = Awaited<ReturnType<typeof api.listTeamVaults>>[number];

export function TeamVaultPage() {
  const [vaults, setVaults] = useState<TeamVault[]>([]);
  const [activeId, setActiveId] = useState<string>("");
  const [keys, setKeys] = useState<KeyPairSummary[]>([]);
  const [contacts, setContacts] = useState<Contact[]>([]);

  const [myKeyId, setMyKeyId] = useState("");
  const [myKeyPass, setMyKeyPass] = useState("");

  // Create vault form
  const [newVaultName, setNewVaultName] = useState("");
  const [newProvider, setNewProvider] = useState<CloudProvider | "">("r2");

  // Add member
  const [memberName, setMemberName] = useState("");
  const [memberPk, setMemberPk] = useState("");

  // Add secret
  const [secTitle, setSecTitle] = useState("");
  const [secUser, setSecUser] = useState("");
  const [secCat, setSecCat] = useState("Production");
  const [secValue, setSecValue] = useState("");

  // Pull from cloud
  const [pullProvider, setPullProvider] = useState<CloudProvider>("r2");
  const [pullRemote, setPullRemote] = useState("");

  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    api
      .listTeamVaults()
      .then((list) => {
        setVaults(list);
        if (list[0]) setActiveId(list[0].id);
      })
      .catch(() => {});
    api
      .listKeys()
      .then((list) => {
        setKeys(list);
        if (list[0]) setMyKeyId(list[0].id);
      })
      .catch(() => {});
    api.listContacts().then(setContacts).catch(() => {});
  }, []);

  const activeVault = vaults.find((v) => v.id === activeId) ?? null;

  const upsertVault = (v: TeamVault) => {
    setVaults((prev) => {
      const exists = prev.some((x) => x.id === v.id);
      return exists ? prev.map((x) => (x.id === v.id ? v : x)) : [v, ...prev];
    });
    setActiveId(v.id);
  };

  const handleCreateVault = async () => {
    setError(null);
    const myKey = keys.find((k) => k.id === myKeyId);
    if (!myKey) {
      setError("Create a PQC Keypair in PQC Key Vault first.");
      return;
    }
    try {
      const created = await api.createTeamVault({
        name: newVaultName,
        cloudProvider: newProvider || null,
        initialMembers: [[`Me (${myKey.label})`, myKey.publicKeyB64]],
      });
      upsertVault(created);
      setNewVaultName("");
      setNotice(`Team Vault "${created.name}" created (epoch 1).`);
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAddMember = async () => {
    if (!activeVault) return;
    setError(null);
    try {
      const updated = await api.addTeamMember({
        vaultId: activeVault.id,
        memberName,
        publicKeyB64: memberPk,
      });
      upsertVault(updated);
      setMemberName("");
      setMemberPk("");
      setNotice("Member added. New secrets will include this member's ML-KEM-1024 key.");
    } catch (e) {
      setError(String(e));
    }
  };

  const handleAddSecret = async () => {
    if (!activeVault) return;
    setError(null);
    try {
      const updated = await api.addTeamSecret({
        vaultId: activeVault.id,
        title: secTitle,
        username: secUser,
        category: secCat,
        secretValue: secValue,
      });
      upsertVault(updated);
      setSecTitle("");
      setSecUser("");
      setSecValue("");
      setNotice("Secret encrypted for all authorized team members.");
    } catch (e) {
      setError(String(e));
    }
  };

  const handleReveal = async (secretId: string) => {
    if (!activeVault || !myKeyId) return;
    setError(null);
    try {
      const plain = await api.decryptTeamSecret({
        vaultId: activeVault.id,
        secretId,
        myKeyId,
        myKeyPassphrase: myKeyPass || undefined,
      });
      setRevealed((prev) => ({ ...prev, [secretId]: plain }));
    } catch (e) {
      setError(String(e));
    }
  };

  const handleRevoke = async (memberId: string) => {
    if (!activeVault || !myKeyId) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const rep = await api.revokeTeamMemberAndRotate({
        vaultId: activeVault.id,
        memberId,
        myKeyId,
        myKeyPassphrase: myKeyPass || undefined,
      });
      upsertVault(rep.vault);
      setNotice(
        `Member revoked! Re-encrypted ${rep.rotatedSecrets} secret(s) to epoch ${rep.vault.epoch}${
          rep.cloudSynced ? " & synced to Cloud" : ""
        }.`
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">
          Multi-Member PQC Team Vault
        </h1>
        <p className="mt-1 text-sm text-zinc-400">
          Creates shared team vaults synced via S3, Cloudflare R2, or Google Drive where every
          secret is encrypted for all authorized members&apos; ML-KEM-1024 public keys — with
          automatic re-encryption on member revocation.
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

      {/* Active Unlock Key */}
      <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4">
        <div className="grid gap-3 md:grid-cols-2">
          <div>
            <label className="mb-1.5 block text-[11px] font-medium text-zinc-400">
              Your PQC Key (for decrypting &amp; rotating secrets)
            </label>
            <Select value={myKeyId} onChange={(e) => setMyKeyId(e.target.value)}>
              {keys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.label}
                </option>
              ))}
            </Select>
          </div>
          <div>
            <label className="mb-1.5 block text-[11px] font-medium text-zinc-400">
              Key Passphrase (if protected)
            </label>
            <input
              type="password"
              value={myKeyPass}
              onChange={(e) => setMyKeyPass(e.target.value)}
              placeholder="Optional key passphrase..."
              className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
          </div>
        </div>
      </section>

      {/* Create vs Pull from Cloud */}
      <div className="grid gap-4 lg:grid-cols-2">
        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Create New Team Vault
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="text"
              value={newVaultName}
              onChange={(e) => setNewVaultName(e.target.value)}
              placeholder="Team name (e.g. Ops, Engineering)..."
              className="flex-1 min-w-160px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <div className="w-36 shrink-0">
              <Select
                value={newProvider}
                onChange={(e) => setNewProvider(e.target.value as CloudProvider | "")}
              >
                <option value="r2">Cloudflare R2</option>
                <option value="s3">Amazon S3</option>
                <option value="googleDrive">Google Drive</option>
                <option value="">Local Only</option>
              </Select>
            </div>
            <button
              type="button"
              onClick={() => void handleCreateVault()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
            >
              <Plus className="h-3.5 w-3.5" /> Create Team
            </button>
          </div>
        </section>

        <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
            Pull Existing Team from Cloud
          </h2>
          <div className="flex flex-wrap items-center gap-2">
            <div className="w-36 shrink-0">
              <Select
                value={pullProvider}
                onChange={(e) => setPullProvider(e.target.value as CloudProvider)}
              >
                <option value="r2">Cloudflare R2</option>
                <option value="s3">Amazon S3</option>
                <option value="googleDrive">Google Drive</option>
              </Select>
            </div>
            <input
              type="text"
              value={pullRemote}
              onChange={(e) => setPullRemote(e.target.value)}
              placeholder="yecrypt-team-ops.json"
              className="flex-1 min-w-160px rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-2 font-mono text-xs text-zinc-100 focus:border-cyan-500/50 focus:outline-none"
            />
            <button
              type="button"
              onClick={() =>
                void api
                  .pullTeamVaultFromCloud(pullProvider, pullRemote)
                  .then((v) => {
                    upsertVault(v);
                    setNotice(`Pulled "${v.name}" (epoch ${v.epoch}).`);
                  })
                  .catch((e) => setError(String(e)))
              }
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-zinc-700 bg-zinc-900 px-3.5 py-2 text-xs font-semibold text-zinc-200 hover:border-cyan-500/40 cursor-pointer"
            >
              <DownloadCloud className="h-3.5 w-3.5 text-cyan-400" /> Pull Vault
            </button>
          </div>
        </section>
      </div>

      {/* Vault Selector Tabs or Empty State */}
      {vaults.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-zinc-800 bg-[#09090d]/50 p-8 text-center text-xs text-zinc-500">
          No Team Vaults yet. Create a new team vault on the left or pull an existing{" "}
          <code className="text-zinc-300">yecrypt-team-*.json</code> manifest from Cloud Sync.
        </div>
      ) : (
        <div className="flex flex-wrap gap-2">
          {vaults.map((v) => (
            <button
              key={v.id}
              type="button"
              onClick={() => setActiveId(v.id)}
              className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-semibold cursor-pointer ${
                v.id === activeId
                  ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                  : "border-zinc-800 bg-zinc-950 text-zinc-400 hover:text-zinc-200"
              }`}
            >
              <Users className="h-3.5 w-3.5" />
              {v.name} (Epoch {v.epoch})
            </button>
          ))}
        </div>
      )}

      {activeVault && (
        <div className="grid gap-4 lg:grid-cols-3">
          {/* Members & Revocation */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
                Authorized Members ({activeVault.members.length})
              </h2>
              {activeVault.cloudProvider && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() =>
                    void api
                      .syncTeamVaultToCloud(activeVault.id)
                      .then((v) => {
                        upsertVault(v);
                        setNotice(`Synced ${v.remoteName} to Cloud.`);
                      })
                      .catch((e) => setError(String(e)))
                  }
                  className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:underline cursor-pointer"
                >
                  <CloudUpload className="h-3.5 w-3.5" /> Sync
                </button>
              )}
            </div>

            <div className="space-y-2">
              {activeVault.members.map((m) => (
                <div
                  key={m.id}
                  className="flex items-center justify-between gap-2 rounded-xl border border-zinc-800/70 bg-zinc-950 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-white truncate">{m.name}</div>
                    <div className="font-mono text-[10px] text-zinc-500 truncate">
                      {m.publicKeyB64.slice(0, 22)}…
                    </div>
                  </div>
                  {activeVault.members.length > 1 && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleRevoke(m.id)}
                      title="Revoke member & automatically re-encrypt all secrets"
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[10px] font-semibold text-rose-300 hover:bg-rose-500/20 cursor-pointer"
                    >
                      <UserMinus className="h-3 w-3" /> Revoke &amp; Rotate
                    </button>
                  )}
                </div>
              ))}
            </div>

            <div className="space-y-2 border-t border-zinc-800/70 pt-3">
              {contacts.length > 0 && (
                <Select
                  value=""
                  onChange={(e) => {
                    const c = contacts.find((x) => x.id === e.target.value);
                    if (c) {
                      setMemberName(c.name);
                      setMemberPk(c.publicKeyB64);
                    }
                  }}
                >
                  <option value="">Quick-fill from Contacts...</option>
                  {contacts.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </Select>
              )}
              <input
                type="text"
                value={memberName}
                onChange={(e) => setMemberName(e.target.value)}
                placeholder="Member name..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
              />
              <input
                type="text"
                value={memberPk}
                onChange={(e) => setMemberPk(e.target.value)}
                placeholder="Member ML-KEM-1024 public key (B64)..."
                className="w-full rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 font-mono text-xs text-zinc-100"
              />
              <button
                type="button"
                onClick={() => void handleAddMember()}
                className="w-full rounded-xl border border-cyan-500/40 bg-cyan-500/10 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-500/20 cursor-pointer"
              >
                + Add Team Member
              </button>
            </div>
          </section>

          {/* Secrets */}
          <section className="rounded-2xl border border-zinc-800/80 bg-[#09090d] p-4 space-y-4 lg:col-span-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
              Shared Team Secrets ({activeVault.secrets.length}) · {activeVault.remoteName}
            </h2>

            <div className="grid gap-2 sm:grid-cols-4">
              <input
                type="text"
                value={secTitle}
                onChange={(e) => setSecTitle(e.target.value)}
                placeholder="Title (e.g. Prod DB)"
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
              />
              <input
                type="text"
                value={secUser}
                onChange={(e) => setSecUser(e.target.value)}
                placeholder="Username / Role"
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
              />
              <input
                type="text"
                value={secCat}
                onChange={(e) => setSecCat(e.target.value)}
                placeholder="Category"
                className="rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
              />
              <div className="flex gap-1.5">
                <input
                  type="password"
                  value={secValue}
                  onChange={(e) => setSecValue(e.target.value)}
                  placeholder="Secret value..."
                  className="flex-1 rounded-xl border border-zinc-800 bg-zinc-950 px-3 py-1.5 text-xs text-zinc-100"
                />
                <button
                  type="button"
                  onClick={() => void handleAddSecret()}
                  className="rounded-xl bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-cyan-400 cursor-pointer"
                >
                  Seal
                </button>
              </div>
            </div>

            <div className="space-y-2">
              {activeVault.secrets.map((s) => (
                <div
                  key={s.id}
                  className="rounded-xl border border-zinc-800/70 bg-zinc-950 p-3 text-xs space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <KeyRound className="h-3.5 w-3.5 text-cyan-400" />
                      <span className="font-semibold text-white">{s.title}</span>
                      {s.username && <span className="text-zinc-400">({s.username})</span>}
                      <span className="rounded bg-zinc-900 px-1.5 py-0.5 text-[10px] text-zinc-400">
                        Epoch {s.epoch}
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void handleReveal(s.id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-zinc-700 px-2.5 py-1 text-[11px] text-cyan-300 hover:border-cyan-500/40 cursor-pointer"
                    >
                      <Eye className="h-3 w-3" /> Decrypt
                    </button>
                  </div>
                  {revealed[s.id] !== undefined && (
                    <div className="flex items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1.5 font-mono text-xs text-emerald-200">
                      <span className="truncate select-all">{revealed[s.id]}</span>
                      <button
                        type="button"
                        onClick={async () => {
                          await navigator.clipboard.writeText(revealed[s.id]);
                          setCopiedId(s.id);
                          setTimeout(() => setCopiedId(null), 1500);
                        }}
                        className="inline-flex shrink-0 items-center gap-1 text-[11px] text-emerald-300 hover:underline cursor-pointer"
                      >
                        <Copy className="h-3 w-3" /> {copiedId === s.id ? "Copied" : "Copy"}
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
