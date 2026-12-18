import { useState } from "react";
import { Loader2, PlugZap } from "lucide-react";
import Select from "./Select";
import type { CloudProvider, CloudProviderStatus } from "../types/crypto";

interface Props {
  provider: Extract<CloudProvider, "s3" | "r2" | "sftp">;
  status: CloudProviderStatus | null;
  busy: boolean;
  onSave: (
    clientId: string,
    clientSecret: string | null,
    settings: Record<string, string>
  ) => Promise<void>;
}

const input =
  "w-full rounded-xl border border-zinc-800/80 bg-black px-3.5 py-2.5 font-mono text-xs text-white focus:border-cyan-500 focus:outline-none";
const label = "mb-1 block text-xs font-medium text-zinc-400";

/** Connection settings for providers that use keys or a password instead of OAuth. */
export function CloudKeyForm({ provider, status, busy, onSave }: Props) {
  const saved = status?.settings ?? {};
  const [clientId, setClientId] = useState(status?.clientId ?? "");
  const [secret, setSecret] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [s, setS] = useState<Record<string, string>>({
    bucket: saved.bucket ?? "",
    region: saved.region ?? "",
    endpoint: saved.endpoint ?? "",
    prefix: saved.prefix ?? "",
    host: saved.host ?? "",
    port: saved.port ?? "22",
    username: saved.username ?? "",
    authMethod: saved.authMethod ?? "password",
    remoteDir: saved.remoteDir ?? "yecrypt",
  });
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    setS((cur) => ({ ...cur, [k]: e.target.value }));

  const isSftp = provider === "sftp";
  const useKey = isSftp && s.authMethod === "key";

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const settings: Record<string, string> = isSftp
      ? {
          host: s.host,
          port: s.port,
          username: s.username,
          authMethod: s.authMethod,
          remoteDir: s.remoteDir,
          secret_keyPassphrase: keyPass,
        }
      : {
          bucket: s.bucket,
          region: provider === "r2" ? "auto" : s.region,
          endpoint: s.endpoint,
          prefix: s.prefix,
        };
    void onSave(isSftp ? "" : clientId, secret.trim() || null, settings);
    setSecret("");
    setKeyPass("");
  };

  const clearPinnedKey = () => void onSave(status?.clientId ?? "", null, { hostKey: "" });

  return (
    <form onSubmit={submit} className="space-y-3 border-t border-zinc-800/80 pt-4">
      {isSftp ? (
        <>
          <p className="text-xs text-zinc-400">
            Any SSH server with SFTP. Files are already encrypted before they leave this computer.
            The server&apos;s host key is pinned the first time you connect and checked on every
            connection after that.
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <div className="md:col-span-2">
              <label className={label}>Host</label>
              <input className={input} value={s.host} onChange={set("host")} placeholder="files.example.com" />
            </div>
            <div>
              <label className={label}>Port</label>
              <input className={input} value={s.port} onChange={set("port")} placeholder="22" inputMode="numeric" />
            </div>
            <div>
              <label className={label}>Username</label>
              <input className={input} value={s.username} onChange={set("username")} autoComplete="off" />
            </div>
            <div>
              <label className={label}>Sign in with</label>
              <Select
                value={s.authMethod}
                onChange={(e) => setS((c) => ({ ...c, authMethod: e.target.value }))}
                className={input}
              >
                <option value="password">Password</option>
                <option value="key">Private key (PEM)</option>
              </Select>
            </div>
            <div>
              <label className={label}>Remote folder</label>
              <input className={input} value={s.remoteDir} onChange={set("remoteDir")} placeholder="yecrypt" />
            </div>
          </div>
          {useKey ? (
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className={label}>Private key</label>
                <textarea
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  rows={4}
                  spellCheck={false}
                  placeholder={status?.hasClientSecret ? "Saved (paste a new key to replace)" : "-----BEGIN OPENSSH PRIVATE KEY-----"}
                  className={`${input} resize-none`}
                />
              </div>
              <div>
                <label className={label}>Key passphrase (if any)</label>
                <input type="password" className={input} value={keyPass} onChange={(e) => setKeyPass(e.target.value)} placeholder="Leave blank to keep" />
              </div>
            </div>
          ) : (
            <div>
              <label className={label}>Password</label>
              <input
                type="password"
                className={input}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={status?.hasClientSecret ? "Saved (leave blank to keep)" : "Account password"}
              />
            </div>
          )}
          {saved.hostKey && (
            <p className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
              Pinned host key: <code className="break-all text-emerald-300">{saved.hostKey}</code>
              <button type="button" onClick={clearPinnedKey} disabled={busy} className="text-amber-300 hover:underline">
                Forget (re-pin on next connect)
              </button>
            </p>
          )}
        </>
      ) : (
        <>
          <p className="text-xs text-zinc-400">
            {provider === "r2"
              ? "Cloudflare R2: create an API token with Object Read & Write on the bucket. The endpoint is https://<account-id>.r2.cloudflarestorage.com."
              : "Amazon S3 or any S3-compatible service (MinIO, Backblaze B2, Wasabi...). Use an access key limited to this bucket; leave the endpoint blank for AWS."}
          </p>
          <div className="grid gap-3 md:grid-cols-2">
            <div>
              <label className={label}>Access key ID</label>
              <input className={input} value={clientId} onChange={(e) => setClientId(e.target.value)} autoComplete="off" />
            </div>
            <div>
              <label className={label}>Secret access key</label>
              <input
                type="password"
                className={input}
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder={status?.hasClientSecret ? "Saved (leave blank to keep)" : "Secret access key"}
              />
            </div>
            <div>
              <label className={label}>Bucket</label>
              <input className={input} value={s.bucket} onChange={set("bucket")} />
            </div>
            {provider === "s3" && (
              <div>
                <label className={label}>Region</label>
                <input className={input} value={s.region} onChange={set("region")} placeholder="us-east-1" />
              </div>
            )}
            <div className={provider === "r2" ? "" : "md:col-span-1"}>
              <label className={label}>Endpoint {provider === "s3" ? "(optional)" : ""}</label>
              <input
                className={input}
                value={s.endpoint}
                onChange={set("endpoint")}
                placeholder={provider === "r2" ? "https://<account-id>.r2.cloudflarestorage.com" : "https://s3.example.com"}
              />
            </div>
            <div>
              <label className={label}>Folder prefix (optional)</label>
              <input className={input} value={s.prefix} onChange={set("prefix")} placeholder="yecrypt" />
            </div>
          </div>
        </>
      )}

      <div className="flex justify-end">
        <button
          type="submit"
          disabled={busy}
          className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-xs font-semibold text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5" />}
          Save &amp; test connection
        </button>
      </div>
    </form>
  );
}
