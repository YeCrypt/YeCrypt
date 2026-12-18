import { useState } from "react";
import { BadgeCheck, ShieldAlert, ShieldX } from "lucide-react";
import Select from "./Select";
import type { Contact, SignatureInfo } from "../types/crypto";

interface Props {
  signature: SignatureInfo | null;
  contacts: Contact[];
  /** Lets the person link an unknown signer to a contact they trust. */
  onAttach?: (contactId: string, signingPublicKeyB64: string) => Promise<void>;
}

/** What a signature on a share or an emergency package tells the person opening it. */
export function SignatureBadge({ signature, contacts, onAttach }: Props) {
  const [contactId, setContactId] = useState("");
  const [busy, setBusy] = useState(false);

  if (!signature) {
    return (
      <p className="flex items-start gap-2 rounded-xl border border-zinc-800 bg-black/40 p-3 text-xs text-zinc-400">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
        Not signed. The sender's name is only what they typed.
      </p>
    );
  }
  if (!signature.valid) {
    return (
      <p className="flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200">
        <ShieldX className="mt-0.5 h-4 w-4 shrink-0" />
        The signature does not match this file. It was changed after signing, or the signature is forged. Do not trust it.
      </p>
    );
  }
  if (signature.contactName) {
    return (
      <p
        className={`flex items-start gap-2 rounded-xl border p-3 text-xs ${
          signature.contactVerified
            ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
            : "border-amber-500/30 bg-amber-500/10 text-amber-200"
        }`}
      >
        <BadgeCheck className="mt-0.5 h-4 w-4 shrink-0" />
        Signed by {signature.contactName}
        {signature.contactVerified ? ", a contact you verified." : ". You have not verified this contact yet."}
      </p>
    );
  }
  return (
    <div className="space-y-2 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-100">
      <p className="flex items-start gap-2">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
        Validly signed, but by a key that is not linked to any of your contacts. Confirm these words with the sender over
        another channel:
      </p>
      <p className="rounded-lg bg-black/50 p-2 font-mono text-[11px] text-white">{signature.signerSas}</p>
      {onAttach && contacts.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={contactId}
            onChange={(e) => setContactId(e.target.value)}
            placeholder="This key belongs to…"
            className="rounded-xl border border-zinc-800/80 bg-black px-3 py-2 text-xs text-white"
          >
            {contacts.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name}
              </option>
            ))}
          </Select>
          <button
            type="button"
            disabled={!contactId || busy}
            onClick={async () => {
              setBusy(true);
              try {
                await onAttach(contactId, signature.signerPublicKeyB64);
              } finally {
                setBusy(false);
              }
            }}
            className="rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-xs text-zinc-200 hover:border-emerald-500/40 disabled:opacity-40"
          >
            Link to contact
          </button>
        </div>
      )}
    </div>
  );
}
