import { Check, Info } from "lucide-react";
import { MASTER_RULE_TEXT, masterPassphraseProblem } from "../lib/passphrasePolicy";

/** Shows the master-passphrase rule, then what is wrong (or that it is fine) once something is typed. */
export function PassphraseRuleHint({ value }: { value: string }) {
  const problem = value ? masterPassphraseProblem(value) : null;
  const ok = value !== "" && problem === null;
  return (
    <p className={`mt-1.5 flex items-start gap-1.5 text-[11px] leading-relaxed ${ok ? "text-emerald-300" : value ? "text-amber-300" : "text-zinc-500"}`}>
      {ok ? <Check className="mt-0.5 h-3 w-3 shrink-0" /> : <Info className="mt-0.5 h-3 w-3 shrink-0" />}
      <span>{ok ? "Meets the requirements." : problem ?? MASTER_RULE_TEXT}</span>
    </p>
  );
}
