import { Radar } from "lucide-react";

interface Props {
  controls: boolean;
  isDecoy: boolean;
  onToggle: () => void;
}

/** Marks an item as a decoy. Renders nothing unless the decoy controls were switched on. */
export function DecoyToggle({ controls, isDecoy, onToggle }: Props) {
  if (!controls) return null;
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-pressed={isDecoy}
      title={
        isDecoy
          ? "Decoy: opening it raises an alert. Click to turn it back into a normal item."
          : "Make this a decoy: nobody should open it, and opening it raises an alert"
      }
      className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs ${
        isDecoy
          ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
          : "border-zinc-800 bg-zinc-900 text-zinc-400 hover:border-rose-500/40 hover:text-rose-300"
      }`}
    >
      <Radar className="h-3.5 w-3.5" />
      {isDecoy ? "Decoy" : "Make decoy"}
    </button>
  );
}
