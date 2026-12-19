import { useEffect, useState } from "react";
import { Bluetooth, RefreshCw } from "lucide-react";
import { api } from "../lib/tauri";
import Select from "./Select";
import type { BluetoothDeviceInfo, ProximityStatus } from "../types/crypto";

const AWAY_CHOICES = [15, 30, 60, 120, 300];

/** Settings card: lock the vault when a paired Bluetooth device (your phone) goes away. */
export function ProximityLockCard() {
  const [st, setSt] = useState<ProximityStatus | null>(null);
  const [devices, setDevices] = useState<BluetoothDeviceInfo[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getProximityLock().then(setSt).catch((e) => setError(String(e)));
  }, []);

  const scan = async () => {
    setBusy(true);
    setError(null);
    try {
      setDevices(await api.listBluetoothDevices());
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  const save = async (patch: Partial<Pick<ProximityStatus, "enabled" | "deviceId" | "deviceName" | "awaySeconds">>) => {
    if (!st) return;
    setError(null);
    try {
      setSt(
        await api.setProximityLock({
          enabled: patch.enabled ?? st.enabled,
          deviceId: patch.deviceId ?? st.deviceId,
          deviceName: patch.deviceName ?? st.deviceName,
          awaySeconds: patch.awaySeconds ?? st.awaySeconds,
        })
      );
    } catch (e) {
      setError(String(e));
    }
  };

  const supported = st?.supported ?? true;
  const choices = AWAY_CHOICES.includes(st?.awaySeconds ?? 30) ? AWAY_CHOICES : [...AWAY_CHOICES, st?.awaySeconds ?? 30].sort((a, b) => a - b);

  return (
    <section className="space-y-4 rounded-2xl border border-zinc-800/80 bg-[#09090d] p-5 shadow-xl">
      <div className="flex items-center gap-2.5">
        <Bluetooth className="h-5 w-5 shrink-0 text-sky-400" />
        <div>
          <h3 className="text-sm font-semibold text-white">Lock when your phone walks away</h3>
          <p className="text-xs text-zinc-400">
            Pick a paired Bluetooth device. When it has been seen connected and then disconnects for the
            time below, YeCrypt locks like the panic shortcut does.
          </p>
        </div>
      </div>

      {!supported && (
        <p className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
          The proximity lock is only available on Windows.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2 text-xs text-zinc-300">
          <input
            type="checkbox"
            checked={st?.enabled ?? false}
            disabled={!st || !supported || !st.deviceId}
            onChange={(e) => void save({ enabled: e.target.checked })}
            className="h-4 w-4 accent-cyan-500"
          />
          Enabled
        </label>
        <button
          type="button"
          disabled={busy || !supported}
          onClick={() => void scan()}
          className="inline-flex items-center gap-1.5 rounded-xl border border-zinc-800 bg-zinc-900 px-3 py-2 text-xs text-zinc-300 hover:border-cyan-500/40 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
          {busy ? "Looking…" : "Find paired devices"}
        </button>
        {st && (
          <label className="flex items-center gap-2 text-xs text-zinc-400">
            Lock after
            <Select
              value={st.awaySeconds}
              onChange={(e) => void save({ awaySeconds: Number(e.target.value) })}
              className="w-28"
            >
              {choices.map((s) => (
                <option key={s} value={s}>
                  {s < 60 ? `${s} seconds` : `${s / 60} min`}
                </option>
              ))}
            </Select>
          </label>
        )}
      </div>

      {st?.deviceId && (
        <p className="text-xs text-zinc-300">
          Watching <span className="font-semibold text-white">{st.deviceName || "selected device"}</span>
          {st.connected === true && <span className="ml-2 text-emerald-400">connected now</span>}
          {st.connected === false && <span className="ml-2 text-amber-300">not connected now</span>}
        </p>
      )}

      {devices && (
        <div className="space-y-1.5">
          {devices.length === 0 && <p className="text-xs text-zinc-500">No paired Bluetooth devices were found.</p>}
          {devices.map((d) => (
            <button
              key={d.id}
              type="button"
              onClick={() => void save({ deviceId: d.id, deviceName: d.name })}
              className={`flex w-full items-center justify-between rounded-xl border px-3 py-2 text-left text-xs ${
                st?.deviceId === d.id ? "border-cyan-500/50 bg-cyan-500/10" : "border-zinc-800/80 bg-black/60 hover:border-zinc-700"
              }`}
            >
              <span className="text-zinc-200">{d.name || "Unnamed device"}</span>
              <span className={d.connected ? "text-emerald-400" : "text-zinc-500"}>
                {d.connected ? "connected" : "not connected"}
              </span>
            </button>
          ))}
        </div>
      )}

      <p className="text-[11px] leading-relaxed text-zinc-500">
        The PC cannot measure distance: it only knows whether the device is connected. Many phones show up
        as connected only while something uses them (headset, car kit), so choose one that is connected
        right now. It never locks for a device it has not seen connected, or when Bluetooth can&apos;t be
        read.
      </p>
      {error && <p className="text-xs text-rose-300">{error}</p>}
    </section>
  );
}
