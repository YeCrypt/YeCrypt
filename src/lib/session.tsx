import { createContext, useCallback, useContext, useEffect, useState } from "react";

interface SessionContextValue {
  getKeyPassphrase: (keyId: string) => string | undefined;
  isKeyUnlocked: (keyId: string) => boolean;
  rememberKeyPassphrase: (keyId: string, passphrase: string) => void;
  clearSession: () => void;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [passphrases, setPassphrases] = useState<Record<string, string>>({});

  const clearSession = useCallback(() => {
    setPassphrases({});
  }, []);

  useEffect(() => {
    const onPanic = () => clearSession();
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, [clearSession]);

  const rememberKeyPassphrase = useCallback((keyId: string, passphrase: string) => {
    if (!keyId || !passphrase) return;
    setPassphrases((prev) => ({ ...prev, [keyId]: passphrase }));
  }, []);

  const getKeyPassphrase = useCallback(
    (keyId: string) => passphrases[keyId],
    [passphrases]
  );

  const isKeyUnlocked = useCallback(
    (keyId: string) => Boolean(passphrases[keyId]),
    [passphrases]
  );

  return (
    <SessionContext.Provider
      value={{ getKeyPassphrase, isKeyUnlocked, rememberKeyPassphrase, clearSession }}
    >
      {children}
    </SessionContext.Provider>
  );
}

export function useVaultSession(): SessionContextValue {
  const ctx = useContext(SessionContext);
  if (!ctx) {
    throw new Error("useVaultSession must be used inside SessionProvider");
  }
  return ctx;
}
