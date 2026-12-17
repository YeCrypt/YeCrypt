import { createContext, useCallback, useContext, useEffect, useState } from "react";

interface SessionContextValue {
  getKeyPassphrase: (keyId: string) => string | undefined;
  isKeyUnlocked: (keyId: string) => boolean;
  rememberKeyPassphrase: (keyId: string, passphrase: string) => void;
  clearSession: () => void;
  privacyBlur: boolean;
  manualPrivacy: boolean;
  windowBlurred: boolean;
  toggleManualPrivacy: () => void;
}

const SessionContext = createContext<SessionContextValue | null>(null);

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [passphrases, setPassphrases] = useState<Record<string, string>>({});
  const [manualPrivacy, setManualPrivacy] = useState(false);
  const [windowBlurred, setWindowBlurred] = useState(() =>
    typeof document !== "undefined" ? !document.hasFocus() || document.hidden : false
  );

  const clearSession = useCallback(() => {
    setPassphrases({});
  }, []);

  const toggleManualPrivacy = useCallback(() => {
    setManualPrivacy((prev) => !prev);
  }, []);

  useEffect(() => {
    const onPanic = () => clearSession();
    window.addEventListener("yecrypt://panic", onPanic);
    return () => window.removeEventListener("yecrypt://panic", onPanic);
  }, [clearSession]);

  useEffect(() => {
    const onBlur = () => setWindowBlurred(true);
    const onFocus = () => setWindowBlurred(false);
    const onVisibility = () => {
      if (document.hidden) {
        setWindowBlurred(true);
      } else if (document.hasFocus()) {
        setWindowBlurred(false);
      }
    };
    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, []);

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

  const privacyBlur = manualPrivacy || windowBlurred;

  return (
    <SessionContext.Provider
      value={{
        getKeyPassphrase,
        isKeyUnlocked,
        rememberKeyPassphrase,
        clearSession,
        privacyBlur,
        manualPrivacy,
        windowBlurred,
        toggleManualPrivacy,
      }}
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
