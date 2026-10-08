import { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import api from '../services/api';
import { generateDeviceId, saveDeviceId, markLastUser } from '../services/device';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  // Ref to hold the initializeKeys function from CryptoContext.
  // We use a ref (injected by CryptoProvider via setInitializeKeys) to break
  // the circular dependency: AuthContext can't import CryptoContext directly.
  const initializeKeysRef = useRef(null);
  // Account password is kept in memory only, solely to enforce that the
  // recovery passphrase differs. It is never used for encryption and never
  // persisted or sent anywhere after registration.
  const accountPasswordRef = useRef(null);

  /** Called by CryptoProvider on mount to wire up the key init callback. */
  const setInitializeKeys = useCallback((fn) => {
    initializeKeysRef.current = fn;
  }, []);

  // Check for existing session on mount
  useEffect(() => {
    const token = localStorage.getItem('accessToken');
    const savedUser = localStorage.getItem('user');
    if (token && savedUser) {
      try {
        setUser(JSON.parse(savedUser));
        api.accessToken = token;
        api.refreshToken = localStorage.getItem('refreshToken');
      } catch {
        localStorage.clear();
      }
    }
    setLoading(false);
  }, []);

  const register = useCallback(async (username, password) => {
    const deviceId = generateDeviceId();
    const { ok, data } = await api.register(username, password, deviceId);
    if (ok) {
      setUser(data.user);
      localStorage.setItem('user', JSON.stringify(data.user));
      saveDeviceId(data.user._id, deviceId);
      markLastUser(data.user._id);
      // Account creation only. Key setup happens on /setup-passphrase with a
      // separate recovery passphrase — never with this password.
      accountPasswordRef.current = password;
    }
    return { ok, data };
  }, []);

  /** In-memory check only; the account password is never exposed to the UI. */
  const isSameAsAccountPassword = useCallback(
    (candidate) => !!accountPasswordRef.current && accountPasswordRef.current === candidate,
    []
  );

  /** Complete device setup using the separately chosen recovery passphrase. */
  const completeRecoverySetup = useCallback(
    async (recoveryPassphrase) => {
      if (!user || !initializeKeysRef.current) {
        throw new Error('Account session is not ready. Please sign in again.');
      }
      const result = await initializeKeysRef.current(user, recoveryPassphrase);
      accountPasswordRef.current = null;
      return result;
    },
    [user]
  );

  const login = useCallback(async (username, password) => {
    // Login binds the SAME deviceId that owns the stored private keys, so
    // re-login after logout always decrypts old messages. generateDeviceId()
    // returns the persisted browser deviceId, which is stable across logout
    // (logout only clears the session, never the device identity or keys).
    const deviceId = generateDeviceId();
    const { ok, data } = await api.login(username, password, deviceId);
    if (ok) {
      setUser(data.user);
      localStorage.setItem('user', JSON.stringify(data.user));
      saveDeviceId(data.user._id, deviceId);
      markLastUser(data.user._id);
    }
    return { ok, data };
  }, []);

  const logout = useCallback(async () => {
    await api.logout();
    setUser(null);
    localStorage.removeItem('user');
  }, []);

  return (
    <AuthContext.Provider value={{
      user,
      loading,
      register,
      login,
      logout,
      setInitializeKeys,
      isSameAsAccountPassword,
      completeRecoverySetup,
    }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
