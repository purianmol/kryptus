const API_BASE = import.meta.env.VITE_API_URL 
  ? `${import.meta.env.VITE_API_URL}/api`
  : '/api';

/**
 * Wrapper around fetch for REST API calls.
 * Automatically attaches JWT, handles JSON, and manages token refresh.
 */
class ApiService {
  constructor() {
    this.accessToken = localStorage.getItem('accessToken');
    this.refreshToken = localStorage.getItem('refreshToken');
  }

  setTokens(accessToken, refreshToken) {
    this.accessToken = accessToken;
    this.refreshToken = refreshToken;
    if (accessToken) localStorage.setItem('accessToken', accessToken);
    else localStorage.removeItem('accessToken');
    if (refreshToken) localStorage.setItem('refreshToken', refreshToken);
    else localStorage.removeItem('refreshToken');
  }

  clearTokens() {
    this.accessToken = null;
    this.refreshToken = null;
    localStorage.removeItem('accessToken');
    localStorage.removeItem('refreshToken');
  }

  async request(path, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers,
    };

    if (this.accessToken) {
      headers['Authorization'] = `Bearer ${this.accessToken}`;
    }

    let response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });

    // If 401 and we have a refresh token, try to refresh
    if (response.status === 401 && this.refreshToken) {
      const refreshed = await this.tryRefresh();
      if (refreshed) {
        headers['Authorization'] = `Bearer ${this.accessToken}`;
        response = await fetch(`${API_BASE}${path}`, {
          ...options,
          headers,
        });
      }
    }

    return response;
  }

  async tryRefresh() {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refreshToken: this.refreshToken }),
      });

      if (!response.ok) {
        this.clearTokens();
        return false;
      }

      const data = await response.json();
      this.accessToken = data.accessToken;
      localStorage.setItem('accessToken', data.accessToken);
      // Refresh tokens are rotated on every refresh — persist the new one.
      if (data.refreshToken) {
        this.refreshToken = data.refreshToken;
        localStorage.setItem('refreshToken', data.refreshToken);
      }
      return true;
    } catch {
      this.clearTokens();
      return false;
    }
  }

  // ── Auth endpoints ──

  async register(username, password, deviceId) {
    const res = await fetch(`${API_BASE}/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, deviceId }),
    });
    const data = await res.json();
    if (res.ok) {
      this.setTokens(data.accessToken, data.refreshToken);
    }
    return { ok: res.ok, data };
  }

  async login(username, password, deviceId) {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, deviceId }),
    });
    const data = await res.json();
    if (res.ok) {
      this.setTokens(data.accessToken, data.refreshToken);
    }
    return { ok: res.ok, data };
  }

  async logout() {
    await this.request('/auth/logout', {
      method: 'POST',
      body: JSON.stringify({ refreshToken: this.refreshToken }),
    });
    this.clearTokens();
  }

  // ── User endpoints ──

  async getFriends() {
    const res = await this.request('/users/friends');
    return res.json();
  }

  async searchUsers(query) {
    const res = await this.request(`/users/search?q=${encodeURIComponent(query)}`);
    return res.json();
  }

  async getFriendRequests() {
    const res = await this.request('/users/requests');
    return res.json();
  }

  async sendFriendRequest(targetUserId) {
    const res = await this.request(`/users/request/${targetUserId}`, { method: 'POST' });
    return res.json();
  }

  async acceptFriendRequest(requesterId) {
    const res = await this.request(`/users/accept/${requesterId}`, { method: 'POST' });
    return res.json();
  }

  async rejectFriendRequest(targetUserId) {
    const res = await this.request(`/users/request/${targetUserId}`, { method: 'DELETE' });
    return res.json();
  }

  async removeFriend(friendId) {
    const res = await this.request(`/users/friend/${friendId}`, { method: 'DELETE' });
    return res.json();
  }

  // ── Key endpoints ──

  async uploadKeys(bundle) {
    const res = await this.request('/keys/upload', {
      method: 'POST',
      body: JSON.stringify(bundle), // bundle may include encryptedPrivateKeyBackup
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to upload keys');
    return data;
  }

  async fetchKeyBundle(userId) {
    const res = await this.request(`/keys/${userId}`);
    return res.json();
  }

  /**
   * Fetch the current user's encrypted private key backup from the server.
   * Returns { encryptedPrivateKeyBackup: { ciphertext, iv, salt } } or throws.
   */
  async fetchKeyBackup() {
    const res = await this.request('/keys/backup');
    if (!res.ok) return null;
    return res.json();
  }

  /**
   * Fetch the authenticated user's own identity key and backup status.
   * Used to detect key mismatches and missing backups.
   */
  async fetchOwnKeyInfo() {
    const res = await this.request('/keys/me');
    if (!res.ok) return null;
    return res.json();
  }

  /**
   * Upload ONLY the encrypted private key backup (without re-uploading the full bundle).
   * Used when an existing browser retroactively creates a backup.
   */
  async uploadKeyBackup(encryptedPrivateKeyBackup) {
    const res = await this.request('/keys/backup', {
      method: 'PATCH',
      body: JSON.stringify({ encryptedPrivateKeyBackup }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to upload key backup');
    return data;
  }

  // ── Phase 1/2 device endpoints ──

  /**
   * Register this device: upload its public key bundle.
   * Returns the one-time device token (the client stores it).
   */
  async registerDevice(bundle) {
    const res = await this.request('/v1/devices', {
      method: 'POST',
      body: JSON.stringify(bundle),
    });
    const data = await res.json();
    if (!res.ok) {
      const error = new Error(data.error || 'Failed to register device');
      error.status = res.status; // 409 means this deviceId is already registered
      throw error;
    }
    return data; // { deviceId, deviceToken, availableOneTimeKeys }
  }

  /**
   * List the authenticated user's own devices.
   */
  async listMyDevices() {
    const res = await this.request('/v1/devices');
    return res.json(); // { devices }
  }

  /**
   * Refill one-time pre-keys or update the encrypted backup for a device.
   * @param {string} deviceId
   * @param {string} deviceToken
   * @param {{ oneTimePreKeys?, encryptedPrivateKeyBackup? }} body
   */
  async updateDevice(deviceId, deviceToken, body) {
    const res = await this.request(`/v1/devices/${deviceId}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
      headers: { 'x-device-token': deviceToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to update device');
    return data;
  }

  /**
   * Revoke a device.
   */
  async revokeDevice(deviceId) {
    const res = await this.request(`/v1/devices/${deviceId}`, { method: 'DELETE' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to revoke device');
    return data;
  }

  /**
   * The authenticated user's own devices + backup status (v1 /keys/me).
   */
  async fetchOwnDevicesV1() {
    const res = await this.request('/v1/keys/me');
    if (!res.ok) return null;
    return res.json(); // { devices: [{ deviceId, identityKey, hasBackup, revoked }] }
  }

  /**
   * A peer's unrevoked device identity keys.
   */
  async fetchPeerDevices(userId) {
    const res = await this.request(`/v1/keys/${userId}/devices`);
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(data.error || 'Failed to fetch peer devices');
    }
    return res.json(); // { devices: [{ deviceId, identityKey, signingKey }] }
  }

  /**
   * Fetch one peer device bundle; consumes one one-time pre-key atomically.
   */
  async fetchPeerDeviceBundle(userId, deviceId) {
    const res = await this.request(`/v1/keys/${userId}/device/${deviceId}`);
    return res.json(); // { deviceId, identityKey, signingKey, signedPreKey, oneTimePreKey }
  }

  /**
   * Fetch the authenticated user's encrypted backup via the v1 keys router.
   */
  async fetchKeyBackupV1() {
    const res = await this.request('/v1/keys/backup');
    if (!res.ok) return null;
    return res.json();
  }

  /**
   * Replace this device's encrypted backup (used by local v1 -> v2 migration).
   * Only ciphertext and metadata are sent — never a passphrase or derived key.
   */
  async updateOwnBackupV1(deviceId, encryptedPrivateKeyBackup) {
    const res = await this.request('/v1/keys/backup', {
      method: 'PATCH',
      body: JSON.stringify({ deviceId, encryptedPrivateKeyBackup }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to update encrypted backup');
    return data;
  }

  // ── Message endpoints ──

  async getPendingMessages() {
    const res = await this.request('/messages/pending');
    return res.json();
  }

  async getConversationHistory(peerId) {
    const res = await this.request(`/messages/history/${peerId}`);
    return res.json();
  }

  async ackMessages(messageIds) {
    const res = await this.request('/messages/ack', {
      method: 'POST',
      body: JSON.stringify({ messageIds }),
    });
    return res.json();
  }
}

// Singleton instance
const api = new ApiService();
export default api;
