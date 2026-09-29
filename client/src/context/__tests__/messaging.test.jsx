// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import {
  generateDeviceKeyBundle,
  x3dhResponder,
  deriveMessageKey,
  decryptMessage,
} from '../../services/crypto';
import { useCrypto, CryptoProvider } from '../CryptoContext';

const ME = { _id: '6b1d1e3683c31c1a14ccf2ac', username: 'me' };
const PEER_ID = '6b1d298ced5c68eb679e3225';
const MY_DEVICE = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const PEER_DEVICE = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';

const apiMock = vi.hoisted(() => ({
  fetchOwnDevicesV1: vi.fn(),
  fetchPeerDevices: vi.fn(),
  fetchPeerDeviceBundle: vi.fn(),
}));

vi.mock('../../services/api', () => ({ default: apiMock }));

vi.mock('../AuthContext', () => ({
  useAuth: () => ({ user: ME, setInitializeKeys: () => {} }),
}));

vi.mock('../../services/device', async (importOriginal) => {
  const actual = await importOriginal();
  const memory = new Map();
  return {
    ...actual,
    ensureDeviceId: () => MY_DEVICE,
    storeKeysInMemory: (userId, deviceId, keys) => memory.set(`${userId}:${deviceId}`, keys),
    loadKeysFromMemory: (userId, deviceId) => memory.get(`${userId}:${deviceId}`) || null,
    zeroizeUserKeys: () => memory.clear(),
    legacyKeysExist: () => false,
    clearLegacyKeys: () => {},
    saveDeviceToken: () => {},
    loadDeviceToken: () => '',
  };
});

describe('sending a message to a peer', () => {
  beforeEach(() => {
    globalThis.IS_REACT_ACT_ENVIRONMENT = true;
    localStorage.clear();
    vi.clearAllMocks();
    apiMock.fetchOwnDevicesV1.mockResolvedValue({ devices: [] });
  });

  it('resolves the peer device id and produces a decryptable X3DH envelope', async () => {
    const deviceService = await import('../../services/device');
    const mine = generateDeviceKeyBundle();
    const peer = generateDeviceKeyBundle();
    deviceService.storeKeysInMemory(ME._id, MY_DEVICE, mine.privateKeys);

    apiMock.fetchPeerDevices.mockResolvedValue({
      devices: [{ deviceId: PEER_DEVICE, identityKey: peer.publicBundle.identityKey }],
    });
    apiMock.fetchPeerDeviceBundle.mockResolvedValue({
      deviceId: PEER_DEVICE,
      identityKey: peer.publicBundle.identityKey,
      signingKey: peer.publicBundle.signingKey,
      signedPreKey: peer.publicBundle.signedPreKey,
      oneTimePreKey: peer.publicBundle.oneTimePreKeys[0],
    });

    let encrypt;
    function Probe() {
      encrypt = useCrypto().encrypt;
      return null;
    }

    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);
    await act(async () => {
      root.render(
        <CryptoProvider>
          <Probe />
        </CryptoProvider>
      );
    });

    let result;
    await act(async () => {
      result = await encrypt(PEER_ID, 'hello peer');
    });

    // Regression: callers only know the userId, so the peer device must be
    // resolved here instead of requesting /device/undefined (HTTP 400).
    expect(apiMock.fetchPeerDevices).toHaveBeenCalledWith(PEER_ID);
    expect(apiMock.fetchPeerDeviceBundle).toHaveBeenCalledWith(PEER_ID, PEER_DEVICE);
    expect(result.session.recipientDeviceId).toBe(PEER_DEVICE);
    expect(result.session.senderDeviceId).toBe(MY_DEVICE);

    // The receiver must derive the same key: its own deviceId is bound into
    // the X3DH AAD, so recipientDeviceId must match on both sides.
    const sk = await x3dhResponder(peer.privateKeys, result.session, mine.publicBundle.identityKey);
    const messageKey = await deriveMessageKey(sk, result.messageId);
    expect(decryptMessage(result.ciphertext, result.iv, messageKey)).toBe('hello peer');

    await act(async () => root.unmount());
    container.remove();
  });
});
