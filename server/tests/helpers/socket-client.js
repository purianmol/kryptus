const { io: ioClient } = require('socket.io-client');

/**
 * Connect a Socket.io client for the given access token.
 * Accepts a URL ("http://127.0.0.1:5999") or a bare port (5999).
 * Returns the client socket (call .close() when done).
 */
function connectClient(url, token, deviceId) {
  // Accept "5999", 5999, or "http://127.0.0.1:5999".
  const base =
    typeof url === 'string' && url.startsWith('http')
      ? url
      : `http://127.0.0.1:${url}`;
  return ioClient(base, {
    transports: ['websocket'],
    reconnection: false,
    auth: { token, deviceId: deviceId || crypto.randomUUID(), protoVersion: 1 },
    timeout: 5000,
  });
}

module.exports = { connectClient };
