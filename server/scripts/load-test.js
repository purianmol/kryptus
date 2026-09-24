/* eslint-disable no-console */
/**
 * Load test (Phase 6 §8.4) — fan-out & throughput sanity check.
 *
 * Simple standalone script (no external runner needed): registers N users,
 * connects M sockets each, sends messages, measures send->msg_sent latency.
 *
 * Usage: node scripts/load-test.js [users=10] [devices=2]
 */
require('dotenv').config();
const request = require('supertest');
const { io: ioClient } = require('socket.io-client');

const BASE = process.env.TEST_BASE_URL || 'http://127.0.0.1:5000';
const USERS = parseInt(process.argv[2], 10) || 10;
const DEVICES = parseInt(process.argv[3], 10) || 2;

function uuid() {
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');

async function registerUser(i) {
  const res = await request(BASE).post('/api/auth/register').send({
    username: `load${i}_${Date.now()}`,
    password: 'Password123!',
  });
  return res.body;
}

async function registerDevice(token, i, j) {
  const res = await request(BASE)
    .post('/api/v1/devices')
    .set('Authorization', `Bearer ${token}`)
    .send({
      deviceId: uuid(),
      identityKey: KEY_32,
      signingKey: KEY_32,
      signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
      oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
    });
  return res.body;
}

function connect(token, deviceId) {
  return ioClient(BASE, {
    transports: ['websocket'],
    reconnection: false,
    auth: { token, deviceId, protoVersion: 1 },
    timeout: 5000,
  });
}

function sendMessage(socket, recipientId, i) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    socket.emit('send_message', {
      recipientId,
      messageId: uuid(),
      ciphertext: `ct-${i}`,
      iv: 'iv',
      senderDeviceId: 'load',
      recipientDeviceId: null,
      kdfVersion: 0,
    });
    socket.once('msg_sent', () => resolve(Date.now() - t0));
    setTimeout(() => reject(new Error('msg_sent timeout')), 8000).unref();
  });
}

async function run() {
  const started = Date.now();
  console.log(`Load test: ${USERS} users x ${DEVICES} devices = ${USERS * DEVICES} sockets`);

  const sockets = [];
  const users = [];
  for (let i = 0; i < USERS; i++) {
    const u = await registerUser(i);
    users.push(u);
    for (let j = 0; j < DEVICES; j++) {
      await registerDevice(u.accessToken, i, j);
      const s = connect(u.accessToken, uuid());
      await new Promise((res) => s.on('connect', res));
      sockets.push(s);
    }
  }
  console.log(`Connected ${sockets.length} sockets in ${Date.now() - started}ms`);

  // Every user sends one message to user 0 (fan-out target).
  const latencies = [];
  for (let i = 1; i < USERS; i++) {
    const s = sockets[i * DEVICES];
    const lat = await sendMessage(s, users[0].user._id, i);
    latencies.push(lat);
  }

  const p95 = latencies.slice().sort((a, b) => a - b)[Math.floor(latencies.length * 0.95)] || 0;
  const avg = latencies.reduce((a, b) => a + b, 0) / (latencies.length || 1);
  console.log(`Sends: ${latencies.length} | avg ${avg.toFixed(0)}ms | p95 ${p95}ms`);

  sockets.forEach((s) => s.close());
  process.exit(0);
}

run().catch((e) => { console.error('Load test failed:', e.message); process.exit(1); });
