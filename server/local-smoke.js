/* eslint-disable no-console */
/**
 * Local end-to-end smoke test.
 * Starts a local replica-set MongoDB (mongod 8.0.6), boots the REAL server
 * against it (never touches production), and drives the full flow:
 *   health -> register -> login -> register device -> list devices ->
 *   peer devices -> send_message (socket) -> history -> ack -> pending -> revoke.
 */
process.env.NODE_ENV = 'test';
process.env.JWT_SECRET = 'local_test_secret_0123456789abcdefghijklmnopqrstuvwxyz_1234'; // strong
process.env.JWT_EXPIRY = '15m';
process.env.REFRESH_EXPIRY_DAYS = '7';
process.env.PORT = '5999';

const { MongoMemoryReplSet } = require('mongodb-memory-server');
const mongoose = require('mongoose');
const request = require('supertest');
const { io: ioClient } = require('socket.io-client');

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');
const uuid = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  const v = c === 'x' ? r : (r & 0x3) | 0x8;
  return v.toString(16);
});

let replSet;
let server;

async function start() {
  console.log('\n==> Starting local replica-set MongoDB (mongod 8.0.6)…');
  replSet = await MongoMemoryReplSet.create({
    replSet: { count: 1 },
    binary: { version: '8.0.6' },
  });
  const uri = replSet.getUri();
  console.log(`    URI: ${uri}`);

  // Point the server at the LOCAL DB, then require it (dotenv won't override).
  process.env.MONGO_URI = uri;
  delete require.cache[require.resolve('./src/index')];
  const connectDB = require('./src/config/db');
  await connectDB(); // same as src/index.js start()
  const { app, io } = require('./src/index');
  const { initializeGateway } = require('./src/socket/gateway');
  initializeGateway(io);

  await new Promise((resolve) => {
    server = require('./src/index').server;
    server.listen(process.env.PORT, '127.0.0.1', resolve);
  });
  console.log(`    Server listening on http://127.0.0.1:${process.env.PORT}`);
  return { app };
}

function connect(token) {
  return ioClient(`http://127.0.0.1:${process.env.PORT}`, {
    transports: ['websocket'],
    reconnection: false,
    auth: { token, deviceId: uuid(), protoVersion: 1 },
    timeout: 5000,
  });
}

function emitAndWait(socket, event, payload, expectedAck) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`timeout waiting ${expectedAck} for ${event}`)), 8000);
    socket.once(expectedAck, (d) => { clearTimeout(t); resolve(d); });
    socket.emit(event, payload);
  });
}

async function run() {
  const { app } = await start();
  const base = `http://127.0.0.1:${process.env.PORT}`;

  console.log('\n==> 1. Health check');
  const health = await request(app).get('/api/health');
  console.log(`    ${health.status} ${JSON.stringify(health.body)}`);

  console.log('\n==> 2. Register alice & bob');
  const aliceReg = await request(app).post('/api/auth/register').send({
    username: `alice_${Date.now()}`,
    password: 'Password123!',
    deviceId: uuid(),
  });
  const bobReg = await request(app).post('/api/auth/register').send({
    username: `bob_${Date.now()}`,
    password: 'Password123!',
    deviceId: uuid(),
  });
  console.log(`    alice: ${aliceReg.status} uid=${aliceReg.body.user?._id}`);
  console.log(`    bob:   ${bobReg.status} uid=${bobReg.body.user?._id}`);

  console.log('\n==> 3. Login alice (get fresh tokens)');
  const aliceLogin = await request(app).post('/api/auth/login').send({
    username: aliceReg.body.user.username,
    password: 'Password123!',
    deviceId: uuid(),
  });
  const aliceToken = aliceLogin.body.accessToken;
  console.log(`    login: ${aliceLogin.status}`);

  console.log('\n==> 4. Register device for alice');
  const devReg = await request(app)
    .post('/api/v1/devices')
    .set('Authorization', `Bearer ${aliceToken}`)
    .send({
      deviceId: uuid(),
      identityKey: KEY_32,
      signingKey: KEY_32,
      signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
      oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }, { keyId: 2, publicKey: KEY_32 }],
    });
  console.log(`    ${devReg.status} deviceToken len=${devReg.body.deviceToken?.length}`);

  console.log('\n==> 5. List my devices');
  const myDevices = await request(app).get('/api/v1/devices').set('Authorization', `Bearer ${aliceToken}`);
  console.log(`    ${myDevices.status} devices=${myDevices.body.devices?.length}`);

  console.log('\n==> 6. Login bob + register his device (fan-out target)');
  const bobLogin = await request(app).post('/api/auth/login').send({
    username: bobReg.body.user.username,
    password: 'Password123!',
    deviceId: uuid(),
  });
  console.log(`    bob login: ${bobLogin.status}`);
  const bobDev = await request(app)
    .post('/api/v1/devices')
    .set('Authorization', `Bearer ${bobLogin.body.accessToken}`)
    .send({
      deviceId: uuid(),
      identityKey: Buffer.alloc(32, 9).toString('base64'),
      signingKey: Buffer.alloc(32, 9).toString('base64'),
      signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
      oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
    });
  console.log(`    bob device: ${bobDev.status}`);

  console.log('\n==> 7. Alice fetches bob peer devices (fan-out target)');
  const peerDevices = await request(app)
    .get(`/api/v1/keys/${bobReg.body.user._id}/devices`)
    .set('Authorization', `Bearer ${aliceToken}`);
  console.log(`    ${peerDevices.status} peerDevices=${peerDevices.body.devices?.length}`);
  const peerOk = peerDevices.status === 200 && peerDevices.body.devices?.length === 1;

  console.log('\n==> 8. Socket connect alice + bob, send 3 messages (persist-then-relay)');
  const aliceSock = connect(aliceToken);
  await new Promise((r) => aliceSock.on('connect', r));

  const bobSock = connect(bobLogin.body.accessToken);
  await new Promise((r) => bobSock.on('connect', r));
  console.log('    sockets connected');

  const received = [];
  const seenIds = new Set();
  bobSock.on('receive_message', (m) => {
    if (seenIds.has(m.messageId)) return; // server already dedups; test must not double-count
    seenIds.add(m.messageId);
    received.push(m);
    bobSock.emit('msg_ack', { messageId: m.messageId, envelopeId: m.envelopeId });
  });

  const msgIds = [];
  for (let i = 1; i <= 3; i++) {
    const id = uuid();
    msgIds.push(id);
    const sent = await emitAndWait(aliceSock, 'send_message', {
      recipientId: bobReg.body.user._id,
      messageId: id,
      ciphertext: `ciphertext-${i}`,
      iv: 'iv',
      senderDeviceId: 'alice-dev',
      recipientDeviceId: null,
      kdfVersion: 0,
    }, 'msg_sent');
    console.log(`    msg ${i}: seq=${sent.seq} alreadyExisting=${!!sent.alreadyExisting}`);
  }

  // Give bob time to receive + ack all 3 (poll up to 5s).
  const t0 = Date.now();
  while (received.length < 3 && Date.now() - t0 < 5000) {
    await new Promise((r) => setTimeout(r, 100));
  }
  console.log(`    bob received: ${received.length} messages`);

  console.log('\n==> 9. History (alice perspective)');
  const hist = await request(app)
    .get(`/api/messages/history/${bobReg.body.user._id}`)
    .set('Authorization', `Bearer ${aliceToken}`);
  console.log(`    ${hist.status} history=${hist.body.messages?.length} seqs=[${hist.body.messages?.map((m) => m.seq).join(',')}]`);
  const historyOk = hist.body.messages.length === 3 && hist.body.messages.every((m) => m.kdfVersion === 0);

  console.log('\n==> 10. Pending (bob — should be empty after acks)');
  const pending = await request(app).get('/api/messages/pending').set('Authorization', `Bearer ${bobLogin.body.accessToken}`);
  console.log(`    ${pending.status} pending=${pending.body.messages?.length}`);

  console.log('\n==> 11. Dedup: resend msg 1 -> alreadyExisting true, still 3 logical msgs');
  const resend = await emitAndWait(aliceSock, 'send_message', {
    recipientId: bobReg.body.user._id,
    messageId: msgIds[0],
    ciphertext: 'ciphertext-1',
    iv: 'iv',
    senderDeviceId: 'alice-dev',
    recipientDeviceId: null,
    kdfVersion: 0,
  }, 'msg_sent');
  console.log(`    resend: alreadyExisting=${!!resend.alreadyExisting} seq=${resend.seq}`);
  const hist2 = await request(app).get(`/api/messages/history/${bobReg.body.user._id}`).set('Authorization', `Bearer ${aliceToken}`);
  console.log(`    history after resend: ${hist2.body.messages?.length}`);

  console.log('\n==> 12. Revoke alice device (device_revoked emitted to her other sockets)');
  const rev = await request(app)
    .delete(`/api/v1/devices/${myDevices.body.devices[0].deviceId}`)
    .set('Authorization', `Bearer ${aliceToken}`);
  console.log(`    ${rev.status} ${rev.body.message}`);

  aliceSock.close();
  bobSock.close();

  const checks = {
    health: health.status === 200,
    registers: aliceReg.status === 201 && bobReg.status === 201,
    device: devReg.status === 201,
    myDevices: myDevices.body.devices?.length === 1,
    peer: peerOk,
    received: received.length === 3,
    history: historyOk,
    pendingEmpty: pending.body.messages?.length === 0,
    dedup: resend.alreadyExisting === true,
    historyAfterResend: hist2.body.messages?.length === 3,
    revoke: rev.status === 200,
  };
  const passed = Object.values(checks).every(Boolean);

  console.log('\n=== RESULT ===');
  console.log(passed ? '✅ ALL CHECKS PASSED' : '❌ SOME CHECKS FAILED');
  if (!passed) console.log(JSON.stringify(checks, null, 2));
  process.exit(passed ? 0 : 1);
}

run().catch((e) => { console.error('❌ SMOKE TEST ERROR:', e.message); process.exit(1); });
