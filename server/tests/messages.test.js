const request = require('supertest');
const mongoose = require('mongoose');
const LogicalMessage = require('../src/models/LogicalMessage');
const MessageEnvelope = require('../src/models/MessageEnvelope');
const Counter = require('../src/models/Counter');
const { app, server, io } = require('../src/index');
const { initializeGateway } = require('../src/socket/gateway');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');
const { connectClient } = require('./helpers/socket-client');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();
  process.env.MONGO_URI = uri;
  await mongoose.disconnect();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });

  // Tests import src/index.js without calling start(), so the gateway is not
  // attached and the server is not listening. Initialize + listen on IPv4 so
  // the socket.io client (127.0.0.1) can reach it.
  initializeGateway(io);
  await new Promise((resolve) => server.listen(process.env.PORT, '127.0.0.1', resolve));
});

afterAll(async () => {
  await mongoose.disconnect();
  await stopMongo();
  server.close();
});

beforeEach(async () => {
  const collections = mongoose.connection.collections;
  for (const key in collections) {
    const collection = collections[key];
    await collection.deleteMany();
  }
});

async function registerUser(username) {
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
  });
  return { user: res.body.user, accessToken: res.body.accessToken };
}

describe('Messages API & Socket — ordering, dedup, persist-then-relay', () => {
  it('allocates strictly increasing seq per conversation', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const send = (messageId) =>
      new Promise((resolve, reject) => {
        const socketA = connectClient(process.env.PORT, a.accessToken);
        socketA.emit('send_message', {
          recipientId: b.user._id,
          messageId,
          ciphertext: 'ct1',
          iv: 'iv1',
        });
        socketA.on('msg_sent', (d) => { socketA.close(); resolve(d); });
        socketA.on('error_message', (e) => { socketA.close(); reject(e); });
      });

    const s1 = await send('11111111-1111-4111-8111-111111111111');
    const s2 = await send('22222222-2222-4222-8222-222222222222');

    expect(s1.seq).toBe(1);
    expect(s2.seq).toBe(2);
  });

  it('dedups identical messageId: one logical message, no error on resend', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';

    const sendOnce = () =>
      new Promise((resolve) => {
        const socketA = connectClient(process.env.PORT, a.accessToken);
        socketA.emit('send_message', { recipientId: b.user._id, messageId: id, ciphertext: 'ct', iv: 'iv' });
        socketA.on('msg_sent', () => { socketA.close(); resolve(); });
        socketA.on('error_message', () => { socketA.close(); resolve(); });
      });

    await sendOnce();
    await sendOnce();

    const logicalCount = await LogicalMessage.countDocuments({ _id: id });
    expect(logicalCount).toBe(1);
    const envelopeCount = await MessageEnvelope.countDocuments({ messageId: id });
    expect(envelopeCount).toBe(1);
  });

  it('rejects malformed messageId', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const res = await new Promise((resolve) => {
      const socketA = connectClient(process.env.PORT, a.accessToken);
      socketA.emit('send_message', { recipientId: b.user._id, messageId: 'not-a-uuid', ciphertext: 'ct', iv: 'iv' });
      socketA.on('error_message', (e) => { socketA.close(); resolve(e); });
    });

    expect(res.error).toMatch(/Invalid messageId/);
  });

  it('persists before relaying (offline recipient → message queued)', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const msgId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const socketA = connectClient(process.env.PORT, a.accessToken);
    const sent = new Promise((resolve) => socketA.on('msg_sent', resolve));
    socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, ciphertext: 'ct', iv: 'iv' });
    await sent;
    socketA.close();

    // Offline recipient → envelope queued.
    const envelope = await MessageEnvelope.findOne({ messageId: msgId }).lean();
    expect(envelope.status).toBe('QUEUED');

    // Pending endpoint returns it to the recipient.
    const pending = await request(app)
      .get('/api/messages/pending')
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.body.messages.length).toBe(1);
    expect(pending.body.messages[0].messageId).toBe(msgId);
    expect(pending.body.messages[0].seq).toBe(1);
  });

  it('ack marks DELIVERED and stops it from re-flushing', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const msgId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const socketA = connectClient(process.env.PORT, a.accessToken);
    await new Promise((resolve) => {
      socketA.on('msg_sent', resolve);
      socketA.emit('send_message', { recipientId: b.user._id, messageId: msgId, ciphertext: 'ct', iv: 'iv' });
    });
    socketA.close();

    // Recipient acks.
    const socketB = connectClient(process.env.PORT, b.accessToken);
    await new Promise((resolve) => {
      socketB.on('connect', () => {
        // Wait a tick so the server's connection handler is fully registered.
        setTimeout(() => { socketB.emit('msg_ack', { messageId: msgId }); resolve(); }, 200);
      });
    });
    // Allow the ack round-trip to complete.
    await new Promise((r) => setTimeout(r, 300));
    socketB.close();

    const envelope = await MessageEnvelope.findOne({ messageId: msgId }).lean();
    expect(envelope.status).toBe('DELIVERED');
    expect(envelope.deliveredAt).toBeInstanceOf(Date);

    // No longer returned by pending.
    const pending = await request(app)
      .get('/api/messages/pending')
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(pending.body.messages.length).toBe(0);
  });

  it('history returns ordered messages with seq', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const socketA = connectClient(process.env.PORT, a.accessToken);
    const send = (id, ct) =>
      new Promise((resolve) => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: id, ciphertext: ct, iv: 'iv' });
        socketA.on('msg_sent', resolve);
      });
    await send('dddddddd-dddd-4ddd-8ddd-dddddddddddd', 'ct1');
    await send('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', 'ct2');
    socketA.close();

    const hist = await request(app)
      .get(`/api/messages/history/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);

    expect(hist.body.messages.length).toBe(2);
    expect(hist.body.messages.map((m) => m.seq)).toEqual([1, 2]);
    expect(hist.body.messages[0].ciphertext).toBe('ct1');
  });

  it('bulk ack via REST marks multiple envelopes DELIVERED', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const validIds = [
      '99999999-0000-4000-8000-000000000001',
      '99999999-0000-4000-8000-000000000002',
      '99999999-0000-4000-8000-000000000003',
    ];

    const socketA = connectClient(process.env.PORT, a.accessToken);
    for (const id of validIds) {
      await new Promise((resolve) => {
        socketA.emit('send_message', { recipientId: b.user._id, messageId: id, ciphertext: 'ct', iv: 'iv' });
        socketA.on('msg_sent', resolve);
      });
    }
    socketA.close();

    const ack = await request(app)
      .post('/api/messages/ack')
      .set('Authorization', `Bearer ${b.accessToken}`)
      .send({ messageIds: validIds });
    expect(ack.statusCode).toBe(200);

    const delivered = await MessageEnvelope.countDocuments({
      messageId: { $in: validIds },
      status: 'DELIVERED',
    });
    expect(delivered).toBe(3);
  });

  it('rejects ack with too many messageIds (>200)', async () => {
    const b = await registerUser('bob');
    const big = Array.from({ length: 201 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`);
    const res = await request(app)
      .post('/api/messages/ack')
      .set('Authorization', `Bearer ${b.accessToken}`)
      .send({ messageIds: big });
    expect(res.statusCode).toBe(400);
  });
});
