const request = require('supertest');
const mongoose = require('mongoose');
const User = require('../src/models/User');
const { app, server } = require('../src/index');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();
  process.env.MONGO_URI = uri;
  await mongoose.disconnect();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });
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

async function getFriendsDoc(userId) {
  return User.findById(userId).lean();
}

describe('Users API — atomic friendship operations', () => {
  it('sends a friend request to both sides', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const res = await request(app)
      .post(`/api/users/request/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(200);

    const aliceDoc = await getFriendsDoc(a.user._id);
    const bobDoc = await getFriendsDoc(b.user._id);

    const aliceEntry = aliceDoc.friends.find((f) => f.userId.toString() === b.user._id);
    const bobEntry = bobDoc.friends.find((f) => f.userId.toString() === a.user._id);

    expect(aliceEntry.status).toBe('pending');
    expect(aliceEntry.initiator).toBe(true);
    expect(bobEntry.status).toBe('pending');
    expect(bobEntry.initiator).toBe(false);
  });

  it('rejects sending a request to yourself', async () => {
    const a = await registerUser('alice');
    const res = await request(app)
      .post(`/api/users/request/${a.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(400);
  });

  it('rejects duplicate requests', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    await request(app)
      .post(`/api/users/request/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);

    const res = await request(app)
      .post(`/api/users/request/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(409);
  });

  it('accepts a friend request on both sides', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    await request(app)
      .post(`/api/users/request/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);

    const res = await request(app)
      .post(`/api/users/accept/${a.user._id}`)
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(res.statusCode).toBe(200);

    const aliceDoc = await getFriendsDoc(a.user._id);
    const bobDoc = await getFriendsDoc(b.user._id);
    expect(aliceDoc.friends.find((f) => f.userId.toString() === b.user._id).status).toBe('accepted');
    expect(bobDoc.friends.find((f) => f.userId.toString() === a.user._id).status).toBe('accepted');
  });

  it('fails to accept a non-existent request', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    const res = await request(app)
      .post(`/api/users/accept/${a.user._id}`)
      .set('Authorization', `Bearer ${b.accessToken}`);
    expect(res.statusCode).toBe(404);
  });

  it('removes a friend from both sides', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    await request(app)
      .post(`/api/users/request/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    await request(app)
      .post(`/api/users/accept/${a.user._id}`)
      .set('Authorization', `Bearer ${b.accessToken}`);

    const res = await request(app)
      .delete(`/api/users/friend/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(200);

    const aliceDoc = await getFriendsDoc(a.user._id);
    const bobDoc = await getFriendsDoc(b.user._id);
    expect(aliceDoc.friends.some((f) => f.userId.toString() === b.user._id)).toBe(false);
    expect(bobDoc.friends.some((f) => f.userId.toString() === a.user._id)).toBe(false);
  });

  it('rejects/unfriend is idempotent when other side is missing', async () => {
    const a = await registerUser('alice');
    const b = await registerUser('bob');

    // Directly delete bob, then try to unfriend him — should still succeed locally.
    await User.findByIdAndDelete(b.user._id);

    const res = await request(app)
      .delete(`/api/users/friend/${b.user._id}`)
      .set('Authorization', `Bearer ${a.accessToken}`);
    expect(res.statusCode).toBe(200);
  });
});
