const express = require('express');
const router = express.Router();
const authenticate = require('../middleware/authenticate');
const User = require('../models/User');
const { runInTransaction } = require('../utils/transaction');

/**
 * GET /api/users/search?q=<username>
 * Search for users by username prefix (for sending friend requests).
 */
router.get('/search', authenticate, async (req, res) => {
  try {
    const { q } = req.query;
    if (!q || q.trim().length < 1) {
      return res.json({ users: [] });
    }

    // Escape special regex chars to prevent injection / crashes
    const escaped = q.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

    const users = await User.find(
      {
        _id: { $ne: req.user.userId },
        username: { $regex: escaped, $options: 'i' },
      },
      'username createdAt'
    )
      .limit(10)
      .sort({ username: 1 });

    res.json({ users });
  } catch (error) {
    console.error('User search error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/users/friends
 * Returns the current user's accepted friends (contacts).
 */
router.get('/friends', authenticate, async (req, res) => {
  try {
    const me = await User.findById(req.user.userId).populate(
      'friends.userId',
      'username lastSeenAt createdAt'
    );

    if (!me) return res.status(404).json({ error: 'User not found.' });

    const friends = me.friends
      .filter((f) => f.status === 'accepted' && f.userId)
      .map((f) => {
        const u = f.userId;
        return typeof u.toObject === 'function' ? u.toObject() : u;
      });

    res.json({ users: friends });
  } catch (error) {
    console.error('Friends list error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * GET /api/users/requests
 * Returns incoming pending friend requests.
 */
router.get('/requests', authenticate, async (req, res) => {
  try {
    const me = await User.findById(req.user.userId).populate(
      'friends.userId',
      'username createdAt'
    );

    if (!me) return res.status(404).json({ error: 'User not found.' });

    // Incoming requests: status=pending AND initiator=false (they sent to me)
    const incoming = me.friends
      .filter((f) => f.status === 'pending' && !f.initiator)
      .map((f) => ({
        _id: f.userId._id || f.userId,
        username: f.userId.username,
        createdAt: f.userId.createdAt,
        friendEntryId: f._id,
      }));

    res.json({ requests: incoming });
  } catch (error) {
    console.error('Requests list error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/users/request/:targetUserId
 * Send a friend request to another user.
 *
 * Atomic: both the sender's and target's friends lists are mutated inside a
 * single multi-document transaction. If either save fails, the whole operation
 * rolls back — no orphaned one-sided requests.
 */
router.post('/request/:targetUserId', authenticate, async (req, res) => {
  try {
    const senderId = req.user.userId;
    const { targetUserId } = req.params;

    if (senderId === targetUserId) {
      return res.status(400).json({ error: 'Cannot send friend request to yourself.' });
    }

    await runInTransaction(async (session) => {
      const [sender, target] = await Promise.all([
        User.findById(senderId).session(session),
        User.findById(targetUserId).session(session),
      ]);

      if (!target) {
        const err = new Error('User not found.');
        err.status = 404;
        throw err;
      }

      // Check if already friends or request already sent
      const alreadyExists = sender.friends.some(
        (f) => f.userId.toString() === targetUserId
      );
      if (alreadyExists) {
        const err = new Error('Friend request already sent or already friends.');
        err.status = 409;
        throw err;
      }

      // Add to sender's friends list as initiator+pending
      sender.friends.push({ userId: targetUserId, status: 'pending', initiator: true });

      // Add to target's friends list as non-initiator+pending
      target.friends.push({ userId: senderId, status: 'pending', initiator: false });

      // Serialize saves on the same session — concurrent writes to one session
      // can desync MongoDB's transaction number (auth.test passes because it
      // runs sequentially; concurrent requests here hit "transaction number
      // does not match any in-progress transactions").
      await sender.save({ session });
      await target.save({ session });
    });

    res.json({ message: 'Friend request sent.' });
  } catch (error) {
    if (error.status) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Send request error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * POST /api/users/accept/:requesterId
 * Accept a pending friend request from requesterId.
 *
 * Atomic: both sides are updated inside one transaction.
 */
router.post('/accept/:requesterId', authenticate, async (req, res) => {
  try {
    const myId = req.user.userId;
    const { requesterId } = req.params;

    await runInTransaction(async (session) => {
      const [me, requester] = await Promise.all([
        User.findById(myId).session(session),
        User.findById(requesterId).session(session),
      ]);

      if (!requester) {
        const err = new Error('User not found.');
        err.status = 404;
        throw err;
      }

      // Update status on both sides
      const myEntry = me.friends.find((f) => f.userId.toString() === requesterId);
      const theirEntry = requester.friends.find((f) => f.userId.toString() === myId);

      if (!myEntry || myEntry.status !== 'pending') {
        const err = new Error('Friend request not found.');
        err.status = 404;
        throw err;
      }

      myEntry.status = 'accepted';
      if (theirEntry) theirEntry.status = 'accepted';

      // Serialize saves on the same transaction session (see request handler).
      await me.save({ session });
      await requester.save({ session });
    });

    res.json({ message: 'Friend request accepted.' });
  } catch (error) {
    if (error.status) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Accept request error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * DELETE /api/users/request/:targetUserId
 * Reject or cancel a friend request.
 *
 * Atomic: both sides are updated inside one transaction.
 */
router.delete('/request/:targetUserId', authenticate, async (req, res) => {
  try {
    const myId = req.user.userId;
    const { targetUserId } = req.params;

    await runInTransaction(async (session) => {
      const [me, other] = await Promise.all([
        User.findById(myId).session(session),
        User.findById(targetUserId).session(session),
      ]);

      if (me) {
        me.friends = me.friends.filter((f) => f.userId.toString() !== targetUserId);
        await me.save({ session });
      }
      if (other) {
        other.friends = other.friends.filter((f) => f.userId.toString() !== myId);
        await other.save({ session });
      }
    });

    res.json({ message: 'Request removed.' });
  } catch (error) {
    if (error.status) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Remove request error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

/**
 * DELETE /api/users/friend/:friendId
 * Remove an accepted friend from both sides (unilateral unfriend).
 *
 * Atomic: both sides are updated inside one transaction.
 */
router.delete('/friend/:friendId', authenticate, async (req, res) => {
  try {
    const myId = req.user.userId;
    const { friendId } = req.params;

    if (myId === friendId) {
      return res.status(400).json({ error: 'Cannot remove yourself.' });
    }

    await runInTransaction(async (session) => {
      const [me, other] = await Promise.all([
        User.findById(myId).session(session),
        User.findById(friendId).session(session),
      ]);

      if (!me) {
        const err = new Error('User not found.');
        err.status = 404;
        throw err;
      }

      me.friends = me.friends.filter((f) => f.userId.toString() !== friendId);
      await me.save({ session });

      if (other) {
        other.friends = other.friends.filter((f) => f.userId.toString() !== myId);
        await other.save({ session });
      }
    });

    res.json({ message: 'Friend removed.' });
  } catch (error) {
    if (error.status) {
      return res.status(error.status).json({ error: error.message });
    }
    console.error('Remove friend error:', error);
    res.status(500).json({ error: 'Internal server error.' });
  }
});

module.exports = router;
