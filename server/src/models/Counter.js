const mongoose = require('mongoose');
const { Schema } = mongoose;

/**
 * Counter — per-conversation monotonic sequence allocation.
 *
 * _id is the conversationId (sorted sender/recipient pair). $inc is a single
 * atomic op, so concurrent sends get distinct, strictly increasing seq values.
 */
const CounterSchema = new Schema({
  _id: {
    type: String,
    required: true, // conversationId
  },
  value: {
    type: Number,
    default: 0,
  },
});

module.exports = mongoose.model('Counter', CounterSchema);
