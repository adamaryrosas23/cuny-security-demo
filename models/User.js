const mongoose = require("mongoose");

const userSchema = new mongoose.Schema({
  username: { type: String, unique: true },
  passwordHash: String,
  fingerprint: String,
  lastLocation: {
    city: String,
    region: String,
    country: String
  },
  otpOnly: { type: Boolean, default: false },
  tempOTP: String
});

module.exports = mongoose.model("User", userSchema);
