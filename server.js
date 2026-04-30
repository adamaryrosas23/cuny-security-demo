require("dotenv").config();

const express = require("express");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");
const app = express();

/* ============================================================
   CONFIG
============================================================ */
const MONGO_URI = process.env.MONGO_URI || "mongodb://localhost:27017/cuny-security-demo";
const JWT_SECRET = process.env.JWT_SECRET || "supersecretjwtkey";

mongoose.connect(MONGO_URI)
  .then(() => console.log("MongoDB connected"))
  .catch(err => console.error("Mongo error:", err));

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

/* ============================================================
   RESEND EMAIL (OTP)
============================================================ */
const { Resend } = require("resend");
const resend = new Resend(process.env.RESEND_API_KEY);

async function sendOTPEmail(to, otp) {
  try {
    await resend.emails.send({
      from: "security@resend.dev",   // ✔ allowed in testing mode
      to,                            // ✔ must match your Resend account email
      subject: "Your One-Time Verification Code",
      html: `
        <p>Your verification code is:</p>
        <h2 style="letter-spacing:4px;">${otp}</h2>
        <p>This code expires in 5 minutes.</p>
      `
    });
    return true;
  } catch (err) {
    console.error("Resend OTP error:", err);
    return false;
  }
}


/* ============================================================
   MODELS
============================================================ */
const userSchema = new mongoose.Schema({
  fullName: String,
  email: { type: String, unique: true },
  password: String,
  fingerprint: String,
  lastLocation: {
    city: String,
    region: String,
    country: String,
    latitude: Number,
    longitude: Number
  },
  mfaEnabled: { type: Boolean, default: true },
  tempOTP: String,
  tempToken: String,
  otpExpires: Date
});

const loginEventSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User" },
  timestamp: { type: Date, default: Date.now },
  location: {
    city: String,
    region: String,
    country: String,
    latitude: Number,
    longitude: Number
  },
  fpMatch: Boolean,
  geoScore: Number,
  geoRisk: String,
  mfaRequired: Boolean
});

const User = mongoose.model("User", userSchema);
const LoginEvent = mongoose.model("LoginEvent", loginEventSchema);

/* ============================================================
   HELPERS
============================================================ */
function hashFingerprint(fp) {
  return crypto.createHash("sha256").update(fp).digest("hex");
}

function computeGeoRisk(lastLocation, currentLocation) {
  if (!lastLocation || !currentLocation) return 100;

  const latDiff = Math.abs(lastLocation.latitude - currentLocation.latitude);
  const lonDiff = Math.abs(lastLocation.longitude - currentLocation.longitude);

  return Math.min(100, (latDiff + lonDiff) * 100);
}

function geoRiskLabel(score) {
  if (score < 30) return "Normal";
  if (score < 70) return "Elevated";
  return "High";
}

function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

/* ============================================================
   AUTH MIDDLEWARE
============================================================ */
function authMiddleware(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;

  if (!token) return res.status(401).json({ error: "No token" });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

/* ============================================================
   REGISTER
============================================================ */
app.post("/api/register", async (req, res) => {
  try {
    const { fullName, email, password } = req.body;

    const exists = await User.findOne({ email });
    if (exists) return res.json({ status: "error", message: "Email already exists" });

    const hashed = await bcrypt.hash(password, 10);

    await User.create({
      fullName,
      email,
      password: hashed,
      mfaEnabled: true
    });

    res.json({ status: "ok" });
  } catch {
    res.json({ status: "error" });
  }
});

/* ============================================================
   LOGIN (Triggers MFA)
============================================================ */
app.post("/api/login", async (req, res) => {
  try {
    const { email, password, fingerprint, location } = req.body;

    const user = await User.findOne({ email });
    if (!user) return res.json({ status: "error" });

    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.json({ status: "error" });

    // MFA enabled → send OTP
    if (user.mfaEnabled) {
      const otp = generateOTP();

      user.tempOTP = otp;
      user.tempToken = crypto.randomBytes(20).toString("hex");
      user.otpExpires = Date.now() + 5 * 60 * 1000;
      await user.save();

      const sent = await sendOTPEmail(email, otp);
      if (!sent) {
        return res.json({ status: "error", message: "Failed to send OTP" });
      }

      return res.json({
        status: "mfa_required",
        token: user.tempToken
      });
    }

    // No MFA → normal login
    user.fingerprint = hashFingerprint(fingerprint);
    user.lastLocation = location;
    await user.save();

    const authToken = jwt.sign({ userId: user._id }, JWT_SECRET);

    await LoginEvent.create({
      userId: user._id,
      location,
      fpMatch: true,
      geoScore: 0,
      geoRisk: "Normal",
      mfaRequired: false
    });

    res.json({ status: "ok", token: authToken });

  } catch (err) {
    console.error("Login error:", err);
    res.json({ status: "error" });
  }
});

/* ============================================================
   MFA VERIFY
============================================================ */
app.post("/api/mfa-verify", async (req, res) => {
  try {
    const { token, code, fingerprint, location } = req.body;

    const user = await User.findOne({ tempToken: token });
    if (!user) return res.json({ status: "error" });

    if (Date.now() > user.otpExpires) {
      user.tempOTP = null;
      user.tempToken = null;
      await user.save();
      return res.json({ status: "error", message: "OTP expired" });
    }

    if (user.tempOTP !== code) {
      return res.json({ status: "error" });
    }

    // OTP valid → finalize login
    user.fingerprint = hashFingerprint(fingerprint);
    user.lastLocation = location;
    user.tempOTP = null;
    user.tempToken = null;
    user.otpExpires = null;
    await user.save();

    const authToken = jwt.sign({ userId: user._id }, JWT_SECRET);

    await LoginEvent.create({
      userId: user._id,
      location,
      fpMatch: true,
      geoScore: 0,
      geoRisk: "Normal",
      mfaRequired: true
    });

    res.json({ status: "ok", token: authToken });

  } catch {
    res.json({ status: "error" });
  }
});

/* ============================================================
   SESSION VERIFY
============================================================ */
app.post("/api/verify-session", authMiddleware, async (req, res) => {
  try {
    const { fingerprint, location } = req.body;

    const user = await User.findById(req.userId);
    if (!user) return res.json({ valid: false });

    const fpMatch = hashFingerprint(fingerprint) === user.fingerprint;
    const geoScore = computeGeoRisk(user.lastLocation, location);

    res.json({
      valid: fpMatch && geoScore < 70,
      fpMatch,
      geoScore,
      geoRisk: geoRiskLabel(geoScore)
    });

  } catch {
    res.json({ valid: false });
  }
});

/* ============================================================
   USER INFO
============================================================ */
app.get("/api/user-info", authMiddleware, async (req, res) => {
  const user = await User.findById(req.userId).lean();
  res.json(user);
});

/* ============================================================
   LOGIN HISTORY
============================================================ */
app.get("/api/login-history", authMiddleware, async (req, res) => {
  const events = await LoginEvent.find({ userId: req.userId })
    .sort({ timestamp: -1 })
    .lean();

  res.json(events);
});

/* ============================================================
   START SERVER
============================================================ */
const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log("Server running on port", PORT));
