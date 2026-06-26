const express = require("express");
const admin = require("firebase-admin");
const cors = require("cors");

// Init Firebase Admin bằng service account lấy từ biến môi trường (Render)
const serviceAccount = JSON.parse(process.env.GOOGLE_APPLICATION_CREDENTIALS_JSON);
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});
const db = admin.firestore();
const FieldValue = admin.firestore.FieldValue;
const app = express();
app.use(cors());
app.use(express.json());

// ===== HELPERS =====
function genCode(len = 6) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let s = "";
  for (let i = 0; i < len; i++) s += chars[Math.floor(Math.random() * chars.length)];
  return s;
}

function calcExpire(duration) {
  if (duration.type === "forever") return null;
  const ms = duration.type === "hours"
    ? duration.value * 3600 * 1000
    : duration.value * 24 * 3600 * 1000;
  return admin.firestore.Timestamp.fromMillis(Date.now() + ms);
}

function durationLabel(duration) {
  if (duration.type === "forever") return "VIP";
  if (duration.type === "hours") return `${duration.value}H`;
  return `${duration.value}D`;
}

async function writeLog(action, data) {
  await db.collection("logs").add({ action, ...data, time: FieldValue.serverTimestamp() });
}

// Middleware xác thực admin (kiểm tra Firebase ID token + custom claim role=admin)
async function requireAdmin(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) return res.status(401).json({ error: "Unauthorized" });
  try {
    const token = await admin.auth().verifyIdToken(auth.split(" ")[1]);
    if (token.role !== "admin") return res.status(403).json({ error: "Chỉ admin được thao tác." });
    req.uid = token.uid;
    next();
  } catch {
    res.status(401).json({ error: "Token không hợp lệ." });
  }
}

// Rate limit đơn giản theo IP
async function checkRateLimit(ip, action, limit = 15, windowSec = 60) {
  const ref = db.collection("rate_limits").doc(`${ip}_${action}`);
  await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const now = Date.now();
    if (!snap.exists) { tx.set(ref, { count: 1, windowStart: now }); return; }
    const d = snap.data();
    if (now - d.windowStart > windowSec * 1000) {
      tx.set(ref, { count: 1, windowStart: now });
    } else if (d.count >= limit) {
      throw { status: 429, message: "Quá nhiều request, thử lại sau." };
    } else {
      tx.update(ref, { count: FieldValue.increment(1) });
    }
  });
}

// ===== 1. CREATE KEY =====
app.post("/createKey", requireAdmin, async (req, res) => {
  const { duration, maxDevices, notes } = req.body;
  if (!duration?.type) return res.status(400).json({ error: "Thiếu thông tin thời hạn." });
  const key = `ZWEAK-${durationLabel(duration)}-${genCode(6)}`;
  await db.collection("keys").doc(key).set({
    key, status: "inactive", createdAt: FieldValue.serverTimestamp(),
    activatedAt: null, durationType: duration.type, durationValue: duration.value || null,
    expireAt: null, maxDevices: maxDevices || 1, currentDevices: 0,
    devices: [], bannedReason: null, createdBy: req.uid, notes: notes || ""
  });
  await writeLog("create_key", { key, by: req.uid });
  res.json({ success: true, key });
});

// ===== 2. ACTIVATE KEY =====
app.post("/activateKey", async (req, res) => {
  const { key, deviceId } = req.body;
  const ip = req.ip || "unknown";
  if (!key || !deviceId) return res.status(400).json({ error: "Thiếu key hoặc deviceId." });
  try { await checkRateLimit(ip, "activate"); }
  catch (e) { return res.status(e.status || 500).json({ error: e.message }); }

  const ref = db.collection("keys").doc(key);
  try {
    const result = await db.runTransaction(async (tx) => {
      const snap = await tx.get(ref);
      if (!snap.exists) throw { status: 404, message: "Key không hợp lệ." };
      const k = snap.data();
      if (k.status === "banned") throw { status: 403, message: "Key đã bị khóa do phát hiện chia sẻ trái phép." };
      if (k.status === "active" && k.expireAt && k.expireAt.toMillis() < Date.now()) {
        tx.update(ref, { status: "expired" });
        throw { status: 403, message: "Key đã hết hạn." };
      }
      const devices = k.devices || [];
      const already = devices.find(d => d.deviceId === deviceId);
      if (already) return { success: true, key, expireAt: k.expireAt?.toMillis() || null, status: k.status };
      if (k.status === "active" && devices.length >= k.maxDevices) {
        tx.update(ref, { status: "banned", bannedReason: "Phát hiện chia sẻ key vượt quá số thiết bị cho phép", kickAt: FieldValue.serverTimestamp() });
        tx.create(db.collection("logs").doc(), { action: "auto_ban_share", key, deviceId, ip, time: FieldValue.serverTimestamp() });
        throw { status: 403, message: "Key đã bị khóa do phát hiện chia sẻ trái phép." };
      }
      const isFirst = devices.length === 0;
      const expireAt = isFirst ? calcExpire({ type: k.durationType, value: k.durationValue }) : k.expireAt;
      tx.update(ref, {
        status: "active", activatedAt: k.activatedAt || FieldValue.serverTimestamp(),
        expireAt, currentDevices: devices.length + 1,
        ownerDevice: k.ownerDevice || deviceId,
        devices: FieldValue.arrayUnion({ deviceId, ip, activatedAt: Date.now() })
      });
      tx.create(db.collection("logs").doc(), { action: "activate_key", key, deviceId, ip, time: FieldValue.serverTimestamp() });
      return { success: true, key, expireAt: expireAt?.toMillis() || null, status: "active" };
    });
    res.json(result);
  } catch (e) { res.status(e.status || 500).json({ error: e.message }); }
});

// ===== 3. VERIFY KEY =====
app.post("/verifyKey", async (req, res) => {
  const { key, deviceId } = req.body;
  const snap = await db.collection("keys").doc(key).get();
  if (!snap.exists) return res.json({ valid: false, reason: "not_found" });
  const k = snap.data();
  if (k.status === "banned") return res.json({ valid: false, reason: "banned" });
  if (!(k.devices || []).find(d => d.deviceId === deviceId)) return res.json({ valid: false, reason: "device_not_registered" });
  if (k.expireAt && k.expireAt.toMillis() < Date.now()) {
    await db.collection("keys").doc(key).update({ status: "expired" });
    return res.json({ valid: false, reason: "expired" });
  }
  res.json({ valid: true, expireAt: k.expireAt?.toMillis() || null });
});

// ===== 4. BAN KEY =====
app.post("/banKey", requireAdmin, async (req, res) => {
  const { key, reason } = req.body;
  await db.collection("keys").doc(key).update({ status: "banned", bannedReason: reason || "Bị khóa bởi admin" });
  await writeLog("ban_key", { key, by: req.uid, reason });
  res.json({ success: true });
});

// ===== 5. UNBAN KEY =====
app.post("/unbanKey", requireAdmin, async (req, res) => {
  const { key } = req.body;
  await db.collection("keys").doc(key).update({ status: "active", bannedReason: null });
  await writeLog("unban_key", { key, by: req.uid });
  res.json({ success: true });
});

// ===== 6. DELETE KEY =====
app.post("/deleteKey", requireAdmin, async (req, res) => {
  const { key } = req.body;
  await db.collection("keys").doc(key).delete();
  await writeLog("delete_key", { key, by: req.uid });
  res.json({ success: true });
});

// ===== 7. RESET DEVICE =====
app.post("/resetDevice", requireAdmin, async (req, res) => {
  const { key } = req.body;
  await db.collection("keys").doc(key).update({ devices: [], currentDevices: 0, ownerDevice: null });
  await writeLog("reset_device", { key, by: req.uid });
  res.json({ success: true });
});

// ===== 8. EXTEND KEY =====
app.post("/extendKey", requireAdmin, async (req, res) => {
  const { key, duration } = req.body;
  const ref = db.collection("keys").doc(key);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: "Key không tồn tại." });
  const k = snap.data();
  const base = k.expireAt?.toMillis() > Date.now() ? k.expireAt.toMillis() : Date.now();
  const addMs = duration.type === "forever" ? null : duration.type === "hours" ? duration.value * 3600000 : duration.value * 86400000;
  const newExpire = addMs === null ? null : admin.firestore.Timestamp.fromMillis(base + addMs);
  await ref.update({ expireAt: newExpire, status: "active" });
  await writeLog("extend_key", { key, by: req.uid, duration });
  res.json({ success: true });
});

// ===== 9. EDIT MAX DEVICES =====
app.post("/editMaxDevices", requireAdmin, async (req, res) => {
  const { key, maxDevices } = req.body;
  await db.collection("keys").doc(key).update({ maxDevices });
  await writeLog("edit_max_devices", { key, by: req.uid, maxDevices });
  res.json({ success: true });
});

// ===== 10. SET ADMIN ROLE =====
app.post("/setAdminRole", requireAdmin, async (req, res) => {
  const SUPER_ADMIN = process.env.SUPER_ADMIN_UID;
  if (req.uid !== SUPER_ADMIN) return res.status(403).json({ error: "Không có quyền." });
  await admin.auth().setCustomUserClaims(req.body.uid, { role: "admin" });
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
