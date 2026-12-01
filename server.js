// Key server: key 6 giờ / 1 ngày / 3 ngày / 7 ngày / 30 ngày, lưu online trên Firebase Realtime Database.
// - Thời hạn key bắt đầu tính từ lần đầu kích hoạt.
// - Mỗi key có số thiết bị tối đa (mặc định 1). Muốn sang thiết bị mới phải reset key.
// - Đóng băng tất cả key / từng key (thời gian ngừng đếm), bù thêm giờ cho tất cả / từng key.
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const admin = require('firebase-admin');

const PORT = process.env.PORT || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const DB_URL = process.env.FIREBASE_DB_URL;
const SA_JSON = process.env.FIREBASE_SERVICE_ACCOUNT;
const MAX_RESETS = parseInt(process.env.MAX_RESETS || '3', 10); // số lần user tự reset thiết bị / key

if (!ADMIN_PASSWORD || !DB_URL || !SA_JSON) {
  console.error('Thiếu biến môi trường: ADMIN_PASSWORD, FIREBASE_DB_URL, FIREBASE_SERVICE_ACCOUNT');
  process.exit(1);
}

admin.initializeApp({
  credential: admin.credential.cert(JSON.parse(SA_JSON)),
  databaseURL: DB_URL,
});
const db = admin.database();

const H = 3600 * 1000;
const D = 24 * H;
// Các gói thời hạn. 'perm' = vĩnh viễn (không có hạn, không tự xóa).
const DURATIONS = {
  '30m': H / 2,
  '1h': H,
  '3h': 3 * H,
  '6h': 6 * H,
  '1d': D,
  '3d': 3 * D,
  '7d': 7 * D,
  '10d': 10 * D,
  '15d': 15 * D,
  '30d': 30 * D,
  '3m': 90 * D,
  '6m': 180 * D,
  '1y': 365 * D,
};
function validDuration(d) {
  return d === 'perm' || Object.prototype.hasOwnProperty.call(DURATIONS, d);
}
// Key hết hạn bao lâu thì xóa hẳn (giờ). Mặc định 0 = xóa ngay khi phát hiện.
const EXPIRED_GRACE_MS = Math.max(parseFloat(process.env.EXPIRED_DELETE_HOURS || '0'), 0) * H;

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function genKey() {
  const bytes = crypto.randomBytes(16);
  let s = '';
  for (let i = 0; i < 16; i++) {
    s += ALPHABET[bytes[i] % ALPHABET.length];
    if (i % 4 === 3 && i < 15) s += '-';
  }
  return s;
}

function normKey(k) {
  return String(k || '').trim().toUpperCase();
}
function validKeyFormat(k) {
  return /^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/.test(k);
}
function validDevice(d) {
  return typeof d === 'string' && d.length >= 4 && d.length <= 200;
}
// Danh sách thiết bị của key (tương thích key cũ chỉ có deviceId)
function devicesOf(k) {
  if (Array.isArray(k.devices)) return k.devices.filter(Boolean);
  if (k.devices && typeof k.devices === 'object') return Object.values(k.devices).filter(Boolean);
  return k.deviceId ? [k.deviceId] : [];
}
function maxDev(k) {
  return k.maxDevices > 0 ? k.maxDevices : 1;
}

async function getFreeze() {
  const v = (await db.ref('config/freeze').once('value')).val();
  return v && v.since ? v : null;
}

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '10kb' }));

// Trang web: tự tìm file trong thư mục public, nếu không có thì tìm ngay thư mục ngoài cùng
function pageFile(name) {
  const inPublic = path.join(__dirname, 'public', name);
  return fs.existsSync(inPublic) ? inPublic : path.join(__dirname, name);
}
app.get('/', (req, res) => res.sendFile(pageFile('index.html')));
app.get('/index.html', (req, res) => res.sendFile(pageFile('index.html')));
app.get(['/get', '/get.html'], (req, res) => res.sendFile(pageFile('get.html')));
app.get(['/claim', '/claim.html'], (req, res) => res.sendFile(pageFile('claim.html')));
app.get('/admin.html', (req, res) => res.sendFile(pageFile('admin.html')));

// Rate limit đơn giản theo IP
const hits = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const id = req.ip + req.path;
    const now = Date.now();
    const rec = hits.get(id) || { n: 0, t: now };
    if (now - rec.t > windowMs) { rec.n = 0; rec.t = now; }
    rec.n++;
    hits.set(id, rec);
    if (rec.n > max) return res.status(429).json({ ok: false, message: 'Thao tác quá nhanh, thử lại sau.' });
    next();
  };
}
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of hits) if (now - v.t > 10 * 60 * 1000) hits.delete(k);
}, 5 * 60 * 1000).unref();

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}
function adminAuth(req, res, next) {
  if (!safeEqual(req.get('x-admin-token') || '', ADMIN_PASSWORD)) {
    return res.status(401).json({ ok: false, message: 'Sai mật khẩu admin' });
  }
  next();
}

function publicInfo(k, now, freeze) {
  const expired = k.expiresAt ? now > k.expiresAt : false;
  const devs = devicesOf(k);
  return {
    duration: k.duration,
    activated: !!k.activatedAt,
    expiresAt: k.expiresAt || null,
    permanent: k.duration === 'perm',
    remainingMs: k.duration === 'perm' ? null : (k.expiresAt ? Math.max(0, k.expiresAt - now) : DURATIONS[k.duration]),
    expired,
    banned: k.status === 'banned',
    frozen: !!(freeze || k.frozenAt),
    maintenance: !!freeze,
    deviceBound: devs.length > 0,
    devices: devs.length,
    maxDevices: maxDev(k),
    resetsLeft: Math.max(0, MAX_RESETS - (k.resetCount || 0)),
  };
}

// ===== API cho app/tool của bạn gọi =====
// POST /api/verify {key, deviceId}
app.post('/api/verify', rateLimit(60, 60 * 1000), async (req, res) => {
  const key = normKey(req.body.key);
  const deviceId = req.body.deviceId;
  if (!validKeyFormat(key) || !validDevice(deviceId)) {
    return res.json({ ok: false, code: 'BAD_REQUEST', message: 'Key hoặc deviceId không hợp lệ' });
  }
  const now = Date.now();
  let result = { ok: false, code: 'NOT_FOUND', message: 'Key không tồn tại' };
  try {
    const freeze = await getFreeze();
    await db.ref('keys/' + key).transaction((cur) => {
      if (cur === null) { result = { ok: false, code: 'NOT_FOUND', message: 'Key không tồn tại' }; return null; }
      if (cur.status === 'banned') { result = { ok: false, code: 'BANNED', message: 'Key đã bị khóa' }; return; }
      if (freeze) {
        result = { ok: false, code: 'MAINTENANCE', message: 'Hệ thống đang bảo trì, thời gian key được tạm dừng. Vui lòng quay lại sau.' };
        return;
      }
      if (cur.frozenAt) {
        result = { ok: false, code: 'FROZEN', message: 'Key đang được tạm dừng (thời gian không bị tính). Liên hệ admin.' };
        return;
      }

      const activated = !!cur.activatedAt;
      if (activated && cur.expiresAt && now > cur.expiresAt) {
        result = { ok: false, code: 'EXPIRED', message: 'Key đã hết hạn' };
        // quá thời gian chờ xóa thì xóa key luôn
        return now > cur.expiresAt + EXPIRED_GRACE_MS ? null : undefined;
      }
      const devs = devicesOf(cur);
      const has = devs.includes(deviceId);
      if (!has && devs.length >= maxDev(cur)) {
        result = {
          ok: false,
          code: 'DEVICE_MISMATCH',
          message: 'Key đã đủ ' + maxDev(cur) + ' thiết bị. Vào trang reset để đổi thiết bị.',
        };
        return;
      }

      if (!activated) {
        // Lần đầu kích hoạt: bắt đầu tính giờ (cộng thêm phần bù nếu có)
        cur.activatedAt = now;
        cur.expiresAt = DURATIONS[cur.duration] ? now + DURATIONS[cur.duration] + (cur.bonusMs || 0) : null;
        cur.bonusMs = null;
      }
      if (!has) devs.push(deviceId);
      cur.devices = devs;
      cur.deviceId = null;
      cur.lastUsedAt = now;
      result = {
        ok: true,
        code: 'OK',
        message: activated ? 'Key hợp lệ' : 'Kích hoạt thành công',
        info: publicInfo(cur, now, null),
      };
      return cur;
    });
    res.json(result);
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, code: 'SERVER_ERROR', message: 'Lỗi server' });
  }
});

// POST /api/status {key}  -> xem thông tin key (không gắn thiết bị)
app.post('/api/status', rateLimit(30, 60 * 1000), async (req, res) => {
  const key = normKey(req.body.key);
  if (!validKeyFormat(key)) return res.json({ ok: false, message: 'Key sai định dạng' });
  try {
    const snap = await db.ref('keys/' + key).once('value');
    if (!snap.exists()) return res.json({ ok: false, message: 'Key không tồn tại' });
    res.json({ ok: true, info: publicInfo(snap.val(), Date.now(), await getFreeze()) });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// POST /api/reset {key}  -> user tự reset thiết bị (giới hạn MAX_RESETS lần/key)
app.post('/api/reset', rateLimit(10, 60 * 1000), async (req, res) => {
  const key = normKey(req.body.key);
  if (!validKeyFormat(key)) return res.json({ ok: false, message: 'Key sai định dạng' });
  const now = Date.now();
  let result = { ok: false, message: 'Key không tồn tại' };
  try {
    await db.ref('keys/' + key).transaction((cur) => {
      if (cur === null) { result = { ok: false, message: 'Key không tồn tại' }; return null; }
      if (cur.status === 'banned') { result = { ok: false, message: 'Key đã bị khóa' }; return; }
      if (cur.expiresAt && now > cur.expiresAt) { result = { ok: false, message: 'Key đã hết hạn, không thể reset' }; return; }
      if (devicesOf(cur).length === 0) { result = { ok: false, message: 'Key chưa gắn thiết bị nào, không cần reset' }; return; }
      if ((cur.resetCount || 0) >= MAX_RESETS) {
        result = { ok: false, message: 'Key đã hết lượt reset (' + MAX_RESETS + ' lần). Liên hệ admin.' };
        return;
      }
      cur.devices = null;
      cur.deviceId = null;
      cur.resetCount = (cur.resetCount || 0) + 1;
      cur.lastResetAt = now;
      result = {
        ok: true,
        message: 'Đã reset thiết bị. Mở app và nhập key để dùng trên thiết bị mới.',
        resetsLeft: MAX_RESETS - cur.resetCount,
      };
      return cur;
    });
    res.json(result);
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// ===== API admin =====
app.post('/api/admin/create', adminAuth, async (req, res) => {
  const duration = req.body.duration;
  const count = Math.min(Math.max(parseInt(req.body.count || '1', 10), 1), 100);
  const maxDevices = Math.min(Math.max(parseInt(req.body.maxDevices || '1', 10) || 1, 1), 100);
  const note = String(req.body.note || '').slice(0, 100);
  if (!validDuration(duration)) return res.json({ ok: false, message: 'Loại key không hợp lệ' });
  try {
    const created = [];
    const updates = {};
    while (created.length < count) {
      const k = genKey();
      if (updates['keys/' + k]) continue;
      updates['keys/' + k] = {
        duration,
        note,
        status: 'active',
        createdAt: Date.now(),
        resetCount: 0,
        maxDevices,
      };
      created.push(k);
    }
    await db.ref().update(updates);
    res.json({ ok: true, keys: created });
  } catch (e) {
    console.error('CREATE KEY ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server: ' + (e && e.message ? e.message : String(e)) });
  }
});

app.get('/api/admin/keys', adminAuth, async (req, res) => {
  try {
    await cleanup();
    const snap = await db.ref('keys').once('value');
    const freeze = await getFreeze();
    const now = Date.now();
    const list = [];
    snap.forEach((c) => {
      const v = c.val();
      const devs = devicesOf(v);
      list.push({
        key: c.key,
        duration: v.duration,
        note: v.note || '',
        status: v.status,
        createdAt: v.createdAt,
        activatedAt: v.activatedAt || null,
        expiresAt: v.expiresAt || null,
        expired: v.expiresAt ? now > v.expiresAt : false,
        frozen: !!v.frozenAt,
        devices: devs.length,
        maxDevices: maxDev(v),
        bonusMs: v.bonusMs || 0,
        resetCount: v.resetCount || 0,
        lastUsedAt: v.lastUsedAt || null,
      });
    });
    list.sort((a, b) => b.createdAt - a.createdAt);
    res.json({ ok: true, keys: list, maxResets: MAX_RESETS, freeze, now });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

function adminKeyAction(name, fn) {
  app.post('/api/admin/' + name, adminAuth, async (req, res) => {
    const key = normKey(req.body.key);
    if (!validKeyFormat(key)) return res.json({ ok: false, message: 'Key sai định dạng' });
    try {
      const ref = db.ref('keys/' + key);
      const snap = await ref.once('value');
      if (!snap.exists()) return res.json({ ok: false, message: 'Key không tồn tại' });
      const out = await fn(ref, req.body);
      res.json(Object.assign({ ok: true }, out || {}));
    } catch (e) {
      console.error(e);
      res.status(500).json({ ok: false, message: 'Lỗi server' });
    }
  });
}
// Admin reset thiết bị: không giới hạn lượt, không tính vào resetCount
adminKeyAction('reset', (ref) => ref.update({ devices: null, deviceId: null }));
adminKeyAction('ban', (ref) => ref.update({ status: 'banned' }));
adminKeyAction('unban', (ref) => ref.update({ status: 'active' }));
adminKeyAction('delete', (ref) => ref.remove());

// Đặt số thiết bị tối đa cho 1 key
adminKeyAction('setdevices', async (ref, body) => {
  const n = parseInt(body.maxDevices, 10);
  if (!(n >= 1 && n <= 100)) return { ok: false, message: 'Số thiết bị phải từ 1 đến 100' };
  await ref.update({ maxDevices: n });
});

// Đóng băng / rã đông 1 key
adminKeyAction('freeze', async (ref, body) => {
  const on = !!body.on;
  const now = Date.now();
  const freeze = await getFreeze();
  let msg = '';
  await ref.transaction((cur) => {
    if (cur === null) return null;
    if (on) {
      if (cur.frozenAt) return;
      // đang bảo trì toàn hệ thống thì tính từ lúc bắt đầu bảo trì
      cur.frozenAt = freeze ? freeze.since : now;
      return cur;
    }
    if (!cur.frozenAt) return;
    if (cur.activatedAt && cur.expiresAt && cur.expiresAt > cur.frozenAt) {
      const end = freeze ? freeze.since : now; // phần còn lại do rã đông toàn hệ thống cộng
      const add = end - Math.max(cur.frozenAt, cur.activatedAt);
      if (add > 0) cur.expiresAt += add;
    }
    cur.frozenAt = null;
    return cur;
  });
  return msg ? { message: msg } : {};
});

// Bù thêm thời gian cho 1 key: {key, hours}
adminKeyAction('extend', async (ref, body) => {
  const hours = Number(body.hours);
  if (!(hours > 0 && hours <= 24 * 365)) return { ok: false, message: 'Số giờ phải từ 0 đến 8760' };
  const ms = Math.round(hours * H);
  const now = Date.now();
  await ref.transaction((cur) => {
    if (cur === null) return null;
    if (cur.duration === 'perm') return; // key vĩnh viễn không cần bù
    if (cur.activatedAt && cur.expiresAt) cur.expiresAt = Math.max(cur.expiresAt, now) + ms;
    else cur.bonusMs = (cur.bonusMs || 0) + ms; // chưa kích hoạt: cộng khi kích hoạt
    return cur;
  });
});

// Đóng băng / rã đông TẤT CẢ key (bảo trì): {on}
app.post('/api/admin/freeze-all', adminAuth, async (req, res) => {
  const on = !!req.body.on;
  const now = Date.now();
  try {
    const freeze = await getFreeze();
    if (on) {
      if (freeze) return res.json({ ok: true, message: 'Đang đóng băng rồi' });
      await db.ref('config/freeze').set({ since: now });
      return res.json({ ok: true });
    }
    if (!freeze) return res.json({ ok: true, message: 'Chưa đóng băng' });
    const snap = await db.ref('keys').once('value');
    const updates = {};
    let n = 0;
    snap.forEach((c) => {
      const v = c.val();
      if (!v.activatedAt || !v.expiresAt) return;
      if (v.frozenAt) return; // key đóng băng riêng sẽ tự bù khi rã đông
      if (v.expiresAt <= freeze.since) return; // đã hết hạn từ trước khi bảo trì
      const add = now - Math.max(freeze.since, v.activatedAt);
      if (add > 0) { updates['keys/' + c.key + '/expiresAt'] = v.expiresAt + add; n++; }
    });
    updates['config/freeze'] = null;
    await db.ref().update(updates);
    res.json({ ok: true, adjusted: n, addedMs: now - freeze.since });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Bù thêm thời gian cho TẤT CẢ key đang hoạt động (chưa hết hạn): {hours}
app.post('/api/admin/extend-all', adminAuth, async (req, res) => {
  const hours = Number(req.body.hours);
  if (!(hours > 0 && hours <= 24 * 365)) return res.json({ ok: false, message: 'Số giờ phải từ 0 đến 8760' });
  const ms = Math.round(hours * H);
  const now = Date.now();
  try {
    const snap = await db.ref('keys').once('value');
    const updates = {};
    let n = 0;
    snap.forEach((c) => {
      const v = c.val();
      if (!v.activatedAt || !v.expiresAt || v.expiresAt <= now) return;
      updates['keys/' + c.key + '/expiresAt'] = v.expiresAt + ms;
      n++;
    });
    if (n) await db.ref().update(updates);
    res.json({ ok: true, adjusted: n });
  } catch (e) {
    console.error(e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// ===== Lấy key miễn phí =====
// Các gói (mỗi key 1 thiết bị):
//   vượt 1 link -> key 3 giờ | vượt 2 link -> key 6 giờ | vượt 4 link -> key 1 ngày
//   không vượt  -> key test 30 phút, mỗi ngày (giờ Việt Nam) chỉ nhận 1 lần
// Luồng vượt link: /get -> link rút gọn 1 -> /claim -> link rút gọn 2 -> ... -> /claim -> server tạo key.
// Biến môi trường (tùy chọn):
//   SHORTENER_API_URL  : URL API của web rút gọn, có chỗ {url}
//   SITE_URL           : link web của bạn
//   FREE_KEY_DEVICES   : số thiết bị của key lấy miễn phí (mặc định 1)
//   MIN_SECONDS        : số giây tối thiểu mỗi lần vượt link (mặc định 25)
//   STRICT_IP          : 1 = bắt buộc cùng IP lúc bấm và lúc nhận key (mặc định tắt)
const SHORTENER_API_URL = process.env.SHORTENER_API_URL || 'https://link4m.co/api-shorten/v2?api=6a41f075234afd17497b7953&url={url}';
const SITE_URL = (process.env.SITE_URL || 'https://key-server-p865.onrender.com').replace(/\/+$/, '');
const FREE_KEY_DEVICES = Math.max(parseInt(process.env.FREE_KEY_DEVICES || '1', 10) || 1, 1);
const MIN_SECONDS = parseInt(process.env.MIN_SECONDS || '25', 10);
const STRICT_IP = process.env.STRICT_IP === '1';
const SESSION_TTL = 3 * H;
const PLANS = {
  '1': { steps: 1, duration: '3h' },
  '2': { steps: 2, duration: '6h' },
  '4': { steps: 4, duration: '1d' },
};
const TEST_DURATION = '30m';

function sha(s) {
  return crypto.createHash('sha256').update(String(s) + ADMIN_PASSWORD).digest('hex').slice(0, 32);
}
function clientIp(req) {
  const cf = req.get('cf-connecting-ip');
  if (cf) return cf.trim();
  const xff = req.get('x-forwarded-for');
  if (xff) return xff.split(',')[0].trim();
  return req.ip || '';
}
function siteBase(req) {
  return SITE_URL || (req.protocol + '://' + req.get('host'));
}
function cidHashOf(cid) {
  cid = String(cid || '');
  return /^[a-f0-9]{32}$/.test(cid) ? sha('c' + cid) : null;
}
// Ngày hiện tại theo giờ Việt Nam (UTC+7), dạng YYYY-MM-DD
function todayVN() {
  return new Date(Date.now() + 7 * H).toISOString().slice(0, 10);
}
async function testUsedToday(ipHash, cidHash) {
  const today = todayVN();
  const refs = [db.ref('testcool/' + ipHash)];
  if (cidHash) refs.push(db.ref('testcool/' + cidHash));
  const vals = await Promise.all(refs.map((r) => r.once('value')));
  return vals.some((v) => v.val() === today);
}

async function createFreeKey(duration, note, now) {
  const key = genKey();
  await db.ref('keys/' + key).set({
    duration,
    maxDevices: FREE_KEY_DEVICES,
    note,
    status: 'active',
    createdAt: now,
    resetCount: 0,
  });
  return key;
}

// Gọi API web rút gọn, trả về link rút gọn (hoặc null nếu lỗi)
async function makeShortLink(dest) {
  const apiUrl = SHORTENER_API_URL.replace('{url}', encodeURIComponent(dest));
  const r = await fetch(apiUrl);
  const text = await r.text();
  let link = null;
  try {
    const j = JSON.parse(text);
    link = j.shortenedUrl || j.shortened_url || j.short_url || j.shortUrl || j.url ||
      (j.data && (j.data.url || j.data.shortenedUrl || j.data.shortened_url)) || null;
    if (j.status && String(j.status).toLowerCase() === 'error') link = null;
  } catch (e) {
    if (/^https?:\/\//i.test(text.trim())) link = text.trim();
  }
  if (!link || !/^https?:\/\//i.test(link)) {
    console.error('SHORTENER RESPONSE:', r.status, text.slice(0, 300));
    return null;
  }
  return link;
}

app.get('/api/gate/info', async (req, res) => {
  let testUsed = false;
  try { testUsed = await testUsedToday(sha(clientIp(req)), cidHashOf(req.query.cid)); } catch (e) { console.error(e); }
  res.json({
    ok: true,
    configured: !!SHORTENER_API_URL,
    plans: PLANS,
    testDuration: TEST_DURATION,
    testUsed,
    devices: FREE_KEY_DEVICES,
  });
});

// Key test: không cần vượt link, mỗi ngày 1 lần
app.post('/api/gate/test', rateLimit(10, 60 * 1000), async (req, res) => {
  try {
    const ipHash = sha(clientIp(req));
    const cidHash = cidHashOf(req.body.cid);
    const today = todayVN();
    const USED = { ok: false, message: 'Hôm nay bạn đã nhận key test rồi. Quay lại vào ngày mai nhé.' };
    if (await testUsedToday(ipHash, cidHash)) return res.json(USED);
    // giữ chỗ trong ngày bằng transaction để 2 yêu cầu cùng lúc không lấy được 2 key
    const tx = await db.ref('testcool/' + ipHash).transaction((cur) => (cur === today ? undefined : today));
    if (!tx.committed) return res.json(USED);
    if (cidHash) await db.ref('testcool/' + cidHash).set(today);
    const key = await createFreeKey(TEST_DURATION, 'free-test', Date.now());
    res.json({ ok: true, key, duration: TEST_DURATION });
  } catch (e) {
    console.error('GATE TEST ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Bắt đầu vượt link: {plan: "1" | "2" | "4", cid}
app.post('/api/gate/start', rateLimit(15, 60 * 1000), async (req, res) => {
  try {
    if (!SHORTENER_API_URL) return res.json({ ok: false, message: 'Admin chưa cài link vượt (SHORTENER_API_URL).' });
    const plan = PLANS[String(req.body.plan)];
    if (!plan) return res.json({ ok: false, message: 'Gói không hợp lệ.' });
    const token = crypto.randomBytes(16).toString('hex');
    const now = Date.now();
    await db.ref('sessions/' + token).set({
      createdAt: now,
      stage: 1,
      stageAt: now,
      steps: plan.steps,
      duration: plan.duration,
      ipHash: sha(clientIp(req)),
      uaHash: sha(req.get('user-agent') || ''),
      used: false,
    });
    const link = await makeShortLink(siteBase(req) + '/claim?t=' + token);
    if (!link) return res.json({ ok: false, message: 'Không tạo được link vượt, báo admin.' });
    res.json({ ok: true, url: link, steps: plan.steps });
  } catch (e) {
    console.error('GATE START ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Mỗi lần vượt xong 1 link thì quay về /claim và gọi API này
app.post('/api/gate/claim', rateLimit(30, 60 * 1000), async (req, res) => {
  const t = String(req.body.t || '');
  const k = String(req.body.k || '');
  if (!/^[a-f0-9]{32}$/.test(t) || (k && !/^[a-f0-9]{32}$/.test(k))) {
    return res.json({ ok: false, message: 'Link không hợp lệ.' });
  }
  const ipHash = sha(clientIp(req));
  const uaHash = sha(req.get('user-agent') || '');
  const now = Date.now();
  const newKey = genKey();
  const newTk = crypto.randomBytes(16).toString('hex');
  const TOO_FAST = { ok: false, code: 'TOO_FAST', message: 'Bạn vượt link quá nhanh. Hãy làm đủ các bước trên trang vượt link rồi thử lại.' };
  let result = { ok: false, message: 'Link không tồn tại hoặc đã hết hạn.' };
  let prev = null;
  try {
    await db.ref('sessions/' + t).transaction((cur) => {
      prev = null;
      if (cur === null) { result = { ok: false, message: 'Link không tồn tại hoặc đã hết hạn.' }; return null; }
      if (cur.uaHash !== uaHash || (STRICT_IP && cur.ipHash !== ipHash)) {
        result = { ok: false, message: 'Hãy mở link bằng đúng trình duyệt bạn đã bấm lấy key.' };
        return;
      }
      if (cur.used) { result = { ok: true, key: cur.key, duration: cur.duration, again: true }; return; }
      if (now - cur.createdAt > SESSION_TTL) { result = { ok: false, message: 'Phiên đã hết hạn, hãy lấy key lại.' }; return; }
      const stage = cur.stage || 1;
      const steps = cur.steps || 1;
      const waited = now - (cur.stageAt || cur.createdAt);

      // từ link thứ 2 trở đi phải có đúng mã k của link đó
      if (stage >= 2 && k !== cur.tk) {
        if (cur.link) result = { ok: true, next: true, url: cur.link, step: stage - 1, total: steps };
        else result = { ok: false, message: 'Đang chuẩn bị link tiếp theo, thử lại sau vài giây.' };
        return;
      }
      if (waited < MIN_SECONDS * 1000) { result = TOO_FAST; return; }

      if (stage < steps) {
        prev = { stage, stageAt: cur.stageAt || cur.createdAt, tk: cur.tk || null, link: cur.link || null };
        cur.stage = stage + 1;
        cur.stageAt = now;
        cur.tk = newTk;
        cur.link = null;
        result = { ok: true, advanced: true, step: stage, total: steps };
        return cur;
      }
      cur.used = true;
      cur.key = newKey;
      cur.usedAt = now;
      result = { ok: true, created: true, key: newKey, duration: cur.duration, steps };
      return cur;
    });

    // Xong 1 link (chưa phải link cuối): tạo link rút gọn kế tiếp
    if (result.ok && result.advanced) {
      const link = await makeShortLink(siteBase(req) + '/claim?t=' + t + '&k=' + newTk);
      if (!link) {
        if (prev) await db.ref('sessions/' + t).update(prev).catch(() => {});
        return res.json({ ok: false, message: 'Không tạo được link tiếp theo, thử lại sau.' });
      }
      await db.ref('sessions/' + t).update({ link });
      return res.json({ ok: true, next: true, url: link, step: result.step, total: result.total });
    }

    // Xong link cuối: tạo key thật
    if (result.ok && result.created) {
      try {
        await createFreeKey(result.duration, 'free-' + result.steps + 'link', now).then((realKey) => {
          result.key = realKey;
        });
        await db.ref('sessions/' + t).update({ key: result.key });
      } catch (e) {
        await db.ref('sessions/' + t).update({ used: false, key: null }).catch(() => {});
        throw e;
      }
    }
    res.json(result);
  } catch (e) {
    console.error('GATE CLAIM ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

app.get('/health', (req, res) => res.send('ok'));

// ===== Dọn dẹp tự động =====
// - Xóa key đã hết hạn (không đụng tới key vĩnh viễn, key đang đóng băng, hoặc khi đang bảo trì)
// - Xóa phiên vượt link cũ và dữ liệu giới hạn key test của các ngày trước
let cleaning = false;
async function cleanup() {
  if (cleaning) return;
  cleaning = true;
  try {
    const now = Date.now();
    const updates = {};
    let deleted = 0;
    if (!(await getFreeze())) {
      const snap = await db.ref('keys').once('value');
      snap.forEach((c) => {
        const v = c.val();
        if (v.expiresAt && !v.frozenAt && now > v.expiresAt + EXPIRED_GRACE_MS) {
          updates['keys/' + c.key] = null;
          deleted++;
        }
      });
    }
    const sess = await db.ref('sessions').once('value');
    sess.forEach((c) => {
      const v = c.val();
      if (!v || !v.createdAt || now - v.createdAt > 6 * H) updates['sessions/' + c.key] = null;
    });
    const today = todayVN();
    const tc = await db.ref('testcool').once('value');
    tc.forEach((c) => { if (c.val() !== today) updates['testcool/' + c.key] = null; });
    if (Object.keys(updates).length) await db.ref().update(updates);
    if (deleted) console.log('Đã xóa ' + deleted + ' key hết hạn');
  } catch (e) {
    console.error('CLEANUP ERROR:', e);
  } finally {
    cleaning = false;
  }
}
setTimeout(cleanup, 10 * 1000).unref();
setInterval(cleanup, 30 * 60 * 1000).unref();

app.listen(PORT, () => console.log('Key server chạy ở cổng ' + PORT));
