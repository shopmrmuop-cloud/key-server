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
  '5m': 5 * 60 * 1000,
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
app.use((req, res, next) => {
  const big = req.path.startsWith('/api/admin/stock') || req.path.startsWith('/api/admin/shop');
  return express.json({ limit: big ? '1mb' : '10kb' })(req, res, next);
});

// Trang web: tự tìm file trong thư mục public, nếu không có thì tìm ngay thư mục ngoài cùng
function pageFile(name) {
  const inPublic = path.join(__dirname, 'public', name);
  return fs.existsSync(inPublic) ? inPublic : path.join(__dirname, name);
}
app.get('/', (req, res) => res.sendFile(pageFile('index.html')));
app.get('/index.html', (req, res) => res.sendFile(pageFile('index.html')));
app.get(['/get', '/get.html'], (req, res) => res.sendFile(pageFile('get.html')));
app.get(['/claim', '/claim.html'], (req, res) => res.sendFile(pageFile('claim.html')));
// Link cũ của trang get key 2 chuyển về trang get key chung
app.get(['/get5', '/get5.html'], (req, res) => res.redirect(301, '/get'));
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

// ===== Lấy key miễn phí (vượt link) =====
// Luồng: /get -> chọn web vượt link (Link4m / Gtraffic) -> chọn loại key trong kho -> bấm "Tạo link" ở ô 1
//   -> vượt link rút gọn -> /claim hiện MÃ XÁC MINH -> quay lại /get nhập mã vào ô 1 -> lặp lại cho các ô sau
//   -> đủ mã thì nhận 1 key trong kho (key đó bị xóa khỏi kho).
// Biến môi trường (tùy chọn):
//   SHORTENER_API_URL  : URL API của web rút gọn, có chỗ {url}
//   SITE_URL           : link web của bạn
//   MIN_SECONDS        : số giây tối thiểu mỗi lần vượt link (mặc định 25)
//   STRICT_IP          : 1 = bắt buộc cùng IP lúc bấm và lúc nhận key (mặc định tắt)
const SHORTENER_API_URL = process.env.SHORTENER_API_URL || 'https://link4m.co/api-shorten/v2?api=6a41f075234afd17497b7953&url={url}';
const SITE_URL = (process.env.SITE_URL || 'https://key-server-p865.onrender.com').replace(/\/+$/, '');
const MIN_SECONDS = parseInt(process.env.MIN_SECONDS || '25', 10);
const STRICT_IP = process.env.STRICT_IP === '1';
const SESSION_TTL = 3 * H;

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
// ===== Gọi API web rút gọn =====
// - Link4m: trả JSON có shortenedUrl.
// - Gtraffic: trả { id, url, remaining }. "url" trong kết quả là link GỐC, link rút gọn phải ghép = GTRAFFIC_SHORT_BASE + "/" + id
//   (bản cũ không biết điều này nên báo "Gtraffic đang lỗi"). Thử lần lượt 2 địa chỉ API: dr-manager và manager.
// Biến môi trường (tùy chọn): GTRAFFIC_API_KEY, GTRAFFIC_API_URL (có {url}), GTRAFFIC_SHORT_BASE (mặc định https://gtraffic.io)
const GTRAFFIC_KEY = process.env.GTRAFFIC_API_KEY || '5a7ad6cc7a5d458c9a0140ceeba45f60';
const GTRAFFIC_SHORT_BASE = (process.env.GTRAFFIC_SHORT_BASE || 'https://gtraffic.io').replace(/\/+$/, '');
// GTRAFFIC_RELAY_URL: địa chỉ Cloudflare Worker trung gian (có {url}), dùng khi gtraffic chặn IP của Render.
const GTRAFFIC_TEMPLATES = Array.from(new Set([
  process.env.GTRAFFIC_RELAY_URL,
  process.env.GTRAFFIC_API_URL,
  'https://manager.gtraffic.io/api/cong-khai/tao-lien-ket?apikey=' + GTRAFFIC_KEY + '&url={url}',
  'https://dr-manager.gtraffic.io/api/cong-khai/tao-lien-ket?apikey=' + GTRAFFIC_KEY + '&url={url}',
].filter(Boolean)));

const FETCH_HEADERS = {
  'user-agent': 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36',
  accept: 'application/json,text/plain,*/*',
  'accept-language': 'vi-VN,vi;q=0.9,en;q=0.8',
};
const isHttp = (u) => typeof u === 'string' && /^https?:\/\/[^\s"'<>]{4,}$/i.test(u.trim());
function pickMsg(j) {
  if (!j || typeof j !== 'object') return '';
  const m = j.message || j.msg || j.error || j.thongBao || j.thong_bao || j.detail || (j.data && typeof j.data === 'object' && (j.data.message || j.data.error));
  if (!m) return '';
  return (typeof m === 'string' ? m : JSON.stringify(m)).slice(0, 120);
}
function collectUrls(o, out, depth) {
  if (depth > 4 || o === null || o === undefined) return;
  if (typeof o === 'string') { if (isHttp(o)) out.push(o.trim()); return; }
  if (typeof o === 'object') Object.keys(o).forEach((k) => collectUrls(o[k], out, depth + 1));
}
// Lấy link rút gọn từ kết quả JSON. Không bao giờ nhận link trỏ về chính web của mình (đó là link gốc, không phải link vượt).
function extractShort(j, dest, idBase) {
  let own = '';
  try { own = new URL(dest).origin; } catch (e) {}
  const ok = (u) => isHttp(u) && !(own && String(u).trim().startsWith(own));
  const pools = [j, j && j.data, j && j.result].filter((p) => p && typeof p === 'object');
  const keys = ['shortenedUrl', 'shortened_url', 'shortUrl', 'short_url', 'shortLink', 'short_link', 'shorturl', 'short'];
  for (const p of pools) for (const k of keys) if (ok(p[k])) return String(p[k]).trim();
  if (idBase) for (const p of pools) if (p.id && /^[\w-]{3,40}$/.test(String(p.id))) return idBase + '/' + p.id;
  for (const p of pools) for (const k of ['link', 'url', 'href']) if (ok(p[k])) return String(p[k]).trim();
  if (j && ok(j.data)) return String(j.data).trim();
  const all = [];
  collectUrls(j, all, 0);
  return all.find(ok) || null;
}
// Trả { link, detail }. link = null nếu lỗi, detail = lý do ngắn gọn để báo cho người dùng/admin.
async function shortenWith(tpl, dest, idBase) {
  const name = tpl.split('?')[0];
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 12000);
    let r, text;
    try {
      r = await fetch(tpl.replace('{url}', encodeURIComponent(dest)), { headers: FETCH_HEADERS, signal: ctrl.signal, redirect: 'follow' });
      text = await r.text();
    } finally { clearTimeout(timer); }
    let j = null;
    try { j = JSON.parse(text); } catch (e) {}
    let link = null, detail = '';
    if (j && typeof j === 'object') {
      const st = String(j.status || '').toLowerCase();
      const failed = ['error', 'fail', 'failed'].includes(st) || j.success === false || j.error === true || j.ok === false;
      detail = pickMsg(j);
      if (!failed) link = extractShort(j, dest, idBase);
    } else if (isHttp(text.trim())) {
      link = extractShort({ link: text.trim() }, dest, '');
    } else {
      detail = 'HTTP ' + r.status + (/^\s*</.test(text) ? ' - trang web trả về HTML, có thể IP server bị chặn' : (text.trim() ? ': ' + text.trim().replace(/\s+/g, ' ').slice(0, 80) : ''));
    }
    if (!link) {
      console.error('SHORTENER RESPONSE:', name, r.status, text.slice(0, 300));
      return { link: null, detail: detail || ('HTTP ' + r.status + (text && text.trim() ? ': ' + text.trim().replace(/\s+/g, ' ').slice(0, 80) : '')) };
    }
    return { link, detail: '' };
  } catch (e) {
    console.error('SHORTENER ERROR:', name, e.message);
    return { link: null, detail: e.name === 'AbortError' ? 'quá thời gian chờ' : String(e.message || e).slice(0, 80) };
  }
}

const PROVIDERS = {
  link4m: { name: 'Link4m', templates: [SHORTENER_API_URL], idBase: '' },
  gtraffic: { name: 'Gtraffic', templates: GTRAFFIC_TEMPLATES, idBase: GTRAFFIC_SHORT_BASE },
};
const PROVIDER_NAMES = { link4m: 'Link4m', gtraffic: 'Gtraffic' };
function pickProvider(p) { p = String(p || 'link4m').toLowerCase(); return PROVIDERS[p] ? p : null; }
// Người dùng tự chọn web rút gọn cho từng link
async function makeShortLink(dest, provider) {
  const P = PROVIDERS[provider || 'link4m'];
  let detail = '';
  for (const tpl of P.templates) {
    if (!tpl) continue;
    const r = await shortenWith(tpl, dest, P.idBase);
    if (r.link) return r;
    detail = r.detail || detail;
  }
  return { link: null, detail };
}
function shortFail(provider, detail) {
  return PROVIDER_NAMES[provider] + ' không tạo được link' + (detail ? ' (' + detail + ')' : '') + '. Bấm lại, hoặc đổi sang web vượt link khác.';
}

app.use('/api/gate', (req, res, next) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Headers', 'Content-Type');
  res.set('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

// ===== Chống bypass: cảnh báo rồi chặn IP =====
const BAN_STRIKES = Math.max(1, parseInt(process.env.BAN_STRIKES || '3', 10));
const STRIKE_WINDOW = H;
const BAN_MSG = 'IP của bạn đã bị chặn do dùng công cụ vượt link (bypass). Liên hệ admin nếu bị nhầm.';
const ipKey = (ip) => String(ip || 'unknown').replace(/[.#$\[\]\/:]/g, '_').slice(0, 80);
const banCache = new Map();
async function isBanned(ip) {
  const k = ipKey(ip);
  const hit = banCache.get(k);
  const now = Date.now();
  if (hit && now - hit.at < 30000) return hit.banned;
  const banned = (await db.ref('blockedIps/' + k).once('value')).exists();
  banCache.set(k, { banned, at: now });
  return banned;
}
async function banIp(ip, reason, strikes) {
  const k = ipKey(ip);
  await db.ref('blockedIps/' + k).set({ ip: String(ip).slice(0, 80), at: Date.now(), reason: String(reason || '').slice(0, 60), strikes: strikes || 0 });
  banCache.set(k, { banned: true, at: Date.now() });
}
// Ghi điểm vi phạm; đủ BAN_STRIKES điểm trong 1 giờ thì chặn IP
async function strike(req, points, reason) {
  const ip = clientIp(req);
  const now = Date.now();
  let res = { n: points, banned: false };
  try {
    await db.ref('strikes/' + ipKey(ip)).transaction((cur) => {
      if (!cur || !cur.first || now - cur.first > STRIKE_WINDOW) cur = { n: 0, first: now };
      cur.n = (cur.n || 0) + points;
      cur.last = now;
      cur.why = reason;
      res = { n: cur.n, banned: cur.n >= BAN_STRIKES };
      return cur;
    });
    if (res.banned) await banIp(ip, reason, res.n);
  } catch (e) { console.error('STRIKE ERROR:', e); }
  return res;
}
app.use('/api/gate', async (req, res, next) => {
  try {
    if (await isBanned(clientIp(req))) return res.status(403).json({ ok: false, code: 'IP_BANNED', message: BAN_MSG });
  } catch (e) { console.error('BAN CHECK ERROR:', e); }
  next();
});
app.get('/api/gate/info', (req, res) => {
  res.json({
    ok: true,
    configured: !!SHORTENER_API_URL,
  });
});

// ===== LUỒNG VƯỢT LINK MỚI (mỗi link 1 nút "Tạo link" + 1 ô nhập mã xác minh) =====
// 1) /start   : tạo phiên (chưa tạo link nào). Trang get hiện N dòng, mỗi dòng gồm nút Tạo link + ô nhập mã.
// 2) /link    : tạo link vượt thứ i (phải xác minh xong link i-1).
// 3) Người dùng vượt xong -> trang /claim?t&i&k hiện MÃ XÁC MINH (6 ký tự).
// 4) /verify  : nhập mã vào ô i.
// 5) /finish  : đủ N mã -> nhận key trong kho.
const MAX_BAD_CODE = 6; // nhập sai mã quá số lần này thì phải tạo lại link
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const validT = (t) => /^[a-f0-9]{32}$/.test(t);
// Mã xác minh sinh từ HMAC(token + số link + mã bí mật của link) -> chỉ server biết, trang /claim chỉ hiện sau khi qua kiểm tra
function codeFor(t, i, tk) {
  const h = crypto.createHmac('sha256', ADMIN_PASSWORD + ':code').update(t + ':' + i + ':' + tk).digest();
  let s = '';
  for (let n = 0; n < 6; n++) s += CODE_ALPHABET[h[n] % CODE_ALPHABET.length];
  return s;
}
const normCode = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
function partOf(cur, i) { return cur && cur.parts ? cur.parts['s' + i] || null : null; }
function doneCount(cur) {
  let n = 0;
  for (let i = 1; i <= (cur.steps || 1); i++) { const p = partOf(cur, i); if (p && p.ok) n++; }
  return n;
}
// Ghi điểm vi phạm rồi trả lời: đủ điểm thì chặn IP
async function strikeReply(req, res, base, points, why) {
  const sv = await strike(req, points, why);
  if (sv.banned) return res.status(403).json({ ok: false, code: 'IP_BANNED', message: BAN_MSG });
  base.message += ' Cảnh báo ' + sv.n + '/' + BAN_STRIKES + ': vi phạm tiếp sẽ bị chặn IP.';
  return res.json(base);
}

// Bắt đầu: {stock: id}, ret (trang để quay lại)
app.post('/api/gate/start', rateLimit(15, 60 * 1000), async (req, res) => {
  try {
    if (!SHORTENER_API_URL) return res.json({ ok: false, message: 'Admin chưa cài link vượt (SHORTENER_API_URL).' });
    const sid = String(req.body.stock || '');
    if (!validStockId(sid)) return res.json({ ok: false, message: 'Loại key không hợp lệ.' });
    const sv = (await db.ref('stock/' + sid).once('value')).val();
    if (!sv || !sv.name) return res.json({ ok: false, message: 'Loại key không tồn tại.' });
    if (!stockCount(sv)) return res.json({ ok: false, message: 'Loại key này đã hết, vui lòng quay lại sau.' });
    const steps = Math.min(Math.max(parseInt(sv.steps, 10) || 1, 1), MAX_STOCK_STEPS);
    const name = String(sv.name || '').slice(0, 60);
    const token = crypto.randomBytes(16).toString('hex');
    const ret = cleanLink(req.body.ret) || '';
    await db.ref('sessions/' + token).set({
      createdAt: Date.now(),
      steps,
      stockId: sid,
      stockName: name,
      ret,
      ipHash: sha(clientIp(req)),
      uaHash: sha(req.get('user-agent') || ''),
      used: false,
    });
    res.json({ ok: true, t: token, steps, name });
  } catch (e) {
    console.error('GATE START ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// ===== KHO KEY: admin nhập key sẵn vào kho, ai vượt xong thì lấy 1 key và key đó bị xóa khỏi kho =====
const MAX_STOCK_STEPS = 6;
const validStockId = (id) => /^[A-Za-z0-9_-]{1,40}$/.test(id);
const stockCount = (v) => Object.keys((v && v.keys) || {}).length;
const hasShow = (v) => v && v.showCount !== undefined && v.showCount !== null && v.showCount !== '' && Number(v.showCount) >= 0;
function stockPublic(id, v, forUser) {
  const real = stockCount(v);
  // Người dùng thấy số key do admin đặt (hiển thị giả); kho thật hết key thì luôn báo hết
  const shown = forUser && hasShow(v) && real > 0 ? Math.floor(Number(v.showCount)) : real;
  return { id, name: v.name || '', desc: v.desc || '', dl: v.dl || '', image: v.image || '', steps: v.steps || 1, count: shown, real, showCount: hasShow(v) ? Math.floor(Number(v.showCount)) : '', createdAt: v.createdAt || 0 };
}
// Lấy 1 key đầu kho ra (base = 'stock' hoặc 'shop'); trả null nếu hết
async function popKey(base, id) {
  let picked = null;
  await db.ref(base + '/' + id + '/keys').transaction((cur) => {
    picked = null;
    if (!cur) return null;
    const first = Object.keys(cur).sort()[0];
    if (first === undefined) return null;
    picked = cur[first];
    delete cur[first];
    return Object.keys(cur).length ? cur : null;
  });
  return picked;
}
// Danh sách loại key cho trang get key (không lộ key)
app.get('/api/gate/stock', async (req, res) => {
  try {
    const snap = await db.ref('stock').once('value');
    const items = [];
    snap.forEach((c) => { const v = c.val(); if (v && v.name) items.push(stockPublic(c.key, v, true)); });
    items.sort((a, b) => a.createdAt - b.createdAt);
    res.json({ ok: true, items, configured: !!SHORTENER_API_URL });
  } catch (e) {
    console.error('STOCK LIST ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

function cleanLink(u) {
  u = String(u || '').trim();
  if (!u) return '';
  return /^https?:\/\/[^\s"'<>]{4,500}$/.test(u) ? u : null;
}
async function getStockDl(id) {
  try { return (await db.ref('stock/' + id + '/dl').once('value')).val() || ''; } catch (e) { return ''; }
}
function cleanImage(img) {
  img = String(img || '');
  if (!img) return '';
  if (/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(img) && img.length <= 400000) return img;
  if (/^https:\/\/[^\s"'<>]{4,500}$/.test(img)) return img;
  return null;
}
app.post('/api/admin/stock/list', adminAuth, async (req, res) => {
  try {
    const snap = await db.ref('stock').once('value');
    const items = [];
    snap.forEach((c) => {
      const v = c.val();
      if (!v) return;
      const keys = Object.keys(v.keys || {}).sort().map((kid) => ({ id: kid, key: v.keys[kid] }));
      items.push(Object.assign(stockPublic(c.key, v), { keys }));
    });
    items.sort((a, b) => a.createdAt - b.createdAt);
    res.json({ ok: true, items });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});
app.post('/api/admin/stock/save', adminAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    const desc = String(req.body.desc || '').trim().slice(0, 300);
    const steps = parseInt(req.body.steps, 10);
    const image = cleanImage(req.body.image);
    const dl = cleanLink(req.body.dl);
    if (!name) return res.json({ ok: false, message: 'Nhập tên loại key' });
    if (!(steps >= 1 && steps <= MAX_STOCK_STEPS)) return res.json({ ok: false, message: 'Số link vượt từ 1 đến ' + MAX_STOCK_STEPS });
    if (image === null) return res.json({ ok: false, message: 'Ảnh không hợp lệ (dùng ảnh tải lên hoặc link https)' });
    if (dl === null) return res.json({ ok: false, message: 'Link tải phải bắt đầu bằng http:// hoặc https://' });
    const rawShow = String(req.body.showCount === undefined ? '' : req.body.showCount).trim();
    const showCount = rawShow === '' ? null : parseInt(rawShow, 10);
    if (showCount !== null && !(showCount >= 0 && showCount <= 99999999)) return res.json({ ok: false, message: 'Số key hiển thị phải từ 0 trở lên (để trống = hiện số key thật)' });
    let id = String(req.body.id || '');
    // fixedKey: null để xóa "key mặc định" của bản cũ nếu còn sót trong dữ liệu
    const data = { name, desc, steps, image, dl, showCount, fixedKey: null };
    if (id) {
      if (!validStockId(id) || !(await db.ref('stock/' + id).once('value')).exists()) return res.json({ ok: false, message: 'Không tìm thấy loại key' });
      await db.ref('stock/' + id).update(data);
    } else {
      id = 's' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex');
      await db.ref('stock/' + id).set(Object.assign({ createdAt: Date.now() }, data));
    }
    res.json({ ok: true, id });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});

// Nhập kho / xem / xóa key: dùng chung cho kho vượt link (stock) và kho bán key (shop)
function keyStoreRoutes(base) {
  app.post('/api/admin/' + base + '/import', adminAuth, async (req, res) => {
    try {
      const id = String(req.body.id || '');
      if (!validStockId(id)) return res.json({ ok: false, message: 'Loại key không hợp lệ' });
      const sv = (await db.ref(base + '/' + id).once('value')).val();
      if (!sv) return res.json({ ok: false, message: 'Không tìm thấy loại key' });
      const raw = Array.isArray(req.body.keys) ? req.body.keys : String(req.body.keys || '').split(/\r?\n/);
      const have = new Set(Object.values(sv.keys || {}));
      const add = [];
      let dup = 0, bad = 0;
      for (let line of raw) {
        line = String(line).trim();
        if (!line) continue;
        if (line.length > 200) { bad++; continue; }
        if (have.has(line)) { dup++; continue; }
        have.add(line);
        add.push(line);
      }
      if (add.length > 500) return res.json({ ok: false, message: 'Mỗi lần nhập tối đa 500 key' });
      if (!add.length) return res.json({ ok: false, message: 'Không có key mới để nhập (trùng ' + dup + ', lỗi ' + bad + ')' });
      const stamp = Date.now();
      const updates = {};
      add.forEach((k, i) => { updates['k' + stamp + '_' + String(i).padStart(4, '0')] = k; });
      await db.ref(base + '/' + id + '/keys').update(updates);
      res.json({ ok: true, added: add.length, dup, bad, total: stockCount(sv) + add.length });
    } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
  });
  app.post('/api/admin/' + base + '/removekey', adminAuth, async (req, res) => {
    const id = String(req.body.id || ''), kid = String(req.body.kid || '');
    if (!validStockId(id) || !/^[A-Za-z0-9_]{1,60}$/.test(kid)) return res.json({ ok: false, message: 'Không hợp lệ' });
    await db.ref(base + '/' + id + '/keys/' + kid).remove();
    res.json({ ok: true });
  });
  app.post('/api/admin/' + base + '/clear', adminAuth, async (req, res) => {
    const id = String(req.body.id || '');
    if (!validStockId(id)) return res.json({ ok: false, message: 'Không hợp lệ' });
    await db.ref(base + '/' + id + '/keys').remove();
    res.json({ ok: true });
  });
  app.post('/api/admin/' + base + '/delete', adminAuth, async (req, res) => {
    const id = String(req.body.id || '');
    if (!validStockId(id)) return res.json({ ok: false, message: 'Không hợp lệ' });
    await db.ref(base + '/' + id).remove();
    res.json({ ok: true });
  });
}
keyStoreRoutes('stock');
keyStoreRoutes('shop');

// ===== MUA KEY TỰ ĐỘNG: chuyển khoản MB Bank, đối soát bằng API lịch sử giao dịch của sieuthicode =====
// Luồng: chọn sản phẩm -> /api/shop/order tạo đơn + nội dung CK riêng (vd MK7H3PQ2) -> khách chuyển khoản
//   -> trang tự gọi /api/shop/check -> server đọc lịch sử giao dịch, thấy tiền vào có đúng nội dung và đủ số tiền
//   -> lấy 1 key trong kho của sản phẩm giao cho khách. Mỗi giao dịch chỉ dùng được 1 lần.
// Biến môi trường (tùy chọn): SIEUTHICODE_TOKEN, BANK_ACCOUNT, BANK_NAME, BANK_CODE (mã VietQR, mặc định MB), BANK_OWNER (tên chủ tài khoản)
const BANK = {
  name: process.env.BANK_NAME || 'MB Bank',
  code: process.env.BANK_CODE || 'MB',
  account: process.env.BANK_ACCOUNT || '0356228641',
  owner: process.env.BANK_OWNER || '',
};
const BANK_TOKEN = process.env.SIEUTHICODE_TOKEN || 'f5e61571bff3e54eff494d61ee1bfbfd';
const BANK_API_BASE = (process.env.BANK_API_BASE || 'https://api.sieuthicode.net/historyapimbbank/').replace(/\/*$/, '/');
const BANK_CACHE_MS = Math.max(parseInt(process.env.BANK_CACHE_MS || '4000', 10) || 0, 0); // dùng chung kết quả đọc ngân hàng trong ngần này ms
const ORDER_TTL = 2 * H;           // đơn chưa thanh toán sau 2 giờ thì hết hạn
const ORDER_KEEP = 24 * H;         // đơn hết hạn / chưa trả tiền giữ 24 giờ rồi xóa
const ORDER_KEEP_PAID = 90 * D;    // đơn đã trả tiền giữ 90 ngày để đối chiếu
const PRICE_MIN = 1000, PRICE_MAX = 100000000;
const ORDER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

app.use('/api/shop', (req, res, next) => {
  res.set('Access-Control-Allow-Origin', '*');
  res.set('Access-Control-Allow-Headers', 'Content-Type');
  res.set('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
});

const amt = (x) => Math.floor(Number(String(x === undefined || x === null ? '' : x).replace(/[^\d.]/g, '')) || 0);
const normMemo = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
function txId(tx) {
  const raw = String(tx.tranId || tx.refNo || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 60);
  if (raw) return raw;
  return 'h' + crypto.createHash('sha1').update([tx.postingDate, tx.transactionDate, tx.creditAmount, tx.description].join('|')).digest('hex').slice(0, 24);
}

// Đọc lịch sử giao dịch. Dùng chung kết quả trong 4 giây để không gọi API dồn dập khi nhiều khách cùng chờ.
let bankCache = { at: 0, list: null, form: 0 };
let bankInflight = null;
async function fetchBankHistory(force) {
  const now = Date.now();
  if (!force && bankCache.list && now - bankCache.at < BANK_CACHE_MS) return bankCache.list;
  if (bankInflight) return bankInflight;
  bankInflight = (async () => {
    // Tài liệu của sieuthicode ghi token trong ngoặc {}, nên thử cả hai dạng: không ngoặc và có ngoặc
    const urls = [BANK_API_BASE + BANK_TOKEN, BANK_API_BASE + '%7B' + BANK_TOKEN + '%7D'];
    const order = bankCache.form === 1 ? [1, 0] : [0, 1];
    let lastErr = '';
    for (const idx of order) {
      try {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), 12000);
        let r, text;
        try {
          r = await fetch(urls[idx], { headers: FETCH_HEADERS, signal: ctrl.signal });
          text = await r.text();
        } finally { clearTimeout(timer); }
        let j = null;
        try { j = JSON.parse(text); } catch (e) {}
        const list = j && (j.TranList || j.tranList || j.transactions);
        if (j && Array.isArray(list) && (!j.status || String(j.status).toLowerCase() === 'success')) {
          bankCache = { at: Date.now(), list, form: idx };
          return list;
        }
        lastErr = (j && pickMsg(j)) || ('HTTP ' + r.status + (text && text.trim() && !/^\s*</.test(text) ? ': ' + text.trim().replace(/\s+/g, ' ').slice(0, 80) : ''));
      } catch (e) {
        lastErr = e.name === 'AbortError' ? 'quá thời gian chờ' : String(e.message || e).slice(0, 80);
      }
    }
    throw new Error(lastErr || 'không đọc được lịch sử giao dịch');
  })();
  try { return await bankInflight; } finally { bankInflight = null; }
}

const orderQr = (o) => 'https://img.vietqr.io/image/' + encodeURIComponent(BANK.code) + '-' + encodeURIComponent(BANK.account) + '-compact2.png?amount=' + o.price + '&addInfo=' + encodeURIComponent(o.code) + (BANK.owner ? '&accountName=' + encodeURIComponent(BANK.owner) : '');
function orderView(o, status) {
  const v = {
    ok: true,
    status: status || o.status,
    product: o.productName || '',
    amount: o.price,
    code: o.code,
    bank: { name: BANK.name, account: BANK.account, owner: BANK.owner },
    qr: orderQr(o),
    expiresAt: (o.createdAt || 0) + ORDER_TTL,
  };
  if (v.status === 'paid') { v.key = o.key || ''; v.dl = o.dl || ''; }
  return v;
}

// Danh sách sản phẩm bán (không lộ key)
app.get('/api/shop/products', async (req, res) => {
  try {
    const snap = await db.ref('shop').once('value');
    const items = [];
    snap.forEach((c) => {
      const v = c.val();
      if (v && v.name && v.price > 0) items.push({ id: c.key, name: v.name, desc: v.desc || '', price: v.price, image: v.image || '', count: stockCount(v), createdAt: v.createdAt || 0 });
    });
    items.sort((a, b) => a.createdAt - b.createdAt);
    res.json({ ok: true, items, bank: { name: BANK.name, account: BANK.account, owner: BANK.owner } });
  } catch (e) {
    console.error('SHOP LIST ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Tạo đơn: {product}
app.post('/api/shop/order', rateLimit(6, 10 * 60 * 1000), async (req, res) => {
  try {
    const pid = String(req.body.product || '');
    if (!validStockId(pid)) return res.json({ ok: false, message: 'Sản phẩm không hợp lệ.' });
    const pv = (await db.ref('shop/' + pid).once('value')).val();
    if (!pv || !pv.name || !(pv.price > 0)) return res.json({ ok: false, message: 'Sản phẩm không tồn tại.' });
    if (!stockCount(pv)) return res.json({ ok: false, message: 'Sản phẩm này đã hết key, vui lòng quay lại sau.' });
    const oid = crypto.randomBytes(16).toString('hex');
    // Nội dung chuyển khoản riêng cho từng đơn, không trùng nhau
    let code = '';
    for (let n = 0; n < 8 && !code; n++) {
      const b = crypto.randomBytes(6);
      let c = 'MK';
      for (let i = 0; i < 6; i++) c += ORDER_CODE_ALPHABET[b[i] % ORDER_CODE_ALPHABET.length];
      let got = false;
      await db.ref('orderCodes/' + c).transaction((cur) => { got = false; if (cur !== null) return; got = true; return oid; });
      if (got) code = c;
    }
    if (!code) return res.status(500).json({ ok: false, message: 'Không tạo được mã đơn, thử lại.' });
    const ord = { productId: pid, productName: String(pv.name).slice(0, 60), price: pv.price, code, status: 'pending', createdAt: Date.now(), ipHash: sha(clientIp(req)) };
    await db.ref('orders/' + oid).set(ord);
    res.json(Object.assign(orderView(ord), { oid }));
  } catch (e) {
    console.error('SHOP ORDER ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Giao key cho đơn đã nhận tiền (đơn đang ở trạng thái processing). Hết key thì chuyển nostock để giao sau khi admin nhập thêm.
async function deliverOrder(oid) {
  const ord = (await db.ref('orders/' + oid).once('value')).val();
  if (!ord) return null;
  let picked = null;
  try {
    picked = await popKey('shop', ord.productId);
    if (!picked) {
      await db.ref('orders/' + oid).update({ status: 'nostock', procAt: null });
      return Object.assign({}, ord, { status: 'nostock' });
    }
    const dl = (await db.ref('shop/' + ord.productId + '/dl').once('value')).val() || '';
    const done = { status: 'paid', key: picked, dl, paidAt: Date.now(), procAt: null };
    await db.ref('orders/' + oid).update(done);
    return Object.assign({}, ord, done);
  } catch (e) {
    // Lỗi sau khi đã lấy key: trả key về kho để không mất
    if (picked) await db.ref('shop/' + ord.productId + '/keys/r' + Date.now() + '_' + crypto.randomBytes(2).toString('hex')).set(picked).catch(() => {});
    throw e;
  }
}
// Chuyển đơn sang processing (chỉ 1 yêu cầu thắng); trả true nếu được phép giao
async function lockOrder(oid, from, extra) {
  const now = Date.now();
  let go = false;
  await db.ref('orders/' + oid).transaction((cur) => {
    go = false;
    if (!cur) return null;
    const stale = cur.status === 'processing' && now - (cur.procAt || 0) >= 60000;
    if (!from.includes(cur.status) && !stale) return;
    cur.status = 'processing';
    cur.procAt = now;
    if (extra) Object.assign(cur, extra);
    go = true;
    return cur;
  });
  return go;
}
// Kiểm tra thanh toán của đơn và giao key nếu đã nhận tiền
async function settleOrder(oid) {
  const ord = (await db.ref('orders/' + oid).once('value')).val();
  if (!ord) return null;
  const now = Date.now();
  if (ord.status === 'paid') return orderView(ord);
  if (ord.status === 'processing' && now - (ord.procAt || 0) < 60000) return orderView(ord);
  if (ord.status === 'nostock' || ord.status === 'processing') {
    // đã nhận tiền từ trước nhưng chưa giao được key: thử giao lại
    if (!(await lockOrder(oid, ['nostock']))) return orderView((await db.ref('orders/' + oid).once('value')).val() || ord);
    const o2 = await deliverOrder(oid);
    return orderView(o2 || ord);
  }
  if (ord.status !== 'pending') return orderView(ord);
  if (now - ord.createdAt > ORDER_TTL) return orderView(ord, 'expired');

  const list = await fetchBankHistory();
  let short = 0;
  let chosen = null;
  for (const tx of list) {
    if (!(amt(tx.creditAmount) > 0)) continue;
    if (!normMemo((tx.description || '') + ' ' + (tx.addDescription || '')).includes(ord.code)) continue;
    const got = amt(tx.creditAmount);
    if (got < ord.price) { short = Math.max(short, got); continue; }
    const id = txId(tx);
    let mine = false;
    await db.ref('payments/' + id).transaction((cur) => {
      mine = false;
      if (cur === null) { mine = true; return { oid, amount: got, at: now }; }
      if (cur.oid === oid) { mine = true; }
      return;
    });
    if (mine) { chosen = { id, amount: got }; break; }
  }
  if (!chosen) return Object.assign(orderView(ord), short ? { short } : {});
  if (!(await lockOrder(oid, ['pending'], { tranId: chosen.id, paidAmount: chosen.amount }))) {
    return orderView((await db.ref('orders/' + oid).once('value')).val() || ord);
  }
  const o2 = await deliverOrder(oid);
  return orderView(o2 || ord);
}

// Kiểm tra đơn: {oid}. Trang gọi mỗi vài giây trong lúc khách chuyển khoản.
app.post('/api/shop/check', rateLimit(40, 60 * 1000), async (req, res) => {
  try {
    const oid = String(req.body.oid || '');
    if (!validT(oid)) return res.json({ ok: false, code: 'GONE', message: 'Đơn không hợp lệ.' });
    let v;
    try {
      v = await settleOrder(oid);
    } catch (e) {
      // Không đọc được ngân hàng: không làm khách hoảng, chỉ báo chưa kiểm tra được
      console.error('SHOP CHECK ERROR:', e && e.message);
      const ord = (await db.ref('orders/' + oid).once('value')).val();
      if (!ord) return res.json({ ok: false, code: 'GONE', message: 'Đơn không tồn tại hoặc đã bị xóa.' });
      return res.json(Object.assign(orderView(ord), { bankError: true }));
    }
    if (!v) return res.json({ ok: false, code: 'GONE', message: 'Đơn không tồn tại hoặc đã bị xóa.' });
    res.json(v);
  } catch (e) {
    console.error('SHOP CHECK ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// ----- Admin: sản phẩm bán key -----
app.post('/api/admin/shop/list', adminAuth, async (req, res) => {
  try {
    const snap = await db.ref('shop').once('value');
    const items = [];
    snap.forEach((c) => {
      const v = c.val();
      if (!v) return;
      const keys = Object.keys(v.keys || {}).sort().map((kid) => ({ id: kid, key: v.keys[kid] }));
      items.push({ id: c.key, name: v.name || '', desc: v.desc || '', price: v.price || 0, image: v.image || '', dl: v.dl || '', count: keys.length, keys, createdAt: v.createdAt || 0 });
    });
    items.sort((a, b) => a.createdAt - b.createdAt);
    res.json({ ok: true, items, bank: { name: BANK.name, account: BANK.account, owner: BANK.owner, tokenSet: !!BANK_TOKEN } });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});
app.post('/api/admin/shop/save', adminAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    const desc = String(req.body.desc || '').trim().slice(0, 300);
    const price = parseInt(req.body.price, 10);
    const image = cleanImage(req.body.image);
    const dl = cleanLink(req.body.dl);
    if (!name) return res.json({ ok: false, message: 'Nhập tên sản phẩm' });
    if (!(price >= PRICE_MIN && price <= PRICE_MAX)) return res.json({ ok: false, message: 'Giá từ ' + PRICE_MIN + ' đến ' + PRICE_MAX + ' đồng' });
    if (image === null) return res.json({ ok: false, message: 'Ảnh không hợp lệ (dùng ảnh tải lên hoặc link https)' });
    if (dl === null) return res.json({ ok: false, message: 'Link tải phải bắt đầu bằng http:// hoặc https://' });
    let id = String(req.body.id || '');
    const data = { name, desc, price, image, dl };
    if (id) {
      if (!validStockId(id) || !(await db.ref('shop/' + id).once('value')).exists()) return res.json({ ok: false, message: 'Không tìm thấy sản phẩm' });
      await db.ref('shop/' + id).update(data);
    } else {
      id = 'p' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex');
      await db.ref('shop/' + id).set(Object.assign({ createdAt: Date.now() }, data));
    }
    res.json({ ok: true, id });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});
// Đơn gần đây (để hỗ trợ khách)
app.post('/api/admin/shop/orders', adminAuth, async (req, res) => {
  try {
    const snap = await db.ref('orders').once('value');
    const items = [];
    snap.forEach((c) => {
      const v = c.val();
      if (!v) return;
      items.push({ oid: c.key, code: v.code || '', product: v.productName || '', price: v.price || 0, status: v.status || '', createdAt: v.createdAt || 0, paidAt: v.paidAt || 0, paidAmount: v.paidAmount || 0, tranId: v.tranId || '', key: v.key || '' });
    });
    items.sort((a, b) => b.createdAt - a.createdAt);
    const paid = items.filter((x) => x.status === 'paid');
    res.json({ ok: true, items: items.slice(0, 80), total: items.length, paidCount: paid.length, paidSum: paid.reduce((s, x) => s + x.price, 0) });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});
// Giao lại cho đơn đã nhận tiền nhưng trước đó hết key (sau khi admin nhập thêm key)
app.post('/api/admin/shop/order/retry', adminAuth, async (req, res) => {
  try {
    const oid = String(req.body.oid || '');
    if (!validT(oid)) return res.json({ ok: false, message: 'Đơn không hợp lệ' });
    const ord = (await db.ref('orders/' + oid).once('value')).val();
    if (!ord) return res.json({ ok: false, message: 'Không tìm thấy đơn' });
    if (ord.status !== 'nostock') return res.json({ ok: false, message: 'Đơn này không ở trạng thái chờ key' });
    if (!(await lockOrder(oid, ['nostock']))) return res.json({ ok: false, message: 'Đơn đang được xử lý, thử lại sau vài giây' });
    const o2 = await deliverOrder(oid);
    if (!o2 || o2.status !== 'paid') return res.json({ ok: false, message: 'Kho vẫn hết key, hãy nhập thêm key cho sản phẩm này' });
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ ok: false, message: 'Lỗi server' }); }
});
// Thử đọc lịch sử giao dịch để biết API ngân hàng có chạy không
app.post('/api/admin/shop/banktest', adminAuth, async (req, res) => {
  try {
    const list = await fetchBankHistory(true);
    const credits = list.filter((t) => amt(t.creditAmount) > 0);
    res.json({
      ok: true,
      total: list.length,
      credits: credits.length,
      sample: credits.slice(0, 3).map((t) => ({ amount: amt(t.creditAmount), date: String(t.transactionDate || t.postingDate || ''), text: String(t.description || '').slice(0, 80) })),
    });
  } catch (e) {
    res.json({ ok: false, message: 'Không đọc được lịch sử giao dịch: ' + String(e.message || e).slice(0, 150) });
  }
});

// IP bị chặn
app.post('/api/admin/ips', adminAuth, async (req, res) => {
  const snap = await db.ref('blockedIps').once('value');
  const ips = [];
  snap.forEach((c) => { const v = c.val(); if (v) ips.push({ id: c.key, ip: v.ip || c.key, at: v.at || 0, reason: v.reason || '', strikes: v.strikes || 0 }); });
  ips.sort((a, b) => b.at - a.at);
  res.json({ ok: true, ips, limit: BAN_STRIKES });
});
app.post('/api/admin/ips/unblock', adminAuth, async (req, res) => {
  const k = ipKey(req.body.ip || req.body.id);
  await db.ref().update({ ['blockedIps/' + k]: null, ['strikes/' + k]: null });
  banCache.delete(k);
  res.json({ ok: true });
});
app.post('/api/admin/ips/block', adminAuth, async (req, res) => {
  const ip = String(req.body.ip || '').trim();
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return res.json({ ok: false, message: 'IP không hợp lệ' });
  await banIp(ip, 'admin', 0);
  res.json({ ok: true });
});

// Khôi phục phiên khi người dùng tải lại trang get / quay lại từ tab vượt link
app.post('/api/gate/session', rateLimit(40, 60 * 1000), async (req, res) => {
  try {
    const t = String(req.body.t || '');
    if (!validT(t)) return res.json({ ok: false, code: 'GONE', message: 'Phiên không hợp lệ.' });
    const cur = (await db.ref('sessions/' + t).once('value')).val();
    if (!cur) return res.json({ ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' });
    if (cur.uaHash !== sha(req.get('user-agent') || '')) return res.json({ ok: false, code: 'GONE', message: 'Hãy mở trang bằng đúng trình duyệt bạn đã bấm bắt đầu.' });
    if (!cur.used && Date.now() - cur.createdAt > SESSION_TTL) return res.json({ ok: false, code: 'GONE', message: 'Phiên đã hết hạn, hãy bắt đầu lại.' });
    const steps = cur.steps || 1;
    const done = [], links = [];
    for (let i = 1; i <= steps; i++) {
      const p = partOf(cur, i);
      done.push(!!(p && p.ok));
      links.push(p && !p.ok && p.link ? p.link : null);
    }
    res.json({ ok: true, steps, done, links, used: !!cur.used, name: cur.stockName || null });
  } catch (e) {
    console.error('GATE SESSION ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Tạo link vượt thứ i: {t, i, provider}
app.post('/api/gate/link', rateLimit(30, 60 * 1000), async (req, res) => {
  try {
    const t = String(req.body.t || '');
    const i = parseInt(req.body.i, 10);
    if (!validT(t) || !(i >= 1 && i <= 20)) return res.json({ ok: false, message: 'Yêu cầu không hợp lệ.' });
    const provider = pickProvider(req.body.provider);
    if (!provider) return res.json({ ok: false, message: 'Web vượt link không hợp lệ.' });
    const cur = (await db.ref('sessions/' + t).once('value')).val();
    if (!cur) return res.json({ ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' });
    if (cur.uaHash !== sha(req.get('user-agent') || '')) return res.json({ ok: false, message: 'Hãy mở trang bằng đúng trình duyệt bạn đã bấm bắt đầu.' });
    if (cur.used) return res.json({ ok: false, message: 'Phiên này đã nhận xong.' });
    if (Date.now() - cur.createdAt > SESSION_TTL) return res.json({ ok: false, code: 'GONE', message: 'Phiên đã hết hạn, hãy bắt đầu lại.' });
    const steps = cur.steps || 1;
    if (i > steps) return res.json({ ok: false, message: 'Yêu cầu không hợp lệ.' });
    for (let n = 1; n < i; n++) {
      const pp = partOf(cur, n);
      if (!pp || !pp.ok) return res.json({ ok: false, message: 'Hãy hoàn thành link ' + n + ' trước.' });
    }
    const old = partOf(cur, i);
    if (old && old.ok) return res.json({ ok: false, message: 'Link ' + i + ' đã xác minh rồi.' });
    const tk = crypto.randomBytes(16).toString('hex');
    const r = await makeShortLink(siteBase(req) + '/claim?t=' + t + '&i=' + i + '&k=' + tk, provider);
    if (!r.link) return res.json({ ok: false, message: shortFail(provider, r.detail), detail: r.detail || '' });
    await db.ref('sessions/' + t + '/parts/s' + i).set({ tk, at: Date.now(), link: r.link, provider, ok: false, bad: 0 });
    res.json({ ok: true, url: r.link, i, total: steps });
  } catch (e) {
    console.error('GATE LINK ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Trang /claim gọi sau khi người dùng vượt xong link i: kiểm tra rồi trả MÃ XÁC MINH
app.post('/api/gate/claim', rateLimit(30, 60 * 1000), async (req, res) => {
  try {
    const t = String(req.body.t || '');
    const k = String(req.body.k || '');
    const i = parseInt(req.body.i, 10);
    if (!validT(t) || !/^[a-f0-9]{32}$/.test(k) || !(i >= 1 && i <= 20)) return res.json({ ok: false, message: 'Link không hợp lệ.' });
    const cur = (await db.ref('sessions/' + t).once('value')).val();
    if (!cur) return res.json({ ok: false, message: 'Link không tồn tại hoặc đã hết hạn.' });
    const now = Date.now();
    if (cur.uaHash !== sha(req.get('user-agent') || '') || (STRICT_IP && cur.ipHash !== sha(clientIp(req)))) {
      return strikeReply(req, res, { ok: false, message: 'Hãy mở link bằng đúng trình duyệt bạn đã bấm tạo link.' }, 1, 'ua');
    }
    if (cur.used) return res.json({ ok: false, message: 'Phiên này đã nhận xong rồi.' });
    if (now - cur.createdAt > SESSION_TTL) return res.json({ ok: false, message: 'Phiên đã hết hạn, hãy bắt đầu lại.' });
    const p = partOf(cur, i);
    if (!p) return res.json({ ok: false, message: 'Link này đã bị thay bằng link mới hoặc chưa được tạo. Quay lại trang lấy key và bấm Tạo link.' });
    if (k !== p.tk) {
      return strikeReply(req, res, { ok: false, message: 'Mã link không đúng. Hãy vượt link theo đúng thứ tự, đừng dùng công cụ bypass.' }, 2, 'badk');
    }
    const waited = now - p.at;
    if (waited < MIN_SECONDS * 1000) {
      return strikeReply(req, res, {
        ok: false, code: 'TOO_FAST', wait: Math.ceil((MIN_SECONDS * 1000 - waited) / 1000),
        message: 'Bạn vượt link quá nhanh. Hãy làm đủ các bước trên trang vượt link rồi thử lại.',
      }, 1, 'fast');
    }
    res.json({ ok: true, code: codeFor(t, i, p.tk), step: i, total: cur.steps || 1, ret: cur.ret || '', verified: !!p.ok });
  } catch (e) {
    console.error('GATE CLAIM ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Nhập mã xác minh vào ô i: {t, i, code}
app.post('/api/gate/verify', rateLimit(40, 60 * 1000), async (req, res) => {
  try {
    const t = String(req.body.t || '');
    const i = parseInt(req.body.i, 10);
    const code = normCode(req.body.code);
    if (!validT(t) || !(i >= 1 && i <= 20)) return res.json({ ok: false, message: 'Yêu cầu không hợp lệ.' });
    if (code.length !== 6) return res.json({ ok: false, message: 'Mã xác minh gồm 6 ký tự.' });
    const now = Date.now();
    let result = { ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' };
    let locked = false;
    await db.ref('sessions/' + t).transaction((cur) => {
      locked = false;
      if (cur === null) { result = { ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' }; return null; }
      if (cur.used) { result = { ok: false, message: 'Phiên này đã nhận xong.' }; return; }
      if (now - cur.createdAt > SESSION_TTL) { result = { ok: false, code: 'GONE', message: 'Phiên đã hết hạn, hãy bắt đầu lại.' }; return; }
      const steps = cur.steps || 1;
      if (i > steps) { result = { ok: false, message: 'Yêu cầu không hợp lệ.' }; return; }
      const p = partOf(cur, i);
      if (!p) { result = { ok: false, message: 'Hãy bấm Tạo link ' + i + ' trước.' }; return; }
      if (p.ok) { result = { ok: true, done: doneCount(cur), total: steps }; return; }
      if ((p.bad || 0) >= MAX_BAD_CODE) { result = { ok: false, locked: true, message: 'Nhập sai quá nhiều lần. Hãy bấm Tạo lại link ' + i + ' để lấy mã mới.' }; return; }
      if (!safeEqual(code, codeFor(t, i, p.tk))) {
        p.bad = (p.bad || 0) + 1;
        locked = p.bad >= MAX_BAD_CODE;
        cur.parts['s' + i] = p;
        result = locked
          ? { ok: false, locked: true, message: 'Nhập sai quá nhiều lần. Hãy bấm Tạo lại link ' + i + ' để lấy mã mới.' }
          : { ok: false, bad: true, message: 'Mã chưa đúng, còn ' + (MAX_BAD_CODE - p.bad) + ' lần thử.' };
        return cur;
      }
      p.ok = true;
      p.okAt = now;
      cur.parts['s' + i] = p;
      result = { ok: true, done: doneCount(cur), total: steps };
      return cur;
    });
    if (locked) {
      const sv = await strike(req, 1, 'badcode');
      if (sv.banned) return res.status(403).json({ ok: false, code: 'IP_BANNED', message: BAN_MSG });
    }
    res.json(result);
  } catch (e) {
    console.error('GATE VERIFY ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

// Đủ N mã -> nhận key trong kho: {t}
app.post('/api/gate/finish', rateLimit(20, 60 * 1000), async (req, res) => {
  const t = String(req.body.t || '');
  if (!validT(t)) return res.json({ ok: false, message: 'Yêu cầu không hợp lệ.' });
  const uaHash = sha(req.get('user-agent') || '');
  const now = Date.now();
  let result = { ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' };
  try {
    await db.ref('sessions/' + t).transaction((cur) => {
      if (cur === null) { result = { ok: false, code: 'GONE', message: 'Phiên không tồn tại hoặc đã hết hạn, hãy bắt đầu lại.' }; return null; }
      if (cur.uaHash !== uaHash) { result = { ok: false, message: 'Hãy mở trang bằng đúng trình duyệt bạn đã bấm bắt đầu.' }; return; }
      if (!cur.stockId) { result = { ok: false, code: 'GONE', message: 'Phiên cũ không còn dùng được, hãy bắt đầu lại.' }; return; }
      if (cur.used) {
        result = { ok: true, again: true, key: cur.key || null, product: cur.stockName || null, stockId: cur.stockId, steps: cur.steps || 1 };
        return;
      }
      if (now - cur.createdAt > SESSION_TTL) { result = { ok: false, code: 'GONE', message: 'Phiên đã hết hạn, hãy bắt đầu lại.' }; return; }
      const steps = cur.steps || 1;
      const n = doneCount(cur);
      if (n < steps) { result = { ok: false, message: 'Mới xác minh ' + n + '/' + steps + ' link. Hãy làm đủ rồi nhận.' }; return; }
      cur.used = true;
      cur.usedAt = now;
      result = { ok: true, created: true, steps, stockId: cur.stockId, product: cur.stockName || null };
      return cur;
    });

    // Mở lại kết quả đã nhận
    if (result.ok && result.again) {
      result.dl = await getStockDl(result.stockId);
      delete result.stockId;
      return res.json(result);
    }
    if (!result.ok || !result.created) return res.json(result);

    // Lần đầu nhận: lấy 1 key ra khỏi kho, người sau không nhận lại được key này
    let picked = null;
    try {
      picked = await popKey('stock', result.stockId);
      if (!picked) {
        await db.ref('sessions/' + t).update({ used: false, key: null });
        return res.json({ ok: false, message: 'Kho đã hết key, vui lòng quay lại sau.' });
      }
      result.key = picked;
      result.dl = await getStockDl(result.stockId);
      await db.ref('sessions/' + t).update({ key: picked });
    } catch (e) {
      // Lỗi sau khi đã lấy key: trả key về kho để không mất
      if (picked) await db.ref('stock/' + result.stockId + '/keys/r' + Date.now() + '_' + crypto.randomBytes(2).toString('hex')).set(picked).catch(() => {});
      await db.ref('sessions/' + t).update({ used: false, key: null }).catch(() => {});
      throw e;
    }
    delete result.stockId;
    res.json(result);
  } catch (e) {
    console.error('GATE FINISH ERROR:', e);
    res.status(500).json({ ok: false, message: 'Lỗi server' });
  }
});

app.get('/health', (req, res) => res.send('ok'));

// ===== Dọn dẹp tự động =====
// - Xóa key đã hết hạn (không đụng tới key vĩnh viễn, key đang đóng băng, hoặc khi đang bảo trì)
// - Xóa phiên vượt link cũ và đơn mua key cũ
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
    const ords = await db.ref('orders').once('value');
    ords.forEach((c) => {
      const v = c.val();
      const age = now - ((v && v.createdAt) || 0);
      const keep = v && (v.status === 'paid' || v.status === 'processing' || v.status === 'nostock') ? ORDER_KEEP_PAID : ORDER_KEEP;
      if (!v || age > keep) { updates['orders/' + c.key] = null; if (v && v.code) updates['orderCodes/' + v.code] = null; }
    });
    const pays = await db.ref('payments').once('value');
    pays.forEach((c) => { const v = c.val(); if (!v || now - (v.at || 0) > ORDER_KEEP_PAID + 5 * D) updates['payments/' + c.key] = null; });
    const st = await db.ref('strikes').once('value');
    st.forEach((c) => { const v = c.val(); if (!v || !v.first || now - v.first > STRIKE_WINDOW) updates['strikes/' + c.key] = null; });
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
