const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const path = require('path');
const {
  db, ownerFromDb, ownerToDb, ownerFields,
  ALL_PERMISSIONS, permissionsForRole, normalizePermissions, replaceOwnerMarks
} = require('./db');

const app = express();
const PORT = 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-in-production';

app.use(cors());
app.use(express.json({ limit: '1mb' }));

// فتح واجهة التطبيق من نفس المنفذ لتسهيل التشغيل المحلي.
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'Alp-Properties.html'));
});

function publicUser(row) {
  return {
    id: row.id,
    name: row.name,
    username: row.username,
    role: row.role,
    active: Boolean(row.active),
    createdAt: row.created_at,
    permissions: normalizePermissions(row.permissions, row.role)
  };
}

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'رمز الدخول مطلوب' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (!row || !row.active) return res.status(401).json({ error: 'الحساب غير نشط' });
    req.user = publicUser(row);
    next();
  } catch (_) {
    return res.status(401).json({ error: 'رمز الدخول غير صالح أو منتهي' });
  }
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'غير مصرّح' });
    next();
  };
}

function requirePermission(permission) {
  return (req, res, next) => {
    if (req.user.role === 'admin' || req.user.permissions[permission]) return next();
    return res.status(403).json({ error: 'غير مصرّح بهذه الصلاحية' });
  };
}

function requireAnyPermission(...permissions) {
  return (req, res, next) => {
    if (req.user.role === 'admin' ||
        permissions.some(permission => req.user.permissions[permission])) return next();
    return res.status(403).json({ error: 'غير مصرّح بهذه الصلاحية' });
  };
}

function addLog(req, action, details = '', target = '') {
  db.prepare(`
    INSERT INTO logs (at, user_name, username, action, details, target)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(new Date().toISOString(), req.user.name, req.user.username, action, details, target);
}

function validateOwner(body) {
  const out = {};
  ownerFields.forEach(field => {
    out[field] = body[field] === undefined || body[field] === null
      ? '' : String(body[field]).trim();
  });
  if (!out.buildingNo || !out.houseNo || !out.name) {
    return { error: 'رقم البناء ورقم المسكن والاسم حقول إلزامية' };
  }
  return { data: out };
}

function normalizeOwnerMarks(value) {
  if (!Array.isArray(value)) return [];
  return value.map(mark => {
    const type = ['حجز','بيع','أخرى'].includes(mark.type) ? mark.type : 'أخرى';
    const status = mark.status === 'released' ? 'released' : 'active';
    const releaseType = ['ترقين كامل','ترقين جزئي','إلغاء الإشارة'].includes(mark.releaseType)
      ? mark.releaseType : '';
    return {
      type,
      details: String(mark.details || '').trim(),
      date: String(mark.date || '').trim(),
      reference: String(mark.reference || '').trim(),
      status,
      releaseType,
      releaseDate: String(mark.releaseDate || '').trim(),
      releaseReference: String(mark.releaseReference || '').trim(),
      releaseNotes: String(mark.releaseNotes || '').trim()
    };
  });
}

app.post('/api/auth/login', (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
  if (!row || !bcrypt.compareSync(password, row.password_hash)) {
    return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة' });
  }
  if (!row.active) return res.status(403).json({ error: 'هذا الحساب موقوف' });
  const user = publicUser(row);
  const token = jwt.sign({ id: user.id, role: user.role }, JWT_SECRET, { expiresIn: '8h' });
  const fakeReq = { user };
  addLog(fakeReq, 'تسجيل دخول', `دخول المستخدم ${user.name}`, user.username);
  res.json({ token, user });
});

app.post('/api/auth/logout', auth, (req, res) => {
  addLog(req, 'تسجيل خروج', `خروج المستخدم ${req.user.name}`, req.user.username);
  res.json({ ok: true });
});

app.get('/api/auth/me', auth, (req, res) => res.json({ user: req.user }));

app.get('/api/owners', auth,
  requireAnyPermission('entryView', 'certView', 'dashboardView'), (req, res) => {
  const rows = db.prepare('SELECT * FROM owners ORDER BY id DESC').all();
  res.json(rows.map(ownerFromDb));
});

app.post('/api/owners', auth, requirePermission('entryCreate'), (req, res) => {
  const checked = validateOwner(req.body);
  if (checked.error) return res.status(400).json({ error: checked.error });
  const values = ownerToDb(checked.data);
  const columns = Object.keys(values);
  const placeholders = columns.map(() => '?').join(',');
  const marks = normalizeOwnerMarks(req.body.ownerMarks);
  const saveOwner = db.transaction(() => {
    const result = db.prepare(`
      INSERT INTO owners (${columns.join(',')}, created_at, created_by)
      VALUES (${placeholders}, ?, ?)
    `).run(...columns.map(k => values[k]), new Date().toISOString(), req.user.username);
    replaceOwnerMarks(result.lastInsertRowid, marks);
    return result.lastInsertRowid;
  });
  const ownerId = saveOwner();
  const owner = ownerFromDb(db.prepare('SELECT * FROM owners WHERE id = ?').get(ownerId));
  addLog(req, 'إضافة مالك',
    `${owner.name} ${owner.family || ''} — بناء ${owner.buildingNo} مسكن ${owner.houseNo}`, String(owner.id));
  res.status(201).json(owner);
});

app.put('/api/owners/:id', auth, requirePermission('entryEdit'), (req, res) => {
  const current = db.prepare('SELECT * FROM owners WHERE id = ?').get(req.params.id);
  if (!current) return res.status(404).json({ error: 'السجل غير موجود' });
  const checked = validateOwner(req.body);
  if (checked.error) return res.status(400).json({ error: checked.error });
  const values = ownerToDb(checked.data);
  const assignments = Object.keys(values).map(k => `${k} = ?`).join(',');
  const marks = normalizeOwnerMarks(req.body.ownerMarks);
  const updateOwner = db.transaction(() => {
    db.prepare(`
      UPDATE owners SET ${assignments}, updated_at = ?, updated_by = ?
      WHERE id = ?
    `).run(...Object.keys(values).map(k => values[k]), new Date().toISOString(),
      req.user.username, req.params.id);
    replaceOwnerMarks(req.params.id, marks);
  });
  updateOwner();
  const owner = ownerFromDb(db.prepare('SELECT * FROM owners WHERE id = ?').get(req.params.id));
  addLog(req, 'تعديل مالك',
    `${owner.name} ${owner.family || ''} — بناء ${owner.buildingNo} مسكن ${owner.houseNo}`, String(owner.id));
  res.json(owner);
});

app.delete('/api/owners/:id', auth, requirePermission('entryDelete'), (req, res) => {
  const owner = ownerFromDb(db.prepare('SELECT * FROM owners WHERE id = ?').get(req.params.id));
  if (!owner) return res.status(404).json({ error: 'السجل غير موجود' });
  db.prepare('DELETE FROM owners WHERE id = ?').run(req.params.id);
  addLog(req, 'حذف مالك',
    `${owner.name} ${owner.family || ''} — بناء ${owner.buildingNo} مسكن ${owner.houseNo}`, String(owner.id));
  res.json({ ok: true });
});

app.get('/api/users', auth, requireRole('admin'), (req, res) => {
  res.json(db.prepare('SELECT * FROM users ORDER BY id').all().map(publicUser));
});

app.post('/api/users', auth, requireRole('admin'), (req, res) => {
  const name = String(req.body.name || '').trim();
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const role = String(req.body.role || '');
  const permissions = normalizePermissions(req.body.permissions, role);
  if (!name || !username || !password || !['admin','employee','viewer'].includes(role)) {
    return res.status(400).json({ error: 'بيانات المستخدم غير مكتملة' });
  }
  if (db.prepare('SELECT id FROM users WHERE username = ?').get(username)) {
    return res.status(409).json({ error: 'اسم المستخدم مستخدم مسبقاً' });
  }
  const result = db.prepare(`
    INSERT INTO users (name, username, password_hash, role, active, created_at, permissions)
    VALUES (?, ?, ?, ?, 1, ?, ?)
  `).run(name, username, bcrypt.hashSync(password, 10), role,
    new Date().toISOString(), JSON.stringify(permissions));
  const user = publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid));
  addLog(req, 'إضافة مستخدم', `${name} (${username}) — ${role}`, username);
  res.status(201).json(user);
});

app.patch('/api/users/:id', auth, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'لا يمكنك إيقاف حسابك الحالي' });
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: 'المستخدم غير موجود' });
  const updates = [];
  const values = [];
  if (typeof req.body.active === 'boolean') {
    updates.push('active = ?');
    values.push(req.body.active ? 1 : 0);
  }
  if (req.body.permissions !== undefined) {
    const permissions = normalizePermissions(req.body.permissions, row.role);
    updates.push('permissions = ?');
    values.push(JSON.stringify(permissions));
  }
  if (!updates.length) return res.status(400).json({ error: 'لا توجد بيانات للتعديل' });
  db.prepare(`UPDATE users SET ${updates.join(',')} WHERE id = ?`).run(...values, id);
  const user = publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id));
  addLog(req, 'تعديل مستخدم',
    req.body.permissions !== undefined ? `تعديل صلاحيات ${user.name}` :
      `${user.name} → ${user.active ? 'تنشيط' : 'إيقاف'}`, user.username);
  res.json(user);
});

app.delete('/api/users/:id', auth, requireRole('admin'), (req, res) => {
  const id = Number(req.params.id);
  if (id === req.user.id) return res.status(400).json({ error: 'لا يمكنك حذف حسابك الحالي' });
  const row = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!row) return res.status(404).json({ error: 'المستخدم غير موجود' });
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
  addLog(req, 'حذف مستخدم', `${row.name} (${row.username})`, row.username);
  res.json({ ok: true });
});

app.get('/api/logs', auth,
  requireAnyPermission('logsView', 'dashboardView'), (req, res) => {
  const rows = db.prepare('SELECT * FROM logs ORDER BY id DESC LIMIT 500').all();
  res.json(rows.map(r => ({
    id:r.id, at:r.at, user:r.user_name, username:r.username,
    action:r.action, details:r.details, target:r.target
  })));
});

app.post('/api/logs', auth, requirePermission('certIssue'), (req, res) => {
  const action = String(req.body.action || '').trim();
  if (!action) return res.status(400).json({ error: 'action مطلوب' });
  addLog(req, action, String(req.body.details || ''), String(req.body.target || ''));
  res.status(201).json({ ok: true });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({
    error: err.status === 400 ? 'بيانات JSON غير صالحة' : 'خطأ داخلي في الخادم'
  });
});

app.listen(PORT, () => console.log(`API running on http://localhost:${PORT}`));
