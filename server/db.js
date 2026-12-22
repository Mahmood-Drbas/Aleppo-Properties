const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

// تُنشأ قاعدة البيانات داخل مجلد server حتى تبقى بعد إعادة التشغيل.
const db = new Database(path.join(__dirname, 'data.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','employee','viewer')),active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL)");

// ترقية قاعدة البيانات القديمة بإضافة مصفوفة صلاحيات لكل مستخدم.
const userColumns = db.prepare('PRAGMA table_info(users)').all().map(c => c.name);
if (!userColumns.includes('permissions')) {
  db.exec("ALTER TABLE users ADD COLUMN permissions TEXT NOT NULL DEFAULT '{}'");
}

db.exec(`
  CREATE TABLE IF NOT EXISTS owners (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    national_id TEXT NOT NULL DEFAULT '',
    verify_no TEXT NOT NULL DEFAULT '',
    building_no TEXT NOT NULL,
    house_no TEXT NOT NULL,
    entrance TEXT NOT NULL DEFAULT '0',
    name TEXT NOT NULL,
    father TEXT NOT NULL DEFAULT '',
    family TEXT NOT NULL DEFAULT '',
    mother TEXT NOT NULL DEFAULT '',
    share TEXT NOT NULL DEFAULT '',
    project TEXT NOT NULL DEFAULT '',
    zone TEXT NOT NULL DEFAULT '',
    contract_no TEXT NOT NULL DEFAULT '',
    contract_date TEXT NOT NULL DEFAULT '',
    marks TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    installments TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL,
    updated_at TEXT,
    updated_by TEXT
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    user_name TEXT NOT NULL,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT ''
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS owner_marks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    mark_date TEXT NOT NULL DEFAULT '',
    reference TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    release_type TEXT NOT NULL DEFAULT '',
    release_date TEXT NOT NULL DEFAULT '',
    release_reference TEXT NOT NULL DEFAULT '',
    release_notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    FOREIGN KEY(owner_id) REFERENCES owners(id) ON DELETE CASCADE
  )
`);

db.exec('CREATE INDEX IF NOT EXISTS idx_owner_marks_owner ON owner_marks(owner_id)');

const ownerFields = [
  'nationalId','verifyNo','buildingNo','houseNo','entrance','name','father',
  'family','mother','share','project','zone','contractNo','contractDate',
  'marks','notes','installments'
];

const dbOwnerFields = [
  'national_id','verify_no','building_no','house_no','entrance','name','father',
  'family','mother','share','project','zone','contract_no','contract_date',
  'marks','notes','installments'
];

const ALL_PERMISSIONS = {
  dashboardView:true,
  entryView:true,
  entryCreate:true,
  entryEdit:true,
  entryDelete:true,
  certView:true,
  certIssue:true,
  logsView:true,
  usersView:true,
  usersManage:true
};

function permissionsForRole(role) {
  if (role === 'admin') return { ...ALL_PERMISSIONS };
  if (role === 'employee') {
    return {
      dashboardView:true, entryView:true, entryCreate:true, entryEdit:true,
      entryDelete:true, certView:true, certIssue:true, logsView:true,
      usersView:false, usersManage:false
    };
  }
  return {
    dashboardView:true, entryView:true, entryCreate:false, entryEdit:false,
    entryDelete:false, certView:true, certIssue:false, logsView:true,
    usersView:false, usersManage:false
  };
}

function normalizePermissions(value, role) {
  let parsed = value;
  if (typeof value === 'string') {
    try { parsed = JSON.parse(value); } catch (_) { parsed = {}; }
  }
  const defaults = permissionsForRole(role);
  if (!parsed || typeof parsed !== 'object') return defaults;
  return Object.fromEntries(
    Object.keys(defaults).map(key => [key, Boolean(parsed[key])])
  );
}

function ownerFromDb(row) {
  if (!row) return null;
  const out = { id: row.id };
  ownerFields.forEach((field, i) => { out[field] = row[dbOwnerFields[i]] || ''; });
  out.createdAt = row.created_at;
  out.createdBy = row.created_by;
  out.updatedAt = row.updated_at || null;
  out.updatedBy = row.updated_by || null;
  out.ownerMarks = db.prepare(`
    SELECT id, type, details, mark_date, reference, status,
           release_type, release_date, release_reference, release_notes
    FROM owner_marks WHERE owner_id = ? ORDER BY id
  `).all(row.id).map(mark => ({
    id: mark.id,
    type: mark.type,
    details: mark.details,
    date: mark.mark_date,
    reference: mark.reference,
    status: mark.status,
    releaseType: mark.release_type,
    releaseDate: mark.release_date,
    releaseReference: mark.release_reference,
    releaseNotes: mark.release_notes
  }));
  return out;
}

function ownerToDb(owner) {
  const out = {};
  ownerFields.forEach((field, i) => {
    out[dbOwnerFields[i]] = owner[field] === undefined || owner[field] === null
      ? '' : String(owner[field]).trim();
  });
  return out;
}

function replaceOwnerMarks(ownerId, marks) {
  db.prepare('DELETE FROM owner_marks WHERE owner_id = ?').run(ownerId);
  const insert = db.prepare(`
    INSERT INTO owner_marks (
      owner_id, type, details, mark_date, reference, status,
      release_type, release_date, release_reference, release_notes, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const now = new Date().toISOString();
  marks.forEach(mark => {
    insert.run(
      ownerId,
      mark.type,
      mark.details,
      mark.date,
      mark.reference,
      mark.status,
      mark.releaseType,
      mark.releaseDate,
      mark.releaseReference,
      mark.releaseNotes,
      now
    );
  });
}

function seed() {
  const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (count === 0) {
    const now = new Date().toISOString();
    const insert = db.prepare(`
      INSERT INTO users (name, username, password_hash, role, active, created_at, permissions)
      VALUES (?, ?, ?, ?, 1, ?, ?)
    `);
    insert.run('المدير العام', 'admin', bcrypt.hashSync('admin123', 10), 'admin', now,
      JSON.stringify(permissionsForRole('admin')));
    insert.run('موظف شؤون الأملاك', 'emp', bcrypt.hashSync('emp123', 10), 'employee', now,
      JSON.stringify(permissionsForRole('employee')));
  }

  // تحديث المستخدمين القدماء إلى صلاحيات افتراضية حسب الدور.
  const updatePermissions = db.prepare('UPDATE users SET permissions = ? WHERE id = ?');
  db.prepare("SELECT id, role, permissions FROM users WHERE permissions = '{}' OR permissions IS NULL")
    .all().forEach(user => updatePermissions.run(
      JSON.stringify(permissionsForRole(user.role)), user.id
    ));

  const ownerCount = db.prepare('SELECT COUNT(*) AS n FROM owners').get().n;
  if (ownerCount === 0) {
    const now = new Date().toISOString();
    const insert = db.prepare(`
      INSERT INTO owners (
        national_id, verify_no, building_no, house_no, entrance, name, father,
        family, mother, share, project, zone, contract_no, contract_date,
        marks, notes, installments, created_at, created_by
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const add = (o) => insert.run(
      o.nationalId, o.verifyNo, o.buildingNo, o.houseNo, o.entrance, o.name,
      o.father, o.family, o.mother, o.share, o.project, o.zone, o.contractNo,
      o.contractDate, o.marks, o.notes, o.installments, now, 'admin'
    );

    add({ nationalId:'01010012345', verifyNo:'V-1001', buildingNo:'1', houseNo:'1',
      entrance:'0', name:'أحمد', father:'محمد', family:'الخالدي', mother:'فاطمة',
      share:'2400', project:'الخالدية', zone:'بلليرمون', contractNo:'', contractDate:'',
      marks:'', notes:'ان المسكن الشعبي المذكور أعلاه لم يسجل حتى الآن في الصحائف العقارية لحين إنهاء عملية الإفراز في المنطقة .',
      installments:'' });
    add({ nationalId:'01010012346', verifyNo:'V-1002', buildingNo:'1', houseNo:'1',
      entrance:'0', name:'سليم', father:'أحمد', family:'الخالدي', mother:'خديجة',
      share:'600 سهم\n1800 سهم', project:'الخالدية', zone:'بلليرمون',
      contractNo:'228', contractDate:'7/7/2001', marks:'', notes:'', installments:'' });
    add({ nationalId:'01010012347', verifyNo:'V-1003', buildingNo:'1', houseNo:'1',
      entrance:'0', name:'ليلى', father:'محمود', family:'الحلبي', mother:'سميرة',
      share:'2400', project:'الخالدية', zone:'بلليرمون', contractNo:'73',
      contractDate:'19/4/2022', marks:'', notes:'', installments:'' });
    add({ nationalId:'01010022345', verifyNo:'V-2001', buildingNo:'2', houseNo:'3',
      entrance:'1', name:'سامر', father:'إبراهيم', family:'القاضي', mother:'نجاح',
      share:'1800', project:'الشهباء', zone:'الحمدانية', contractNo:'145',
      contractDate:'12/9/2019', marks:'', notes:'', installments:'قسطان شهريان' });
  }
}

seed();

module.exports = {
  db, seed, ownerFromDb, ownerToDb, ownerFields,
  ALL_PERMISSIONS, permissionsForRole, normalizePermissions, replaceOwnerMarks
};
