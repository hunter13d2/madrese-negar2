/* ============================================================
   مدرسه‌نگر — بک‌اند
   فقط با ماژول‌های داخلی Node.js (بدون هیچ نصبی!)
   اجرا:  node server.js
   ============================================================ */
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const zlib = require("node:zlib");

const PORT = Number(process.env.PORT) || 3000;
const DATA_FILE = path.join(__dirname, "data.json");
const PUBLIC_DIR = path.join(__dirname, "public");

/* ================= دیتابیس فایلی (data.json) ================= */
function loadDB() {
  try {
    const db = JSON.parse(fs.readFileSync(DATA_FILE, "utf-8"));
    // آرایه‌های جدید اگر نبودند ساخته می‌شوند (سازگاری با دیتابیس قدیمی)
    for (const key of ["users", "schools", "memberships", "joinRequests",
                       "classes", "news", "messages", "events", "facilities",
                       "grades", "exams", "notes"])
      if (!Array.isArray(db[key])) db[key] = [];
    return db;
  } catch {
    return { users: [], schools: [], memberships: [], joinRequests: [],
             classes: [], news: [], messages: [], events: [], facilities: [],
             grades: [], exams: [], notes: [] };
  }
}
function saveDB(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), "utf-8");
}

/* ================= امنیت: هش کردن رمز عبور ================= */
// رمز هرگز به صورت متن ساده ذخیره نمی‌شود؛ scrypt + salt تصادفی
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return salt + ":" + hash;
}
function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(":");
  const check = crypto.scryptSync(password, salt, 64).toString("hex");
  // timingSafeEqual برای جلوگیری از حملات زمان‌سنجی
  return crypto.timingSafeEqual(Buffer.from(hash, "hex"), Buffer.from(check, "hex"));
}

/* ================= نشست‌ها (Session) ================= */
// توکن تصادفی → در کوکی HttpOnly ذخیره می‌شود؛ سمت سرور در حافظه
const sessions = new Map(); // token → userId

function getSessionUser(req) {
  const cookies = parseCookies(req.headers.cookie || "");
  const token = cookies.mn_session;
  if (!token || !sessions.has(token)) return null;
  const userId = sessions.get(token);
  return loadDB().users.find((u) => u.id === userId) || null;
}
function parseCookies(header) {
  const out = {};
  header.split(";").forEach((c) => {
    const [k, ...v] = c.trim().split("=");
    if (k) out[k] = v.join("=");
  });
  return out;
}

/* ================= پاسخ‌های کمکی ================= */
function sendJSON(res, status, data, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", ...headers });
  res.end(JSON.stringify(data));
}
function readBody(req) {
  return new Promise((resolve) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      try { resolve(JSON.parse(body || "{}")); }
      catch { resolve({}); }
    });
  });
}
// خواندن بدنه خام (برای آپلود فایل ایمپورت)
function readRawBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
  });
}

/* ================= اعتبارسنجی سمت سرور ================= */
const ROLES = ["manager", "teacher", "student", "staff"];
const GRADES = ["پیش‌دبستانی", "ابتدایی", "متوسطه اول", "متوسطه دوم"];

/* ================= سمت کادر مدرسه و یادداشت‌ها ================= */
const STAFF_ROLES = ["vice", "counselor", "other"];
const STAFF_ROLE_LABELS = { vice: "معاون", counselor: "مشاور", other: "کادر" };
// هر نوع یادداشت برای کدام سمت‌ها مجاز است
const NOTE_TYPES = {
  counseling: { label: "مشاوره تحصیلی", roles: ["counselor"] },
  family:     { label: "تماس با خانواده", roles: ["counselor"] },
  discipline: { label: "انتظامی",         roles: ["vice"] },
  absence:    { label: "غیبت",            roles: ["vice"] },
  followup:   { label: "پیگیری عمومی",    roles: ["counselor", "vice", "other"] },
};

/* ================= امکانات و سطح مدرسه ================= */
// چک‌لیست امکاناتی که مدیر می‌تواند برای مدرسه تیک بزند
const FACILITIES = [
  { key: "computer_lab",  label: "آزمایشگاه کامپیوتر", emoji: "💻", score: 2 },
  { key: "science_lab",   label: "آزمایشگاه علوم",     emoji: "🔬", score: 2 },
  { key: "library",       label: "کتابخانه",           emoji: "📚", score: 2 },
  { key: "sports_hall",   label: "سالن ورزشی",         emoji: "⚽", score: 2 },
  { key: "prayer_room",   label: "نمازخانه",           emoji: "🕌", score: 1 },
  { key: "workshop",      label: "کارگاه فنی",         emoji: "🛠️", score: 2 },
  { key: "smart_class",   label: "کلاس هوشمند",        emoji: "🖥️", score: 2 },
  { key: "buffet",        label: "بوفه",               emoji: "🍎", score: 1 },
  { key: "health_room",   label: "اتاق بهداشت",        emoji: "🩺", score: 1 },
  { key: "counseling",    label: "اتاق مشاوره",        emoji: "🧠", score: 1 },
];
const FACILITY_SCORE_MAX = FACILITIES.reduce((s, f) => s + f.score, 0); // 16

// سطح مدرسه از روی امکانات + کلاس‌ها: ۱ تا ۳ ستاره
function schoolLevel(db, schoolId) {
  const f = db.facilities.find((x) => x.schoolId === schoolId);
  const got = f ? f.items.reduce((s, k) => {
    const def = FACILITIES.find((x) => x.key === k);
    return s + (def ? def.score : 0);
  }, 0) : 0;
  const classCount = db.classes.filter((c) => c.schoolId === schoolId).length;
  const total = got + Math.min(classCount, 4) * 2; // کلاس‌ها حداکثر ۸ امتیاز
  const max = FACILITY_SCORE_MAX + 8;
  if (total >= max * 0.75) return 3;
  if (total >= max * 0.45) return 2;
  if (total > 0) return 1;
  return 0;
}

/* ================= ابزارهای عضویت ================= */
function getManagerSchool(db, user) {
  if (!user || user.role !== "manager") return null;
  return db.schools.find((s) => s.managerId === user.id) || null;
}
function getApprovedMembership(db, schoolId, userId) {
  return db.memberships.find((m) => m.schoolId === schoolId && m.userId === userId) || null;
}
function userName(db, id) {
  const u = db.users.find((x) => x.id === id);
  return u ? u.firstName + " " + u.lastName : "—";
}
function schoolOfUser(db, user) {
  if (!user) return { status: "none", school: null };
  // مدیر: مدرسه‌ای که خودش ثبت کرده
  if (user.role === "manager") {
    const school = db.schools.find((s) => s.managerId === user.id) || null;
    return school ? { status: "approved", school, membership: null } : { status: "none", school: null };
  }
  const m = db.memberships.find((x) => x.userId === user.id);
  if (m) {
    const school = db.schools.find((s) => s.id === m.schoolId) || null;
    return { status: "approved", school, membership: m };
  }
  const req = db.joinRequests.find((r) => r.userId === user.id && r.status === "pending");
  if (req) {
    const school = db.schools.find((s) => s.id === req.schoolId) || null;
    return { status: "pending", school, membership: null };
  }
  return { status: "none", school: null };
}

/* ================= ابزارهای معلم ================= */
// فهرست درس‌های قابل انتخاب برای معلم
const SUBJECTS = [
  "ریاضی", "علوم تجربی", "فیزیک", "شیمی", "زیست‌شناسی",
  "فارسی", "عربی", "زبان انگلیسی", "مطالعات اجتماعی",
  "تاریخ", "جغرافیا", "دین و زندگی", "قرآن",
  "هنر", "تربیت بدنی", "کار و فناوری",
];

function teacherContext(db, user) {
  if (!user || user.role !== "teacher") return null;
  const membership = db.memberships.find((m) => m.userId === user.id) || null;
  if (!membership) return null;
  const school = db.schools.find((s) => s.id === membership.schoolId) || null;
  return school ? { school, membership } : null;
}
function classStudentList(db, classId) {
  return db.memberships
    .filter((m) => m.classId === classId && m.role === "student")
    .map((m) => db.users.find((u) => u.id === m.userId))
    .filter(Boolean)
    .map(publicUser);
}
function teacherSubjects(membership) {
  return Array.isArray(membership.subjects) ? membership.subjects : [];
}
function teacherClassIds(membership) {
  return Array.isArray(membership.classIds) ? membership.classIds : [];
}

/* ================= ابزارهای کادر مدرسه ================= */
function staffContext(db, user) {
  if (!user || user.role !== "staff") return null;
  const membership = db.memberships.find((m) => m.userId === user.id) || null;
  if (!membership) return null;
  const school = db.schools.find((s) => s.id === membership.schoolId) || null;
  return school ? { school, membership } : null;
}
function staffRoleOf(user) {
  return STAFF_ROLES.includes(user && user.staffRole) ? user.staffRole : "other";
}
function allowedNoteTypes(staffRole) {
  return Object.keys(NOTE_TYPES).filter((t) => NOTE_TYPES[t].roles.includes(staffRole));
}

/* ============================================================
   پارسر ZIP دست‌ساز — فقط با zlib داخلی Node
   برای خواندن فایل‌های اکسل (xlsx) و ورد (docx) بدون هیچ پکیجی
   ============================================================ */
function unzip(buffer) {
  // پیدا کردن End of Central Directory (EOCD)
  const eocdSig = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
  let eocd = -1;
  for (let i = buffer.length - 22; i >= 0; i--) {
    if (buffer[i] === 0x50 && buffer.compare(eocdSig, 0, 4, i, i + 4) === 0) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("ساختار ZIP پیدا نشد");
  const count = buffer.readUInt16LE(eocd + 10);
  const cdOffset = buffer.readUInt32LE(eocd + 16);
  const files = {};
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    // امضای central directory file header: PK\x01\x02
    if (buffer.readUInt32LE(p) !== 0x02014b50) break;
    const method = buffer.readUInt16LE(p + 10);
    const compSize = buffer.readUInt32LE(p + 20);
    const nameLen = buffer.readUInt16LE(p + 28);
    const extraLen = buffer.readUInt16LE(p + 30);
    const commentLen = buffer.readUInt16LE(p + 32);
    const localOffset = buffer.readUInt32LE(p + 42);
    // بعضی ZIPسازها به جای / بک‌اسلش می‌نویسند؛ یکدست می‌کنیم
    const name = buffer.slice(p + 46, p + 46 + nameLen).toString("utf-8").replace(/\\/g, "/");

    // خواندن هدر محلی برای پیدا کردن شروع داده فشرده
    const localNameLen = buffer.readUInt16LE(localOffset + 26);
    const localExtraLen = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const data = buffer.slice(dataStart, dataStart + compSize);

    if (method === 0) files[name] = data;                    // ذخیره‌شده بدون فشرده‌سازی
    else if (method === 8) files[name] = zlib.inflateRawSync(data); // deflate
    p += 46 + nameLen + extraLen + commentLen;
  }
  return files;
}
// تبدیل موجودیت‌های XML به کاراکتر (&amp; → & و ...)
function xmlDecode(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (m, e) => {
    if (e[0] === "#")
      return String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
    return { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" }[e.toLowerCase()];
  });
}
// برداشتن تگ‌های XML و برگرداندن متن خام
function xmlText(xml) {
  return xmlDecode(xml.replace(/<[^>]+>/g, ""));
}

/* ---- اکسل (xlsx): مقدار سلول‌های ستون‌های اول ---- */
function parseXlsx(buffer) {
  const files = unzip(buffer);
  // متن‌های مشترک (sharedStrings) — سلول‌های متنی به آن اشاره می‌کنند
  const shared = [];
  if (files["xl/sharedStrings.xml"]) {
    const xml = files["xl/sharedStrings.xml"].toString("utf-8");
    for (const m of xml.matchAll(/<si(?:\s[^>]*)?>([\s\S]*?)<\/si>/g))
      shared.push(xmlText(m[1]).trim());
  }
  // اولین شیت
  const sheetFile = Object.keys(files).find((n) => /^xl\/worksheets\/sheet\d+\.xml$/.test(n));
  if (!sheetFile) return [];
  const xml = files[sheetFile].toString("utf-8");
  const rows = [];
  for (const rowMatch of xml.matchAll(/<row\b[^>]*>([\s\S]*?)<\/row>/g)) {
    const cells = [];
    // هر سلول: ویژگی‌ها در گروه اول و محتوای بین تگ‌ها در گروه دوم (سلول خودبسته محتوایی ندارد)
    for (const c of rowMatch[1].matchAll(/<c\b([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
      const type = (c[1].match(/\bt="(\w+)"/) || [])[1];
      const inner = c[2] || "";
      const vMatch = inner.match(/<v>([\s\S]*?)<\/v>/);
      let val = "";
      if (type === "s" && vMatch) val = shared[parseInt(vMatch[1], 10)] ?? ""; // اشاره به sharedStrings
      else if (type === "inlineStr") val = xmlText(inner);                    // متن داخل خود سلول
      else if (vMatch) val = xmlDecode(vMatch[1]);                            // عدد یا متن ساده
      cells.push(String(val).trim());
    }
    if (cells.some((x) => x !== "")) rows.push(cells);
  }
  return rows;
}

/* ---- ورد (docx): پاراگراف‌ها و جدول‌ها ---- */
function parseDocx(buffer) {
  const files = unzip(buffer);
  const docFile = Object.keys(files).find((n) => /^word\/document\.xml$/.test(n));
  if (!docFile) return [];
  let xml = files[docFile].toString("utf-8");
  // متن یک تکه: همه‌ی <w:t>های داخل آن پشت سر هم
  const textOf = (chunk) =>
    [...chunk.matchAll(/<w:t(?:\s[^>]*)?>([\s\S]*?)<\/w:t>/g)]
      .map((m) => xmlDecode(m[1])).join("").trim();
  const lines = [];
  // جدول‌های ورد: هر سطر جدول یک ردیف می‌شود و خانه‌هایش کنار هم
  for (const tbl of xml.matchAll(/<w:tbl(?:\s[^>]*)?>([\s\S]*?)<\/w:tbl>/g)) {
    for (const tr of tbl[1].matchAll(/<w:tr\b[^>]*>([\s\S]*?)<\/w:tr>/g)) {
      const cells = [...tr[1].matchAll(/<w:tc\b[^>]*>([\s\S]*?)<\/w:tc>/g)]
        .map((tc) => textOf(tc[1]));
      if (cells.some((c) => c)) lines.push(cells);
    }
  }
  // بیرون جدول‌ها: هر پاراگراف (و هر خطِ شکسته با Enter) یک ردیف
  xml = xml.replace(/<w:tbl(?:\s[^>]*)?>[\s\S]*?<\/w:tbl>/g, "")
           .replace(/<w:br\s*\/>/g, "</w:p><w:p>");
  for (const p of xml.matchAll(/<w:p(?:\s[^>]*)?>([\s\S]*?)<\/w:p>/g)) {
    const text = textOf(p[1]);
    if (text) lines.push([text]);
  }
  return lines;
}

/* ---- CSV/TXT (با تشخیص کدگذاری: UTF-8، UTF-16 و ویندوزی عربی) ---- */
function decodeText(buffer) {
  if (buffer[0] === 0xff && buffer[1] === 0xfe) return buffer.toString("utf16le").slice(1); // Unicode Text
  if (Buffer.isUtf8(buffer)) return buffer.toString("utf-8");
  try { return new TextDecoder("windows-1256").decode(buffer); } // «CSV» معمولی اکسل فارسی
  catch { return buffer.toString("utf-8"); }
}
function parseCsv(buffer) {
  let text = decodeText(buffer);
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1); // برداشتن BOM
  return text.split(/\r?\n/).map((l) => l.split(/[,;\t]/).map((c) => c.trim()))
    .filter((cells) => cells.some((c) => c !== ""));
}

/* ---- استخراج افراد از ردیف‌ها: نام، نام خانوادگی، کد ملی ---- */
// تبدیل اعداد فارسی و عربی به انگلیسی
function toEnDigits(s) {
  return String(s).replace(/[۰-۹]/g, (d) => "۰۱۲۳۴۵۶۷۸۹".indexOf(d))
                   .replace(/[٠-٩]/g, (d) => "٠١٢٣٤٥٦٧٨٩".indexOf(d));
}
function extractPeople(rows) {
  const people = [];
  const errors = [];
  const isName = (c) => /[\u0600-\u06FF]/.test(c); // خانه‌ای که حرف فارسی/عربی دارد
  // اسمی که در یک خانه نوشته شده (مثل «علی محمد رضایی») را به نام و نام خانوادگی می‌شکند
  const splitOr = (firstCell, secondCell) => {
    const w = firstCell.split(/\s+/).filter(Boolean);
    if (w.length >= 2) return [w[0], w.slice(1).join(" ")];
    return secondCell ? [firstCell, secondCell] : [];
  };
  for (const rawCells of rows) {
    const line = rawCells.join(" ").trim();
    if (!line) continue;
    // رد کردن سرستون‌ها (عنوان ستون‌ها)
    if (/کد\s*ملی|نام\s*خانوادگی|first\s*name|national\s*id|student/i.test(line)) continue;
    const cells = rawCells.map((c) => toEnDigits(c).trim());
    let nationalId, parts;
    const idIdx = cells.findIndex((c) => /^\d{10}$/.test(c));
    if (idIdx >= 0) {
      // حالت ۱: کد ملی در ستون خودش است
      nationalId = cells[idIdx];
      const before = cells.filter((c, i) => i < idIdx && isName(c));
      const after = cells.filter((c, i) => i > idIdx && isName(c));
      if (before.length >= 2) parts = [before[0], before[1]];      // نام | نام خانوادگی | کد ملی
      else if (before.length === 1) parts = splitOr(before[0], after[0]);
      else parts = splitOr(after[0] || "", after[1]);              // کد ملی | نام | نام خانوادگی
    } else {
      // حالت ۲: کد ملی چسبیده به اسم است (مثل یک خط ساده در فایل ورد)
      const joined = cells.join(" ");
      const m = joined.match(/(?<!\d)\d{10}(?!\d)/);
      if (!m) { errors.push(`«${line}»: کد ملی ۱۰رقمی پیدا نشد`); continue; }
      nationalId = m[0];
      const w = joined.replace(m[0], " ").replace(/[\d،,;]+/g, " ").split(/\s+/).filter(isName);
      parts = w.length >= 2 ? [w[0], w.slice(1).join(" ")] : [];
    }
    if (parts.length < 2) { errors.push(`«${line}»: نام و نام خانوادگی پیدا نشد`); continue; }
    people.push({ firstName: parts[0], lastName: parts[1], nationalId });
  }
  return { people, errors };
}

/* ---- ایمپورت گروهی دانش‌آموزها ---- */
function importStudents(db, school, buffer, filename) {
  // تشخیص نوع فایل
  let rows;
  const ext = (filename || "").toLowerCase().split(".").pop();
  if (ext === "xlsx" || (buffer.length > 4 && buffer[0] === 0x50 && buffer[1] === 0x4b))
    rows = parseXlsx(buffer);
  else if (ext === "docx")
    rows = parseDocx(buffer);
  else
    rows = parseCsv(buffer);

  if (!rows.length) return { added: [], existing: [], errors: ["هیچ ردیفی در فایل پیدا نشد"] };
  const { people, errors } = extractPeople(rows);

  const added = [], existing = [];
  for (const p of people) {
    if (!/^\d{10}$/.test(p.nationalId)) { errors.push(`${p.firstName} ${p.lastName}: کد ملی نامعتبر`); continue; }
    let user = db.users.find((u) => u.nationalId === p.nationalId);
    if (!user) {
      // ساخت حساب با رمز اولیه = کد ملی
      user = {
        id: crypto.randomUUID(),
        firstName: p.firstName,
        lastName: p.lastName,
        role: "student",
        nationalId: p.nationalId,
        passwordHash: hashPassword(p.nationalId),
        password: p.nationalId, // رمز اولیه‌ی اعضای واردشده، کد ملی است
        createdAt: new Date().toISOString(),
      };
      db.users.push(user);
      added.push({ name: user.firstName + " " + user.lastName, nationalId: user.nationalId });
    } else {
      existing.push({ name: user.firstName + " " + user.lastName, nationalId: user.nationalId });
    }
    // عضویت تأییدشده در این مدرسه (اگر قبلاً عضو نشده)
    if (!getApprovedMembership(db, school.id, user.id))
      db.memberships.push({
        id: crypto.randomUUID(),
        schoolId: school.id,
        userId: user.id,
        // اگر این کد ملی از قبل حساب معلم/کادر داشته باشد، همان نقش حفظ می‌شود
        role: ["teacher", "staff"].includes(user.role) ? user.role : "student",
        classId: null,
        createdAt: new Date().toISOString(),
      });
    // درخواست pending قبلی خودکار بسته شود
    db.joinRequests = db.joinRequests.filter(
      (r) => !(r.userId === user.id && r.schoolId === school.id && r.status === "pending"));
  }
  return { added, existing, errors };
}

function validateRegister(body) {
  const err = {};
  if (!body.firstName || !String(body.firstName).trim()) err.firstName = "نام را وارد کنید";
  if (!body.lastName || !String(body.lastName).trim()) err.lastName = "نام خانوادگی را وارد کنید";
  if (!ROLES.includes(body.role)) err.role = "نقش نامعتبر است";
  if (body.role === "staff" && body.staffRole !== undefined &&
      !STAFF_ROLES.includes(body.staffRole))
    err.staffRole = "سمت نامعتبر است";
  if (!/^\d{10}$/.test(String(body.nationalId || "")))
    err.nationalId = "کد ملی باید ۱۰ رقم باشد";
  if (!body.password || String(body.password).length < 8)
    err.password = "رمز عبور حداقل ۸ کاراکتر باشد";
  return err;
}
function validateSchool(body) {
  const err = {};
  if (!["مدرسه", "آموزشگاه"].includes(body.type)) err.type = "نوع نامعتبر است";
  if (!body.name || !String(body.name).trim()) err.name = "نام آموزشگاه را وارد کنید";
  if (!body.province) err.province = "استان را انتخاب کنید";
  if (!body.city || !String(body.city).trim()) err.city = "شهر را وارد کنید";
  if (!body.grade) err.grade = "پایه را انتخاب کنید";
  return err;
}

/* ================= نقاط انتهایی API ================= */
// رمز ورود به کنسول مدیریت (برای جشنواره ساده نگه داشته شده)
const ADMIN_PASSWORD = "admin123";
const adminSessions = new Set(); // توکن‌های لاگین‌شده کنسول

function isAdmin(req) {
  const cookies = parseCookies(req.headers.cookie || "");
  return adminSessions.has(cookies.mn_admin);
}

async function handleAPI(req, res, pathname) {
  const db = loadDB();

  /* ---- کنسول مدیریت: ورود ---- */
  if (pathname === "/api/admin/login" && req.method === "POST") {
    const body = await readBody(req);
    if (body.password === ADMIN_PASSWORD) {
      const token = crypto.randomBytes(32).toString("hex");
      adminSessions.add(token);
      res.setHeader("Set-Cookie", `mn_admin=${token}; HttpOnly; Path=/; SameSite=Lax`);
      return sendJSON(res, 200, { ok: true });
    }
    return sendJSON(res, 401, { ok: false, error: "رمز مدیریت اشتباه است" });
  }

  /* ---- کنسول مدیریت: خروج ---- */
  if (pathname === "/api/admin/logout" && req.method === "POST") {
    const cookies = parseCookies(req.headers.cookie || "");
    if (cookies.mn_admin) adminSessions.delete(cookies.mn_admin);
    res.setHeader("Set-Cookie", "mn_admin=; HttpOnly; Path=/; Max-Age=0");
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- کنسول مدیریت: لیست کاربران ---- */
  if (pathname === "/api/admin/users" && req.method === "GET") {
    if (!isAdmin(req)) return sendJSON(res, 401, { ok: false, error: "دسترسی ندارید" });
    const users = db.users.map(publicUser).map((u) => ({
      ...u,
      createdAt: db.users.find((x) => x.id === u.id).createdAt,
      schoolCount: db.schools.filter((s) => s.managerId === u.id).length,
      password: db.users.find((x) => x.id === u.id).password || "",
    }));
    return sendJSON(res, 200, { ok: true, users });
  }

  /* ---- کنسول مدیریت: حذف کاربر ---- */
  if (pathname.startsWith("/api/admin/users/") && req.method === "DELETE") {
    if (!isAdmin(req)) return sendJSON(res, 401, { ok: false, error: "دسترسی ندارید" });
    const id = pathname.split("/").pop();
    const before = db.users.length;
    db.users = db.users.filter((u) => u.id !== id);
    // مدارسِ آن مدیر و همه داده‌های وابسته به آن مدارس حذف شوند
    const removedSchoolIds = db.schools.filter((s) => s.managerId === id).map((s) => s.id);
    db.schools = db.schools.filter((s) => s.managerId !== id);
    db.memberships = db.memberships.filter((m) => m.userId !== id && !removedSchoolIds.includes(m.schoolId));
    db.joinRequests = db.joinRequests.filter((r) => r.userId !== id && !removedSchoolIds.includes(r.schoolId));
    db.classes = db.classes.filter((c) => !removedSchoolIds.includes(c.schoolId));
    db.news = db.news.filter((n) => !removedSchoolIds.includes(n.schoolId));
    db.messages = db.messages.filter((m) => m.fromId !== id && m.toId !== id && !removedSchoolIds.includes(m.schoolId));
    db.events = db.events.filter((e) => !removedSchoolIds.includes(e.schoolId));
    db.facilities = db.facilities.filter((f) => !removedSchoolIds.includes(f.schoolId));
    db.grades = db.grades.filter((g) => g.teacherId !== id && g.studentId !== id && !removedSchoolIds.includes(g.schoolId));
    db.exams = db.exams.filter((e) => e.teacherId !== id && !removedSchoolIds.includes(e.schoolId));
    db.notes = db.notes.filter((n) => n.authorId !== id && n.studentId !== id && !removedSchoolIds.includes(n.schoolId));
    if (db.users.length === before)
      return sendJSON(res, 404, { ok: false, error: "کاربر پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }


  /* ---- ثبت‌نام ---- */
  if (pathname === "/api/register" && req.method === "POST") {
    const body = await readBody(req);
    const err = validateRegister(body);
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    if (db.users.find((u) => u.nationalId === body.nationalId))
      return sendJSON(res, 409, { ok: false, errors: { nationalId: "این کد ملی قبلاً ثبت شده" } });

    const user = {
      id: crypto.randomUUID(),
      firstName: String(body.firstName).trim(),
      lastName: String(body.lastName).trim(),
      role: body.role,
      // سمت فقط برای کادر مدرسه معنا دارد (معاون / مشاور / سایر)
      staffRole: body.role === "staff"
        ? (STAFF_ROLES.includes(body.staffRole) ? body.staffRole : "other")
        : undefined,
      nationalId: body.nationalId,
      passwordHash: hashPassword(body.password), // برای ورود
      password: String(body.password), // فقط برای نمایش در کنسول مدیریت
      createdAt: new Date().toISOString(),
    };
    db.users.push(user);
    saveDB(db);

    // ورود خودکار: ساخت نشست
    const token = crypto.randomBytes(32).toString("hex");
    sessions.set(token, user.id);
    res.setHeader("Set-Cookie", `mn_session=${token}; HttpOnly; Path=/; SameSite=Lax`);
    return sendJSON(res, 200, { ok: true, user: publicUser(user) });
  }

  /* ---- ورود ---- */
  if (pathname === "/api/login" && req.method === "POST") {
    const body = await readBody(req);
    const err = {};
    if (!/^\d{10}$/.test(String(body.nationalId || "")))
      err.nationalId = "کد ملی باید ۱۰ رقم باشد";
    if (!body.password || String(body.password).length < 8)
      err.password = "رمز عبور حداقل ۸ کاراکتر باشد";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    const user = db.users.find((u) => u.nationalId === body.nationalId);
    if (!user || !verifyPassword(body.password, user.passwordHash))
      return sendJSON(res, 401, { ok: false, errors: { nationalId: "کاربری با این اطلاعات پیدا نشد" } });

    const token = crypto.randomBytes(32).toString("hex");
    sessions.set(token, user.id);
    res.setHeader("Set-Cookie", `mn_session=${token}; HttpOnly; Path=/; SameSite=Lax`);
    return sendJSON(res, 200, { ok: true, user: publicUser(user) });
  }

  /* ---- اطلاعات کاربر لاگین‌شده ---- */
  if (pathname === "/api/me" && req.method === "GET") {
    const user = getSessionUser(req);
    return sendJSON(res, 200, { ok: true, user: user ? publicUser(user) : null });
  }

  /* ---- خروج ---- */
  if (pathname === "/api/logout" && req.method === "POST") {
    const cookies = parseCookies(req.headers.cookie || "");
    if (cookies.mn_session) sessions.delete(cookies.mn_session);
    res.setHeader("Set-Cookie", "mn_session=; HttpOnly; Path=/; Max-Age=0");
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- ثبت مدرسه (فقط مدیر) ---- */
  if (pathname === "/api/schools" && req.method === "POST") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 401, { ok: false, error: "ابتدا وارد شوید" });
    if (user.role !== "manager")
      return sendJSON(res, 403, { ok: false, error: "فقط مدیر می‌تواند مدرسه ثبت کند" });

    const body = await readBody(req);
    const err = validateSchool(body);
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    const school = {
      id: crypto.randomUUID(),
      managerId: user.id,
      type: body.type,
      name: String(body.name).trim(),
      province: body.province,
      city: String(body.city).trim(),
      grade: body.grade,
      createdAt: new Date().toISOString(),
    };
    db.schools.push(school);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, school });
  }

  /* ---- مدرسه فعلی کاربر (مدیر) ---- */
  if (pathname === "/api/school" && req.method === "GET") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 200, { ok: true, school: null });
    const school = db.schools.find((s) => s.managerId === user.id) || null;
    return sendJSON(res, 200, { ok: true, school });
  }

  /* ---- ویرایش اطلاعات مدرسه (مدیر) ---- */
  if (pathname === "/api/school" && req.method === "PUT") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const err = validateSchool(body);
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });
    school.type = body.type;
    school.name = String(body.name).trim();
    school.province = body.province;
    school.city = String(body.city).trim();
    school.grade = body.grade;
    saveDB(db);
    return sendJSON(res, 200, { ok: true, school });
  }

  /* ============================================================
     عضویت در مدرسه: جستجو، درخواست، تأیید
     ============================================================ */

  /* ---- جستجوی مدرسه برای پیوستن ---- */
  if (pathname === "/api/schools/search" && req.method === "GET") {
    const q = decodeURIComponent(req.url.split("?")[1] || "").replace(/^[^=]*=/, "").trim();
    if (!q) return sendJSON(res, 200, { ok: true, results: [] });
    const results = db.schools
      .filter((s) => s.name.includes(q) || s.city.includes(q))
      .slice(0, 10)
      .map((s) => {
        const manager = db.users.find((u) => u.id === s.managerId);
        return {
          id: s.id, type: s.type, name: s.name, city: s.city, province: s.province,
          managerName: manager ? manager.firstName + " " + manager.lastName : "—",
        };
      });
    return sendJSON(res, 200, { ok: true, results });
  }

  /* ---- ارسال درخواست عضویت ---- */
  if (pathname === "/api/join-requests" && req.method === "POST") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 401, { ok: false, error: "ابتدا وارد شوید" });
    const body = await readBody(req);
    const school = db.schools.find((s) => s.id === body.schoolId);
    if (!school) return sendJSON(res, 404, { ok: false, error: "همچین مدرسه‌ای نیست" });
    if (user.role === "manager")
      return sendJSON(res, 403, { ok: false, error: "مدیر از طریق بخش مدرسه خودش وارد می‌شود" });
    if (getApprovedMembership(db, school.id, user.id))
      return sendJSON(res, 409, { ok: false, error: "قبلاً عضو این مدرسه شده‌ای" });
    if (db.joinRequests.find((r) => r.userId === user.id && r.status === "pending"))
      return sendJSON(res, 409, { ok: false, error: "درخواستت قبلاً ثبت شده و در انتظار تأیید است" });
    const request = {
      id: crypto.randomUUID(),
      schoolId: school.id,
      userId: user.id,
      status: "pending",
      createdAt: new Date().toISOString(),
    };
    db.joinRequests.push(request);
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- وضعیت مدرسه من (هر نقشی) ---- */
  if (pathname === "/api/my-school" && req.method === "GET") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 200, { ok: true, status: "none", school: null });
    const info = schoolOfUser(db, user);
    const out = { ok: true, status: info.status, school: info.school, membership: info.membership };
    if (user.role === "staff") out.staffRole = staffRoleOf(user);
    if (info.status === "pending")
      out.request = db.joinRequests.find((r) => r.userId === user.id && r.status === "pending");
    if (info.status === "approved" && info.school) {
      out.level = schoolLevel(db, info.school.id);
      out.news = db.news.filter((n) => n.schoolId === info.school.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
      out.events = db.events.filter((e) => e.schoolId === info.school.id)
        .sort((a, b) => a.date.localeCompare(b.date));
      out.messages = db.messages.filter((m) => m.toId === user.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
        .map((m) => ({ ...m, fromName: userName(db, m.fromId) }));
      if (user.role === "student" && info.membership?.classId)
        out.className = (db.classes.find((c) => c.id === info.membership.classId) || {}).name || null;
    }
    return sendJSON(res, 200, out);
  }

  /* ---- درخواست‌های عضویت مدرسه من (مدیر) ---- */
  if (pathname === "/api/school/requests" && req.method === "GET") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const requests = db.joinRequests
      .filter((r) => r.schoolId === school.id && r.status === "pending")
      .map((r) => ({ ...r, user: publicUser(db.users.find((u) => u.id === r.userId)) }))
      .filter((r) => r.user);
    return sendJSON(res, 200, { ok: true, requests });
  }

  /* ---- تأیید / رد درخواست ---- */
  const reqMatch = pathname.match(/^\/api\/join-requests\/([\w-]+)\/(approve|reject)$/);
  if (reqMatch && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const request = db.joinRequests.find((r) => r.id === reqMatch[1] && r.schoolId === school.id);
    if (!request || request.status !== "pending")
      return sendJSON(res, 404, { ok: false, error: "درخواست پیدا نشد" });
    if (reqMatch[2] === "approve") {
      request.status = "approved";
      db.memberships.push({
        id: crypto.randomUUID(),
        schoolId: school.id,
        userId: request.userId,
        role: db.users.find((u) => u.id === request.userId)?.role || "student",
        classId: null,
        createdAt: new Date().toISOString(),
      });
    } else {
      request.status = "rejected";
    }
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- ایمپورت گروهی دانش‌آموزها (مدیر) ---- */
  if (pathname === "/api/schools/import" && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const buffer = await readRawBody(req);
    const filename = req.headers["x-filename"] || "";
    const result = importStudents(db, school, buffer, filename);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, ...result });
  }

  /* ---- اعضای مدرسه من (مدیر) ---- */
  if (pathname === "/api/school/members" && req.method === "GET") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const members = db.memberships
      .filter((m) => m.schoolId === school.id)
      .map((m) => {
        const u = db.users.find((x) => x.id === m.userId);
        return u ? {
          ...publicUser(u),
          classId: m.classId || null,
          className: m.classId ? (db.classes.find((c) => c.id === m.classId) || {}).name : null,
          joinedAt: m.createdAt,
        } : null;
      })
      .filter(Boolean);
    const stats = {
      teachers: members.filter((m) => m.role === "teacher").length,
      students: members.filter((m) => m.role === "student").length,
      staff: members.filter((m) => m.role === "staff").length,
      classes: db.classes.filter((c) => c.schoolId === school.id).length,
      pendingRequests: db.joinRequests.filter((r) => r.schoolId === school.id && r.status === "pending").length,
    };
    const level = schoolLevel(db, school.id);
    return sendJSON(res, 200, { ok: true, members, stats, level });
  }

  /* ---- حذف عضو از مدرسه (مدیر) ---- */
  const memberDelMatch = pathname.match(/^\/api\/school\/members\/([\w-]+)$/);
  if (memberDelMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const before = db.memberships.length;
    db.memberships = db.memberships.filter(
      (m) => !(m.schoolId === school.id && m.userId === memberDelMatch[1]));
    if (db.memberships.length === before)
      return sendJSON(res, 404, { ok: false, error: "این عضو در مدرسه پیدا نشد" });
    // داده‌های وابسته به این عضو در همین مدرسه پاک شوند
    db.grades = db.grades.filter(
      (g) => !(g.schoolId === school.id && (g.teacherId === memberDelMatch[1] || g.studentId === memberDelMatch[1])));
    db.exams = db.exams.filter(
      (e) => !(e.schoolId === school.id && e.teacherId === memberDelMatch[1]));
    db.notes = db.notes.filter(
      (n) => !(n.schoolId === school.id &&
        (n.authorId === memberDelMatch[1] || n.studentId === memberDelMatch[1])));
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ============================================================
     کلاس‌بندی، امکانات، خبرگزاری، پیام، رویداد
     ============================================================ */

  /* ---- کلاس‌ها (مدیر) ---- */
  if (pathname === "/api/school/classes" && req.method === "GET") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    return sendJSON(res, 200, { ok: true, classes: db.classes.filter((c) => c.schoolId === school.id) });
  }
  if (pathname === "/api/school/classes" && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const err = {};
    if (!GRADES.includes(body.grade)) err.grade = "پایه نامعتبر است";
    if (!body.name || !String(body.name).trim()) err.name = "نام کلاس را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });
    const cls = {
      id: crypto.randomUUID(),
      schoolId: school.id,
      grade: body.grade,
      name: String(body.name).trim(),
      createdAt: new Date().toISOString(),
    };
    db.classes.push(cls);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, class: cls });
  }
  const assignMatch = pathname.match(/^\/api\/classes\/([\w-]+)\/assign$/);
  if (assignMatch && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const cls = db.classes.find((c) => c.id === assignMatch[1] && c.schoolId === school.id);
    if (!cls) return sendJSON(res, 404, { ok: false, error: "کلاس پیدا نشد" });
    const body = await readBody(req);
    const m = getApprovedMembership(db, school.id, body.userId);
    if (!m || m.role !== "student")
      return sendJSON(res, 404, { ok: false, error: "دانش‌آموزی با این مشخصات در مدرسه نیست" });
    m.classId = cls.id;
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }
  /* ---- برداشتن دانش‌آموز از کلاس ---- */
  if (pathname === "/api/classes/unassign" && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const m = getApprovedMembership(db, school.id, body.userId);
    if (!m || m.role !== "student")
      return sendJSON(res, 404, { ok: false, error: "دانش‌آموزی با این مشخصات در مدرسه نیست" });
    m.classId = null;
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }
  const classDelMatch = pathname.match(/^\/api\/classes\/([\w-]+)$/);
  if (classDelMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const before = db.classes.length;
    db.classes = db.classes.filter((c) => !(c.id === classDelMatch[1] && c.schoolId === school.id));
    // دانش‌آموزهای آن کلاس بی‌کلاس می‌شوند
    db.memberships.forEach((m) => {
      if (m.classId === classDelMatch[1]) m.classId = null;
    });
    // نمره‌ها و امتحان‌های آن کلاس هم پاک می‌شوند
    db.grades = db.grades.filter((g) => g.classId !== classDelMatch[1]);
    db.exams = db.exams.filter((e) => e.classId !== classDelMatch[1]);
    if (db.classes.length === before)
      return sendJSON(res, 404, { ok: false, error: "کلاس پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- امکانات و سطح مدرسه ---- */
  if (pathname === "/api/school/facilities" && req.method === "GET") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const f = db.facilities.find((x) => x.schoolId === school.id);
    return sendJSON(res, 200, {
      ok: true, catalog: FACILITIES, items: f ? f.items : [], level: schoolLevel(db, school.id),
    });
  }
  if (pathname === "/api/school/facilities" && req.method === "PUT") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const valid = Array.isArray(body.items) ? body.items.filter((k) => FACILITIES.some((f) => f.key === k)) : [];
    const f = db.facilities.find((x) => x.schoolId === school.id);
    if (f) f.items = valid;
    else db.facilities.push({ schoolId: school.id, items: valid });
    saveDB(db);
    return sendJSON(res, 200, { ok: true, level: schoolLevel(db, school.id) });
  }

  /* ---- خبرگزاری مدرسه ---- */
  if (pathname === "/api/school/news" && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const err = {};
    if (!body.title || !String(body.title).trim()) err.title = "عنوان خبر را وارد کنید";
    if (!body.body || !String(body.body).trim()) err.body = "متن خبر را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });
    const item = {
      id: crypto.randomUUID(),
      schoolId: school.id,
      authorId: user.id,
      title: String(body.title).trim(),
      body: String(body.body).trim(),
      createdAt: new Date().toISOString(),
    };
    db.news.push(item);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, news: item });
  }

  /* ---- حذف خبر (مدیر) ---- */
  const newsDelMatch = pathname.match(/^\/api\/school\/news\/([\w-]+)$/);
  if (newsDelMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const before = db.news.length;
    db.news = db.news.filter((n) => !(n.id === newsDelMatch[1] && n.schoolId === school.id));
    if (db.news.length === before)
      return sendJSON(res, 404, { ok: false, error: "خبر پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- ارسال پیام شخصی (مدیر، معلم یا کادر) ---- */
  if (pathname === "/api/messages" && req.method === "POST") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 401, { ok: false, error: "ابتدا وارد شوید" });
    const body = await readBody(req);
    const err = {};
    if (!body.toId) err.toId = "گیرنده را انتخاب کنید";
    if (!body.text || !String(body.text).trim()) err.text = "متن پیام را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    let school = null;
    if (user.role === "manager") {
      school = getManagerSchool(db, user);
      if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
      if (!getApprovedMembership(db, school.id, body.toId))
        return sendJSON(res, 404, { ok: false, error: "این فرد عضو مدرسه شما نیست" });
    } else if (user.role === "teacher") {
      const ctx = teacherContext(db, user);
      if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
      school = ctx.school;
      if (body.toId !== school.managerId) {
        const m = getApprovedMembership(db, school.id, body.toId);
        const to = m && db.users.find((u) => u.id === body.toId);
        if (!to || !["student", "staff"].includes(m.role))
          return sendJSON(res, 403, { ok: false, error: "معلم فقط می‌تواند به مدیر، دانش‌آموزان و کادر پیام بدهد" });
      }
    } else if (user.role === "staff") {
      const ctx = staffContext(db, user);
      if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما کادر این مدرسه نیستید" });
      school = ctx.school;
      if (body.toId !== school.managerId) {
        const m = getApprovedMembership(db, school.id, body.toId);
        if (!m)
          return sendJSON(res, 403, { ok: false, error: "این فرد عضو مدرسه شما نیست" });
      }
    } else if (user.role === "student") {
      const membership = db.memberships.find((m) => m.userId === user.id);
      const studentSchool = membership && db.schools.find((s) => s.id === membership.schoolId);
      if (!studentSchool)
        return sendJSON(res, 403, { ok: false, error: "شما عضو مدرسه‌ای نیستید" });
      school = studentSchool;
      if (body.toId !== school.managerId) {
        const m = getApprovedMembership(db, school.id, body.toId);
        if (!m || !["teacher", "staff"].includes(m.role))
          return sendJSON(res, 403, { ok: false, error: "دانش‌آموز فقط می‌تواند به مدیر، معلم و کادر پیام بدهد" });
      }
    } else {
      return sendJSON(res, 403, { ok: false, error: "شما اجازه ارسال پیام ندارید" });
    }

    const msg = {
      id: crypto.randomUUID(),
      schoolId: school.id,
      fromId: user.id,
      toId: body.toId,
      text: String(body.text).trim(),
      createdAt: new Date().toISOString(),
    };
    db.messages.push(msg);
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }
  /* ---- صندوق پیام‌های من ---- */
  if (pathname === "/api/messages" && req.method === "GET") {
    const user = getSessionUser(req);
    if (!user) return sendJSON(res, 401, { ok: false, error: "ابتدا وارد شوید" });
    const messages = db.messages.filter((m) => m.toId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({
        ...m,
        fromName: (() => {
          const from = db.users.find((u) => u.id === m.fromId);
          return from ? from.firstName + " " + from.lastName : "—";
        })(),
      }));
    return sendJSON(res, 200, { ok: true, messages });
  }

  /* ---- پیام‌های ارسال‌شده توسط مدیر ---- */
  if (pathname === "/api/school/messages" && req.method === "GET") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const messages = db.messages
      .filter((m) => m.schoolId === school.id && m.fromId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, toName: userName(db, m.toId) }));
    return sendJSON(res, 200, { ok: true, messages });
  }

  /* ---- رویدادهای مدرسه ---- */
  if (pathname === "/api/school/events" && req.method === "POST") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const body = await readBody(req);
    const err = {};
    if (!body.title || !String(body.title).trim()) err.title = "عنوان رویداد را وارد کنید";
    if (!body.date || !String(body.date).trim()) err.date = "تاریخ را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });
    const item = {
      id: crypto.randomUUID(),
      schoolId: school.id,
      title: String(body.title).trim(),
      date: String(body.date).trim(), // تاریخ شمسی به شکل "۱۴۰۵/۰۹/۱۵"
      desc: String(body.desc || "").trim(),
      createdAt: new Date().toISOString(),
    };
    db.events.push(item);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, event: item });
  }

  /* ---- حذف رویداد (مدیر) ---- */
  const eventDelMatch = pathname.match(/^\/api\/school\/events\/([\w-]+)$/);
  if (eventDelMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const school = getManagerSchool(db, user);
    if (!school) return sendJSON(res, 403, { ok: false, error: "شما مدیر مدرسه نیستید" });
    const before = db.events.length;
    db.events = db.events.filter((e) => !(e.id === eventDelMatch[1] && e.schoolId === school.id));
    if (db.events.length === before)
      return sendJSON(res, 404, { ok: false, error: "رویداد پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ============================================================
     پنل معلم: درس‌ها، کلاس‌ها، نمره، امتحان
     ============================================================ */

  /* ---- نمای کلی معلم ---- */
  if (pathname === "/api/teacher/overview" && req.method === "GET") {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const { school, membership } = ctx;
    const myClassIds = teacherClassIds(membership);
    const mySubjects = teacherSubjects(membership);
    const allClasses = db.classes
      .filter((c) => c.schoolId === school.id)
      .map((c) => ({ ...c, studentCount: db.memberships.filter((m) => m.classId === c.id).length }));
    const myClasses = allClasses
      .filter((c) => myClassIds.includes(c.id))
      .map((c) => ({ ...c, students: classStudentList(db, c.id) }));
    const students = db.memberships
      .filter((m) => m.schoolId === school.id && m.role === "student")
      .map((m) => {
        const u = db.users.find((x) => x.id === m.userId);
        if (!u) return null;
        const cls = db.classes.find((c) => c.id === m.classId);
        return {
          ...publicUser(u),
          classId: m.classId || null,
          className: cls ? cls.name : null,
          inMyClass: myClassIds.includes(m.classId),
        };
      })
      .filter(Boolean);
    const grades = db.grades
      .filter((g) => g.teacherId === user.id && g.schoolId === school.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((g) => ({
        ...g,
        studentName: userName(db, g.studentId),
        className: (db.classes.find((c) => c.id === g.classId) || {}).name || "—",
      }));
    const exams = db.exams
      .filter((e) => e.teacherId === user.id && e.schoolId === school.id)
      .sort((a, b) => a.date.localeCompare(b.date))
      .map((e) => ({
        ...e,
        className: (db.classes.find((c) => c.id === e.classId) || {}).name || "—",
      }));
    const manager = db.users.find((u) => u.id === school.managerId) || null;
    const messagesIn = db.messages
      .filter((m) => m.toId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, fromName: userName(db, m.fromId) }));
    const messagesOut = db.messages
      .filter((m) => m.fromId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, toName: userName(db, m.toId) }));
    const staff = db.memberships
      .filter((m) => m.schoolId === school.id && m.role === "staff")
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser);
    const myStudents = students.filter((s) => s.inMyClass);
    const average = grades.length
      ? Math.round((grades.reduce((s, g) => s + Number(g.score), 0) / grades.length) * 10) / 10
      : 0;
    return sendJSON(res, 200, {
      ok: true,
      school,
      membership: { subjects: mySubjects, classIds: myClassIds },
      subjects: SUBJECTS,
      allClasses,
      myClasses,
      students,
      staff,
      manager: manager ? publicUser(manager) : null,
      grades,
      exams,
      messagesIn,
      messagesOut,
      news: db.news.filter((n) => n.schoolId === school.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      events: db.events.filter((e) => e.schoolId === school.id)
        .sort((a, b) => a.date.localeCompare(b.date)),
      stats: {
        classes: myClasses.length,
        students: myStudents.length,
        grades: grades.length,
        average,
      },
    });
  }

  /* ---- ذخیره درس‌ها و کلاس‌های معلم ---- */
  if (pathname === "/api/teacher/profile" && req.method === "PUT") {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const body = await readBody(req);
    const subjects = Array.isArray(body.subjects)
      ? body.subjects.filter((s) => SUBJECTS.includes(s)) : [];
    const schoolClassIds = db.classes.filter((c) => c.schoolId === ctx.school.id).map((c) => c.id);
    const classIds = Array.isArray(body.classIds)
      ? body.classIds.filter((id) => schoolClassIds.includes(id)) : [];
    ctx.membership.subjects = subjects;
    ctx.membership.classIds = classIds;
    saveDB(db);
    return sendJSON(res, 200, { ok: true, subjects, classIds });
  }

  /* ---- ثبت / ویرایش نمره (معلم) ---- */
  const teacherGradeMatch = pathname.match(/^\/api\/teacher\/grades\/([\w-]+)$/);
  if ((pathname === "/api/teacher/grades" && req.method === "POST") ||
      (teacherGradeMatch && req.method === "PUT")) {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const body = await readBody(req);
    const subjects = teacherSubjects(ctx.membership);
    const classIds = teacherClassIds(ctx.membership);
    const classId = String(body.classId || "");
    const subject = String(body.subject || "");
    const studentId = String(body.studentId || "");
    const title = String(body.title || "").trim();
    const score = Number(body.score);
    const err = {};
    if (!classIds.includes(classId)) err.classId = "این کلاس در کلاس‌های تو نیست";
    if (!subjects.includes(subject)) err.subject = "این درس را انتخاب نکرده‌ای";
    const sm = getApprovedMembership(db, ctx.school.id, studentId);
    if (!sm || sm.role !== "student" || sm.classId !== classId)
      err.studentId = "این دانش‌آموز در کلاس انتخاب‌شده نیست";
    if (!title) err.title = "عنوان نمره را وارد کنید";
    if (!Number.isFinite(score) || score < 0 || score > 20)
      err.score = "نمره باید عددی بین ۰ تا ۲۰ باشد";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    if (teacherGradeMatch) {
      const grade = db.grades.find((g) => g.id === teacherGradeMatch[1] && g.teacherId === user.id);
      if (!grade) return sendJSON(res, 404, { ok: false, error: "نمره پیدا نشد" });
      Object.assign(grade, {
        classId, subject, studentId, title, score,
        updatedAt: new Date().toISOString(),
      });
      saveDB(db);
      return sendJSON(res, 200, { ok: true, grade });
    }
    const grade = {
      id: crypto.randomUUID(),
      schoolId: ctx.school.id,
      classId, subject, studentId, teacherId: user.id, title, score,
      createdAt: new Date().toISOString(),
    };
    db.grades.push(grade);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, grade });
  }

  /* ---- حذف نمره (معلم) ---- */
  if (teacherGradeMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const before = db.grades.length;
    db.grades = db.grades.filter(
      (g) => !(g.id === teacherGradeMatch[1] && g.teacherId === user.id));
    if (db.grades.length === before)
      return sendJSON(res, 404, { ok: false, error: "نمره پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ---- ثبت امتحان (معلم) ---- */
  if (pathname === "/api/teacher/exams" && req.method === "POST") {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const body = await readBody(req);
    const subjects = teacherSubjects(ctx.membership);
    const classIds = teacherClassIds(ctx.membership);
    const classId = String(body.classId || "");
    const subject = String(body.subject || "");
    const title = String(body.title || "").trim();
    const date = String(body.date || "").trim();
    const time = String(body.time || "").trim();
    const err = {};
    if (!classIds.includes(classId)) err.classId = "این کلاس در کلاس‌های تو نیست";
    if (!subjects.includes(subject)) err.subject = "این درس را انتخاب نکرده‌ای";
    if (!title) err.title = "عنوان امتحان را وارد کنید";
    if (!date) err.date = "تاریخ امتحان را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });
    const exam = {
      id: crypto.randomUUID(),
      schoolId: ctx.school.id,
      classId, subject, teacherId: user.id,
      title, date, time,
      createdAt: new Date().toISOString(),
    };
    db.exams.push(exam);
    saveDB(db);
    return sendJSON(res, 200, { ok: true, exam });
  }

  /* ---- حذف امتحان (معلم) ---- */
  const teacherExamMatch = pathname.match(/^\/api\/teacher\/exams\/([\w-]+)$/);
  if (teacherExamMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const ctx = teacherContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما معلم این مدرسه نیستید" });
    const before = db.exams.length;
    db.exams = db.exams.filter(
      (e) => !(e.id === teacherExamMatch[1] && e.teacherId === user.id));
    if (db.exams.length === before)
      return sendJSON(res, 404, { ok: false, error: "امتحان پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ============================================================
     پنل کادر مدرسه: داشبورد، دانش‌آموزان، یادداشت‌ها
     ============================================================ */

  /* ---- نمای کلی کادر ---- */
  if (pathname === "/api/staff/overview" && req.method === "GET") {
    const user = getSessionUser(req);
    const ctx = staffContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما کادر این مدرسه نیستید" });
    const { school } = ctx;
    const staffRole = staffRoleOf(user);
    const memberships = db.memberships.filter((m) => m.schoolId === school.id);
    const allGrades = db.grades.filter((g) => g.schoolId === school.id);
    const allNotes = db.notes.filter((n) => n.schoolId === school.id);
    const allClasses = db.classes
      .filter((c) => c.schoolId === school.id)
      .map((c) => ({ ...c, studentCount: memberships.filter((m) => m.classId === c.id).length }));

    const students = memberships
      .filter((m) => m.role === "student")
      .map((m) => {
        const u = db.users.find((x) => x.id === m.userId);
        if (!u) return null;
        const cls = db.classes.find((c) => c.id === m.classId);
        const sg = allGrades.filter((g) => g.studentId === m.userId);
        const average = sg.length
          ? Math.round((sg.reduce((s, g) => s + Number(g.score), 0) / sg.length) * 10) / 10
          : null;
        return {
          ...publicUser(u),
          classId: m.classId || null,
          className: cls ? cls.name : null,
          average,
          gradeCount: sg.length,
          noteCount: allNotes.filter((n) => n.studentId === m.userId).length,
        };
      })
      .filter(Boolean)
      .sort((a, b) => (a.lastName + a.firstName).localeCompare(b.lastName + b.firstName));

    const teachers = memberships
      .filter((m) => m.role === "teacher")
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser);
    const staff = memberships
      .filter((m) => m.role === "staff")
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser);

    const grades = allGrades
      .slice()
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((g) => ({
        ...g,
        studentName: userName(db, g.studentId),
        teacherName: userName(db, g.teacherId),
        className: (db.classes.find((c) => c.id === g.classId) || {}).name || "—",
      }));
    const exams = db.exams
      .filter((e) => e.schoolId === school.id)
      .sort((a, b) => a.date.localeCompare(b.date))
      .map((e) => ({
        ...e,
        className: (db.classes.find((c) => c.id === e.classId) || {}).name || "—",
        teacherName: userName(db, e.teacherId),
      }));
    const notes = allNotes
      .slice()
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((n) => {
        const author = db.users.find((u) => u.id === n.authorId);
        return {
          ...n,
          studentName: userName(db, n.studentId),
          authorName: author ? author.firstName + " " + author.lastName : "—",
          authorStaffRole: author ? staffRoleOf(author) : "other",
          typeLabel: (NOTE_TYPES[n.type] || {}).label || n.type,
        };
      });
    const manager = db.users.find((u) => u.id === school.managerId) || null;
    const messagesIn = db.messages
      .filter((m) => m.toId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, fromName: userName(db, m.fromId) }));
    const messagesOut = db.messages
      .filter((m) => m.fromId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, toName: userName(db, m.toId) }));
    const average = grades.length
      ? Math.round((grades.reduce((s, g) => s + Number(g.score), 0) / grades.length) * 10) / 10
      : 0;

    return sendJSON(res, 200, {
      ok: true,
      school,
      staffRole,
      staffRoleLabel: STAFF_ROLE_LABELS[staffRole],
      allowedNoteTypes: allowedNoteTypes(staffRole),
      noteTypeLabels: Object.fromEntries(
        Object.entries(NOTE_TYPES).map(([key, def]) => [key, def.label])),
      classes: allClasses,
      students,
      teachers,
      staff,
      manager: manager ? publicUser(manager) : null,
      grades,
      exams,
      notes,
      messagesIn,
      messagesOut,
      news: db.news.filter((n) => n.schoolId === school.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      events: db.events.filter((e) => e.schoolId === school.id)
        .sort((a, b) => a.date.localeCompare(b.date)),
      stats: {
        students: students.length,
        classes: allClasses.length,
        teachers: teachers.length,
        staff: staff.length,
        notes: notes.length,
        average,
      },
    });
  }

  /* ---- ثبت یادداشت برای دانش‌آموز (کادر) ---- */
  if (pathname === "/api/staff/notes" && req.method === "POST") {
    const user = getSessionUser(req);
    const ctx = staffContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما کادر این مدرسه نیستید" });
    const staffRole = staffRoleOf(user);
    const body = await readBody(req);
    const err = {};
    const typeDef = NOTE_TYPES[body.type];
    if (!typeDef) err.type = "نوع یادداشت را انتخاب کنید";
    else if (!typeDef.roles.includes(staffRole))
      err.type = "این نوع یادداشت برای سمت شما مجاز نیست";
    const sm = getApprovedMembership(db, ctx.school.id, body.studentId);
    if (!sm || sm.role !== "student")
      err.studentId = "این دانش‌آموز عضو مدرسه شما نیست";
    if (!body.text || !String(body.text).trim())
      err.text = "متن یادداشت را وارد کنید";
    if (Object.keys(err).length) return sendJSON(res, 400, { ok: false, errors: err });

    const note = {
      id: crypto.randomUUID(),
      schoolId: ctx.school.id,
      studentId: body.studentId,
      authorId: user.id,
      type: body.type,
      text: String(body.text).trim(),
      createdAt: new Date().toISOString(),
    };
    db.notes.push(note);
    saveDB(db);
    return sendJSON(res, 200, {
      ok: true,
      note: {
        ...note,
        studentName: userName(db, note.studentId),
        authorName: user.firstName + " " + user.lastName,
        authorStaffRole: staffRole,
        typeLabel: typeDef.label,
      },
    });
  }

  /* ---- حذف یادداشت (فقط نویسنده) ---- */
  const staffNoteMatch = pathname.match(/^\/api\/staff\/notes\/([\w-]+)$/);
  if (staffNoteMatch && req.method === "DELETE") {
    const user = getSessionUser(req);
    const ctx = staffContext(db, user);
    if (!ctx) return sendJSON(res, 403, { ok: false, error: "شما کادر این مدرسه نیستید" });
    const before = db.notes.length;
    db.notes = db.notes.filter(
      (n) => !(n.id === staffNoteMatch[1] && n.authorId === user.id && n.schoolId === ctx.school.id));
    if (db.notes.length === before)
      return sendJSON(res, 404, { ok: false, error: "یادداشت پیدا نشد" });
    saveDB(db);
    return sendJSON(res, 200, { ok: true });
  }

  /* ============================================================
     پنل دانش‌آموز: کارنامه، امتحان‌ها، کلاس و پیام‌ها
     ============================================================ */
  if (pathname === "/api/student/overview" && req.method === "GET") {
    const user = getSessionUser(req);
    if (!user || user.role !== "student")
      return sendJSON(res, 403, { ok: false, error: "شما دانش‌آموز نیستید" });
    const membership = db.memberships.find((m) => m.userId === user.id);
    if (!membership)
      return sendJSON(res, 403, { ok: false, error: "شما عضو مدرسه‌ای نیستید" });
    const school = db.schools.find((s) => s.id === membership.schoolId);
    if (!school)
      return sendJSON(res, 403, { ok: false, error: "مدرسه پیدا نشد" });

    const cls = db.classes.find((c) => c.id === membership.classId) || null;
    const allGrades = db.grades.filter((g) => g.schoolId === school.id);
    const round1 = (n) => Math.round(n * 10) / 10;
    const avgOf = (studentId) => {
      const list = allGrades.filter((g) => g.studentId === studentId);
      return list.length
        ? round1(list.reduce((s, g) => s + Number(g.score), 0) / list.length)
        : null;
    };

    const myGrades = allGrades
      .filter((g) => g.studentId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((g) => ({
        ...g,
        teacherName: userName(db, g.teacherId),
        className: cls ? cls.name : "—",
      }));
    const average = avgOf(user.id);

    // میانگین هر درس
    const bySubject = {};
    for (const g of myGrades) {
      if (!bySubject[g.subject]) bySubject[g.subject] = [];
      bySubject[g.subject].push(Number(g.score));
    }
    const subjects = Object.entries(bySubject)
      .map(([subject, scores]) => ({
        subject,
        count: scores.length,
        average: round1(scores.reduce((s, x) => s + x, 0) / scores.length),
      }))
      .sort((a, b) => b.average - a.average);

    // همکلاسی‌ها و رتبه
    const classMembers = cls
      ? db.memberships.filter((m) => m.classId === cls.id && m.role === "student")
      : [];
    const classSize = classMembers.length;
    const classmates = classMembers
      .filter((m) => m.userId !== user.id)
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser)
      .sort((a, b) => (a.lastName + a.firstName).localeCompare(b.lastName + b.firstName));
    let classRank = null;
    if (cls && average !== null) {
      const ranked = classMembers
        .map((m) => ({ id: m.userId, avg: avgOf(m.userId) }))
        .filter((x) => x.avg !== null)
        .sort((a, b) => b.avg - a.avg);
      const idx = ranked.findIndex((x) => x.id === user.id);
      classRank = idx >= 0 ? idx + 1 : null;
    }

    const exams = cls
      ? db.exams
          .filter((e) => e.schoolId === school.id && e.classId === cls.id)
          .sort((a, b) => a.date.localeCompare(b.date))
          .map((e) => ({
            ...e,
            className: cls.name,
            teacherName: userName(db, e.teacherId),
          }))
      : [];

    // دبیران همین کلاس
    const classTeachers = cls
      ? db.memberships
          .filter((m) => m.role === "teacher" &&
            Array.isArray(m.classIds) && m.classIds.includes(cls.id))
          .map((m) => {
            const u = db.users.find((x) => x.id === m.userId);
            return u ? { ...publicUser(u), subjects: teacherSubjects(m) } : null;
          })
          .filter(Boolean)
      : [];

    const manager = db.users.find((u) => u.id === school.managerId) || null;
    const teachers = db.memberships
      .filter((m) => m.schoolId === school.id && m.role === "teacher")
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser);
    const staff = db.memberships
      .filter((m) => m.schoolId === school.id && m.role === "staff")
      .map((m) => db.users.find((u) => u.id === m.userId))
      .filter(Boolean)
      .map(publicUser);
    const messagesIn = db.messages
      .filter((m) => m.toId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, fromName: userName(db, m.fromId) }));
    const messagesOut = db.messages
      .filter((m) => m.fromId === user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .map((m) => ({ ...m, toName: userName(db, m.toId) }));

    return sendJSON(res, 200, {
      ok: true,
      school,
      membership: {
        classId: membership.classId || null,
        className: cls ? cls.name : null,
      },
      classInfo: cls ? { id: cls.id, name: cls.name, grade: cls.grade, size: classSize } : null,
      classmates,
      classTeachers,
      grades: myGrades,
      subjects,
      average,
      classRank,
      exams,
      manager: manager ? publicUser(manager) : null,
      teachers,
      staff,
      messagesIn,
      messagesOut,
      news: db.news.filter((n) => n.schoolId === school.id)
        .sort((a, b) => b.createdAt.localeCompare(a.createdAt)),
      events: db.events.filter((e) => e.schoolId === school.id)
        .sort((a, b) => a.date.localeCompare(b.date)),
      stats: {
        grades: myGrades.length,
        average,
        exams: exams.length,
        classmates: classmates.length,
        classRank,
        classSize,
      },
    });
  }

  return sendJSON(res, 404, { ok: false, error: "مسیر پیدا نشد" });
}

// هرگز هش رمز را برای فرانت نفرست!
function publicUser(user) {
  return {
    id: user.id,
    firstName: user.firstName,
    lastName: user.lastName,
    role: user.role,
    staffRole: user.role === "staff" ? staffRoleOf(user) : undefined,
    nationalId: user.nationalId,
  };
}

/* ================= سرو کردن فایل‌های استاتیک ================= */
function serveStatic(req, res, pathname) {
  const filePath = path.join(PUBLIC_DIR, pathname === "/" ? "index.html" : pathname);
  // جلوگیری از خروج از پوشه public
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403); return res.end("Forbidden");
  }
  fs.readFile(filePath, (err, data) => {
    if (err) { res.writeHead(404); return res.end("Not Found"); }
    const ext = path.extname(filePath).toLowerCase();
    const mime = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css" }[ext] || "application/octet-stream";
    res.writeHead(200, { "Content-Type": mime });
    res.end(data);
  });
}

/* ================= شروع سرور ================= */
http.createServer((req, res) => {
  const pathname = decodeURIComponent(req.url.split("?")[0]);
  if (pathname.startsWith("/api/")) handleAPI(req, res, pathname);
  else serveStatic(req, res, pathname);
}).listen(PORT, () => {
  console.log("✅ سرور مدرسه‌نگر روشن شد →  http://localhost:" + PORT);
});
