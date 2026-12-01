const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || "dev-secret-change-in-production";
const COOKIE_NAME = "mco2_session";

const DATA_DIR = path.join(__dirname, "data");
const DB_FILE = path.join(DATA_DIR, "database.json");

app.use(express.json());
app.use(
  cors({
    origin: true,
    credentials: true
  })
);

function hashPassword(plainPassword, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(plainPassword, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(plainPassword, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  const keyBuf = Buffer.from(keyHex, "hex");
  const derivedBuf = crypto.scryptSync(plainPassword, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

function createInitialDb() {
  return {
    nextIds: {
      section: 2,
      subject: 2,
      user: 3,
      grade: 2
    },
    sections: [
      { id: 1, code: "CpE-2A", term: "1st Sem 2026-2027" }
    ],
    subjects: [
      { id: 1, code: "CPE201", title: "Programming Logic and Design", sectionId: 1 }
    ],
    users: [
      {
        id: 1,
        role: "teacher",
        usernameOrEmail: "teacher@cpe2.edu",
        studentId: null,
        fullName: "Prof. Elena Reyes",
        sectionId: null,
        passwordHash: hashPassword("TeacherPass123!")
      },
      {
        id: 2,
        role: "student",
        usernameOrEmail: null,
        studentId: "2026-00101",
        fullName: "Juan Dela Cruz",
        sectionId: 1,
        passwordHash: hashPassword("StudentPass123!")
      }
    ],
    grades: [
      {
        id: 1,
        studentUserId: 2,
        subjectId: 1,
        prelimGrade: 86,
        midtermGrade: 88,
        finalGrade: 90,
        updatedBy: 1
      }
    ]
  };
}

function loadDb() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DB_FILE)) {
    const initial = createInitialDb();
    saveDb(initial);
    return initial;
  }
  return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
}

function saveDb(db) {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), "utf8");
}

function roundToTwo(value) {
  return Math.round((Number(value) + Number.EPSILON) * 100) / 100;
}

function computeComposite(prelim, midterm, finalExam) {
  return roundToTwo(Number(prelim) * 0.25 + Number(midterm) * 0.35 + Number(finalExam) * 0.40);
}

function toEquivalent(percentage) {
  if (percentage >= 97) return "1.00";
  if (percentage >= 94) return "1.25";
  if (percentage >= 91) return "1.50";
  if (percentage >= 88) return "1.75";
  if (percentage >= 85) return "2.00";
  if (percentage >= 82) return "2.25";
  if (percentage >= 79) return "2.50";
  if (percentage >= 76) return "2.75";
  if (percentage >= 75) return "3.00";
  return "5.00";
}

function toRemark(percentage) {
  return percentage >= 75 ? "Passed" : "Failed";
}

function isValidScore(val) {
  return typeof val === "number" && !Number.isNaN(val) && val >= 0 && val <= 100;
}

function signToken(payloadObj) {
  const data = Buffer.from(JSON.stringify(payloadObj)).toString("base64url");
  const sig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  return `${data}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) return null;
  const [data, sig] = token.split(".");
  const expectedSig = crypto.createHmac("sha256", SESSION_SECRET).update(data).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  const parsed = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
  if (parsed.exp && Date.now() > parsed.exp) return null;
  return parsed;
}

function parseCookies(req) {
  const header = req.headers.cookie || "";
  return header.split(";").reduce((acc, part) => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      acc[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
    return acc;
  }, {});
}

app.use((req, _res, next) => {
  const cookies = parseCookies(req);
  const session = verifyToken(cookies[COOKIE_NAME]);
  if (!session) {
    req.user = null;
    return next();
  }
  const db = loadDb();
  const user = db.users.find((u) => u.id === session.userId);
  if (!user) {
    req.user = null;
    return next();
  }
  const section = db.sections.find((s) => s.id === user.sectionId);
  req.user = {
    id: user.id,
    role: user.role,
    studentId: user.studentId,
    fullName: user.fullName,
    sectionId: user.sectionId,
    sectionCode: section ? section.code : null
  };
  next();
});

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ message: "Authentication required." });
  next();
}

function requireStaff(req, res, next) {
  if (!req.user) return res.status(401).json({ message: "Authentication required." });
  if (!["admin", "teacher"].includes(req.user.role)) {
    return res.status(403).json({ message: "Forbidden: Teacher or Admin role required." });
  }
  next();
}

function requireStudent(req, res, next) {
  if (!req.user) return res.status(401).json({ message: "Authentication required." });
  if (req.user.role !== "student") {
    return res.status(403).json({ message: "Forbidden: Student role required." });
  }
  next();
}

app.post("/api/auth/login", (req, res) => {
  const { roleMode, identifier, password } = req.body || {};
  if (!identifier || !password) {
    return res.status(400).json({ message: "Identifier and password are required." });
  }

  const db = loadDb();
  const normalizedId = String(identifier).trim().toLowerCase();

  const user = db.users.find((u) => {
    if (roleMode === "staff") {
      return ["admin", "teacher"].includes(u.role) &&
        String(u.usernameOrEmail || "").toLowerCase() === normalizedId;
    }
    return u.role === "student" &&
      String(u.studentId || "").toLowerCase() === normalizedId;
  });

  if (!user || !verifyPassword(String(password), user.passwordHash)) {
    return res.status(401).json({ message: "Invalid credentials." });
  }

  const token = signToken({
    userId: user.id,
    role: user.role,
    exp: Date.now() + 1000 * 60 * 60 * 12
  });

  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    path: "/"
  });

  const section = db.sections.find((s) => s.id === user.sectionId);
  return res.json({
    user: {
      id: user.id,
      role: user.role,
      studentId: user.studentId,
      fullName: user.fullName,
      sectionId: user.sectionId,
      sectionCode: section ? section.code : null
    }
  });
});

app.post("/api/auth/logout", (_req, res) => {
  res.clearCookie(COOKIE_NAME, { path: "/" });
  return res.json({ ok: true });
});

app.get("/api/auth/me", (req, res) => {
  return res.json({ user: req.user });
});

app.get("/api/teacher/overview", requireStaff, (_req, res) => {
  const db = loadDb();
  const students = db.users
    .filter((u) => u.role === "student")
    .map((u) => {
      const sec = db.sections.find((s) => s.id === u.sectionId);
      return {
        id: u.id,
        studentId: u.studentId,
        fullName: u.fullName,
        sectionId: u.sectionId,
        sectionCode: sec ? sec.code : null
      };
    });

  const grades = db.grades.map((g) => {
    const stu = db.users.find((u) => u.id === g.studentUserId) || {};
    const sub = db.subjects.find((s) => s.id === g.subjectId) || {};
    const sec = db.sections.find((s) => s.id === stu.sectionId) || {};
    const gradePercent = computeComposite(g.prelimGrade, g.midtermGrade, g.finalGrade);
    return {
      id: g.id,
      studentUserId: g.studentUserId,
      studentCode: stu.studentId || "",
      studentName: stu.fullName || "",
      sectionCode: sec.code || "",
      subjectId: g.subjectId,
      subjectCode: sub.code || "",
      subjectTitle: sub.title || "",
      prelimGrade: g.prelimGrade,
      midtermGrade: g.midtermGrade,
      finalGrade: g.finalGrade,
      gradePercent,
      equivalent: toEquivalent(gradePercent),
      remarks: toRemark(gradePercent)
    };
  });

  return res.json({
    sections: db.sections,
    subjects: db.subjects,
    students,
    grades
  });
});

app.post("/api/teacher/sections", requireStaff, (req, res) => {
  const code = String(req.body?.code || "").trim();
  const term = String(req.body?.term || "").trim();
  if (!code || !term) {
    return res.status(400).json({ message: "Section code and term are required." });
  }
  const db = loadDb();
  const section = { id: db.nextIds.section++, code, term };
  db.sections.push(section);
  saveDb(db);
  return res.status(201).json({ section });
});

app.post("/api/teacher/subjects", requireStaff, (req, res) => {
  const code = String(req.body?.code || "").trim();
  const title = String(req.body?.title || "").trim();
  const sectionId = req.body?.sectionId ? Number(req.body.sectionId) : null;
  if (!code || !title) {
    return res.status(400).json({ message: "Subject code and title are required." });
  }
  const db = loadDb();
  const subject = { id: db.nextIds.subject++, code, title, sectionId };
  db.subjects.push(subject);
  saveDb(db);
  return res.status(201).json({ subject });
});

app.post("/api/teacher/students", requireStaff, (req, res) => {
  const studentId = String(req.body?.studentId || "").trim();
  const fullName = String(req.body?.fullName || "").trim();
  const sectionId = req.body?.sectionId ? Number(req.body.sectionId) : null;
  const password = String(req.body?.password || "");

  if (!studentId || !fullName || password.length < 8) {
    return res.status(400).json({
      message: "Student ID, full name, and a password of at least 8 characters are required."
    });
  }

  const db = loadDb();
  const existing = db.users.find(
    (u) => u.role === "student" && String(u.studentId).toLowerCase() === studentId.toLowerCase()
  );
  if (existing) {
    existing.fullName = fullName;
    existing.sectionId = sectionId;
    existing.passwordHash = hashPassword(password);
    saveDb(db);
    return res.json({ id: existing.id, studentId: existing.studentId, fullName: existing.fullName });
  }

  const newUser = {
    id: db.nextIds.user++,
    role: "student",
    usernameOrEmail: null,
    studentId,
    fullName,
    sectionId,
    passwordHash: hashPassword(password)
  };
  db.users.push(newUser);
  saveDb(db);
  return res.status(201).json({ id: newUser.id, studentId: newUser.studentId, fullName: newUser.fullName });
});

app.put("/api/teacher/grades", requireStaff, (req, res) => {
  const studentUserId = Number(req.body?.studentUserId);
  const subjectId = Number(req.body?.subjectId);
  const prelimGrade = Number(req.body?.prelimGrade);
  const midtermGrade = Number(req.body?.midtermGrade);
  const finalGrade = Number(req.body?.finalGrade);

  if (
    !studentUserId ||
    !subjectId ||
    !isValidScore(prelimGrade) ||
    !isValidScore(midtermGrade) ||
    !isValidScore(finalGrade)
  ) {
    return res.status(400).json({
      message: "Valid student, subject, and 0–100 prelim, midterm, and final grades are required."
    });
  }

  const db = loadDb();
  const studentExists = db.users.some((u) => u.id === studentUserId && u.role === "student");
  const subjectExists = db.subjects.some((s) => s.id === subjectId);
  if (!studentExists || !subjectExists) {
    return res.status(404).json({ message: "Referenced student or subject does not exist." });
  }

  let record = db.grades.find(
    (g) => g.studentUserId === studentUserId && g.subjectId === subjectId
  );

  if (record) {
    record.prelimGrade = prelimGrade;
    record.midtermGrade = midtermGrade;
    record.finalGrade = finalGrade;
    record.updatedBy = req.user.id;
  } else {
    record = {
      id: db.nextIds.grade++,
      studentUserId,
      subjectId,
      prelimGrade,
      midtermGrade,
      finalGrade,
      updatedBy: req.user.id
    };
    db.grades.push(record);
  }

  saveDb(db);
  const gradePercent = computeComposite(prelimGrade, midtermGrade, finalGrade);
  return res.json({
    grade: {
      ...record,
      gradePercent,
      equivalent: toEquivalent(gradePercent),
      remarks: toRemark(gradePercent)
    }
  });
});

app.get("/api/student/portal", requireAuth, requireStudent, (req, res) => {
  const db = loadDb();
  const myRecords = db.grades
    .filter((g) => g.studentUserId === req.user.id)
    .map((g) => {
      const sub = db.subjects.find((s) => s.id === g.subjectId) || {};
      const gradePercent = computeComposite(g.prelimGrade, g.midtermGrade, g.finalGrade);
      return {
        subjectId: g.subjectId,
        subjectCode: sub.code || "",
        subjectTitle: sub.title || "",
        prelimGrade: g.prelimGrade,
        midtermGrade: g.midtermGrade,
        finalGrade: g.finalGrade,
        gradePercent,
        equivalent: toEquivalent(gradePercent),
        remarks: toRemark(gradePercent)
      };
    });

  return res.json({ grades: myRecords });
});

const FRONTEND_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Student Grade Management System &amp; Class Record Tracker (MCO 2)</title>
  <style>
    :root {
      --bg: #f4f6fb;
      --surface: #ffffff;
      --text: #1e293b;
      --muted: #64748b;
      --border: #cbd5e1;
      --primary: #1d4ed8;
      --primary-hover: #1e40af;
      --secondary: #334155;
      --secondary-hover: #1e293b;
      --danger: #b91c1c;
      --danger-hover: #991b1b;
      --success-bg: #dcfce7;
      --success-text: #166534;
      --fail-bg: #fee2e2;
      --fail-text: #991b1b;
      --radius: 10px;
      --shadow: 0 4px 16px rgba(15, 23, 42, 0.06);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background-color: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1280px; margin: 0 auto; padding: 0 20px; }
    .app-header { background: linear-gradient(135deg, #0f172a, #1e3a8a); color: #ffffff; padding: 24px 0; }
    .header-flex { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
    .eyebrow { font-size: 0.82rem; letter-spacing: 0.04em; text-transform: uppercase; opacity: 0.85; margin-bottom: 4px; }
    .app-header h1 { font-size: 1.65rem; margin-bottom: 6px; }
    .subtitle { font-size: 0.92rem; opacity: 0.9; }
    .auth-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .auth-status { font-size: 0.85rem; background: rgba(255, 255, 255, 0.14); padding: 6px 12px; border-radius: 999px; }
    .btn-light { background: #ffffff; color: #0f172a; }
    .btn-light:hover { background: #e2e8f0; }
    .mode-nav { display: flex; gap: 10px; margin-top: 18px; margin-bottom: 12px; flex-wrap: wrap; }
    .nav-tab { padding: 10px 16px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-weight: 600; font-size: 0.9rem; cursor: pointer; }
    .nav-tab.active { background: var(--primary); color: #ffffff; border-color: var(--primary); }
    .api-banner { font-size: 0.84rem; color: var(--muted); margin-bottom: 18px; }
    .main-grid { display: grid; grid-template-columns: 380px 1fr; gap: 24px; align-items: start; padding-bottom: 40px; }
    .teacher-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; align-items: start; }
    .right-column { display: flex; flex-direction: column; gap: 24px; min-width: 0; }
    .card { background: var(--surface); border: 1px solid #e2e8f0; border-radius: var(--radius); padding: 20px; box-shadow: var(--shadow); }
    .card h2 { font-size: 1.15rem; margin-bottom: 16px; }
    .card h3 { font-size: 0.98rem; margin-bottom: 10px; }
    .compact-block { padding-bottom: 16px; margin-bottom: 16px; border-bottom: 1px solid #e2e8f0; }
    .stack-form { display: flex; flex-direction: column; }
    .field { margin-bottom: 14px; }
    .field label { display: block; font-weight: 600; font-size: 0.9rem; margin-bottom: 5px; }
    .field input[type="text"], .field input[type="password"], .select-input { width: 100%; padding: 9px 12px; border: 1px solid var(--border); border-radius: 7px; font-size: 0.95rem; color: var(--text); background: #ffffff; }
    .field input:focus, .select-input:focus { outline: 2px solid rgba(29, 78, 216, 0.25); border-color: var(--primary); }
    .hint { display: block; font-size: 0.78rem; color: var(--muted); margin-top: 4px; }
    .field-row { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .checkbox-label { display: flex !important; align-items: flex-start; gap: 8px; font-weight: 500 !important; cursor: pointer; }
    .checkbox-label input { margin-top: 3px; }
    .error-box { background: #fef2f2; border: 1px solid #fecaca; color: var(--danger); border-radius: 8px; padding: 10px 12px; font-size: 0.88rem; margin-bottom: 14px; }
    .error-box ul { margin-left: 18px; margin-top: 4px; }
    .feedback-msg { background: #eff6ff; border: 1px solid #bfdbfe; color: #1e40af; border-radius: 8px; padding: 9px 12px; font-size: 0.86rem; margin-bottom: 12px; }
    .notice-card p { color: var(--muted); }
    .student-summary-card { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; }
    .gpa-box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 10px; padding: 14px 18px; text-align: right; }
    .hidden { display: none !important; }
    .button-group { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .btn { padding: 9px 12px; border-radius: 7px; font-size: 0.88rem; font-weight: 600; cursor: pointer; border: 1px solid transparent; transition: background-color 0.15s ease; }
    .btn-primary { background: var(--primary); color: #ffffff; }
    .btn-primary:hover { background: var(--primary-hover); }
    .btn-secondary { background: var(--secondary); color: #ffffff; }
    .btn-secondary:hover { background: var(--secondary-hover); }
    .btn-outline { background: #ffffff; color: var(--primary); border-color: var(--primary); }
    .btn-outline:hover { background: #eff6ff; }
    .btn-danger { background: var(--danger); color: #ffffff; }
    .btn-danger:hover { background: var(--danger-hover); }
    .stats-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; }
    .stat-item { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; text-align: center; }
    .stat-label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; }
    .stat-value { font-size: 1.15rem; font-weight: 700; color: var(--text); }
    .table-header { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }
    .table-header h2 { margin-bottom: 0; }
    .badge { background: #e0e7ff; color: #1e40af; font-size: 0.78rem; font-weight: 600; padding: 4px 10px; border-radius: 999px; }
    .table-wrapper { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { padding: 10px 8px; text-align: left; border-bottom: 1px solid #e2e8f0; white-space: nowrap; }
    th { background: #f8fafc; font-weight: 700; color: #334155; }
    .empty-row td { text-align: center; color: var(--muted); padding: 24px; }
    .pill-passed { background: var(--success-bg); color: var(--success-text); padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }
    .pill-failed { background: var(--fail-bg); color: var(--fail-text); padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 0.78rem; }
    .delete-btn, .edit-grade-btn { background: transparent; border: 1px solid #fca5a5; color: var(--danger); padding: 4px 8px; border-radius: 6px; font-size: 0.78rem; cursor: pointer; }
    .edit-grade-btn { border-color: #93c5fd; color: var(--primary); }
    .modal { position: fixed; inset: 0; background: rgba(15, 23, 42, 0.55); display: flex; align-items: center; justify-content: center; padding: 20px; z-index: 100; }
    .modal-content { background: #ffffff; border-radius: var(--radius); max-width: 640px; width: 100%; max-height: 85vh; overflow-y: auto; padding: 20px; box-shadow: 0 20px 40px rgba(0, 0, 0, 0.25); }
    .modal-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .close-btn { background: none; border: none; font-size: 1.5rem; cursor: pointer; color: var(--muted); }
    .role-switch { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 16px; }
    .role-btn { padding: 8px 12px; border-radius: 7px; border: 1px solid var(--border); background: #f8fafc; font-weight: 600; cursor: pointer; }
    .role-btn.active { background: var(--primary); color: #ffffff; border-color: var(--primary); }
    @media (max-width: 1080px) { .teacher-grid { grid-template-columns: 1fr; } }
    @media (max-width: 980px) { .main-grid { grid-template-columns: 1fr; } .stats-grid { grid-template-columns: repeat(2, 1fr); } }
  </style>
</head>
<body>
  <header class="app-header">
    <div class="container header-flex">
      <div>
        <p class="eyebrow">CpE 2 – Programming Logic and Design • Student Grade Management System</p>
        <h1>Student Grade Management System &amp; Class Record Tracker</h1>
        <p class="subtitle">Weights: Quizzes 30% • Activities 20% • Midterm 20% • Final 30% • Passing Grade: 75%</p>
      </div>
      <div class="auth-bar" id="auth-bar">
        <div id="auth-signed-out" class="auth-controls">
          <span class="auth-status">Guest / Local Calculator Mode</span>
          <button type="button" id="open-login-btn" class="btn btn-light">Portal Login</button>
        </div>
        <div id="auth-signed-in" class="auth-controls hidden">
          <span class="auth-status" id="current-user-badge"></span>
          <button type="button" id="logout-btn" class="btn btn-light">Logout</button>
        </div>
      </div>
    </div>
  </header>

  <nav class="container mode-nav" aria-label="Workspace Navigation">
    <button type="button" class="nav-tab active" data-view="calculator">Class Record Calculator</button>
    <button type="button" class="nav-tab" data-view="teacher" id="nav-teacher-tab">Admin / Teacher Dashboard</button>
    <button type="button" class="nav-tab" data-view="student" id="nav-student-tab">Student Portal</button>
  </nav>

  <div class="container api-banner" id="api-status-banner" role="status">
    Backend API: <strong id="api-status-label">Checking connection...</strong>
  </div>

  <main class="container main-grid view-section" id="view-calculator">
    <section class="card form-card" aria-labelledby="form-heading">
      <h2 id="form-heading">Add Student Record</h2>
      <form id="grade-form" novalidate>
        <div class="field">
          <label for="student-name">Student Name</label>
          <input type="text" id="student-name" name="studentName" placeholder="e.g., Juan Dela Cruz" required />
        </div>
        <div class="field">
          <label for="quiz-scores">Quiz Scores (comma-separated, 0–100)</label>
          <input type="text" id="quiz-scores" name="quizScores" placeholder="e.g., 85, 90, 78, 92" required />
          <small class="hint">At least one score; plain decimal numbers from 0 to 100.</small>
        </div>
        <div class="field">
          <label for="activity-scores">Activity Scores (comma-separated, 0–100)</label>
          <input type="text" id="activity-scores" name="activityScores" placeholder="e.g., 88, 94, 86" required />
          <small class="hint">At least one score; plain decimal numbers from 0 to 100.</small>
        </div>
        <div class="field-row">
          <div class="field">
            <label for="midterm-exam">Midterm Exam (0–100)</label>
            <input type="text" id="midterm-exam" name="midtermExam" placeholder="e.g., 87" required />
          </div>
          <div class="field">
            <label for="final-exam">Final Exam (0–100)</label>
            <input type="text" id="final-exam" name="finalExam" placeholder="e.g., 91" required />
          </div>
        </div>
        <div class="field checkbox-field">
          <label class="checkbox-label" for="drop-lowest-quiz">
            <input type="checkbox" id="drop-lowest-quiz" name="dropLowestQuiz" />
            <span>Drop lowest quiz (applies when checked and 2+ quizzes exist)</span>
          </label>
        </div>
        <div id="error-box" class="error-box hidden" role="alert" aria-live="polite"></div>
        <div class="button-group">
          <button type="submit" class="btn btn-primary">Add Student</button>
          <button type="button" id="load-sample-btn" class="btn btn-secondary">Load Sample Data</button>
          <button type="button" id="clear-record-btn" class="btn btn-danger">Clear Record</button>
        </div>
      </form>
    </section>

    <div class="right-column">
      <section class="card stats-card" aria-labelledby="stats-heading">
        <h2 id="stats-heading">Class Statistics</h2>
        <div class="stats-grid" id="stats-panel">
          <div class="stat-item"><span class="stat-label">Students</span><span class="stat-value" id="stat-count">0</span></div>
          <div class="stat-item"><span class="stat-label">Class Mean</span><span class="stat-value" id="stat-mean">0.00%</span></div>
          <div class="stat-item"><span class="stat-label">Highest Grade</span><span class="stat-value" id="stat-highest">0.00%</span></div>
          <div class="stat-item"><span class="stat-label">Lowest Grade</span><span class="stat-value" id="stat-lowest">0.00%</span></div>
          <div class="stat-item"><span class="stat-label">Passed / Failed</span><span class="stat-value" id="stat-pass-fail">0 / 0</span></div>
        </div>
      </section>

      <section class="card table-card" aria-labelledby="record-heading">
        <div class="table-header">
          <h2 id="record-heading">Ranked Class Record</h2>
          <span class="badge">Sorted Highest to Lowest</span>
        </div>
        <div class="table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Rank</th><th>Name</th><th>Quiz Avg</th><th>Activity Avg</th><th>Midterm</th><th>Final</th><th>Grade %</th><th>Equivalent</th><th>Remarks</th><th>Action</th>
              </tr>
            </thead>
            <tbody id="record-tbody">
              <tr class="empty-row"><td colspan="10">No student records yet. Add a student or click "Load Sample Data".</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </main>

  <section class="container view-section hidden" id="view-teacher" aria-labelledby="teacher-heading">
    <div id="teacher-locked-notice" class="card notice-card">
      <h2 id="teacher-heading">Admin / Teacher Dashboard</h2>
      <p>Sign in with a Teacher or Admin account using <strong>Portal Login</strong> to manage student accounts, sections, subjects, and student grades.</p>
    </div>
    <div id="teacher-workspace" class="hidden">
      <div class="teacher-grid">
        <section class="card">
          <h2>Manage Student Accounts</h2>
          <form id="student-account-form" class="stack-form">
            <div class="field"><label for="acct-student-id">Student ID</label><input type="text" id="acct-student-id" placeholder="e.g., 2026-00102" required /></div>
            <div class="field"><label for="acct-full-name">Full Name</label><input type="text" id="acct-full-name" placeholder="e.g., Maria Santos" required /></div>
            <div class="field"><label for="acct-section">Section</label><select id="acct-section" class="select-input"><option value="">Select Section</option></select></div>
            <div class="field"><label for="acct-password">Initial Password</label><input type="password" id="acct-password" placeholder="At least 8 characters" required /></div>
            <button type="submit" class="btn btn-primary">Save Student Account</button>
          </form>
        </section>

        <section class="card">
          <h2>Manage Sections &amp; Subjects</h2>
          <form id="section-form" class="stack-form compact-block">
            <h3>Add Section</h3>
            <div class="field-row">
              <div class="field"><label for="section-code">Section Code</label><input type="text" id="section-code" placeholder="e.g., CpE-2B" required /></div>
              <div class="field"><label for="section-term">Term</label><input type="text" id="section-term" placeholder="e.g., 1st Sem 2026-2027" required /></div>
            </div>
            <button type="submit" class="btn btn-secondary">Add Section</button>
          </form>
          <form id="subject-form" class="stack-form">
            <h3>Add Subject</h3>
            <div class="field-row">
              <div class="field"><label for="subject-code">Subject Code</label><input type="text" id="subject-code" placeholder="e.g., CPE202" required /></div>
              <div class="field"><label for="subject-section">Assigned Section</label><select id="subject-section" class="select-input"><option value="">Select Section</option></select></div>
            </div>
            <div class="field"><label for="subject-title">Subject Title</label><input type="text" id="subject-title" placeholder="e.g., Data Structures" required /></div>
            <button type="submit" class="btn btn-outline">Add Subject</button>
          </form>
        </section>

        <section class="card">
          <h2>Add / Edit Student Grades</h2>
          <form id="teacher-grade-form" class="stack-form">
            <div class="field"><label for="grade-student-select">Student</label><select id="grade-student-select" class="select-input" required><option value="">Select Student</option></select></div>
            <div class="field"><label for="grade-subject-select">Subject</label><select id="grade-subject-select" class="select-input" required><option value="">Select Subject</option></select></div>
            <div class="field-row">
              <div class="field"><label for="prelim-grade">Prelim Grade (0–100)</label><input type="text" id="prelim-grade" placeholder="e.g., 85" required /></div>
              <div class="field"><label for="midterm-grade-input">Midterm Grade (0–100)</label><input type="text" id="midterm-grade-input" placeholder="e.g., 88" required /></div>
            </div>
            <div class="field"><label for="final-grade-input">Final Grade (0–100)</label><input type="text" id="final-grade-input" placeholder="e.g., 90" required /></div>
            <div id="teacher-feedback" class="feedback-msg hidden" role="status"></div>
            <button type="submit" class="btn btn-primary">Save / Update Grade</button>
          </form>
        </section>
      </div>

      <section class="card table-card" style="margin-top: 24px;">
        <div class="table-header">
          <h2>All Student Grade Records</h2>
          <span class="badge" id="teacher-record-count">0 Records</span>
        </div>
        <div class="table-wrapper">
          <table>
            <thead>
              <tr><th>Student ID</th><th>Student Name</th><th>Section</th><th>Subject</th><th>Prelim</th><th>Midterm</th><th>Final</th><th>Computed %</th><th>Equivalent</th><th>Remarks</th><th>Edit</th></tr>
            </thead>
            <tbody id="teacher-grades-tbody">
              <tr class="empty-row"><td colspan="11">No shared grade records loaded yet.</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </section>

  <section class="container view-section hidden" id="view-student" aria-labelledby="student-portal-heading">
    <div id="student-locked-notice" class="card notice-card">
      <h2 id="student-portal-heading">Student Portal</h2>
      <p>Sign in with your <strong>Student ID</strong> and <strong>Password</strong> using <strong>Portal Login</strong> to view your own subject grades and general average.</p>
    </div>
    <div id="student-workspace" class="hidden">
      <section class="card student-summary-card">
        <div class="student-meta">
          <h2 id="portal-student-name">Student Name</h2>
          <p class="hint" id="portal-student-meta">Student ID • Section</p>
        </div>
        <div class="gpa-box">
          <span class="stat-label">General Average</span>
          <span class="stat-value" id="portal-general-average">0.00%</span>
          <span class="badge" id="portal-general-equiv">GWA Equiv: 5.00</span>
        </div>
      </section>
      <section class="card table-card" style="margin-top: 20px;">
        <div class="table-header">
          <h2>My Grades by Subject</h2>
          <span class="badge">Read-Only Student View</span>
        </div>
        <div class="table-wrapper">
          <table>
            <thead>
              <tr><th>Subject Code</th><th>Subject</th><th>Preliminary</th><th>Midterm</th><th>Final</th><th>Grade %</th><th>Equivalent</th><th>Remarks</th></tr>
            </thead>
            <tbody id="student-grades-tbody">
              <tr class="empty-row"><td colspan="8">No grades posted for your account yet.</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  </section>

  <div id="login-modal" class="modal hidden" role="dialog" aria-modal="true" aria-labelledby="login-modal-title">
    <div class="modal-content">
      <div class="modal-header">
        <h2 id="login-modal-title">Portal Sign In</h2>
        <button type="button" id="close-login-btn" class="close-btn" aria-label="Close login modal">&times;</button>
      </div>
      <div class="role-switch" role="tablist">
        <button type="button" class="role-btn active" data-login-role="student" id="tab-login-student">Student Login</button>
        <button type="button" class="role-btn" data-login-role="staff" id="tab-login-staff">Teacher / Admin Login</button>
      </div>
      <form id="login-form" class="stack-form">
        <div class="field" id="student-id-field">
          <label for="login-identifier">Student ID</label>
          <input type="text" id="login-identifier" placeholder="e.g., 2026-00101" required />
        </div>
        <div class="field hidden" id="staff-email-field">
          <label for="login-staff-id">Teacher / Admin Username or Email</label>
          <input type="text" id="login-staff-id" placeholder="e.g., teacher@cpe2.edu" />
        </div>
        <div class="field">
          <label for="login-password">Password</label>
          <input type="password" id="login-password" placeholder="Enter password" required />
        </div>
        <div id="login-error-box" class="error-box hidden" role="alert"></div>
        <button type="submit" class="btn btn-primary">Sign In</button>
      </form>
    </div>
  </div>

  <script>
    const WEIGHTS = Object.freeze({ quizzes: 0.30, activities: 0.20, midterm: 0.20, final: 0.30 });
    const PASSING_GRADE = 75;
    const STORAGE_KEY = "cpe2_mco2_class_record_v1";
    const PLAIN_DECIMAL_REGEX = /^(100(\.0+)?|\d{1,2}(\.\d+)?)$/;

    function roundToTwo(value) { return Math.round((Number(value) + Number.EPSILON) * 100) / 100; }

    function parseScoreList(rawText) {
      if (typeof rawText !== "string") return { valid: false, scores: [], reason: "must be a non-empty comma-separated list of numbers (0–100)." };
      const trimmed = rawText.trim();
      if (trimmed === "") return { valid: false, scores: [], reason: "must contain at least one score (0–100)." };
      const parts = trimmed.split(",");
      const parsedScores = [];
      for (let i = 0; i < parts.length; i++) {
        const token = parts[i].trim();
        if (token === "" || !PLAIN_DECIMAL_REGEX.test(token)) {
          return { valid: false, scores: [], reason: \`contains invalid value "\${parts[i].trim()}" — only plain numbers from 0 to 100 are allowed.\` };
        }
        const num = Number(token);
        if (Number.isNaN(num) || num < 0 || num > 100) {
          return { valid: false, scores: [], reason: \`contains out-of-range value "\${token}" — scores must be between 0 and 100.\` };
        }
        parsedScores.push(num);
      }
      return { valid: true, scores: parsedScores, reason: "" };
    }

    function parseSingleScore(rawValue) {
      const text = String(rawValue ?? "").trim();
      if (text === "" || !PLAIN_DECIMAL_REGEX.test(text)) return { valid: false, value: null };
      const num = Number(text);
      if (Number.isNaN(num) || num < 0 || num > 100) return { valid: false, value: null };
      return { valid: true, value: num };
    }

    function validateStudentInput(input, existingRecords) {
      const errors = [];
      const name = String(input.name ?? "").trim();
      if (name === "") errors.push("Student Name is required.");
      else if (existingRecords.some((rec) => rec.name.trim().toLowerCase() === name.toLowerCase())) {
        errors.push(\`Student Name "\${name}" already exists in the record (no duplicate names allowed).\`);
      }
      const quizResult = parseScoreList(input.rawQuizzes);
      if (!quizResult.valid) errors.push(\`Quiz Scores \${quizResult.reason}\`);
      const activityResult = parseScoreList(input.rawActivities);
      if (!activityResult.valid) errors.push(\`Activity Scores \${activityResult.reason}\`);
      const midtermResult = parseSingleScore(input.rawMidterm);
      if (!midtermResult.valid) errors.push("Midterm Exam is required and must be a valid number from 0 to 100.");
      const finalResult = parseSingleScore(input.rawFinal);
      if (!finalResult.valid) errors.push("Final Exam is required and must be a valid number from 0 to 100.");

      return {
        isValid: errors.length === 0,
        errors,
        data: {
          name,
          rawQuizzes: quizResult.scores,
          rawActivities: activityResult.scores,
          midterm: midtermResult.value,
          final: finalResult.value,
          dropLowestQuiz: Boolean(input.dropLowestQuiz)
        }
      };
    }

    function applyDropLowestQuiz(scores, shouldDrop) {
      if (!shouldDrop || scores.length < 2) return scores.slice();
      const copy = scores.slice();
      copy.sort((a, b) => a - b);
      return copy.slice(1);
    }

    function computeAverage(scores) {
      if (!Array.isArray(scores) || scores.length === 0) return 0;
      let sum = 0;
      for (let i = 0; i < scores.length; i++) sum += scores[i];
      return roundToTwo(sum / scores.length);
    }

    function computeWeightedGrade(quizAvg, activityAvg, midterm, finalExam) {
      return roundToTwo(quizAvg * WEIGHTS.quizzes + activityAvg * WEIGHTS.activities + midterm * WEIGHTS.midterm + finalExam * WEIGHTS.final);
    }

    function computeTermCompositeGrade(prelim, midterm, finalExam) {
      return roundToTwo((Number(prelim) || 0) * 0.25 + (Number(midterm) || 0) * 0.35 + (Number(finalExam) || 0) * 0.40);
    }

    function computeGeneralAverage(subjectGrades) {
      if (!Array.isArray(subjectGrades) || subjectGrades.length === 0) return 0;
      const sum = subjectGrades.reduce((acc, item) => acc + Number(item.gradePercent || 0), 0);
      return roundToTwo(sum / subjectGrades.length);
    }

    function toEquivalent(percentage) {
      if (percentage >= 97) return "1.00";
      if (percentage >= 94) return "1.25";
      if (percentage >= 91) return "1.50";
      if (percentage >= 88) return "1.75";
      if (percentage >= 85) return "2.00";
      if (percentage >= 82) return "2.25";
      if (percentage >= 79) return "2.50";
      if (percentage >= 76) return "2.75";
      if (percentage >= PASSING_GRADE) return "3.00";
      return "5.00";
    }

    function toRemark(percentage) {
      return percentage >= PASSING_GRADE ? "Passed" : "Failed";
    }

    function createStudentRecord(input, existingRecords) {
      const validation = validateStudentInput(input, existingRecords);
      if (!validation.isValid) return { ok: false, errors: validation.errors, record: null };
      const { name, rawQuizzes, rawActivities, midterm, final, dropLowestQuiz } = validation.data;
      const effectiveQuizzes = applyDropLowestQuiz(rawQuizzes, dropLowestQuiz);
      const quizAvg = computeAverage(effectiveQuizzes);
      const activityAvg = computeAverage(rawActivities);
      const gradePercent = computeWeightedGrade(quizAvg, activityAvg, midterm, final);
      return {
        ok: true,
        errors: [],
        record: {
          id: \`\${Date.now()}-\${Math.random().toString(36).slice(2, 8)}\`,
          name,
          quizScores: rawQuizzes,
          effectiveQuizScores: effectiveQuizzes,
          activityScores: rawActivities,
          dropLowestQuiz,
          quizAvg,
          activityAvg,
          midterm,
          final,
          gradePercent,
          equivalent: toEquivalent(gradePercent),
          remarks: toRemark(gradePercent),
          rank: 1
        }
      };
    }

    function rankStudentsBubbleSort(records) {
      const arr = records.map((item) => ({ ...item }));
      if (arr.length <= 1) {
        if (arr.length === 1) arr[0].rank = 1;
        return arr;
      }
      let swapped;
      do {
        swapped = false;
        for (let i = 0; i < arr.length - 1; i++) {
          const shouldSwap = arr[i].gradePercent < arr[i + 1].gradePercent ||
            (arr[i].gradePercent === arr[i + 1].gradePercent && arr[i].name.localeCompare(arr[i + 1].name) > 0);
          if (shouldSwap) {
            const temp = arr[i];
            arr[i] = arr[i + 1];
            arr[i + 1] = temp;
            swapped = true;
          }
        }
      } while (swapped);
      for (let i = 0; i < arr.length; i++) arr[i].rank = i + 1;
      return arr;
    }

    function computeClassStatistics(records) {
      const count = records.length;
      if (count === 0) return { count: 0, mean: 0, highest: 0, lowest: 0, passed: 0, failed: 0 };
      let total = 0, highest = records[0].gradePercent, lowest = records[0].gradePercent, passed = 0, failed = 0;
      for (let i = 0; i < count; i++) {
        const g = records[i].gradePercent;
        total += g;
        if (g > highest) highest = g;
        if (g < lowest) lowest = g;
        if (g >= PASSING_GRADE) passed++; else failed++;
      }
      return { count, mean: roundToTwo(total / count), highest: roundToTwo(highest), lowest: roundToTwo(lowest), passed, failed };
    }

    function saveRecordsToStorage(records) {
      try { localStorage.setItem(STORAGE_KEY, JSON.stringify(records)); } catch (_err) {}
    }

    function loadRecordsFromStorage() {
      try {
        const raw = localStorage.getItem(STORAGE_KEY);
        if (!raw) return [];
        const parsed = JSON.parse(raw);
        return Array.isArray(parsed) ? rankStudentsBubbleSort(parsed) : [];
      } catch (_err) { return []; }
    }

    let classRecords = loadRecordsFromStorage();
    const portalState = { user: null, loginRole: "student", sections: [], subjects: [], students: [], teacherGrades: [], studentGrades: [] };

    async function apiRequest(path, options = {}) {
      const response = await fetch(path, {
        credentials: "include",
        headers: { "Content-Type": "application/json", ...(options.headers || {}) },
        ...options
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.message || \`Request failed (\${response.status})\`);
      return payload;
    }

    function escapeHtml(text) {
      return String(text).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
    }

    function renderErrors(errors) {
      const errorBox = document.getElementById("error-box");
      if (!errors || errors.length === 0) { errorBox.classList.add("hidden"); errorBox.innerHTML = ""; return; }
      errorBox.innerHTML = \`<strong>Please fix the following invalid field(s):</strong><ul>\${errors.map((m) => \`<li>\${escapeHtml(m)}</li>\`).join("")}</ul>\`;
      errorBox.classList.remove("hidden");
    }

    function renderStatistics(stats) {
      document.getElementById("stat-count").textContent = String(stats.count);
      document.getElementById("stat-mean").textContent = \`\${stats.mean.toFixed(2)}%\`;
      document.getElementById("stat-highest").textContent = \`\${stats.highest.toFixed(2)}%\`;
      document.getElementById("stat-lowest").textContent = \`\${stats.lowest.toFixed(2)}%\`;
      document.getElementById("stat-pass-fail").textContent = \`\${stats.passed} / \${stats.failed}\`;
    }

    function renderTable(records) {
      const tbody = document.getElementById("record-tbody");
      if (!records || records.length === 0) {
        tbody.innerHTML = \`<tr class="empty-row"><td colspan="10">No student records yet. Add a student or click "Load Sample Data".</td></tr>\`;
        return;
      }
      tbody.innerHTML = records.map((rec) => \`
        <tr>
          <td><strong>#\${rec.rank}</strong></td>
          <td>\${escapeHtml(rec.name)}</td>
          <td>\${rec.quizAvg.toFixed(2)}</td>
          <td>\${rec.activityAvg.toFixed(2)}</td>
          <td>\${rec.midterm.toFixed(2)}</td>
          <td>\${rec.final.toFixed(2)}</td>
          <td><strong>\${rec.gradePercent.toFixed(2)}%</strong></td>
          <td>\${rec.equivalent}</td>
          <td><span class="\${rec.remarks === "Passed" ? "pill-passed" : "pill-failed"}">\${rec.remarks}</span></td>
          <td><button type="button" class="delete-btn" data-id="\${escapeHtml(rec.id)}">Remove</button></td>
        </tr>\`).join("");
    }

    function syncAppState() {
      classRecords = rankStudentsBubbleSort(classRecords);
      saveRecordsToStorage(classRecords);
      renderTable(classRecords);
      renderStatistics(computeClassStatistics(classRecords));
    }

    function setActiveView(viewName) {
      document.querySelectorAll(".nav-tab").forEach((btn) => btn.classList.toggle("active", btn.getAttribute("data-view") === viewName));
      document.getElementById("view-calculator").classList.toggle("hidden", viewName !== "calculator");
      document.getElementById("view-teacher").classList.toggle("hidden", viewName !== "teacher");
      document.getElementById("view-student").classList.toggle("hidden", viewName !== "student");
    }

    function updateAuthUI() {
      const isStaff = portalState.user && ["admin", "teacher"].includes(portalState.user.role);
      const isStudent = portalState.user && portalState.user.role === "student";
      document.getElementById("auth-signed-out").classList.toggle("hidden", Boolean(portalState.user));
      document.getElementById("auth-signed-in").classList.toggle("hidden", !portalState.user);
      if (portalState.user) {
        document.getElementById("current-user-badge").textContent = \`\${portalState.user.fullName} (\${portalState.user.role.toUpperCase()})\`;
      }
      document.getElementById("teacher-locked-notice").classList.toggle("hidden", Boolean(isStaff));
      document.getElementById("teacher-workspace").classList.toggle("hidden", !isStaff);
      document.getElementById("student-locked-notice").classList.toggle("hidden", Boolean(isStudent));
      document.getElementById("student-workspace").classList.toggle("hidden", !isStudent);
    }

    function renderTeacherDropdownsAndTable() {
      [document.getElementById("acct-section"), document.getElementById("subject-section")].forEach((select) => {
        if (!select) return;
        const cur = select.value;
        select.innerHTML = \`<option value="">Select Section</option>\` + portalState.sections
          .map((s) => \`<option value="\${escapeHtml(String(s.id))}">\${escapeHtml(s.code)} (\${escapeHtml(s.term)})</option>\`).join("");
        if (cur) select.value = cur;
      });
      document.getElementById("grade-student-select").innerHTML = \`<option value="">Select Student</option>\` + portalState.students
        .map((st) => \`<option value="\${escapeHtml(String(st.id))}">\${escapeHtml(st.studentId)} – \${escapeHtml(st.fullName)}</option>\`).join("");
      document.getElementById("grade-subject-select").innerHTML = \`<option value="">Select Subject</option>\` + portalState.subjects
        .map((sb) => \`<option value="\${escapeHtml(String(sb.id))}">\${escapeHtml(sb.code)} – \${escapeHtml(sb.title)}</option>\`).join("");

      document.getElementById("teacher-record-count").textContent = \`\${portalState.teacherGrades.length} Records\`;
      const tbody = document.getElementById("teacher-grades-tbody");
      if (!portalState.teacherGrades.length) {
        tbody.innerHTML = \`<tr class="empty-row"><td colspan="11">No shared grade records yet.</td></tr>\`;
        return;
      }
      tbody.innerHTML = portalState.teacherGrades.map((row) => \`
        <tr>
          <td>\${escapeHtml(row.studentCode || "")}</td>
          <td><strong>\${escapeHtml(row.studentName || "")}</strong></td>
          <td>\${escapeHtml(row.sectionCode || "—")}</td>
          <td>\${escapeHtml(row.subjectCode || "")}</td>
          <td>\${Number(row.prelimGrade).toFixed(2)}</td>
          <td>\${Number(row.midtermGrade).toFixed(2)}</td>
          <td>\${Number(row.finalGrade).toFixed(2)}</td>
          <td><strong>\${Number(row.gradePercent).toFixed(2)}%</strong></td>
          <td>\${escapeHtml(row.equivalent)}</td>
          <td><span class="\${row.remarks === "Passed" ? "pill-passed" : "pill-failed"}">\${escapeHtml(row.remarks)}</span></td>
          <td><button type="button" class="edit-grade-btn" data-student-id="\${row.studentUserId}" data-subject-id="\${row.subjectId}" data-prelim="\${row.prelimGrade}" data-midterm="\${row.midtermGrade}" data-final="\${row.finalGrade}">Edit</button></td>
        </tr>\`).join("");
    }

    function renderStudentPortal() {
      if (!portalState.user || portalState.user.role !== "student") return;
      document.getElementById("portal-student-name").textContent = portalState.user.fullName;
      document.getElementById("portal-student-meta").textContent = \`Student ID: \${portalState.user.studentId || "N/A"} • Section: \${portalState.user.sectionCode || "Unassigned"}\`;
      const genAvg = computeGeneralAverage(portalState.studentGrades);
      document.getElementById("portal-general-average").textContent = \`\${genAvg.toFixed(2)}%\`;
      document.getElementById("portal-general-equiv").textContent = \`GWA Equiv: \${toEquivalent(genAvg)}\`;
      const tbody = document.getElementById("student-grades-tbody");
      if (!portalState.studentGrades.length) {
        tbody.innerHTML = \`<tr class="empty-row"><td colspan="8">No grades posted for your account yet.</td></tr>\`;
        return;
      }
      tbody.innerHTML = portalState.studentGrades.map((r) => \`
        <tr>
          <td>\${escapeHtml(r.subjectCode || "")}</td>
          <td><strong>\${escapeHtml(r.subjectTitle || "")}</strong></td>
          <td>\${Number(r.prelimGrade).toFixed(2)}</td>
          <td>\${Number(r.midtermGrade).toFixed(2)}</td>
          <td>\${Number(r.finalGrade).toFixed(2)}</td>
          <td><strong>\${Number(r.gradePercent).toFixed(2)}%</strong></td>
          <td>\${escapeHtml(r.equivalent)}</td>
          <td><span class="\${r.remarks === "Passed" ? "pill-passed" : "pill-failed"}">\${escapeHtml(r.remarks)}</span></td>
        </tr>\`).join("");
    }

    async function loadRoleData() {
      if (!portalState.user) return;
      if (["admin", "teacher"].includes(portalState.user.role)) {
        const data = await apiRequest("/api/teacher/overview");
        portalState.sections = data.sections || [];
        portalState.subjects = data.subjects || [];
        portalState.students = data.students || [];
        portalState.teacherGrades = data.grades || [];
        renderTeacherDropdownsAndTable();
      } else if (portalState.user.role === "student") {
        const data = await apiRequest("/api/student/portal");
        portalState.studentGrades = data.grades || [];
        renderStudentPortal();
      }
    }

    function setLoginMode(roleMode) {
      portalState.loginRole = roleMode;
      const isStaff = roleMode === "staff";
      document.getElementById("tab-login-student").classList.toggle("active", !isStaff);
      document.getElementById("tab-login-staff").classList.toggle("active", isStaff);
      document.getElementById("student-id-field").classList.toggle("hidden", isStaff);
      document.getElementById("staff-email-field").classList.toggle("hidden", !isStaff);
      document.getElementById("login-identifier").required = !isStaff;
      document.getElementById("login-staff-id").required = isStaff;
    }

    document.addEventListener("DOMContentLoaded", async () => {
      syncAppState();
      document.querySelectorAll(".nav-tab").forEach((tab) => tab.addEventListener("click", () => setActiveView(tab.getAttribute("data-view"))));

      const loginModal = document.getElementById("login-modal");
      const loginErrorBox = document.getElementById("login-error-box");
      document.getElementById("open-login-btn").addEventListener("click", () => { loginErrorBox.classList.add("hidden"); loginModal.classList.remove("hidden"); });
      document.getElementById("close-login-btn").addEventListener("click", () => loginModal.classList.add("hidden"));
      document.getElementById("tab-login-student").addEventListener("click", () => setLoginMode("student"));
      document.getElementById("tab-login-staff").addEventListener("click", () => setLoginMode("staff"));

      document.getElementById("login-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        loginErrorBox.classList.add("hidden");
        const identifier = portalState.loginRole === "staff" ? document.getElementById("login-staff-id").value.trim() : document.getElementById("login-identifier").value.trim();
        const password = document.getElementById("login-password").value;
        try {
          const data = await apiRequest("/api/auth/login", { method: "POST", body: JSON.stringify({ roleMode: portalState.loginRole, identifier, password }) });
          portalState.user = data.user;
          loginModal.classList.add("hidden");
          document.getElementById("login-form").reset();
          updateAuthUI();
          await loadRoleData();
          setActiveView(portalState.user.role === "student" ? "student" : "teacher");
        } catch (err) {
          loginErrorBox.textContent = err.message;
          loginErrorBox.classList.remove("hidden");
        }
      });

      document.getElementById("logout-btn").addEventListener("click", async () => {
        try { await apiRequest("/api/auth/logout", { method: "POST" }); } catch (_err) {}
        portalState.user = null;
        updateAuthUI();
        setActiveView("calculator");
      });

      document.getElementById("student-account-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const fb = document.getElementById("teacher-feedback");
        try {
          await apiRequest("/api/teacher/students", {
            method: "POST",
            body: JSON.stringify({
              studentId: document.getElementById("acct-student-id").value.trim(),
              fullName: document.getElementById("acct-full-name").value.trim(),
              sectionId: document.getElementById("acct-section").value || null,
              password: document.getElementById("acct-password").value
            })
          });
          e.target.reset();
          await loadRoleData();
          fb.textContent = "Student account saved.";
          fb.classList.remove("hidden");
        } catch (err) { fb.textContent = err.message; fb.classList.remove("hidden"); }
      });

      document.getElementById("section-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const fb = document.getElementById("teacher-feedback");
        try {
          await apiRequest("/api/teacher/sections", { method: "POST", body: JSON.stringify({ code: document.getElementById("section-code").value.trim(), term: document.getElementById("section-term").value.trim() }) });
          e.target.reset();
          await loadRoleData();
          fb.textContent = "Section created.";
          fb.classList.remove("hidden");
        } catch (err) { fb.textContent = err.message; fb.classList.remove("hidden"); }
      });

      document.getElementById("subject-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const fb = document.getElementById("teacher-feedback");
        try {
          await apiRequest("/api/teacher/subjects", {
            method: "POST",
            body: JSON.stringify({ code: document.getElementById("subject-code").value.trim(), title: document.getElementById("subject-title").value.trim(), sectionId: document.getElementById("subject-section").value || null })
          });
          e.target.reset();
          await loadRoleData();
          fb.textContent = "Subject created.";
          fb.classList.remove("hidden");
        } catch (err) { fb.textContent = err.message; fb.classList.remove("hidden"); }
      });

      document.getElementById("teacher-grade-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        const fb = document.getElementById("teacher-feedback");
        const p = parseSingleScore(document.getElementById("prelim-grade").value);
        const m = parseSingleScore(document.getElementById("midterm-grade-input").value);
        const f = parseSingleScore(document.getElementById("final-grade-input").value);
        if (!p.valid || !m.valid || !f.valid) {
          fb.textContent = "Prelim, Midterm, and Final grades must be valid numbers from 0 to 100.";
          fb.classList.remove("hidden");
          return;
        }
        try {
          await apiRequest("/api/teacher/grades", {
            method: "PUT",
            body: JSON.stringify({ studentUserId: document.getElementById("grade-student-select").value, subjectId: document.getElementById("grade-subject-select").value, prelimGrade: p.value, midtermGrade: m.value, finalGrade: f.value })
          });
          await loadRoleData();
          fb.textContent = "Student grade saved and recalculated.";
          fb.classList.remove("hidden");
        } catch (err) { fb.textContent = err.message; fb.classList.remove("hidden"); }
      });

      document.getElementById("teacher-grades-tbody").addEventListener("click", (e) => {
        const btn = e.target.closest(".edit-grade-btn");
        if (!btn) return;
        document.getElementById("grade-student-select").value = btn.getAttribute("data-student-id");
        document.getElementById("grade-subject-select").value = btn.getAttribute("data-subject-id");
        document.getElementById("prelim-grade").value = btn.getAttribute("data-prelim");
        document.getElementById("midterm-grade-input").value = btn.getAttribute("data-midterm");
        document.getElementById("final-grade-input").value = btn.getAttribute("data-final");
        document.getElementById("teacher-grade-form").scrollIntoView({ behavior: "smooth" });
      });

      document.getElementById("grade-form").addEventListener("submit", (e) => {
        e.preventDefault();
        const res = createStudentRecord({
          name: document.getElementById("student-name").value,
          rawQuizzes: document.getElementById("quiz-scores").value,
          rawActivities: document.getElementById("activity-scores").value,
          rawMidterm: document.getElementById("midterm-exam").value,
          rawFinal: document.getElementById("final-exam").value,
          dropLowestQuiz: document.getElementById("drop-lowest-quiz").checked
        }, classRecords);
        if (!res.ok) { renderErrors(res.errors); return; }
        renderErrors([]);
        classRecords.push(res.record);
        syncAppState();
        e.target.reset();
      });

      document.getElementById("load-sample-btn").addEventListener("click", () => {
        const samples = [
          { name: "Maria Santos", rawQuizzes: "70, 90, 88, 92", rawActivities: "90, 95, 92", rawMidterm: "89", rawFinal: "93", dropLowestQuiz: true },
          { name: "Jose Reyes", rawQuizzes: "72, 75, 70", rawActivities: "74, 76, 72", rawMidterm: "71", rawFinal: "73", dropLowestQuiz: false },
          { name: "Angela Cruz", rawQuizzes: "95, 96, 94", rawActivities: "92, 94, 96", rawMidterm: "95", rawFinal: "97", dropLowestQuiz: true }
        ];
        const added = [];
        samples.forEach((s) => { const r = createStudentRecord(s, [...classRecords, ...added]); if (r.ok) added.push(r.record); });
        classRecords = [...classRecords, ...added];
        renderErrors([]);
        syncAppState();
      });

      document.getElementById("clear-record-btn").addEventListener("click", () => { classRecords = []; renderErrors([]); syncAppState(); });
      document.getElementById("record-tbody").addEventListener("click", (e) => {
        const btn = e.target.closest(".delete-btn");
        if (!btn) return;
        classRecords = classRecords.filter((r) => r.id !== btn.getAttribute("data-id"));
        syncAppState();
      });

      const bannerLabel = document.getElementById("api-status-label");
      try {
        const me = await apiRequest("/api/auth/me");
        bannerLabel.textContent = "Connected to single-file Node.js backend";
        if (me && me.user) {
          portalState.user = me.user;
          updateAuthUI();
          await loadRoleData();
          setActiveView(me.user.role === "student" ? "student" : "teacher");
        }
      } catch (_err) {
        bannerLabel.textContent = "Offline / Local Calculator mode";
        updateAuthUI();
      }
    });
  </script>
</body>
</html>`;

app.get("/", (_req, res) => {
  res.type("html").send(FRONTEND_HTML);
});

app.listen(PORT, () => {
  console.log(`Single-file Student Grade Management System running at http://localhost:${PORT}`);
});