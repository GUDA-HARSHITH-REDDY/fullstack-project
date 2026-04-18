const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "jobtracker-secret";
const db = new sqlite3.Database(path.join(__dirname, "jobs.db"), (err) => {
  if (err) {
    console.error("Failed to open database:", err.message);
    process.exit(1);
  }
});

const ensureSchema = () => {
  db.serialize(() => {
    db.run(`
      CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL
      )
    `);

    db.run(`
      CREATE TABLE IF NOT EXISTS jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        company TEXT NOT NULL,
        role TEXT NOT NULL,
        status TEXT NOT NULL,
        applied_date TEXT,
        link TEXT,
        notes TEXT,
        user_id INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      )
    `);

    db.all("PRAGMA table_info(jobs)", (err, columns) => {
      if (!err && !columns.some((col) => col.name === "user_id")) {
        db.run("ALTER TABLE jobs ADD COLUMN user_id INTEGER NOT NULL DEFAULT 1");
      }
    });

    db.get("SELECT COUNT(*) AS count FROM users", (err, row) => {
      if (!err && row.count === 0) {
        const hashed = bcrypt.hashSync("intern123", 10);
        db.run("INSERT INTO users (username, password) VALUES (?, ?)", ["student", hashed]);
      }
    });

    db.get("SELECT COUNT(*) AS count FROM jobs", (err, row) => {
      if (!err && row.count === 0) {
        const seedJobs = [
          {
            company: "TechSpring Labs",
            role: "Software Engineering Intern",
            status: "Applied",
            applied_date: "2026-04-01",
            link: "https://example.com/techspring-internship",
            notes: "Follow up after career fair.",
          },
          {
            company: "GreenByte Solutions",
            role: "Frontend Developer Intern",
            status: "Interview",
            applied_date: "2026-03-25",
            link: "https://example.com/greenbyte-careers",
            notes: "Portfolio piece: build UI mockup.",
          },
          {
            company: "NexGen Finance",
            role: "Data Analytics Intern",
            status: "Saved",
            applied_date: "2026-04-05",
            link: "https://example.com/nexgen-jobs",
            notes: "Requires Python and Excel.",
          },
          {
            company: "CloudFrame",
            role: "Backend Developer Intern",
            status: "Saved",
            applied_date: "2026-04-08",
            link: "https://example.com/cloudframe-apply",
            notes: "Learn Node.js microservices.",
          },
          {
            company: "Horizon AI",
            role: "Machine Learning Intern",
            status: "Offer",
            applied_date: "2026-03-18",
            link: "https://example.com/horizon-ai",
            notes: "Offer received, reviewing compensation.",
          },
          {
            company: "BuildRight Tech",
            role: "Quality Assurance Intern",
            status: "Rejected",
            applied_date: "2026-03-10",
            link: "https://example.com/buildright-opportunities",
            notes: "Need stronger testing experience.",
          },
          {
            company: "EduStream",
            role: "Full Stack Intern",
            status: "Applied",
            applied_date: "2026-04-02",
            link: "https://example.com/edustream-internships",
            notes: "React + Node application.",
          },
          {
            company: "MotionPulse",
            role: "UI/UX Intern",
            status: "Interview",
            applied_date: "2026-03-30",
            link: "https://example.com/motionpulse-careers",
            notes: "Prepared three design case studies.",
          },
          {
            company: "Quantum Retail",
            role: "Business Intelligence Intern",
            status: "Saved",
            applied_date: "2026-04-09",
            link: "https://example.com/quantumretail-jobs",
            notes: "Strong SQL skills preferred.",
          },
          {
            company: "SolarWave",
            role: "Product Management Intern",
            status: "Applied",
            applied_date: "2026-04-03",
            link: "https://example.com/solarwave-careers",
            notes: "Interested in green energy products.",
          },
        ];

        const insertSql = `INSERT INTO jobs (company, role, status, applied_date, link, notes, user_id)
                           VALUES (?, ?, ?, ?, ?, ?, ?)`;
        const stmt = db.prepare(insertSql);
        seedJobs.forEach((job) => {
          stmt.run([job.company, job.role, job.status, job.applied_date, job.link, job.notes, 1]);
        });
        stmt.finalize();
      }

      const existingLinkFixes = [
        ["https://techspring.example.com/internship", "https://example.com/techspring-internship"],
        ["https://greenbyte.example.com/careers", "https://example.com/greenbyte-careers"],
        ["https://nexgen.example.com/jobs", "https://example.com/nexgen-jobs"],
        ["https://cloudframe.example.com/apply", "https://example.com/cloudframe-apply"],
        ["https://horizonn.ai/careers", "https://example.com/horizon-ai"],
        ["https://buildright.example.com/opportunities", "https://example.com/buildright-opportunities"],
        ["https://edustream.example.com/internships", "https://example.com/edustream-internships"],
        ["https://motionpulse.example.com/careers", "https://example.com/motionpulse-careers"],
        ["https://quantumretail.example.com/jobs", "https://example.com/quantumretail-jobs"],
        ["https://solarwave.example.com/careers", "https://example.com/solarwave-careers"],
      ];

      existingLinkFixes.forEach(([oldLink, newLink]) => {
        db.run("UPDATE jobs SET link = ? WHERE link = ?", [newLink, oldLink]);
      });
    });
  });
};

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: "Invalid token" });
    }
    req.user = user;
    next();
  });
};

app.post("/auth/register", (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required." });
  }

  const hashedPassword = bcrypt.hashSync(password, 10);
  const sql = "INSERT INTO users (username, password) VALUES (?, ?)";
  db.run(sql, [username, hashedPassword], function (err) {
    if (err) {
      return res.status(400).json({ error: "Username already exists." });
    }
    const token = jwt.sign({ id: this.lastID, username }, JWT_SECRET, { expiresIn: "8h" });
    res.json({ token, user: { id: this.lastID, username } });
  });
});

app.post("/auth/login", (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "Username and password are required." });
  }

  db.get("SELECT * FROM users WHERE username = ?", [username], (err, user) => {
    if (err || !user) {
      return res.status(401).json({ error: "Invalid credentials." });
    }

    const validPassword = bcrypt.compareSync(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ error: "Invalid credentials." });
    }

    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "8h" });
    res.json({ token, user: { id: user.id, username: user.username } });
  });
});

app.get("/auth/me", authenticateToken, (req, res) => {
  res.json({ user: req.user });
});

app.get("/jobs", authenticateToken, (req, res) => {
  const { search, status } = req.query;
  let sql = "SELECT * FROM jobs WHERE user_id = ?";
  const params = [req.user.id];

  if (status && status !== "All") {
    sql += " AND status = ?";
    params.push(status);
  }

  if (search) {
    sql += " AND (company LIKE ? OR role LIKE ? OR notes LIKE ?)";
    const term = `%${search}%`;
    params.push(term, term, term);
  }

  sql += " ORDER BY id DESC";

  db.all(sql, params, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json(rows);
  });
});

app.post("/jobs", authenticateToken, (req, res) => {
  const { company, role, status, applied_date, link, notes } = req.body;
  const sql = `INSERT INTO jobs (company, role, status, applied_date, link, notes, user_id)
               VALUES (?, ?, ?, ?, ?, ?, ?)`;
  db.run(
    sql,
    [company, role, status, applied_date, link, notes, req.user.id],
    function (err) {
      if (err) {
        return res.status(500).json({ error: err.message });
      }
      res.json({ message: "Job added", id: this.lastID });
    }
  );
});

app.put("/jobs/:id", authenticateToken, (req, res) => {
  const { id } = req.params;
  const { company, role, status, applied_date, link, notes } = req.body;
  const sql = `UPDATE jobs
               SET company = ?, role = ?, status = ?, applied_date = ?, link = ?, notes = ?
               WHERE id = ? AND user_id = ?`;

  db.run(
    sql,
    [company, role, status, applied_date, link, notes, id, req.user.id],
    function (err) {
      if (err) {
        return res.status(500).json({ error: err.message });
      }
      if (this.changes === 0) {
        return res.status(404).json({ error: "Job not found." });
      }
      res.json({ message: "Job updated", changes: this.changes });
    }
  );
});

app.delete("/jobs/:id", authenticateToken, (req, res) => {
  const { id } = req.params;
  const sql = "DELETE FROM jobs WHERE id = ? AND user_id = ?";
  db.run(sql, [id, req.user.id], function (err) {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    if (this.changes === 0) {
      return res.status(404).json({ error: "Job not found." });
    }
    res.json({ message: "Job deleted", changes: this.changes });
  });
});

const PORT = 5000;
ensureSchema();
app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
