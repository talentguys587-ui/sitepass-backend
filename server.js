// ============================================================
//  SitePass — Backend Server
//  File: server.js
//  Run with: node server.js
// ============================================================

const express  = require('express');
const { Pool } = require('pg');
const jwt      = require('jsonwebtoken');
const bcrypt   = require('bcrypt');
const QRCode   = require('qrcode');
const cors     = require('cors');
require('dotenv').config();

const app  = express();
const PORT = process.env.PORT || 3000;

// ── Middleware ───────────────────────────────────────────────
app.use(cors());
app.use(express.json());

// ── Database connection (uses your Supabase URL from .env) ───
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// ── JWT helper ───────────────────────────────────────────────
const SECRET = process.env.JWT_SECRET || 'sitepass-secret-2024';

function makeToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email, role: user.role },
    SECRET,
    { expiresIn: '8h' }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) return res.status(401).json({ error: 'No token' });
  try {
    req.user = jwt.verify(header.replace('Bearer ', ''), SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// ============================================================
//  AUTH ROUTES
// ============================================================

// POST /api/auth/login
// Body: { email, password }
// Returns: { token, user }
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
    const user   = result.rows[0];

    if (!user) return res.status(401).json({ error: 'User not found' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Wrong password' });

    res.json({ token: makeToken(user), user: { id: user.id, name: user.full_name, email: user.email, role: user.role } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
//  WORKER ROUTES
// ============================================================

// GET /api/workers — list all workers with latest medical + induction
app.get('/api/workers', auth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        w.*,
        m.fitness_status, m.valid_until AS med_valid_until,
        CASE WHEN i.id IS NOT NULL THEN true ELSE false END AS induction_done
      FROM workers w
      LEFT JOIN LATERAL (
        SELECT * FROM medical WHERE worker_id = w.id ORDER BY created_at DESC LIMIT 1
      ) m ON true
      LEFT JOIN LATERAL (
        SELECT * FROM induction WHERE worker_id = w.id AND passed = true ORDER BY created_at DESC LIMIT 1
      ) i ON true
      WHERE w.is_active = true
      ORDER BY w.created_at DESC
    `);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/workers/:id — single worker with everything
app.get('/api/workers/:id', auth, async (req, res) => {
  try {
    const { id } = req.params;
    const w = await pool.query('SELECT * FROM workers WHERE id = $1', [id]);
    if (!w.rows[0]) return res.status(404).json({ error: 'Worker not found' });

    const [med, ind, permits] = await Promise.all([
      pool.query('SELECT * FROM medical  WHERE worker_id=$1 ORDER BY created_at DESC LIMIT 1', [id]),
      pool.query('SELECT * FROM induction WHERE worker_id=$1 ORDER BY created_at DESC LIMIT 1', [id]),
      pool.query('SELECT * FROM permits  WHERE worker_id=$1 AND is_active=true', [id]),
    ]);

    res.json({
      ...w.rows[0],
      medical:   med.rows[0]     || null,
      induction: ind.rows[0]     || null,
      permits:   permits.rows,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/workers — register new worker + generate QR
app.post('/api/workers', auth, async (req, res) => {
  try {
    const {
      full_name, trade, contractor_name, date_of_birth,
      blood_group, emergency_contact,
      fitness_status, med_valid_until,
      induction_done, induction_date,
      permits = [], site_id
    } = req.body;

    // Auto-generate worker code
    const count  = await pool.query('SELECT COUNT(*) FROM workers');
    const num    = String(Number(count.rows[0].count) + 1).padStart(3, '0');
    const worker_code = `WRK-${new Date().getFullYear()}-${num}`;

    // Generate QR code (encodes the worker code as URL)
    const qr_url = `${process.env.APP_URL || 'https://sitepass.app'}/scan/${worker_code}`;
    const qr_code_url = await QRCode.toDataURL(qr_url, { errorCorrectionLevel: 'H', width: 300 });

    // Insert worker
    const wRes = await pool.query(
      `INSERT INTO workers (worker_code, full_name, trade, contractor_name, date_of_birth, blood_group, emergency_contact, qr_code_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [worker_code, full_name, trade, contractor_name, date_of_birth, blood_group, emergency_contact, qr_code_url]
    );
    const worker = wRes.rows[0];

    // Insert medical record
    if (fitness_status && med_valid_until) {
      await pool.query(
        `INSERT INTO medical (worker_id, exam_date, valid_until, fitness_status) VALUES ($1, NOW(), $2, $3)`,
        [worker.id, med_valid_until, fitness_status]
      );
    }

    // Insert induction record
    if (induction_done) {
      await pool.query(
        `INSERT INTO induction (worker_id, induction_date, passed) VALUES ($1, $2, true)`,
        [worker.id, induction_date || new Date()]
      );
    }

    // Insert permits
    for (const permit_type of permits) {
      await pool.query(
        `INSERT INTO permits (worker_id, permit_type, issued_date, expiry_date) VALUES ($1,$2,NOW(),$3)`,
        [worker.id, permit_type, med_valid_until]
      );
    }

    // Assign to site
    if (site_id) {
      await pool.query(
        `INSERT INTO worker_site (worker_id, site_id, report_date) VALUES ($1,$2,NOW())`,
        [worker.id, site_id]
      );
    }

    res.json({ success: true, worker, qr_code_url });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /api/workers/:id — update worker details
app.put('/api/workers/:id', auth, async (req, res) => {
  try {
    const { full_name, trade, contractor_name, blood_group, emergency_contact } = req.body;
    const result = await pool.query(
      `UPDATE workers SET full_name=$1, trade=$2, contractor_name=$3, blood_group=$4, emergency_contact=$5 WHERE id=$6 RETURNING *`,
      [full_name, trade, contractor_name, blood_group, emergency_contact, req.params.id]
    );
    res.json(result.rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/workers/:id/qr — regenerate QR image
app.get('/api/workers/:id/qr', auth, async (req, res) => {
  try {
    const w = await pool.query('SELECT * FROM workers WHERE id = $1', [req.params.id]);
    if (!w.rows[0]) return res.status(404).json({ error: 'Worker not found' });
    const qr = await QRCode.toDataURL(`${process.env.APP_URL || 'https://sitepass.app'}/scan/${w.rows[0].worker_code}`, { errorCorrectionLevel: 'H', width: 300 });
    res.json({ qr_code_url: qr, worker_code: w.rows[0].worker_code });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
//  QR SCAN — THE CORE GATE ENDPOINT
//  GET /api/scan/:worker_code
//  Called by the mobile app when guard scans QR
// ============================================================
app.get('/api/scan/:worker_code', async (req, res) => {
  try {
    const { worker_code } = req.params;

    // Find worker
    const wRes = await pool.query('SELECT * FROM workers WHERE worker_code = $1', [worker_code]);
    const worker = wRes.rows[0];
    if (!worker) return res.status(404).json({ status: 'error', message: 'Worker not found' });

    // Get latest medical
    const medRes = await pool.query(
      'SELECT * FROM medical WHERE worker_id = $1 ORDER BY created_at DESC LIMIT 1',
      [worker.id]
    );
    const medical = medRes.rows[0];

    // Get induction
    const indRes = await pool.query(
      'SELECT * FROM induction WHERE worker_id = $1 AND passed = true ORDER BY created_at DESC LIMIT 1',
      [worker.id]
    );
    const induction = indRes.rows[0];

    // Get active permits
    const permRes = await pool.query(
      'SELECT * FROM permits WHERE worker_id = $1 AND is_active = true AND (expiry_date IS NULL OR expiry_date >= NOW())',
      [worker.id]
    );

    // ── Clearance logic ────────────────────────────────────────
    const today    = new Date();
    const medExpiry = medical ? new Date(medical.valid_until) : null;
    const daysLeft  = medExpiry ? Math.floor((medExpiry - today) / 86400000) : -999;

    let status = 'green';
    let reason = 'All checks passed';

    if (!induction) {
      status = 'red';
      reason = 'Site induction not completed';
    } else if (!medical || medical.fitness_status === 'unfit') {
      status = 'red';
      reason = 'Worker declared medically unfit';
    } else if (daysLeft < 0) {
      status = 'red';
      reason = `Medical certificate expired ${Math.abs(daysLeft)} days ago`;
    } else if (medical.fitness_status === 'fit-restriction') {
      status = 'amber';
      reason = 'Medical restriction applies — supervisor approval required';
    } else if (daysLeft < 30) {
      status = 'amber';
      reason = `Medical certificate expires in ${daysLeft} days`;
    }

    res.json({
      status,
      reason,
      worker: {
        id:          worker.id,
        name:        worker.full_name,
        code:        worker.worker_code,
        trade:       worker.trade,
        contractor:  worker.contractor_name,
        blood_group: worker.blood_group,
        photo_url:   worker.photo_url,
      },
      medical: medical ? {
        fitness_status: medical.fitness_status,
        valid_until:    medical.valid_until,
        days_left:      daysLeft,
      } : null,
      induction: induction ? {
        done:       true,
        date:       induction.induction_date,
      } : { done: false },
      permits: permRes.rows.map(p => ({
        type:        p.permit_type,
        expiry_date: p.expiry_date,
      })),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
//  ATTENDANCE ROUTES
// ============================================================

// POST /api/attendance/checkin
app.post('/api/attendance/checkin', auth, async (req, res) => {
  try {
    const { worker_code, site_id, gate, latitude, longitude } = req.body;

    const w = await pool.query('SELECT id FROM workers WHERE worker_code = $1', [worker_code]);
    if (!w.rows[0]) return res.status(404).json({ error: 'Worker not found' });

    // Check not already checked in
    const existing = await pool.query(
      `SELECT id FROM attendance WHERE worker_id=$1 AND check_out IS NULL AND check_in > NOW() - INTERVAL '12 hours'`,
      [w.rows[0].id]
    );
    if (existing.rows.length > 0) {
      return res.status(400).json({ error: 'Worker already checked in' });
    }

    const result = await pool.query(
      `INSERT INTO attendance (worker_id, site_id, gate, latitude, longitude, scanned_by)
       VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
      [w.rows[0].id, site_id, gate, latitude, longitude, req.user.email]
    );
    res.json({ success: true, attendance: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/attendance/checkout
app.post('/api/attendance/checkout', auth, async (req, res) => {
  try {
    const { worker_code } = req.body;
    const w = await pool.query('SELECT id FROM workers WHERE worker_code = $1', [worker_code]);
    if (!w.rows[0]) return res.status(404).json({ error: 'Worker not found' });

    const result = await pool.query(
      `UPDATE attendance SET check_out = NOW() WHERE worker_id=$1 AND check_out IS NULL RETURNING *`,
      [w.rows[0].id]
    );
    res.json({ success: true, attendance: result.rows[0] });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/attendance/onsite/:site_id — who is currently on site
app.get('/api/attendance/onsite/:site_id', auth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT a.*, w.full_name, w.trade, w.contractor_name, w.worker_code, w.blood_group
      FROM attendance a
      JOIN workers w ON w.id = a.worker_id
      WHERE a.site_id = $1 AND a.check_out IS NULL
      ORDER BY a.check_in DESC
    `, [req.params.site_id]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/attendance?site_id=&date= — full attendance log
app.get('/api/attendance', auth, async (req, res) => {
  try {
    const { site_id, date } = req.query;
    const result = await pool.query(`
      SELECT a.*, w.full_name, w.trade, w.worker_code
      FROM attendance a
      JOIN workers w ON w.id = a.worker_id
      WHERE ($1::uuid IS NULL OR a.site_id = $1)
        AND ($2::date IS NULL OR a.check_in::date = $2::date)
      ORDER BY a.check_in DESC
      LIMIT 200
    `, [site_id || null, date || null]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
//  REPORTS & ALERTS
// ============================================================

// GET /api/reports/expiring?days=30
app.get('/api/reports/expiring', auth, async (req, res) => {
  try {
    const days = parseInt(req.query.days) || 30;
    const result = await pool.query(`
      SELECT w.full_name, w.worker_code, w.trade, m.valid_until, m.fitness_status,
             (m.valid_until::date - CURRENT_DATE) AS days_left
      FROM workers w
      JOIN medical m ON m.worker_id = w.id
      WHERE m.valid_until <= NOW() + ($1 || ' days')::INTERVAL
      ORDER BY m.valid_until ASC
    `, [days]);
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/reports/muster/:site_id — emergency muster
app.get('/api/reports/muster/:site_id', async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT w.full_name, w.trade, w.blood_group, w.worker_code,
             a.check_in, a.gate
      FROM attendance a
      JOIN workers w ON w.id = a.worker_id
      WHERE a.site_id = $1 AND a.check_out IS NULL
      ORDER BY a.check_in
    `, [req.params.site_id]);
    res.json({
      generated_at: new Date(),
      site_id:      req.params.site_id,
      count:        result.rows.length,
      workers:      result.rows,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ============================================================
//  HEALTH CHECK
// ============================================================
app.get('/', (req, res) => {
  res.json({ status: 'SitePass API running', time: new Date() });
});

app.listen(PORT, () => {
  console.log(`SitePass API running on port ${PORT}`);
});
