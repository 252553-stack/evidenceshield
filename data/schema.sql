-- جداول EvidenceShield التسعة (مطابقة للـ ERD في 4.4.2)
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash BLOB NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('examiner','investigator','custodian','supervisor','auditor')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  reference_no TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  crime_type TEXT NOT NULL,
  investigator_id INTEGER NOT NULL REFERENCES users(id),
  status TEXT NOT NULL DEFAULT 'open',
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  source TEXT NOT NULL,
  acquisition_method TEXT NOT NULL,
  delivered_by TEXT NOT NULL,
  device_description TEXT,
  received_at TEXT NOT NULL,
  received_by INTEGER NOT NULL REFERENCES users(id),
  current_custodian INTEGER NOT NULL REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS evidence_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL REFERENCES evidence_items(id),
  original_name TEXT NOT NULL,
  real_type TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  md5 TEXT NOT NULL,
  encrypted_path TEXT NOT NULL,
  nonce BLOB NOT NULL,
  phash TEXT
);
CREATE TABLE IF NOT EXISTS custody_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  seq INTEGER NOT NULL UNIQUE,
  item_id INTEGER REFERENCES evidence_items(id),     -- يقبل NULL
  case_id INTEGER REFERENCES cases(id),              -- اختياري
  event_type TEXT NOT NULL,
  actor_id INTEGER REFERENCES users(id),
  from_user INTEGER REFERENCES users(id),
  to_user INTEGER REFERENCES users(id),
  reason TEXT,
  payload TEXT NOT NULL,
  timestamp TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id INTEGER NOT NULL REFERENCES evidence_files(id),
  type TEXT NOT NULL,
  result_json TEXT NOT NULL,
  created_by INTEGER NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS extracted_entities (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  file_id INTEGER NOT NULL REFERENCES evidence_files(id),
  entity_type TEXT NOT NULL,
  value TEXT NOT NULL,
  normalized_value TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'suggested' CHECK (status IN ('suggested','confirmed','rejected')),
  reviewed_by INTEGER REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS case_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  case_a INTEGER NOT NULL REFERENCES cases(id),
  case_b INTEGER NOT NULL REFERENCES cases(id),
  link_basis TEXT NOT NULL CHECK (link_basis IN ('entity','phash')),
  entity_id INTEGER REFERENCES extracted_entities(id),
  detail TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'suggested' CHECK (status IN ('suggested','confirmed','rejected')),
  reviewed_by INTEGER REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  report_no TEXT UNIQUE,
  case_id INTEGER NOT NULL REFERENCES cases(id),
  version INTEGER NOT NULL,
  author_id INTEGER NOT NULL REFERENCES users(id),
  findings TEXT NOT NULL,
  review_note TEXT,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','submitted','approved','revoked')),
  pdf_path TEXT,
  pdf_sha256 TEXT,
  signature TEXT,
  approved_by INTEGER REFERENCES users(id),
  approved_at TEXT,
  revoked_reason TEXT,
  revoked_at TEXT,
  revoked_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL
);
