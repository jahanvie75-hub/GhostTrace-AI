-- GhostTrace AI – PostgreSQL schema
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'analyst', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY, owner_id INT REFERENCES users(id), name TEXT NOT NULL, description TEXT DEFAULT '',
  data_source TEXT DEFAULT '', time_range_start TIMESTAMPTZ, time_range_end TIMESTAMPTZ,
  simulated BOOLEAN NOT NULL DEFAULT FALSE, status TEXT NOT NULL DEFAULT 'Active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS data_sources (
  id SERIAL PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  filename TEXT NOT NULL, format TEXT, records_total INT DEFAULT 0, records_skipped INT DEFAULT 0,
  uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS security_events (
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE, id TEXT NOT NULL,
  data_source_id INT REFERENCES data_sources(id), ts TIMESTAMPTZ NOT NULL, source_system TEXT, event_type TEXT,
  user_id TEXT, ip_address TEXT, device_id TEXT, description TEXT, bytes BIGINT DEFAULT 0,
  score INT DEFAULT 0, severity TEXT, suspicious BOOLEAN DEFAULT FALSE, stage TEXT, reasons JSONB DEFAULT '[]',
  raw_record TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), PRIMARY KEY (investigation_id, id));
CREATE INDEX IF NOT EXISTS ix_events_ts ON security_events (investigation_id, ts);
CREATE TABLE IF NOT EXISTS entities (
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE, id TEXT NOT NULL,
  name TEXT NOT NULL, entity_type TEXT NOT NULL, risk INT DEFAULT 0, PRIMARY KEY (investigation_id, id));
CREATE TABLE IF NOT EXISTS event_relationships (
  id SERIAL PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  source_event TEXT NOT NULL, target_event TEXT NOT NULL, shared JSONB DEFAULT '[]',
  confidence INT NOT NULL, kind TEXT NOT NULL DEFAULT 'inferred', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS evidence (
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE, id TEXT NOT NULL,
  event_id TEXT NOT NULL, source TEXT, ts TIMESTAMPTZ, evidence_type TEXT, description TEXT,
  relevance INT, confidence INT, raw_record TEXT, PRIMARY KEY (investigation_id, id));
CREATE TABLE IF NOT EXISTS risk_assessments (
  id SERIAL PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  risk_score INT NOT NULL CHECK (risk_score BETWEEN 0 AND 100), risk_level TEXT NOT NULL, engine TEXT,
  summary TEXT, missing_evidence JSONB DEFAULT '[]', recommendations JSONB DEFAULT '[]',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS investigation_reports (
  id SERIAL PRIMARY KEY, investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  format TEXT NOT NULL, content JSONB, generated_by INT REFERENCES users(id), generated_at TIMESTAMPTZ NOT NULL DEFAULT now());
