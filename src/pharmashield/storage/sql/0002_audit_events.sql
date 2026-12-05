-- Transactional append-only audit ledger for local containment task creation.
CREATE TABLE audit_events (
    sequence INTEGER PRIMARY KEY CHECK (sequence >= 1),
    event_id TEXT NOT NULL UNIQUE CHECK (length(trim(event_id)) > 0),
    timestamp_utc TEXT NOT NULL CHECK (length(trim(timestamp_utc)) > 0),
    actor_id TEXT NOT NULL CHECK (length(trim(actor_id)) > 0),
    action TEXT NOT NULL CHECK (length(trim(action)) > 0),
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE RESTRICT,
    investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id) ON DELETE RESTRICT,
    plan_id TEXT NOT NULL REFERENCES plans(plan_id) ON DELETE RESTRICT,
    plan_version INTEGER NOT NULL CHECK (plan_version >= 1),
    evidence_snapshot_sha256 TEXT NOT NULL CHECK (length(evidence_snapshot_sha256) = 64),
    target_refs_json TEXT NOT NULL CHECK (json_valid(target_refs_json)),
    result TEXT NOT NULL CHECK (result = 'SUCCESS'),
    error_code TEXT CHECK (error_code IS NULL OR length(trim(error_code)) > 0),
    previous_hash TEXT NOT NULL CHECK (length(previous_hash) = 64),
    event_hash TEXT NOT NULL UNIQUE CHECK (length(event_hash) = 64)
);

CREATE TRIGGER trg_audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is prohibited');
END;

CREATE TRIGGER trg_audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is prohibited');
END;

CREATE INDEX idx_audit_events_plan_sequence
    ON audit_events(plan_id, sequence);
