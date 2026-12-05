-- Immutable deterministic verification attestations bound to exact plan/evidence snapshots.
CREATE TABLE plan_verifications (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT CHECK (sequence >= 1),
    verification_id TEXT NOT NULL UNIQUE CHECK (length(trim(verification_id)) > 0),
    plan_id TEXT NOT NULL REFERENCES plans(plan_id) ON DELETE RESTRICT,
    plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64),
    evidence_snapshot_sha256 TEXT NOT NULL CHECK (length(evidence_snapshot_sha256) = 64),
    verifier_version TEXT NOT NULL CHECK (length(trim(verifier_version)) > 0),
    result TEXT NOT NULL CHECK (result IN ('PASSED', 'FAILED')),
    report_json TEXT NOT NULL CHECK (json_valid(report_json)),
    report_sha256 TEXT NOT NULL CHECK (length(report_sha256) = 64),
    verified_at TEXT NOT NULL CHECK (length(trim(verified_at)) > 0)
);

CREATE INDEX idx_plan_verifications_plan_sequence
    ON plan_verifications(plan_id, sequence);

CREATE TRIGGER trg_plan_verifications_no_update
BEFORE UPDATE ON plan_verifications
BEGIN
    SELECT RAISE(ABORT, 'plan_verifications is append-only: UPDATE is prohibited');
END;

CREATE TRIGGER trg_plan_verifications_no_delete
BEFORE DELETE ON plan_verifications
BEGIN
    SELECT RAISE(ABORT, 'plan_verifications is append-only: DELETE is prohibited');
END;

CREATE TRIGGER trg_plans_insert_must_not_be_passed
BEFORE INSERT ON plans
WHEN NEW.verification_status = 'PASSED'
BEGIN
    SELECT RAISE(ABORT, 'plans cannot be inserted as PASSED; deterministic verification is required');
END;

CREATE TRIGGER trg_plans_status_requires_latest_attestation
BEFORE UPDATE OF verification_status ON plans
WHEN NEW.verification_status != OLD.verification_status
BEGIN
    SELECT RAISE(ABORT, 'plan verification status can only follow a matching latest verification attestation')
    WHERE NOT EXISTS (
        SELECT 1
        FROM plan_verifications AS pv
        WHERE pv.sequence = (
            SELECT MAX(sequence)
            FROM plan_verifications
            WHERE plan_id = NEW.plan_id
        )
          AND pv.plan_id = NEW.plan_id
          AND pv.plan_sha256 = NEW.plan_sha256
          AND pv.evidence_snapshot_sha256 = NEW.evidence_snapshot_sha256
          AND pv.result = NEW.verification_status
    );
END;
