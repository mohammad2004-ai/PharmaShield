-- PharmaShield AI Initial Operational Schema (Migration 0001)
-- Conforms strictly to docs/DATA_MODEL.md

CREATE TABLE cases (
    case_id TEXT PRIMARY KEY CHECK (length(trim(case_id)) > 0),
    title TEXT NOT NULL CHECK (length(trim(title)) > 0),
    recall_source_id TEXT CHECK (recall_source_id IS NULL OR length(trim(recall_source_id)) > 0),
    status TEXT NOT NULL CHECK (
        status IN (
            'NEW',
            'INGESTING',
            'INVESTIGATING',
            'AWAITING_APPROVAL',
            'APPROVED',
            'REJECTED',
            'EXECUTED',
            'BLOCKED',
            'FAILED'
        )
    ),
    created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
    updated_at TEXT NOT NULL CHECK (length(trim(updated_at)) > 0)
);

CREATE TABLE source_documents (
    document_id TEXT PRIMARY KEY CHECK (length(trim(document_id)) > 0),
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE RESTRICT,
    source_type TEXT NOT NULL CHECK (length(trim(source_type)) > 0),
    source_uri TEXT NOT NULL CHECK (length(trim(source_uri)) > 0),
    filename TEXT NOT NULL CHECK (length(trim(filename)) > 0),
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64),
    media_type TEXT NOT NULL CHECK (length(trim(media_type)) > 0),
    imported_at TEXT NOT NULL CHECK (length(trim(imported_at)) > 0),
    metadata_json TEXT NOT NULL CHECK (json_valid(metadata_json))
);

CREATE TABLE evidence_records (
    evidence_id TEXT PRIMARY KEY CHECK (length(trim(evidence_id)) > 0),
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE RESTRICT,
    document_id TEXT REFERENCES source_documents(document_id) ON DELETE RESTRICT,
    record_type TEXT NOT NULL CHECK (length(trim(record_type)) > 0),
    original_payload_json TEXT NOT NULL CHECK (json_valid(original_payload_json)),
    normalized_payload_json TEXT NOT NULL CHECK (json_valid(normalized_payload_json)),
    provenance_json TEXT NOT NULL CHECK (json_valid(provenance_json)),
    created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0)
);

CREATE TRIGGER trg_evidence_records_case_doc_insert
BEFORE INSERT ON evidence_records
WHEN NEW.document_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'evidence_records.case_id must match source_documents.case_id')
    WHERE NOT EXISTS (
        SELECT 1
        FROM source_documents
        WHERE document_id = NEW.document_id
          AND case_id = NEW.case_id
    );
END;

CREATE TRIGGER trg_evidence_records_case_doc_update
BEFORE UPDATE OF case_id, document_id ON evidence_records
WHEN NEW.document_id IS NOT NULL
BEGIN
    SELECT RAISE(ABORT, 'evidence_records.case_id must match source_documents.case_id')
    WHERE NOT EXISTS (
        SELECT 1
        FROM source_documents
        WHERE document_id = NEW.document_id
          AND case_id = NEW.case_id
    );
END;

CREATE TABLE investigations (
    investigation_id TEXT PRIMARY KEY CHECK (length(trim(investigation_id)) > 0),
    case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK (length(trim(status)) > 0),
    graph_thread_id TEXT NOT NULL UNIQUE CHECK (length(trim(graph_thread_id)) > 0),
    state_version INTEGER NOT NULL CHECK (state_version >= 0),
    state_json TEXT NOT NULL CHECK (json_valid(state_json)),
    created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
    updated_at TEXT NOT NULL CHECK (length(trim(updated_at)) > 0)
);

CREATE TABLE plans (
    plan_id TEXT PRIMARY KEY CHECK (length(trim(plan_id)) > 0),
    investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id) ON DELETE RESTRICT,
    version INTEGER NOT NULL CHECK (version >= 1),
    plan_json TEXT NOT NULL CHECK (json_valid(plan_json)),
    evidence_snapshot_sha256 TEXT NOT NULL CHECK (length(evidence_snapshot_sha256) = 64),
    plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64),
    verification_status TEXT NOT NULL CHECK (length(trim(verification_status)) > 0),
    created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
    UNIQUE (investigation_id, version)
);

CREATE TABLE approvals (
    approval_id TEXT PRIMARY KEY CHECK (length(trim(approval_id)) > 0),
    plan_id TEXT NOT NULL REFERENCES plans(plan_id) ON DELETE RESTRICT,
    plan_sha256 TEXT NOT NULL CHECK (length(plan_sha256) = 64),
    evidence_snapshot_sha256 TEXT NOT NULL CHECK (length(evidence_snapshot_sha256) = 64),
    approver_id TEXT NOT NULL CHECK (length(trim(approver_id)) > 0),
    decision TEXT NOT NULL CHECK (
        decision IN ('APPROVE', 'REJECT', 'REQUEST_MORE_EVIDENCE')
    ),
    reason TEXT CHECK (reason IS NULL OR length(trim(reason)) > 0),
    decided_at TEXT NOT NULL CHECK (length(trim(decided_at)) > 0),
    invalidated_at TEXT CHECK (invalidated_at IS NULL OR length(trim(invalidated_at)) > 0)
);

CREATE TABLE containment_tasks (
    task_id TEXT PRIMARY KEY CHECK (length(trim(task_id)) > 0),
    plan_id TEXT NOT NULL REFERENCES plans(plan_id) ON DELETE RESTRICT,
    action_key TEXT NOT NULL UNIQUE CHECK (length(trim(action_key)) > 0),
    target_batch_id TEXT NOT NULL CHECK (length(trim(target_batch_id)) > 0),
    target_facility_id TEXT NOT NULL CHECK (length(trim(target_facility_id)) > 0),
    quantity_text TEXT,
    unit TEXT,
    status TEXT NOT NULL CHECK (
        status IN ('PENDING', 'CREATED', 'FAILED', 'CANCELLED')
    ),
    created_at TEXT NOT NULL CHECK (length(trim(created_at)) > 0),
    created_by TEXT NOT NULL CHECK (length(trim(created_by)) > 0),
    CHECK (
        (quantity_text IS NULL AND unit IS NULL)
        OR (
            quantity_text IS NOT NULL
            AND length(trim(quantity_text)) > 0
            AND substr(trim(quantity_text), 1, 1) != '-'
            AND unit IS NOT NULL
            AND length(trim(unit)) > 0
        )
    )
);

CREATE TABLE tool_invocations (
    invocation_id TEXT PRIMARY KEY CHECK (length(trim(invocation_id)) > 0),
    investigation_id TEXT NOT NULL REFERENCES investigations(investigation_id) ON DELETE RESTRICT,
    tool_name TEXT NOT NULL CHECK (length(trim(tool_name)) > 0),
    input_sha256 TEXT NOT NULL CHECK (length(input_sha256) = 64),
    output_sha256 TEXT CHECK (output_sha256 IS NULL OR length(output_sha256) = 64),
    status TEXT NOT NULL CHECK (
        status IN ('STARTED', 'SUCCEEDED', 'FAILED', 'TIMED_OUT')
    ),
    started_at TEXT NOT NULL CHECK (length(trim(started_at)) > 0),
    finished_at TEXT CHECK (finished_at IS NULL OR length(trim(finished_at)) > 0),
    error_code TEXT CHECK (error_code IS NULL OR length(trim(error_code)) > 0)
);

-- Required indexes from docs/DATA_MODEL.md
CREATE INDEX idx_evidence_records_case_record_type
    ON evidence_records(case_id, record_type);

CREATE INDEX idx_plans_investigation_version
    ON plans(investigation_id, version);

CREATE INDEX idx_approvals_plan_decided
    ON approvals(plan_id, decided_at);

CREATE INDEX idx_containment_tasks_plan
    ON containment_tasks(plan_id);

CREATE INDEX idx_tool_invocations_investigation_started
    ON tool_invocations(investigation_id, started_at);
