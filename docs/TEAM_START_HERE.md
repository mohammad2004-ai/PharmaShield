# Team Start Here — First Coding Session

## Before coding
1. Pull the preparation branch; read README, IMPLEMENTATION_BLUEPRINT, DATA_MODEL, AGENT_CONTRACTS, SAG_INTEGRATION, SECURITY_AND_APPROVAL, and TEAM_ROLES.
2. Confirm the three member identities map to role descriptions.
3. Create shared Python 3.11 environment on the judging laptop.
4. Confirm Ollama is installed; model names remain settings, not source constants.
5. Create work branches.

## Parallel first-session tasks

**Member 1 — workflow/contracts**
- Implement Pydantic graph state and enums.
- Create LangGraph graph shell with stub nodes and bounded transitions.
- Define model client and retrieval dependency injection.
- Add transition and pause/resume tests.

**Member 2 — ingestion/evidence**
- Implement PDF/CSV/XLSX parser interfaces.
- Implement provenance and identifier normalization.
- Create golden synthetic scenario and expected outcome metadata.
- Implement evidence record service and SAG ingestion adapter contract.

**Member 3 — persistence/UI**
- Implement SQLite connection, migration runner, repositories/schema.
- Implement audit writer and hash-chain verifier.
- Implement Streamlit bootstrap and read-only scenario/evidence screens.

## First integration checkpoint
The first merge must initialize an empty SQLite DB, load golden scenario, parse/persist evidence, show evidence/provenance in Streamlit, and write/verify one non-consequential audit event. Do not build the full autonomous workflow before these records/contracts integrate.
