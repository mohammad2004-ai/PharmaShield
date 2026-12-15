# Synthetic recall, human review and local containment

This is a deterministic demonstration of the existing domain services. It complements
the preserved SAG/Ollama acceptance run; it does not repeat or replace that evidence.
All products, notices, suppliers, stock and pharmacies in this scenario are synthetic.

## Start in a normal Windows PowerShell terminal

Stop an older Streamlit server with Ctrl+C in its own terminal if port 8501 is occupied.
No process is terminated automatically. Do not run the launcher as Administrator.

```powershell
.\scripts\start-recall-demo.ps1
```

To resume an existing verified store (for example `outputs/final-delivery/recall-demo-<uuid>`)
with a newly rotated local demo credential while preserving existing cases and verified plans:

```powershell
.\scripts\start-recall-demo.ps1 -StoreDir outputs\final-delivery\recall-demo-<uuid>
```

The launcher checks the original non-elevated, non-AppContainer execution requirement,
creates a NEW `outputs/final-delivery/recall-demo-<uuid>/store` (or validates an existing
`-StoreDir` store), imports/checks both bundles, matches their lots, and verifies
schema-version-2 plans. It starts Streamlit with `--server.headless true` on `127.0.0.1:8501`
and prints a fresh random **local demo credential** (`PHARMASHIELD_DEMO_APPROVAL_SECRET`)
to its terminal. Keep it local; it is not a user identity, a production password or a
licensed professional credential. Do not paste it into reports, Git or chat. Sessions
expire automatically on timeout or when the server restarts.

## Review the concrete proposal

| Scenario | Supplier | Exact batch | Recorded pharmacy | Proposed local hold |
|---|---|---|---|---|
| A | Synthetic Supplier Cedar | SYNTH-A-001 | SYNTH-PHARMACY-A | 12 boxes |
| B | Synthetic Supplier Maple | SYNTH-B-002 | SYNTH-PHARMACY-B | 7 boxes |

The synthetic receipt quantity is 100 boxes. The plan uses the newer explicit on-hand
inventory (12 or 7), never receipt quantity as stock. Exact lot matching remains
**POTENTIAL** because it does not independently establish product identity. The
precautionary hold is a human-reviewed simulation, not a confirmed regulatory recall.

For each case:

1. Inspect the recall source, matched batch, inventory amount and source references.
2. Inspect plan ID/hash and verification PASSED. Preparation does not approve or execute.
3. Unlock human review with the current terminal credential.
4. Select APPROVE, REJECT or REQUEST_MORE_EVIDENCE; enter a reason and check the explicit
   review confirmation. Default is REQUEST_MORE_EVIDENCE. Record the decision yourself.
5. Only after APPROVE, choose **Create approved local demo hold**. This creates a
   persistent local `containment_tasks` record plus a verified audit event, not an actual
   pharmacy quarantine, stock decrement, notification or external action.
6. Inspect the task reference and History. Repeated execution returns the same task;
   repeated plan preparation returns the same immutable demo proposal.

An automated UI test simulates these interactions for regression coverage. It is never
reported as actual human consent. A real operator must perform steps 3–5 for live
human-approval acceptance. The assistant must not click approval on the operator's behalf.

## Evidence and security

The store retains original UTF-8 JSON/CSV in source metadata with SHA256 and parsed
source-linked evidence. Synthetic data uses the saved-openFDA response schema but
`synthetic://` source URIs; it is not downloaded FDA information.
Before preparing, approving or executing, source bytes are rehashed and reparsed and
compared with persisted evidence. Matching never upgrades itself to CONFIRMED.

Existing verification, ApprovalGateway, live execution authorization, plan/evidence
hash binding and atomic task/audit persistence remain in force. The default fail-closed
authorization provider is unchanged. This launcher explicitly wires a separate local
demo role provider, with random revocable sessions and execution-time rechecking.
Logout/revocation, missing approval, REJECT and changed evidence prevent execution.

`store/recall-result.json` is updated after decisions/execution and contains read-back
matching results, exact plans, decisions, tasks and verified audit records, without
credentials. Initial state is AWAITING_HUMAN_REVIEW; COMPLETE requires tasks for both
seeded cases. Preserve the database and its `.audit.jsonl` alongside this report.
Private failures go to the new run's private-diagnostics directory.

This local prototype trusts the operator and filesystem. Source hashes and reparsing
detect disagreement, not coordinated rewriting of all source bytes/hashes/history by
an attacker controlling the machine. No production identity provider, regulatory
certification, clinical safety validation or real-world containment is claimed.

## Regression verification

```powershell
.\scripts\verify-native.ps1 -Mode suite
```

This uses a fresh suite directory. Original 250-test and two-case live evidence remain
unchanged. No live SAG rerun is needed for a deterministic recall-domain/UI change.
