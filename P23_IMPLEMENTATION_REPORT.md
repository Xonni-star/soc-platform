# P23 Implementation Report – Network Intelligence & Network Security Operations

## Scope and Status
- **Status:** Implemented (local, deterministic, additive). No merge/push performed.
- **Branch/worktree:** `feature/p23-network-intelligence` in `/home/alexander1981/soc-platform-p23` (base `5846b0d`).
- **Module:** P23 adds local Network Intelligence / Network Security Operations capabilities. It does **not** perform live scans, external feed pulls, external AI calls, or automatic firewall changes.

## Implemented
- **Service:** `soc/netintel.py` – local deterministic logic, explicit missing-data semantics (`value=None`, `value_kind='missing'`, `data_available=0`), audited mutations, report/export generation (JSON/CSV/XLSX/PDF), connector/approval workflow as local records only.
- **API router:** `soc/routers/network_intelligence.py` – 57 endpoints / 57 unique method+path combinations under `/api/network-intelligence`. All reads require `netintel.view`; mutations require specific `netintel.*` permissions, non-empty `reason` (max 500), Pydantic `extra='forbid'`, and are audited with actor/ip.
- **Legacy extension:** `soc/routers/network.py` extended with additive read-only `GET /api/network/p23/overview`; existing network endpoints preserved.
- **Registration:** `soc/app.py` includes `network_intelligence.router` and WS kind mapping for `netintel.view`.
- **DB:** Additive `SCHEMA_P23` in `soc/db.py` with 21 `p23_*` tables and 24 indexes, executed in `init_db()`. `SCHEMA_VERSION` remains **29** (non-destructive/additive requirement). `_seed_netintel()` seeds local settings defaults.
- **Config:** `soc/config.py` adds NETINTEL hard-disabled flags and local limits/thresholds. External scan/feed/AI/auto-firewall/auto-response/external notifications are disabled by default.
- **IAM/RBAC:** `soc/iam_catalog.py` adds 7 permissions: `netintel.view`, `netintel.asset.manage`, `netintel.topology.manage`, `netintel.traffic.manage`, `netintel.firewall.manage`, `netintel.detection.manage`, `netintel.report.manage`; role groups and critical/view bindings updated; read_only receives `netintel.view`.
- **Frontend:** `static/index.html` adds Network Intelligence navigation group (12 views). `static/js/app.js` adds `VIEW_ACCESS`/titles, P23 view specs, API calls, filters/tables/detail rendering via shared table helpers, reason forms, report download, and action handlers. No dead/fake UI actions; exports call real endpoint.
- **Tests:** `tests/test_phase23.py` covers overview/health, RBAC mutation denial for read-only, reason/extra validation, CRUD, audit presence, inventory/topology/traffic/DNS/HTTP, firewall inventory/rules/changes/conflicts, approvals (no auto apply, self-approval blocked), connectors prepared_unverified with no network calls, deterministic detections and rerun dedup, report exports CSV/PDF/JSON/XLSX, settings hard-disabled boundaries, missing-data semantics, cases/correlations, frontend markers, DB table existence.

## Deterministic Detection Logic (Local)
Implemented in `netintel.run_detections()` over local P23 tables:
- **Port scan:** same source hitting >= configured unique destination ports threshold.
- **Brute force:** repeated denied/auth-port attempts from same src to same dst/port >= threshold.
- **ARP anomalies:** ARP-protocol flow rows with unusual target fan-out heuristic.
- **DNS tunneling indicators:** long/high-entropy DNS query labels.
- **Suspicious DNS:** deterministic suspicious query patterns (xn--, .onion., malware/c2/tmp/dyn markers).
- **Unusual data flows:** source bytes >= configured threshold.
- **Lateral movement:** source contacting >= configured unique targets.
- **C2 indicators:** suspicious user-agent/host/beacon URL patterns in HTTP observations.
- **IoC hits:** read-only comparison against local `iocs` table when present.
- **Unusual device communication:** moderate fan-out heuristic below lateral threshold.

Detections are deduplicated by deterministic fingerprint while open. A P23 alert can be written to existing `alerts` table as read-only SIEM integration reference (`dedup_key` prefixed `p23:`); no automatic sanctions, no external response.

## External Integrations / Safety Boundaries
- All NETINTEL external flags default false and hard-disabled in settings: `NETINTEL_EXTERNAL_SCAN_ENABLED`, `NETINTEL_EXTERNAL_FEED_ENABLED`, `NETINTEL_EXTERNAL_AI_ENABLED`, `NETINTEL_AUTO_FIREWALL_APPLY_ENABLED`, `NETINTEL_EXTERNAL_NOTIFICATIONS_ENABLED`, `NETINTEL_AUTO_RESPONSE_ENABLED`.
- Connectors are created as `prepared_unverified`, `verified=0`, `enabled=0`, `network_calls=0`. Test/retry endpoints only record local status and perform no outbound connection.
- Firewall approvals are logged only; approval responses return `applied:false` and note no external firewall change.

## Data Model (21 p23_* tables)
`p23_settings`, `p23_audit`, `p23_assets`, `p23_interfaces`, `p23_subnets`, `p23_vlans`, `p23_locations`, `p23_topology_links`, `p23_traffic_flows`, `p23_dns_observations`, `p23_http_observations`, `p23_firewalls`, `p23_firewall_rules`, `p23_firewall_changes`, `p23_firewall_conflicts`, `p23_detections`, `p23_cases`, `p23_reports`, `p23_export_audit`, `p23_connectors`, `p23_approvals`.

## Counts (from code)
- API routes: 57 (57 unique method+path)
- Frontend views: 12
- Permissions: 7
- p23_* tables: 21
- p23_* indexes: 24
- Report types: 8

## Known Limits / Not Implemented
- **Not implemented:** live network scanning, live flow capture, external NMS/firewall/DNS/proxy/SIEM connectors, automatic firewall rule application, external notifications, external AI.
- **Prepared/simulated:** connector prepare/test/retry and approval workflow are local records only (`prepared_unverified`, `checked=false`, `network_calls=0`, `applied=false`).
- **Local only:** detections are deterministic heuristics over local P23 observations and optional read-only local IoC table; no external threat-feed enrichment.
- **Compatibility:** older phase docs/texts claiming “P23 ist nicht implementiert” were updated where necessary; historical reports may still contain historical statements.
