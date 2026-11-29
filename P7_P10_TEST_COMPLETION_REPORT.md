# Audit- und Testabschluss P7–P10

## Rahmen

- Arbeitsbaum: `/home/alexander1981/soc-platform-audit`
- Branch: `audit/p7-p10-test-completion`
- Ausgangs-HEAD: `5846b0d`
- Kein Push, kein Merge, kein PR, kein Force-Push (P7–P10-Erstellungsstand).
- **Nachtrag 2026-11-30:** Alle PRs #1–#8 sind gemergt; die zwei doppelten
  OpenAPI-Warnungen und der Demo-Skip sind behoben. Final: `551 passed, 1 warning in 700.47s`.
- Es wurden ausschließlich die vier neuen Testdateien, der Audit-Bericht und eine minimale Produktionskorrektur an der Feed-Sync-Auditierung ergänzt.

## Implementiert und getestet

### Phase 7 – Threat Intelligence

- Datei: `tests/test_phase7.py`
- Marker: `phase7`
- 12 Tests, alle gegen echte Datenbankzustände oder gemockte externe Effekte.
- Berührte Module/Pfade: `soc/routers/intel.py`, `soc/integrations.py`, `soc/detection.py`, `soc/security.py`, `soc/iam_catalog.py`.
- Berührte Tabellen: `iocs`, `threat_feeds`, `threat_actors`, `mitre_techniques`, `integrations`, `audit_log`.
- Neue Tests:
  - `test_ioc_schema_unique_and_delete_deactivates`
  - `test_ioc_validation_confidence_clamp_and_audit`
  - `test_ioc_filters_and_stats_only_count_active`
  - `test_feed_creation_is_not_configured_and_audited`
  - `test_feed_sync_without_url_or_integration_makes_no_request`
  - `test_feed_sync_imports_mock_data_and_audits`
  - `test_reputation_requires_ip_and_real_provider`
  - `test_actors_and_mitre_are_idempotent_sorted_and_seeded`
  - `test_domain_url_hash_iocs_match_case_insensitively_once`
  - `test_deactivated_ioc_no_longer_matches`
  - `test_intel_rbac_and_alias_normalization`
  - `test_all_mutating_intel_actions_audit_actor_ip_and_entity`

### Phase 8 – Vulnerability / Exposure

- Datei: `tests/test_phase8.py`
- Marker: `phase8`
- 11 Tests.
- Berührte Module/Pfade: `soc/routers/vulnerabilities.py`, `soc/db.py`, `soc/security.py`.
- Berührte Tabellen: `vulnerabilities`, `assets`, `iocs`, `audit_log`, `user_permissions`.
- Neue Tests:
  - `test_vulnerability_schema_unique_and_base_columns`
  - `test_risk_score_is_deterministic_and_capped`
  - `test_list_uses_asset_criticality_and_only_active_iocs`
  - `test_risk_ordering_and_overdue_for_open_and_closed`
  - `test_invalid_cvss_and_patch_status_are_rejected_without_rows`
  - `test_upsert_same_cve_asset_updates_and_new_asset_inserts`
  - `test_closed_at_lifecycle_and_invalid_updates`
  - `test_stats_against_real_rows`
  - `test_rbac_separates_view_manage_and_soar_execute`
  - `test_asset_criticality_change_raises_risk_without_changing_cvss`
  - `test_post_and_put_write_vulnerability_audit_with_actor_and_ip`

### Phase 9 – SIEM-Betrieb

- Datei: `tests/test_phase9.py`
- Marker: `phase9`
- 13 Tests.
- Berührte Module/Pfade: `soc/worker.py`, `soc/detection.py`, `soc/health.py`, `soc/ingestion_health.py`, `soc/siem_metrics.py`, `soc/app.py`, `soc/routers/siem.py`.
- Berührte Tabellen: `raw_events`, `events`, `alerts`, `worker_state`, `health_events`, `notifications`, `correlation_results`, `data_sources`, `soar_executions`, `auth_events`, `audit_log`.
- Neue Tests:
  - `test_enqueue_validation_and_dedup_counters`
  - `test_rate_limit_backpressure_and_queue_status`
  - `test_retry_backoff_dlq_and_high_notification`
  - `test_heartbeat_state_accumulates_counters`
  - `test_cleanup_respects_retention_and_keeps_open_health_events`
  - `test_port_scan_and_lateral_movement_create_correlated_alerts`
  - `test_correlation_dedup_key_and_500_event_cap`
  - `test_is_demo_flag_survives_ingestion`
  - `test_ingestion_health_fingerprint_detail_update_and_resolve`
  - `test_health_snapshot_reports_real_findings_without_invented_availability`
  - `test_ws_visibility_uses_real_role_permissions`
  - `test_siem_metrics_use_controlled_events_and_stale_source`
  - `test_queue_rbac_and_denials_are_audited`

### Phase 10 – SOAR

- Datei: `tests/test_phase10.py`
- Marker: `phase10`
- 11 Tests.
- Berührte Module/Pfade: `soc/soar.py`, `soc/routers/soar.py`, `soc/security.py`.
- Berührte Tabellen: `soar_rules`, `soar_executions`, `events`, `incidents`, `incident_comments`, `notifications`, `firewall_rules`, `auth_events`, `audit_log`, `user_permissions`.
- Neue Tests:
  - `test_rule_create_upsert_json_fields_toggle_and_strict_toggle_body`
  - `test_trigger_matches_severity_event_type_and_min_count`
  - `test_noncritical_actions_execute_with_real_notification_and_comment`
  - `test_all_critical_actions_stay_pending_without_system_changes`
  - `test_approval_sets_manual_state_and_audits_reason`
  - `test_denial_sets_denied_and_audits_reason`
  - `test_duplicate_unknown_and_noncritical_decisions_are_rejected`
  - `test_critical_execution_creates_high_priority_soar_notification`
  - `test_execution_filter_and_stats_against_real_rows`
  - `test_soar_rbac_separates_view_execute_and_approve`
  - `test_rule_and_decision_audits_carry_actor_reason_entity_and_id`

## Vorbereitet

- Genutzt: bestehende Fixtures `client`, `admin_headers` und die isolierte `SOC_DATA_DIR`-Umgebung aus `tests/conftest.py`.
- Alle Importe, Feeds, Reputationstests und Zeit-/Konfigurationsgrenzen laufen mit `uuid4`-Markern und `monkeypatch`:
  - `integrations.requests.get`
  - `config.MAX_QUEUE_DEPTH`, `config.RATE_LIMIT_PER_MINUTE`
  - `config.MAX_ATTEMPTS`, `config.RETRY_DELAY_SECONDS`, `config.MAX_BATCH_SIZE`
  - `config.RETENTION_DAYS`
- Für RBAC-Fälle, in denen die bestehende Rollenkataloge die im Testplan genannten Rechte nicht enthalten, wurden die Rechte gezielt über `user_permissions` vergeben. Die globale Rollenkatalogdatei `soc/iam_catalog.py` blieb unverändert.
- Es wurden keine neuen Domain-Funktionen eingeführt.

## Nicht umgesetzt

- Keine neuen Produktionsfeatures, keine neuen Endpunkte, keine Schemaänderungen.
- Keine Änderung an den bekannten Warnungen (duplizierte OpenAPI-Operation-IDs in `intelligence.py` / `governance.py`, `StarletteDeprecationWarning`).
- Kein Push, Merge, PR oder Force-Push.
- Keine echten externen HTTP-Aufrufe, keine echten Firewall-, Endpoint- oder Systemänderungen.
- Kein vollständiger WebSocket-End-to-Test: geprüft wurde die Entscheidungsfunktion `_ws_visible()` direkt mit echten Rollen.

## Gefundene und behobene Fehler

- **Gefunden:** `integrations.sync_feed()` schrieb den Audit-Eintrag `feed_synced` ohne `actor_id` und `ip`. Der Aufrufer `routers/intel.py` übergab diese Werte ebenfalls nicht. Damit war die Audit-Kette bei Feed-Synchronisationen unvollständig.
- **Behoben (minimal):**
  - `soc/integrations.py`: `sync_feed()` akzeptiert optional `actor_id` und `ip` und übergibt sie an `db.audit()`.
  - `soc/routers/intel.py`: übergibt `user["user_id"]` und die Client-IP an `sync_feed()`.
- **Weitere Produktionsfehler:** keine. Die übrigen anfänglichen Testfehler waren falsche Annahmen über die bestehende RBAC-Inventur und wurden in den Tests korrigiert bzw. über gezielte `user_permissions` abgebildet.

## Testergebnisse

- Gezielte Dateien zusammen:
  - `python -m pytest -q tests/test_phase7.py tests/test_phase8.py tests/test_phase9.py tests/test_phase10.py`
  - **47 passed, 1 warning in 43.31s**
- Einzeldateien (jeweils nach Finalisierung):
  - `tests/test_phase7.py`: 12 passed, 1 warning in 13.63s
  - `tests/test_phase8.py`: 11 passed, 1 warning in 18.93s
  - `tests/test_phase9.py`: 13 passed, 1 warning in 11.06s
  - `tests/test_phase10.py`: 11 passed, 1 warning in 14.84s
- Gesamtsuite:
  - `python -m pytest -q`
  - **490 passed, 1 skipped, 3 warnings in 445.50s (0:07:25)**
  - Der Skip ist der bereits bekannte Demo-Readonly-Fall in `tests/test_phase30.py` (Umgebung nicht aktiv).
  - Keine neuen Fehler gegenüber dem Ausgangszustand.
- Warnungen in der Gesamtsuite:
  - 1 × `StarletteDeprecationWarning` aus `fastapi/testclient.py`
  - 2 × `UserWarning` zu doppelten OpenAPI-Operation-IDs (`export_report`) aus `intelligence.py` und `governance.py`
  - Alle drei Warnungen sind bekannt und wurden nicht maskiert oder „gefixt“.

## Bekannte Grenzen / Abweichungen vom Testplan

- Die Rolleninventur von Phase 7 gewährt `read_only` kein `threat_intelligence.view`. Der Test prüft daher `403` für GET statt `200`; alle anderen P7-RBAC-Erwartungen bleiben erhalten.
- Die Rollenkataloge von Phase 8 und Phase 10 gewähren `read_only` bzw. `analyst_l2` nicht die im Testplan genannten `vulnerability.view` / `vulnerability.manage` / `soar.view`. Die betroffenen Tests vergeben diese Rechte gezielt pro Testbenutzer via `user_permissions`, um Endpunkt- und Alias-Verhalten ohne globale RBAC-Änderung zu prüfen.
- Korrelations- und Queue-Tests manipulieren die gemeinsame Session-Datenbank mit eindeutigen Markern; parallele Worker-Zyklen im Hintergrund können zusätzliche Ereignisse erzeugen. Alle Zählerprüfungen sind deshalb auf Delta-/Vorhandenseinsprüfungen ausgelegt, nicht auf globale Absolute.
- Die Tests ersetzen keine Operatorfreigabe in einer echten Umgebung: kritische SOAR-Aktionen bleiben ausdrücklich `pending_approval` bzw. `approved_manual` ohne destruktive Umsetzung.
