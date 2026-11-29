/* SecurityOps SOC – Frontend-Logik. Alle Daten kommen von der eigenen API. */
(function () {
  'use strict';

  const U = window.SOCUI || {};
  const C = window.SOCCharts || {};
  const $ = s => document.querySelector(s);
  const $$ = s => Array.from(document.querySelectorAll(s));
  const esc = U.esc || (v => String(v == null ? '' : v).replace(/[&<>"']/g,
    c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const short = U.short || (v => v ? String(v).replace('T', ' ').slice(0, 19) : '–');
  const S = {
    token: localStorage.getItem('soc-token') || '', user: null, perms: [], view: 'dashboard',
    scope: 'full', sid: '', mustChangePassword: false, mfaRequired: false,
    pendingAuth: null, iam: {},
    ws: null, wsConnected: false, feed: [], streamTotal: 0, paused: false,
    filters: {}, timer: null, health: null, notifMode: 'unread', notifItems: [],
    searchTimer: null, compact: localStorage.getItem('soc-compact') === '1',
    // Phase 5: Live-Daten und zentraler Auto-Refresh (getrennt vom Filter-Debounce S.timer).
    routeSeq: 0, autoTimer: null, autoBusy: false, viewRefresh: null,
    liveMetrics: null, liveHealthNotice: null, liveCollectorNotice: null,
    streamRows: [], liveHealthSeq: 0, liveData: {
      command: {}, monitoring: {}, sources: [], collectors: [], agents: [],
      health: [], integrationLogs: [], connections: [], wazuh: null
    },
    // Phase 14: begrenzte Live-Wall; Signale werden zusammengefasst, nicht pro Event gerendert.
    cmdWall: { items: [], total: 0, last_updated_at: null, generated_at: null, stale: true },
    cmdWallSeq: 0, cmdLastSignal: null, cmdIncidents: []
  };
  const AUTO_VIEWS = ['command', 'monitoring', 'stream', 'health', 'sources',
    'collectors', 'agents', 'integration-logs',
    'cmd-dashboard', 'cmd-wall', 'cmd-situation'];
  const SYSTEM_SOURCES = ['soc-internal', 'ingest-api', 'syslog', 'wazuh'];
  const SEVERITY_OPTIONS = [['', 'Alle'], ['critical', 'Kritisch'], ['high', 'Hoch'],
    ['medium', 'Mittel'], ['low', 'Niedrig'], ['info', 'Info']];

  // Alte Berechtigungsnamen aus Phase 1/2 werden clientseitig auf die
  // kanonischen Namen aus dem Server-Katalog abgebildet. S.perms enthält
  // ausschließlich die vom Server gelieferten Rechte.
  const PERM_ALIASES = {
    dashboard_read: 'dashboard.view', events_read: 'events.view', events_write: 'events.ack',
    alerts_read: 'alerts.view', alerts_manage: 'alerts.update', incidents_read: 'incidents.view',
    intel_read: 'threat_intelligence.view', intel_write: 'threat_intelligence.manage',
    intel_reputation: 'threat_intelligence.view', network_read: 'network.view', network_write: 'network.manage',
    endpoints_read: 'endpoint.view', endpoints_write: 'endpoint.manage',
    vulns_read: 'vulnerability.view', vulns_write: 'vulnerability.manage',
    soar_read: 'soar.view', soar_write: 'soar.execute', rules_read: 'rules.view',
    playbooks_read: 'playbooks.view', analytics_read: 'analytics.view', reports_read: 'reports.view',
    audit_read: 'audit.view', users_read: 'users.view', roles_read: 'roles.view',
    sources_read: 'sources.view', integrations_read: 'system.view', admin_status: 'system.view',
    'dashboard.read': 'dashboard.view', 'events.read': 'events.view', 'events.write': 'events.ack',
    'alerts.read': 'alerts.view', 'alerts.manage': 'alerts.update', 'alerts.write': 'alerts.update',
    'incidents.read': 'incidents.view', 'incidents.write': 'incidents.update',
    'intel.read': 'threat_intelligence.view', 'intel.write': 'threat_intelligence.manage',
    'intel.reputation': 'threat_intelligence.view', 'network.read': 'network.view',
    'network.write': 'network.manage', 'endpoints.read': 'endpoint.view',
    'endpoints.write': 'endpoint.manage', 'vulns.read': 'vulnerability.view',
    'vulns.write': 'vulnerability.manage', 'soar.read': 'soar.view', 'soar.write': 'soar.execute',
    'rules.read': 'rules.view', 'playbooks.read': 'playbooks.view',
    'analytics.read': 'analytics.view', 'reports.read': 'reports.view', 'audit.read': 'audit.view',
    'users.read': 'users.view', 'admin.users': 'users.manage', 'admin.roles': 'roles.manage',
    'admin.sources': 'sources.manage', 'admin.integrations': 'integrations.manage',
    'admin.config': 'system.configure', 'roles.read': 'roles.view',
    'sources.read': 'sources.view', 'integrations.read': 'system.view'
  };
  function canonicalPerm(p) {
    const key = String(p || '').trim();
    if (PERM_ALIASES[key]) return PERM_ALIASES[key];
    if (S.perms.indexOf(key) >= 0 || /^[a-z_]+\.[a-z_]+$/.test(key)) return key;
    if (/\.read$/.test(key) && S.perms.indexOf(key.replace(/\.read$/, '.view')) >= 0) return key.replace(/\.read$/, '.view');
    if (/\.write$/.test(key) && S.perms.indexOf(key.replace(/\.write$/, '.update')) >= 0) return key.replace(/\.write$/, '.update');
    return key;
  }
  const can = p => S.perms.indexOf(canonicalPerm(p)) >= 0;
  const canAny = list => (list || []).some(can);
  const sev = v => U.sev ? U.sev(v) : '<span class="badge">' + esc(v || 'info') + '</span>';
  const statusBadge = v => U.status ? U.status(v) : '<span class="badge">' + esc(v) + '</span>';
  const empty = msg => U.empty ? U.empty(msg) : '<div class="empty">' + esc(msg) + '</div>';
  const loading = msg => U.loading ? U.loading(msg) : '<div class="loading-state">' + esc(msg || 'Daten werden geladen …') + '</div>';
  const errorState = msg => U.errorState ? U.errorState(msg) : '<div class="error-state">' + esc(msg) + '</div>';
  const panel = (t, b, e) => U.panel ? U.panel(t, b, e) : '<section class="panel"><h2>' + esc(t) + '</h2>' + b + '</section>';
  const modalHead = (t, sub) => U.modalHead ? U.modalHead(t, sub) :
    '<h2>' + esc(t) + '</h2><button class="btn ghost small" data-act="close-modal">Schließen</button>';
  const num = v => U.num ? U.num(v) : (v == null ? '–' : String(v));
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

  function accent(v) {
    return String(v || '').replace('--amber', '--orange');
  }
  function card(label, value, foot, color) {
    return U.kpiCard ? U.kpiCard({ label: label, value: value, foot: foot || '', accent: accent(color) }) :
      '<div class="card"><div class="label">' + esc(label) + '</div><div class="value">' + esc(value) + '</div><div class="foot">' + (foot || '') + '</div></div>';
  }
  function table(cols, rows, opts) {
    return U.table ? U.table(cols, rows, opts) : empty((opts || {}).empty || 'Keine Daten');
  }
  function toolbar(filters) {
    const mapped = filters.map(f => Object.assign({}, f, {
      label: f.type === 'select' ? (f.label || '') : (f.label || f.placeholder || ''),
      placeholder: f.placeholder || f.label || ''
    }));
    return U.toolbar ? U.toolbar(mapped, S.filters) : '';
  }
  function spark(values, color) {
    return C.sparkline ? C.sparkline(values, color || '#35d8ff') : '';
  }

  const QUERY_ALIASES = {
    status_filter: 'status', inc_status: 'status', inc_sev: 'severity', inc_q: 'q',
    audit_actor: 'actor_filter', audit_action: 'action', audit_entity: 'entity',
    src_ip: 'ip', stream_sort: '', stream_period: '', stream_demo: 'demo',
    intel_severity: 'severity', intel_category: 'category', case_status: 'status',
    control_framework: 'framework_id', control_status: 'status',
    cmd_wall_kind: 'kind', cmd_wall_severity: 'severity', cmd_wall_q: 'q',
    cmd_wall_limit: 'limit', cmd_wall_since: 'since', cmd_wall_until: 'until',
    cmd_wall_offset: 'offset',
    cmd_task_status: 'status', cmd_task_priority: 'priority', cmd_task_q: 'q',
    cmd_task_incident: 'incident_id', cmd_notif_role: 'role', cmd_notif_q: 'q',
    cmd_analytics_days: 'days', cmd_shift_from: 'from_ts', cmd_shift_to: 'to_ts'
  };
  function query(keys) {
    const p = new URLSearchParams();
    keys.forEach(k => {
      const v = S.filters[k];
      const alias = QUERY_ALIASES[k];
      if (v && alias !== '') p.set(alias || k, v);
    });
    return p.toString();
  }

  function openModal(html) {
    $('#modal-box').innerHTML = html;
    $('#modal-root').classList.remove('hidden');
  }
  function closeModal() {
    $('#modal-root').classList.add('hidden');
    $('#modal-box').innerHTML = '';
  }

  async function api(path, opts) {
    opts = opts || {};
    const headers = Object.assign({}, opts.headers || {});
    if (S.token) headers.Authorization = 'Bearer ' + S.token;
    if (opts.body && !(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await fetch(path, Object.assign({}, opts, { headers: headers }));
    } catch (e) {
      throw new Error('Verbindung zur SOC-API nicht verfügbar');
    }
    if (res.status === 401 && !opts.skipAuthRedirect && !path.endsWith('/auth/login') &&
        !path.endsWith('/auth/emergency') && S.token) {
      dropSession(false, 'Sitzung abgelaufen – bitte neu anmelden');
      throw new Error('Sitzung abgelaufen');
    }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
    if (!res.ok) {
      const detail = data && data.detail;
      const message = typeof detail === 'string' ? detail : detail ? JSON.stringify(detail) : 'HTTP ' + res.status;
      throw new Error(message);
    }
    return data;
  }

  async function download(path, filename) {
    try {
      const res = await fetch(path, { headers: S.token ? { Authorization: 'Bearer ' + S.token } : {} });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = href;
      a.download = filename || path.split('/').pop() || 'download';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 2000);
    } catch (e) { toast('Download fehlgeschlagen: ' + e.message, 'err'); }
  }

  function toast(msg, kind) {
    const node = document.createElement('div');
    node.className = 'toast ' + (kind || '');
    node.textContent = msg;
    $('#toast-root').appendChild(node);
    setTimeout(() => node.remove(), 4600);
  }

  // ---------- Session, Shell, Health ----------

  function setLoginNotice(msg, info) {
    const node = $('#login-error');
    if (!node) return;
    node.textContent = msg || '';
    node.classList.toggle('info', !!info && !!msg);
  }

  function fieldValue(id) {
    const node = document.getElementById(id);
    return node ? String(node.value || '').trim() : '';
  }

  function rawFieldValue(id) {
    const node = document.getElementById(id);
    return node ? node.value : '';
  }

  function selectedValues(id) {
    const node = document.getElementById(id);
    if (!node) return [];
    return Array.from(node.options || []).filter(o => o.selected).map(o => o.value).filter(Boolean);
  }

  function safeSvg(markup) {
    return String(markup || '')
      .replace(/<script[\s\S]*?<\/script>/gi, '')
      .replace(/\son[a-z]+\s*=\s*(['"]).*?\1/gi, '');
  }

  function oneTimeModal(title, sub, values, notice, footer) {
    const list = (values || []).map(c => '<div class="mono">' + esc(c) + '</div>').join('');
    openModal(modalHead(title, sub) +
      '<div class="notice critical">' + esc(notice) + '</div>' +
      '<div class="recovery-list">' + (list || '<span class="muted">Keine Werte erzeugt</span>') + '</div>' +
      (footer || '<div class="row-actions" style="margin-top:14px"><button class="btn primary" data-act="close-modal">Schließen</button></div>'));
  }

  function recoveryCodesModal(codes, footer) {
    oneTimeModal('Recovery-Codes', 'Nur einmal sichtbar – bitte sicher aufbewahren', codes,
      'Diese Codes werden nicht erneut angezeigt. Jeder Code ist nur einmal gültig.', footer);
  }

  const VIEW_ACCESS = {
    users: 'users.view', roles: 'roles.view', permissions: 'permissions.view',
    policies: 'policies.view', sessions: 'sessions.view', login_history: 'security_log.view',
    security_log: 'security_log.view', sources: 'sources.view',
    integrations: 'integrations.manage', config: 'system.configure',
    correlation: 'rules.view', queue: 'system.view',
    command: 'analytics.view', monitoring: 'system.view', stream: 'events.view',
    health: 'system.view', collectors: 'sources.view', agents: 'events.view',
    'integration-logs': 'system.view', tasks: 'incidents.view', escalations: 'sla.view',
    sla: 'sla.view', notifications: 'notifications.view', 'incident-reports': 'reports.view',
    intelligence: 'intelligence.view', 'risk-cases': 'risk.view', executive: 'executive.view',
    governance: 'compliance.view', 'compliance-controls': 'compliance.view',
    'compliance-audits': 'compliance.view', 'compliance-policies': 'compliance.view',
    'ai-copilot': 'ai.view', 'ai-providers': 'ai.view', 'ai-knowledge': 'ai.view',
    'ai-guardrails': 'ai.view',
    'cmd-dashboard': 'command_center.view', 'cmd-wall': 'operations.view',
    'cmd-situation': 'command_center.view', 'cmd-analysts': 'analysts.view',
    'cmd-planning': 'operations.view', 'cmd-incident': 'incidents.view',
    'cmd-escalation': 'operations.view', 'cmd-infrastructure': 'infrastructure.view',
    'cmd-analytics': 'command_center.view', 'cmd-notifications': 'notifications.view',
    'cmd-settings': 'command_center.view',
    'qa-dashboard': 'quality.view', 'qa-modules': 'quality.view', 'qa-tests': 'quality.view',
    'qa-runner': 'quality.view', 'qa-detection': 'quality.view', 'qa-data': 'quality.view',
    'qa-integrations': 'quality.view', 'qa-soar': 'quality.view',
    'qa-performance': 'quality.view', 'qa-slo': 'quality.view', 'qa-issues': 'quality.view',
    'qa-rca': 'quality.view', 'qa-improvements': 'quality.view', 'qa-changes': 'quality.view',
    'qa-security': 'quality.view', 'qa-reports': 'quality.view', 'qa-settings': 'quality.view',
    'range-dashboard': 'range.view', 'range-scenarios': 'range.view', 'range-runs': 'range.view',
    'range-events': 'range.view', 'range-expected': 'range.view', 'range-detections': 'range.view',
    'range-validation': 'range.view', 'range-metrics': 'range.view', 'range-mitre': 'range.view',
    'range-gaps': 'range.view', 'range-timeline': 'range.view', 'range-replay': 'range.view',
    'range-rules': 'range.view', 'range-rule-history': 'range.view', 'range-alerts': 'range.view',
    'range-reports': 'range.report.manage', 'range-audit': 'range.view', 'range-settings': 'range.view'
 ,
    'forensics-dashboard': 'forensics.view',
    'forensics-cases': 'forensics.view',
    'forensics-evidence': 'forensics.view',
    'forensics-verifications': 'forensics.view',
    'forensics-integrity': 'forensics.view',
    'forensics-custody': 'forensics.view',
    'forensics-analysis': 'forensics.view',
    'forensics-metadata': 'forensics.view',
    'forensics-findings': 'forensics.view',
    'forensics-artifacts': 'forensics.view',
    'forensics-timeline': 'forensics.view',
    'forensics-correlation': 'forensics.view',
    'forensics-holds': 'forensics.view',
    'forensics-alerts': 'forensics.view',
    'forensics-incidents': 'forensics.view',
    'forensics-search': 'forensics.view',
    'forensics-reports': 'forensics.view',
    'forensics-exports': 'forensics.view',
    'forensics-audit': 'forensics.view',
    'forensics-settings': 'forensics.view',
    'assets-dashboard': 'assets.view',
    'assets-cmdb': 'assets.view',
    'assets-sync': 'assets.view',
    'assets-relations': 'assets.view',
    'assets-service-map': 'assets.view',
    'assets-changes': 'assets.view',
    'assets-sources': 'assets.view',
    'assets-discovered': 'assets.view',
    'assets-imports': 'assets.view',
    'assets-exposures': 'assets.view',
    'assets-vulnerabilities': 'assets.view',
    'assets-network': 'assets.view',
    'assets-risk': 'assets.view',
    'assets-reconciliation': 'assets.view',
    'assets-gaps': 'assets.view',
    'assets-scans': 'assets.view',
    'assets-adoption': 'assets.view',
    'assets-reports': 'assets.view',
    'assets-settings': 'assets.view',
    'assets-audit': 'assets.view',
    'identity-dashboard': 'identity.view',
    'identity-inventory': 'identity.view',
    'role-catalog': 'identity.view',
    'permission-catalog': 'identity.view',
    'effective-access': 'identity.view',
    'privileged-access': 'identity.view',
    'mfa-posture': 'identity.view',
    'session-monitor': 'identity.view',
    'login-activity': 'identity.view',
    'auth-events': 'identity.view',
    'identity-systems': 'identity.view',
    'access-dependencies': 'identity.view',
    'secrets-inventory': 'identity.view',
    'secret-rotation': 'identity.view',
    'dormant-accounts': 'identity.view',
    'risk-scoring': 'identity.view',
    'identity-findings': 'identity.view',
    'access-reviews': 'identity.view',
    'identity-audit': 'identity.view',
    'identity-settings': 'identity.view',
    'email-dashboard': 'email.view', 'email-messages': 'email.view',
    'email-headers': 'email.view', 'email-bodies': 'email.view',
    'email-attachments': 'email.view', 'email-hashes': 'email.view',
    'email-urls': 'email.view', 'email-url-risk': 'email.view',
    'email-senders': 'email.view', 'email-recipients': 'email.view',
    'email-identities': 'email.view', 'email-activity': 'email.view',
    'email-iocs': 'email.view', 'email-threat-intel': 'email.view',
    'email-detection': 'email.view', 'email-events': 'email.view',
    'email-findings': 'email.view', 'email-campaigns': 'email.view',
    'email-response': 'email.view', 'email-reports': 'email.view',
    'email-audit': 'email.view', 'email-settings': 'email.view',
    'web-dashboard': 'web.view', 'web-specs': 'web.view',
    'web-endpoints': 'web.view', 'web-parameters': 'web.view',
    'web-secrets': 'web.view', 'web-auth': 'web.view',
    'web-headers': 'web.view', 'web-cookies': 'web.view',
    'web-cors': 'web.view', 'web-vulnerabilities': 'web.view',
    'web-threat-intel': 'web.view', 'web-assets': 'web.view',
    'web-events': 'web.view', 'web-findings': 'web.view',
    'web-response': 'web.view', 'web-audit': 'web.view',
    'cloud-security-dashboard': 'cloud.view',
    'cloud-provider-management': 'cloud.view',
    'cloud-account-management': 'cloud.view',
    'cloud-asset-inventory': 'cloud.view',
    'cloud-cspm': 'cloud.view',
    'cloud-threat-detection': 'cloud.view',
    'cloud-identity-security': 'cloud.view',
    'cloud-network-security': 'cloud.view',
    'cloud-storage-security': 'cloud.view',
    'cloud-container-security': 'cloud.view',
    'cloud-kubernetes-security': 'cloud.view',
    'cloud-workload-protection': 'cloud.view',
    'cloud-vulnerability-management': 'cloud.view',
    'cloud-compliance': 'cloud.view',
    'cloud-threat-intelligence': 'cloud.view',
    'cloud-risk-center': 'cloud.view',
    'cloud-incidents': 'cloud.view',
    'cloud-investigations': 'cloud.view',
    'cloud-connectors-integrations': 'cloud.view',
    'cloud-reports': 'cloud.view',
    'cloud-settings': 'cloud.view',
    'data-security-dashboard': 'data.view', 'data-inventory': 'data.view',
    'data-discovery': 'data.view', 'data-classification': 'data.view',
    'dlp-monitoring': 'data.view', 'dlp-policy-management': 'data.view',
    'data-exfiltration-detection': 'data.view', 'insider-threat-detection': 'data.view',
    'sensitive-data-access': 'data.view', 'email-data-protection': 'data.view',
    'web-data-protection': 'data.view', 'cloud-data-protection': 'data.view',
    'database-activity-monitoring': 'data.view', 'endpoint-data-protection': 'data.view',
    'data-risk-center': 'data.view', 'data-security-incidents': 'data.view',
    'investigations-evidence': 'data.view', 'connectors-integrations': 'data.view',
    'data-reports': 'data.view', 'data-settings': 'data.view'  };

  function applyNavPermissions() {
    $$('nav a[data-view]').forEach(a => {
      const required = VIEW_ACCESS[a.dataset.view];
      a.classList.toggle('hidden', !!required && !can(required));
    });
    $$('.nav-group').forEach(group => {
      const section = document.querySelector('.nav-section[data-section="' + group.dataset.navGroup + '"]');
      if (!section) return;
      const hasVisible = Array.from(section.querySelectorAll('a')).some(a => !a.classList.contains('hidden'));
      group.classList.toggle('hidden', !hasVisible);
      section.classList.toggle('hidden', !hasVisible);
    });
  }

  async function performLogin(payload, silent) {
    try {
      const data = await api('/api/auth/login', {
        method: 'POST', body: JSON.stringify(payload), skipAuthRedirect: true
      });
      S.pendingAuth = {
        username: payload.username, password: payload.password,
        mfa_code: payload.mfa_code || '', recovery_code: payload.recovery_code || ''
      };
      await applyAuth(data);
      return S.scope === 'full';
    } catch (e) {
      if (!silent) setLoginNotice(e.message);
      return false;
    }
  }

  async function login(form) {
    const fd = new FormData(form);
    await performLogin({
      username: String(fd.get('username') || '').trim(),
      password: String(fd.get('password') || ''),
      mfa_code: String(fd.get('mfa_code') || '').trim(),
      recovery_code: String(fd.get('recovery_code') || '').trim()
    }, false);
  }

  async function applyAuth(data) {
    S.token = data.token || '';
    if (S.token) localStorage.setItem('soc-token', S.token);
    S.scope = data.scope || 'full';
    S.sid = data.sid || '';
    S.mustChangePassword = !!data.must_change_password;
    S.mfaRequired = !!data.mfa_enrollment_required || S.scope === 'mfa_enrollment';
    let user = data.user;
    if (!user && S.token) {
      try { user = await api('/api/auth/me', { skipAuthRedirect: true }); } catch (_) { user = null; }
    }
    S.user = user || { username: (S.pendingAuth || {}).username || '', role: '' };
    S.perms = data.permissions || (user && user.permissions) || [];
    setLoginNotice('');
    if (!S.token) return;
    if (S.scope === 'password_reset' || S.mustChangePassword) {
      openForcedPasswordModal();
      return;
    }
    if (S.scope === 'mfa_enrollment' || S.mfaRequired) {
      openMfaSetupModal('enrollment');
      return;
    }
    showShell();
    route();
    connectWS();
    refreshChrome();
  }

  function openForcedPasswordModal() {
    openModal(modalHead('Passwort ändern', 'Ein einmaliges oder temporäres Passwort muss jetzt ersetzt werden') +
      '<div class="notice critical">Aus Sicherheitsgründen ist die Sitzung eingeschränkt, bis das Passwort geändert wurde. Danach erfolgt eine automatische Neuanmeldung.</div>' +
      '<div class="form-grid"><div><label>Aktuelles Passwort</label><input id="pw-old" type="password" value="' +
      esc((S.pendingAuth && S.pendingAuth.password) || '') + '"></div>' +
      '<div><label>Neues Passwort (min. 12)</label><input id="pw-new" type="password"></div>' +
      '<div><label>Neues Passwort wiederholen</label><input id="pw-new2" type="password"></div></div>' +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="pw-save">Passwort speichern und neu anmelden</button>' +
      '<button class="btn ghost" data-act="logout">Abmelden</button></div>');
  }

  function openMfaSetupModal(mode) {
    const reverify = mode === 'profile' && !!(S.user && S.user.mfa_enabled);
    S.iam.mfaMode = mode;
    openModal(modalHead('MFA einrichten', 'TOTP mit Authenticator-App') +
      (mode === 'enrollment'
        ? '<div class="notice info">MFA ist für dieses Konto erforderlich. Nach der Einrichtung erfolgt die Neuanmeldung mit einem frischen Code.</div>'
        : '') +
      '<div class="form-grid"><div><label>Passwort zur Bestätigung</label><input id="mfa-pass" type="password" value="' +
      esc((S.pendingAuth && S.pendingAuth.password) || '') + '"></div>' +
      (reverify ? '<div><label>Aktueller MFA-Code</label><input id="mfa-current-code" inputmode="numeric"></div>' +
        '<div><label>Recovery-Code (alternativ)</label><input id="mfa-current-recovery" autocomplete="off"></div>' : '') +
      '</div><div class="row-actions" style="margin-top:12px">' +
      '<button class="btn primary" data-mact="mfa-generate">Secret erzeugen</button></div>');
  }

  async function emergencyLogin() {
    const username = fieldValue('login-user');
    const recovery_code = fieldValue('login-recovery');
    if (!username || !recovery_code) {
      setLoginNotice('Für den Notfallzugang werden Benutzername/E-Mail und Recovery-Code benötigt.');
      return;
    }
    try {
      const data = await api('/api/auth/emergency', {
        method: 'POST', body: JSON.stringify({ username: username, recovery_code: recovery_code }),
        skipAuthRedirect: true
      });
      S.pendingAuth = { username: username, password: '', mfa_code: '', recovery_code: recovery_code };
      await applyAuth(data);
    } catch (e) { setLoginNotice(e.message); }
  }

  async function requestPasswordReset() {
    const username = fieldValue('login-user');
    if (!username) { setLoginNotice('Bitte zuerst Benutzername oder E-Mail eingeben.'); return; }
    try {
      const r = await api('/api/auth/password-reset/request', {
        method: 'POST', body: JSON.stringify({ username: username })
      });
      const msg = (r && r.notice) || 'Reset-Anfrage angenommen. Ein Super Admin muss den Reset freigeben.';
      setLoginNotice(msg, true);
      toast(msg, 'ok');
    } catch (e) { setLoginNotice(e.message); }
  }

  async function finishReauth(username, password) {
    dropSession(false);
    $('#login-user').value = username || '';
    $('#login-pass').value = password || '';
    $('#login-mfa').value = '';
    $('#login-recovery').value = '';
    setLoginNotice('Sitzungssystem gewechselt – erneute Anmeldung läuft …', true);
    const ok = await performLogin({
      username: username || '', password: password || '', mfa_code: '', recovery_code: ''
    }, true);
    if (!ok) setLoginNotice('Erneute Anmeldung erforderlich – bitte MFA-Code eingeben und Anmelden klicken.', true);
  }

  function dropSession(showLogin, message) {
    S.token = '';
    S.user = null;
    S.perms = [];
    S.scope = 'full';
    S.sid = '';
    S.mustChangePassword = false;
    S.mfaRequired = false;
    S.health = null;
    S.feed = [];
    S.notifItems = [];
    S.iam = {};
    S.routeSeq++;
    S.viewRefresh = null;
    S.liveMetrics = null;
    S.liveHealthNotice = null;
    S.liveCollectorNotice = null;
    S.streamRows = [];
    S.liveData = { command: {}, monitoring: {}, sources: [], collectors: [], agents: [],
      health: [], integrationLogs: [], connections: [], wazuh: null };
    clearInterval(S.autoTimer);
    S.autoTimer = null;
    localStorage.removeItem('soc-token');
    if (S.ws) { S.ws.close(); S.ws = null; }
    S.wsConnected = false;
    closeModal();
    $('#notif-panel').classList.add('hidden');
    $('#search-results').classList.add('hidden');
    $('#app-shell').classList.add('hidden');
    $('#login-screen').classList.remove('hidden');
    if (message) setLoginNotice(message);
  }

  async function logout() {
    const token = S.token;
    if (token) {
      try { await api('/api/auth/logout', { method: 'POST', skipAuthRedirect: true }); } catch (_) { /* lokale Abmeldung trotzdem */ }
    }
    dropSession(false);
    $('#login-pass').value = '';
    $('#login-mfa').value = '';
    $('#login-recovery').value = '';
    setLoginNotice('Abgemeldet.', true);
  }

  function showShell() {
    $('#login-screen').classList.add('hidden');
    $('#app-shell').classList.remove('hidden');
    $('#user-name').textContent = (S.user && (S.user.full_name || S.user.username)) || '–';
    $('#user-role').textContent = (S.user && (S.user.role_label || S.user.role)) || '–';
    const pill = $('#pill-status');
    pill.textContent = 'SYSTEM PRÜFUNG';
    pill.className = 'pill';
    applyNavPermissions();
    const quick = $('#quick-critical');
    if (quick) quick.classList.toggle('hidden', !can('incidents.view'));
  }

  function setPillStatus(status) {
    const pill = $('#pill-status');
    if (!pill) return;
    const map = {
      normal: ['SOC-STATUS NORMAL', 'good'], warning: ['SOC-STATUS WARNUNG', 'warn'],
      critical: ['SOC-STATUS KRITISCH', 'bad'], unavailable: ['STATUS NICHT VERFÜGBAR', 'warn']
    };
    const entry = map[status] || map.unavailable;
    pill.textContent = entry[0];
    pill.className = 'pill ' + entry[1];
  }

  function setBadge(selector, value) {
    const node = $(selector);
    if (!node) return;
    const known = value !== null && value !== undefined;
    node.textContent = known ? String(value) : '–';
    node.classList.toggle('hidden', !known);
  }

  function updateHeaderCounts(c) {
    setBadge('#nav-alerts', c ? c.new_alerts : null);
    setBadge('#nav-soar', c ? c.soar_pending : null);
    setBadge('#critical-count', c ? c.critical_incidents : null);
  }

  async function fetchHealth() {
    if (!can('analytics.read')) {
      S.health = null;
      setPillStatus('unavailable');
      updateHeaderCounts(null);
      const src = $('#pill-sources');
      if (src) { src.textContent = 'QUELLEN –'; src.className = 'pill'; }
      return;
    }
    try {
      S.health = await api('/api/system/health');
      setPillStatus(S.health.status);
      const c = S.health.counts || {};
      updateHeaderCounts(c);
      const src = $('#pill-sources');
      src.textContent = c.sources_total ? 'QUELLEN ' + c.sources_connected + '/' + c.sources_total : 'QUELLEN –';
      src.className = 'pill ' + (c.sources_connected ? 'good' : 'bad');
    } catch (e) {
      S.health = null;
      setPillStatus('unavailable');
      updateHeaderCounts(null);
    }
  }

  async function refreshChrome() {
    await Promise.allSettled([fetchHealth(), loadNotifications(S.notifMode), refreshUnreadCount()]);
  }

  function connectWS() {
    if (!S.token || S.ws || S.scope !== 'full') return;
    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const socket = new WebSocket(scheme + location.host + '/ws/live');
    S.ws = socket;
    socket.onopen = () => {
      // Authentifizierung als erste Nachricht – niemals als URL-Parameter.
      socket.send(JSON.stringify({ type: 'auth', token: S.token }));
      S.wsConnected = true;
      setLiveIndicator(true);
    };
    socket.onmessage = e => {
      let msg;
      try { msg = JSON.parse(e.data); } catch (_) { return; }
      if (msg.kind === 'event') {
        S.feed.unshift({
          kind: 'event', id: msg.id, ts: msg.ts, severity: msg.severity, title: msg.title,
          source: msg.source, src_ip: msg.src_ip, event_type: msg.event_type,
          alerts: msg.alerts || 0, is_demo: msg.is_demo
        });
        S.feed = S.feed.slice(0, 120);
        // Phase-5-Event-Stream: WebSocket-Ereignisse ergänzen die API-Zeilen.
        S.streamRows.unshift({
          id: msg.id, event_uid: msg.event_uid != null ? msg.event_uid : msg.id,
          ts: msg.ts, received_at: msg.received_at || '', source_id: msg.source_id || msg.source || '',
          collector_id: msg.collector_id || '', host_name: msg.host || '',
          event_type: msg.event_type || '', user_name: msg.user || '', src_ip: msg.src_ip || '',
          dst_ip: msg.dst_ip || '', severity: msg.severity || 'info', title: msg.title || '',
          description: msg.description || '', status: msg.status || '',
          alerts: msg.alerts || 0, is_demo: msg.is_demo
        });
        S.streamRows = S.streamRows.slice(0, 200);
        if (S.view === 'stream') renderStreamTable();
        if (S.view === 'live') renderLiveFeed();
        if (S.view === 'dashboard') renderStream();
      } else if (msg.kind === 'metrics') {
        const payload = msg.payload || msg.metrics || msg;
        S.liveMetrics = payload;
        if (S.view === 'command') renderCommandKpis(payload);
        if (S.view === 'monitoring') renderMonitoringKpis(payload);
      } else if (msg.kind === 'health') {
        S.liveHealthNotice = msg;
        const now = Date.now();
        if (S.view === 'health' && now - S.liveHealthSeq > 1500) {
          S.liveHealthSeq = now;
          refreshActiveView();
        }
      } else if (msg.kind === 'collector') {
        S.liveCollectorNotice = msg;
        renderCollectorHint();
      } else if (msg.kind === 'command') {
        S.cmdLastSignal = msg;
        if (S.view === 'cmd-wall') scheduleCmdWallRefresh();
      } else if (msg.kind === 'hello') {
        const recent = (msg.recent || []).map(x => Object.assign({ kind: 'event' }, x));
        if (!S.feed.length && recent.length) S.feed = recent;
      }
      if (S.view === 'cmd-wall' && ['event', 'alert', 'incident', 'task', 'notification',
        'sla', 'health'].includes(msg.kind)) scheduleCmdWallRefresh();
      setLiveIndicator(S.wsConnected);
    };
    socket.onclose = () => {
      if (S.ws !== socket) return;
      S.ws = null;
      S.wsConnected = false;
      setLiveIndicator(false);
      setTimeout(connectWS, 5000);
    };
    socket.onerror = () => socket.close();
  }

  function setLiveIndicator(connected) {
    const el = $('#live-state');
    if (el) {
      el.classList.toggle('off', !connected);
      el.title = connected ? 'WebSocket verbunden' : 'WebSocket getrennt';
    }
    const cmd = $('#cmd-ws-state');
    if (cmd) {
      cmd.classList.toggle('low', !!connected);
      cmd.classList.toggle('high', !connected);
      cmd.textContent = connected ? 'Live verbunden' : 'Verbindung getrennt – Wiederverbindung läuft';
    }
  }

  // ---------- Navigation ----------

  const TITLES = {
    dashboard: 'SOC Dashboard', live: 'Live Monitoring', alarms: 'Alarmzentrale',
    incidents: 'Incident Management', siem: 'SIEM Event Explorer', correlation: 'Korrelation',
    queue: 'Event-Queue', intel: 'Threat Intelligence',
    network: 'Network Security', endpoints: 'Endpoint Security', vulnerabilities: 'Vulnerability Mgmt',
    soar: 'SOAR', rules: 'Automatisierungsregeln', playbooks: 'Playbooks',
    explorer: 'Event Explorer', analytics: 'Security Analytics', reports: 'Reports',
    audit: 'Audit Trail', users: 'Benutzerverwaltung', roles: 'Rollen',
    permissions: 'Berechtigungskatalog', policies: 'Sicherheitsrichtlinien',
    sessions: 'Sitzungen', login_history: 'Anmeldehistorie', security_log: 'Sicherheitsprotokoll',
    profile: 'Mein Profil', sources: 'Datenquellen', integrations: 'Integrationen',
    config: 'Systemkonfiguration',
    command: 'SOC Command Center', monitoring: 'Live Monitoring',
    stream: 'Event Stream', health: 'Ingestion Health', collectors: 'Collector',
    agents: 'Agenten', 'integration-logs': 'Integrationsprotokolle',
    tasks: 'Aufgaben', escalations: 'Eskalationen', sla: 'SLA-Übersicht',
    notifications: 'Benachrichtigungen', 'incident-reports': 'Incident-Berichte',
    intelligence: 'Intelligence Center', 'risk-cases': 'Risk Cases', executive: 'Management Overview',
    governance: 'Governance Center', 'compliance-controls': 'Controls & Nachweise',
    'compliance-audits': 'Audits & Maßnahmen', 'compliance-policies': 'Compliance-Richtlinien',
    'ai-copilot': 'KI-Analyse', 'ai-providers': 'KI-Provider', 'ai-knowledge': 'Wissensbasis',
    'ai-guardrails': 'KI-Guardrails',
    'cmd-dashboard': 'Command Dashboard', 'cmd-wall': 'Live Operations Wall',
    'cmd-situation': 'Sicherheitslage', 'cmd-analysts': 'Analysten & Teams',
    'cmd-planning': 'Einsatzplanung', 'cmd-incident': 'Incident Coordination',
    'cmd-escalation': 'Eskalationsmanagement', 'cmd-infrastructure': 'Infrastrukturübersicht',
    'cmd-analytics': 'Operations Analytics', 'cmd-notifications': 'Benachrichtigungen',
    'cmd-settings': 'Command Center Einstellungen',
    'qa-dashboard': 'Quality Dashboard', 'qa-modules': 'Modulqualität',
    'qa-tests': 'Test Management', 'qa-runner': 'Test Runner',
    'qa-detection': 'Detection Quality', 'qa-data': 'Data Quality',
    'qa-integrations': 'Integration Reliability', 'qa-soar': 'SOAR Quality',
    'qa-performance': 'Performance Monitoring', 'qa-slo': 'SLA & SLO',
    'qa-issues': 'Quality Issues', 'qa-rca': 'Root Cause Analysis',
    'qa-improvements': 'Continuous Improvement', 'qa-changes': 'Regression & Change',
    'qa-security': 'Security Quality', 'qa-reports': 'Quality Reports',
    'qa-settings': 'Einstellungen',
    'range-dashboard': 'Range Dashboard', 'range-scenarios': 'Simulation Scenarios',
    'range-runs': 'Simulation Runs', 'range-events': 'Generated Events',
    'range-expected': 'Ground Truth', 'range-detections': 'Actual Detections',
    'range-validation': 'Validation Results', 'range-metrics': 'Detection Metrics',
    'range-mitre': 'MITRE ATT&CK Matrix', 'range-gaps': 'Detection Gaps',
    'range-timeline': 'Timeline', 'range-replay': 'Replay', 'range-rules': 'Simulation Rules',
    'range-rule-history': 'Rule History', 'range-alerts': 'Synthetic Alerts',
    'range-reports': 'Range Reports', 'range-audit': 'Range Audit', 'range-settings': 'Settings'
 ,
    'forensics-dashboard': 'Forensics Dashboard',
    'forensics-cases': 'Investigation Cases',
    'forensics-evidence': 'Evidence Vault',
    'forensics-verifications': 'Verification Log',
    'forensics-integrity': 'Integrity Verification',
    'forensics-custody': 'Chain of Custody',
    'forensics-analysis': 'Analysis Jobs',
    'forensics-metadata': 'Metadata & File Types',
    'forensics-findings': 'Findings',
    'forensics-artifacts': 'Artifacts & IOC',
    'forensics-timeline': 'Case Timeline',
    'forensics-correlation': 'Evidence Correlation',
    'forensics-holds': 'Legal Holds',
    'forensics-alerts': 'Linked Alerts',
    'forensics-incidents': 'Linked Incidents',
    'forensics-search': 'Forensic Search',
    'forensics-reports': 'Case Reports',
    'forensics-exports': 'Forensic Exports',
    'forensics-audit': 'Forensics Audit',
    'forensics-settings': 'Settings',
    'assets-dashboard': 'Asset Intelligence Dashboard',
    'assets-cmdb': 'Configuration Items',
    'assets-sync': 'Asset Sync',
    'assets-relations': 'CI Dependencies',
    'assets-service-map': 'Service Map',
    'assets-changes': 'Change History',
    'assets-sources': 'Discovery Sources',
    'assets-discovered': 'Discovered Assets',
    'assets-imports': 'Untrusted Imports',
    'assets-exposures': 'EASM Exposures',
    'assets-vulnerabilities': 'Vulnerability Correlation',
    'assets-network': 'Network Dependencies',
    'assets-risk': 'Risk Correlation',
    'assets-reconciliation': 'CMDB Reconciliation',
    'assets-gaps': 'Coverage Gaps',
    'assets-scans': 'Import Runs',
    'assets-adoption': 'Discovery Adoption',
    'assets-reports': 'Asset Reports',
    'assets-settings': 'Asset Settings',
    'assets-audit': 'Asset Audit',
    'identity-dashboard': 'Identity Dashboard',
    'identity-inventory': 'Identity Inventory',
    'role-catalog': 'Role Catalog',
    'permission-catalog': 'Permission Catalog',
    'effective-access': 'Effective Access',
    'privileged-access': 'Privileged Access',
    'mfa-posture': 'MFA Posture',
    'session-monitor': 'Session Monitor',
    'login-activity': 'Login Activity',
    'auth-events': 'Auth Events',
    'identity-systems': 'Identity Systems',
    'access-dependencies': 'Access Dependencies',
    'secrets-inventory': 'Secrets Inventory',
    'secret-rotation': 'Secret Rotation',
    'dormant-accounts': 'Dormant Accounts',
    'risk-scoring': 'Risk Scoring',
    'identity-findings': 'Identity Findings',
    'access-reviews': 'Access Reviews',
    'identity-audit': 'Identity Audit',
    'identity-settings': 'Identity Settings',
    'email-dashboard': 'Email Security Dashboard',
    'email-messages': 'Message Inbox',
    'email-headers': 'Header Analysis',
    'email-bodies': 'Safe Body Text',
    'email-attachments': 'Attachments',
    'email-hashes': 'Attachment Hashes',
    'email-urls': 'Extracted URLs',
    'email-url-risk': 'URL Risk (no fetch)',
    'email-senders': 'Sender Intelligence',
    'email-recipients': 'Recipient Intelligence',
    'email-identities': 'Identity Correlation',
    'email-activity': 'User Activity',
    'email-iocs': 'IOC Correlation',
    'email-threat-intel': 'Local Threat Intel',
    'email-detection': 'Detection & SOAR',
    'email-events': 'Linked Events',
    'email-findings': 'Phishing Findings',
    'email-campaigns': 'Campaign Clustering',
    'email-response': 'Response Actions',
    'email-reports': 'Email Reports',
    'email-audit': 'Email Audit',
    'email-settings': 'Email Settings',
    'web-dashboard': 'Web Security Dashboard', 'web-specs': 'OpenAPI Specs',
    'web-endpoints': 'Endpoint Inventory', 'web-parameters': 'Parameters',
    'web-secrets': 'Redacted Secrets', 'web-auth': 'Auth Schemes',
    'web-headers': 'Header Exposure', 'web-cookies': 'Cookie Flags',
    'web-cors': 'CORS Policy', 'web-vulnerabilities': 'Vulnerability Links',
    'web-threat-intel': 'Threat Intel Links', 'web-assets': 'Asset Links',
    'web-events': 'Detection Events', 'web-findings': 'Web Findings',
    'web-response': 'Response Approvals', 'web-audit': 'Web Audit & Settings',
    'cloud-security-dashboard': 'Cloud Security Dashboard',
    'cloud-provider-management': 'Cloud Provider Management',
    'cloud-account-management': 'Cloud Account Management',
    'cloud-asset-inventory': 'Cloud Asset Inventory', 'cloud-cspm': 'CSPM',
    'cloud-threat-detection': 'Cloud Threat Detection',
    'cloud-identity-security': 'Cloud Identity Security',
    'cloud-network-security': 'Cloud Network Security',
    'cloud-storage-security': 'Cloud Storage Security',
    'cloud-container-security': 'Container Security',
    'cloud-kubernetes-security': 'Kubernetes Security',
    'cloud-workload-protection': 'Cloud Workload Protection',
    'cloud-vulnerability-management': 'Cloud Vulnerability Management',
    'cloud-compliance': 'Cloud Compliance',
    'cloud-threat-intelligence': 'Cloud Threat Intelligence',
    'cloud-risk-center': 'Cloud Risk Center', 'cloud-incidents': 'Cloud Incidents',
    'cloud-investigations': 'Investigations',
    'cloud-connectors-integrations': 'Connectors & Integrations',
    'cloud-reports': 'Reports', 'cloud-settings': 'Settings',
    'data-security-dashboard': 'Data Security Dashboard', 'data-inventory': 'Data Inventory',
    'data-discovery': 'Data Discovery', 'data-classification': 'Data Classification',
    'dlp-monitoring': 'DLP Monitoring', 'dlp-policy-management': 'DLP Policy Management',
    'data-exfiltration-detection': 'Data Exfiltration Detection',
    'insider-threat-detection': 'Insider Threat Detection',
    'sensitive-data-access': 'Sensitive Data Access',
    'email-data-protection': 'Email Data Protection', 'web-data-protection': 'Web Data Protection',
    'cloud-data-protection': 'Cloud Data Protection',
    'database-activity-monitoring': 'Database Activity Monitoring',
    'endpoint-data-protection': 'Endpoint Data Protection', 'data-risk-center': 'Data Risk Center',
    'data-security-incidents': 'Data Security Incidents',
    'investigations-evidence': 'Investigations & Evidence',
    'connectors-integrations': 'Connectors & Integrations',
    'data-reports': 'Reports', 'data-settings': 'Settings'
  };
  const GROUPS = {
    dashboard: 'COMMAND CENTER', live: 'COMMAND CENTER', alarms: 'COMMAND CENTER',
    command: 'COMMAND CENTER', monitoring: 'COMMAND CENTER', stream: 'COMMAND CENTER',
    health: 'COMMAND CENTER',
    tasks: 'SECURITY OPERATIONS', escalations: 'SECURITY OPERATIONS', sla: 'SECURITY OPERATIONS',
    notifications: 'SECURITY OPERATIONS', 'incident-reports': 'SECURITY OPERATIONS',
    incidents: 'SECURITY OPERATIONS', siem: 'SECURITY OPERATIONS', correlation: 'SECURITY OPERATIONS',
    queue: 'SECURITY OPERATIONS', intel: 'SECURITY OPERATIONS',
    network: 'SECURITY OPERATIONS', endpoints: 'SECURITY OPERATIONS', vulnerabilities: 'SECURITY OPERATIONS',
    soar: 'AUTOMATION', rules: 'AUTOMATION', playbooks: 'AUTOMATION',
    intelligence: 'INTELLIGENCE & RISK', 'risk-cases': 'INTELLIGENCE & RISK',
    executive: 'INTELLIGENCE & RISK',
    governance: 'GOVERNANCE & COMPLIANCE', 'compliance-controls': 'GOVERNANCE & COMPLIANCE',
    'compliance-audits': 'GOVERNANCE & COMPLIANCE',
    'compliance-policies': 'GOVERNANCE & COMPLIANCE',
    'ai-copilot': 'KI-ASSISTENT', 'ai-providers': 'KI-ASSISTENT',
    'ai-knowledge': 'KI-ASSISTENT', 'ai-guardrails': 'KI-ASSISTENT',
    'cmd-dashboard': 'MISSION CONTROL', 'cmd-wall': 'MISSION CONTROL',
    'cmd-situation': 'MISSION CONTROL', 'cmd-analysts': 'MISSION CONTROL',
    'cmd-planning': 'MISSION CONTROL', 'cmd-incident': 'MISSION CONTROL',
    'cmd-escalation': 'MISSION CONTROL', 'cmd-infrastructure': 'MISSION CONTROL',
    'cmd-analytics': 'MISSION CONTROL', 'cmd-notifications': 'MISSION CONTROL',
    'cmd-settings': 'MISSION CONTROL',
    'qa-dashboard': 'SOC QUALITY ASSURANCE', 'qa-modules': 'SOC QUALITY ASSURANCE',
    'qa-tests': 'SOC QUALITY ASSURANCE', 'qa-runner': 'SOC QUALITY ASSURANCE',
    'qa-detection': 'SOC QUALITY ASSURANCE', 'qa-data': 'SOC QUALITY ASSURANCE',
    'qa-integrations': 'SOC QUALITY ASSURANCE', 'qa-soar': 'SOC QUALITY ASSURANCE',
    'qa-performance': 'SOC QUALITY ASSURANCE', 'qa-slo': 'SOC QUALITY ASSURANCE',
    'qa-issues': 'SOC QUALITY ASSURANCE', 'qa-rca': 'SOC QUALITY ASSURANCE',
    'qa-improvements': 'SOC QUALITY ASSURANCE', 'qa-changes': 'SOC QUALITY ASSURANCE',
    'qa-security': 'SOC QUALITY ASSURANCE', 'qa-reports': 'SOC QUALITY ASSURANCE',
    'qa-settings': 'SOC QUALITY ASSURANCE',
    'range-dashboard': 'SOC CYBER RANGE', 'range-scenarios': 'SOC CYBER RANGE',
    'range-runs': 'SOC CYBER RANGE', 'range-events': 'SOC CYBER RANGE',
    'range-expected': 'SOC CYBER RANGE', 'range-detections': 'SOC CYBER RANGE',
    'range-validation': 'SOC CYBER RANGE', 'range-metrics': 'SOC CYBER RANGE',
    'range-mitre': 'SOC CYBER RANGE', 'range-gaps': 'SOC CYBER RANGE',
    'range-timeline': 'SOC CYBER RANGE', 'range-replay': 'SOC CYBER RANGE',
    'range-rules': 'SOC CYBER RANGE', 'range-rule-history': 'SOC CYBER RANGE',
    'range-alerts': 'SOC CYBER RANGE', 'range-reports': 'SOC CYBER RANGE',
    'range-audit': 'SOC CYBER RANGE', 'range-settings': 'SOC CYBER RANGE',
    'forensics-dashboard': 'SOC DIGITAL FORENSICS',
    'forensics-cases': 'SOC DIGITAL FORENSICS',
    'forensics-evidence': 'SOC DIGITAL FORENSICS',
    'forensics-verifications': 'SOC DIGITAL FORENSICS',
    'forensics-integrity': 'SOC DIGITAL FORENSICS',
    'forensics-custody': 'SOC DIGITAL FORENSICS',
    'forensics-analysis': 'SOC DIGITAL FORENSICS',
    'forensics-metadata': 'SOC DIGITAL FORENSICS',
    'forensics-findings': 'SOC DIGITAL FORENSICS',
    'forensics-artifacts': 'SOC DIGITAL FORENSICS',
    'forensics-timeline': 'SOC DIGITAL FORENSICS',
    'forensics-correlation': 'SOC DIGITAL FORENSICS',
    'forensics-holds': 'SOC DIGITAL FORENSICS',
    'forensics-alerts': 'SOC DIGITAL FORENSICS',
    'forensics-incidents': 'SOC DIGITAL FORENSICS',
    'forensics-search': 'SOC DIGITAL FORENSICS',
    'forensics-reports': 'SOC DIGITAL FORENSICS',
    'forensics-exports': 'SOC DIGITAL FORENSICS',
    'forensics-audit': 'SOC DIGITAL FORENSICS',
    'forensics-settings': 'SOC DIGITAL FORENSICS',
    'assets-dashboard': 'SOC ASSET INTELLIGENCE',
    'assets-cmdb': 'SOC ASSET INTELLIGENCE',
    'assets-sync': 'SOC ASSET INTELLIGENCE',
    'assets-relations': 'SOC ASSET INTELLIGENCE',
    'assets-service-map': 'SOC ASSET INTELLIGENCE',
    'assets-changes': 'SOC ASSET INTELLIGENCE',
    'assets-sources': 'SOC ASSET INTELLIGENCE',
    'assets-discovered': 'SOC ASSET INTELLIGENCE',
    'assets-imports': 'SOC ASSET INTELLIGENCE',
    'assets-exposures': 'SOC ASSET INTELLIGENCE',
    'assets-vulnerabilities': 'SOC ASSET INTELLIGENCE',
    'assets-network': 'SOC ASSET INTELLIGENCE',
    'assets-risk': 'SOC ASSET INTELLIGENCE',
    'assets-reconciliation': 'SOC ASSET INTELLIGENCE',
    'assets-gaps': 'SOC ASSET INTELLIGENCE',
    'assets-scans': 'SOC ASSET INTELLIGENCE',
    'assets-adoption': 'SOC ASSET INTELLIGENCE',
    'assets-reports': 'SOC ASSET INTELLIGENCE',
    'assets-settings': 'SOC ASSET INTELLIGENCE',
    'assets-audit': 'SOC ASSET INTELLIGENCE',
    'identity-dashboard': 'SOC IDENTITY INTELLIGENCE',
    'identity-inventory': 'SOC IDENTITY INTELLIGENCE',
    'role-catalog': 'SOC IDENTITY INTELLIGENCE',
    'permission-catalog': 'SOC IDENTITY INTELLIGENCE',
    'effective-access': 'SOC IDENTITY INTELLIGENCE',
    'privileged-access': 'SOC IDENTITY INTELLIGENCE',
    'mfa-posture': 'SOC IDENTITY INTELLIGENCE',
    'session-monitor': 'SOC IDENTITY INTELLIGENCE',
    'login-activity': 'SOC IDENTITY INTELLIGENCE',
    'auth-events': 'SOC IDENTITY INTELLIGENCE',
    'identity-systems': 'SOC IDENTITY INTELLIGENCE',
    'access-dependencies': 'SOC IDENTITY INTELLIGENCE',
    'secrets-inventory': 'SOC IDENTITY INTELLIGENCE',
    'secret-rotation': 'SOC IDENTITY INTELLIGENCE',
    'dormant-accounts': 'SOC IDENTITY INTELLIGENCE',
    'risk-scoring': 'SOC IDENTITY INTELLIGENCE',
    'identity-findings': 'SOC IDENTITY INTELLIGENCE',
    'access-reviews': 'SOC IDENTITY INTELLIGENCE',
    'identity-audit': 'SOC IDENTITY INTELLIGENCE',
    'identity-settings': 'SOC IDENTITY INTELLIGENCE',
    'email-dashboard': 'SOC EMAIL SECURITY', 'email-messages': 'SOC EMAIL SECURITY',
    'email-headers': 'SOC EMAIL SECURITY', 'email-bodies': 'SOC EMAIL SECURITY',
    'email-attachments': 'SOC EMAIL SECURITY', 'email-hashes': 'SOC EMAIL SECURITY',
    'email-urls': 'SOC EMAIL SECURITY', 'email-url-risk': 'SOC EMAIL SECURITY',
    'email-senders': 'SOC EMAIL SECURITY', 'email-recipients': 'SOC EMAIL SECURITY',
    'email-identities': 'SOC EMAIL SECURITY', 'email-activity': 'SOC EMAIL SECURITY',
    'email-iocs': 'SOC EMAIL SECURITY', 'email-threat-intel': 'SOC EMAIL SECURITY',
    'email-detection': 'SOC EMAIL SECURITY', 'email-events': 'SOC EMAIL SECURITY',
    'email-findings': 'SOC EMAIL SECURITY', 'email-campaigns': 'SOC EMAIL SECURITY',
    'email-response': 'SOC EMAIL SECURITY', 'email-reports': 'SOC EMAIL SECURITY',
    'email-audit': 'SOC EMAIL SECURITY', 'email-settings': 'SOC EMAIL SECURITY',
    'web-dashboard': 'SOC WEB SECURITY', 'web-specs': 'SOC WEB SECURITY',
    'web-endpoints': 'SOC WEB SECURITY', 'web-parameters': 'SOC WEB SECURITY',
    'web-secrets': 'SOC WEB SECURITY', 'web-auth': 'SOC WEB SECURITY',
    'web-headers': 'SOC WEB SECURITY', 'web-cookies': 'SOC WEB SECURITY',
    'web-cors': 'SOC WEB SECURITY', 'web-vulnerabilities': 'SOC WEB SECURITY',
    'web-threat-intel': 'SOC WEB SECURITY', 'web-assets': 'SOC WEB SECURITY',
    'web-events': 'SOC WEB SECURITY', 'web-findings': 'SOC WEB SECURITY',
    'web-response': 'SOC WEB SECURITY', 'web-audit': 'SOC WEB SECURITY',
    'cloud-security-dashboard': 'SOC CLOUD SECURITY',
    'cloud-provider-management': 'SOC CLOUD SECURITY',
    'cloud-account-management': 'SOC CLOUD SECURITY',
    'cloud-asset-inventory': 'SOC CLOUD SECURITY',
    'cloud-cspm': 'SOC CLOUD SECURITY',
    'cloud-threat-detection': 'SOC CLOUD SECURITY',
    'cloud-identity-security': 'SOC CLOUD SECURITY',
    'cloud-network-security': 'SOC CLOUD SECURITY',
    'cloud-storage-security': 'SOC CLOUD SECURITY',
    'cloud-container-security': 'SOC CLOUD SECURITY',
    'cloud-kubernetes-security': 'SOC CLOUD SECURITY',
    'cloud-workload-protection': 'SOC CLOUD SECURITY',
    'cloud-vulnerability-management': 'SOC CLOUD SECURITY',
    'cloud-compliance': 'SOC CLOUD SECURITY',
    'cloud-threat-intelligence': 'SOC CLOUD SECURITY',
    'cloud-risk-center': 'SOC CLOUD SECURITY',
    'cloud-incidents': 'SOC CLOUD SECURITY',
    'cloud-investigations': 'SOC CLOUD SECURITY',
    'cloud-connectors-integrations': 'SOC CLOUD SECURITY',
    'cloud-reports': 'SOC CLOUD SECURITY',
    'cloud-settings': 'SOC CLOUD SECURITY',
    'data-security-dashboard': 'SOC DATA SECURITY', 'data-inventory': 'SOC DATA SECURITY',
    'data-discovery': 'SOC DATA SECURITY', 'data-classification': 'SOC DATA SECURITY',
    'dlp-monitoring': 'SOC DATA SECURITY', 'dlp-policy-management': 'SOC DATA SECURITY',
    'data-exfiltration-detection': 'SOC DATA SECURITY', 'insider-threat-detection': 'SOC DATA SECURITY',
    'sensitive-data-access': 'SOC DATA SECURITY', 'email-data-protection': 'SOC DATA SECURITY',
    'web-data-protection': 'SOC DATA SECURITY', 'cloud-data-protection': 'SOC DATA SECURITY',
    'database-activity-monitoring': 'SOC DATA SECURITY', 'endpoint-data-protection': 'SOC DATA SECURITY',
    'data-risk-center': 'SOC DATA SECURITY', 'data-security-incidents': 'SOC DATA SECURITY',
    'investigations-evidence': 'SOC DATA SECURITY', 'connectors-integrations': 'SOC DATA SECURITY',
    'data-reports': 'SOC DATA SECURITY', 'data-settings': 'SOC DATA SECURITY',
    explorer: 'ANALYSE', analytics: 'ANALYSE', reports: 'ANALYSE', audit: 'ANALYSE',
    users: 'ADMINISTRATION', roles: 'ADMINISTRATION', permissions: 'ADMINISTRATION',
    policies: 'ADMINISTRATION', sessions: 'ADMINISTRATION', login_history: 'ADMINISTRATION',
    security_log: 'ADMINISTRATION', sources: 'ADMINISTRATION',
    collectors: 'ADMINISTRATION', agents: 'ADMINISTRATION',
    'integration-logs': 'ADMINISTRATION',
    integrations: 'ADMINISTRATION', config: 'ADMINISTRATION', profile: 'ACCOUNT'
  };

  // ---------- P25 – NAVIGATION: BUSINESS CONTINUITY & CRISIS MANAGEMENT ----------
  // Explizite Zuordnungen spiegeln die Reihenfolge der Navigation wider. Die
  // Berechtigung wird zusätzlich serverseitig auf jedem Endpunkt geprüft.
  VIEW_ACCESS['bc-command-center'] = 'bc.view';
  VIEW_ACCESS['bc-business-impact-analysis'] = 'bc.view';
  VIEW_ACCESS['bc-processes'] = 'bc.view';
  VIEW_ACCESS['bc-rto-rpo'] = 'bc.view';
  VIEW_ACCESS['bc-dr-plans'] = 'bc.view';
  VIEW_ACCESS['bc-backup-monitoring'] = 'bc.view';
  VIEW_ACCESS['bc-ransomware-recovery'] = 'bc.view';
  VIEW_ACCESS['bc-crisis-management'] = 'bc.view';
  VIEW_ACCESS['bc-crisis-teams'] = 'bc.view';
  VIEW_ACCESS['bc-emergency-tasks'] = 'bc.view';
  VIEW_ACCESS['bc-crisis-communication'] = 'bc.view';
  VIEW_ACCESS['bc-critical-infrastructure'] = 'bc.view';
  VIEW_ACCESS['bc-recovery-operations'] = 'bc.view';
  VIEW_ACCESS['bc-recovery-testing'] = 'bc.view';
  VIEW_ACCESS['bc-supplier-continuity'] = 'bc.view';
  VIEW_ACCESS['bc-crisis-timeline'] = 'bc.view';
  VIEW_ACCESS['bc-decision-log'] = 'bc.view';
  VIEW_ACCESS['bc-ai-crisis-assistant'] = 'bc.view';
  VIEW_ACCESS['bc-reports'] = 'bc.view';
  VIEW_ACCESS['bc-settings'] = 'bc.view';

  TITLES['bc-command-center'] = 'BC Command Center';
  TITLES['bc-business-impact-analysis'] = 'Business Impact Analyse';
  TITLES['bc-processes'] = 'Geschäftsprozesse';
  TITLES['bc-rto-rpo'] = 'RTO/RPO-Ziele';
  TITLES['bc-dr-plans'] = 'DR-Pläne';
  TITLES['bc-backup-monitoring'] = 'Backup-Monitoring';
  TITLES['bc-ransomware-recovery'] = 'Ransomware-Recovery';
  TITLES['bc-crisis-management'] = 'Krisenmanagement';
  TITLES['bc-crisis-teams'] = 'Krisenstäbe';
  TITLES['bc-emergency-tasks'] = 'Notfallaufgaben';
  TITLES['bc-crisis-communication'] = 'Krisenkommunikation';
  TITLES['bc-critical-infrastructure'] = 'Kritische Infrastruktur';
  TITLES['bc-recovery-operations'] = 'Recovery-Operationen';
  TITLES['bc-recovery-testing'] = 'Recovery-Tests';
  TITLES['bc-supplier-continuity'] = 'Lieferantenkontinuität';
  TITLES['bc-crisis-timeline'] = 'Krisen-Timeline';
  TITLES['bc-decision-log'] = 'Entscheidungsprotokoll';
  TITLES['bc-ai-crisis-assistant'] = 'KI-Krisenassistent';
  TITLES['bc-reports'] = 'BC-Berichte';
  TITLES['bc-settings'] = 'BC-Einstellungen';

  GROUPS['bc-command-center'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-business-impact-analysis'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-processes'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-rto-rpo'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-dr-plans'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-backup-monitoring'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-ransomware-recovery'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-crisis-management'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-crisis-teams'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-emergency-tasks'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-crisis-communication'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-critical-infrastructure'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-recovery-operations'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-recovery-testing'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-supplier-continuity'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-crisis-timeline'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-decision-log'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-ai-crisis-assistant'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-reports'] = 'SOC BUSINESS CONTINUITY';
  GROUPS['bc-settings'] = 'SOC BUSINESS CONTINUITY';

  // ---------- P26 – NAVIGATION: SECURITY AWARENESS & HUMAN RISK ----------
  // Alle Ansichten benötigen nur awareness.view; Schreibaktionen werden
  // zusätzlich über die jeweilige awareness.*-Berechtigung geprüft.
  VIEW_ACCESS['awareness-command-center'] = 'awareness.view';
  VIEW_ACCESS['awareness-employee'] = 'awareness.view';
  VIEW_ACCESS['awareness-training-center'] = 'awareness.view';
  VIEW_ACCESS['awareness-learning-platform'] = 'awareness.view';
  VIEW_ACCESS['awareness-course-management'] = 'awareness.view';
  VIEW_ACCESS['awareness-quiz-assessment'] = 'awareness.view';
  VIEW_ACCESS['awareness-phishing-simulation'] = 'awareness.view';
  VIEW_ACCESS['awareness-phishing-reporting'] = 'awareness.view';
  VIEW_ACCESS['awareness-social-engineering'] = 'awareness.view';
  VIEW_ACCESS['awareness-campaign-management'] = 'awareness.view';
  VIEW_ACCESS['awareness-human-risk'] = 'awareness.view';
  VIEW_ACCESS['awareness-learning-paths'] = 'awareness.view';
  VIEW_ACCESS['awareness-certificates'] = 'awareness.view';
  VIEW_ACCESS['awareness-content-library'] = 'awareness.view';
  VIEW_ACCESS['awareness-calendar'] = 'awareness.view';
  VIEW_ACCESS['awareness-department-analytics'] = 'awareness.view';
  VIEW_ACCESS['awareness-ai-assistant'] = 'awareness.view';
  VIEW_ACCESS['awareness-compliance-governance'] = 'awareness.view';
  VIEW_ACCESS['awareness-notifications'] = 'awareness.view';
  VIEW_ACCESS['awareness-reports'] = 'awareness.view';
  VIEW_ACCESS['awareness-settings'] = 'awareness.view';

  TITLES['awareness-command-center'] = 'Awareness Command Center';
  TITLES['awareness-employee'] = 'Mitarbeiterübersicht';
  TITLES['awareness-training-center'] = 'Trainingszentrum';
  TITLES['awareness-learning-platform'] = 'Lernplattform';
  TITLES['awareness-course-management'] = 'Kursverwaltung';
  TITLES['awareness-quiz-assessment'] = 'Quiz & Wissensprüfung';
  TITLES['awareness-phishing-simulation'] = 'Phishing-Simulationszentrum';
  TITLES['awareness-phishing-reporting'] = 'Phishing-Meldungen';
  TITLES['awareness-social-engineering'] = 'Social-Engineering-Awareness';
  TITLES['awareness-campaign-management'] = 'Kampagnenverwaltung';
  TITLES['awareness-human-risk'] = 'Human Risk Management';
  TITLES['awareness-learning-paths'] = 'Personalisierte Lernpfade';
  TITLES['awareness-certificates'] = 'Zertifikate & Qualifikationen';
  TITLES['awareness-content-library'] = 'Content Library';
  TITLES['awareness-calendar'] = 'Awareness-Kalender';
  TITLES['awareness-department-analytics'] = 'Abteilungsanalyse';
  TITLES['awareness-ai-assistant'] = 'KI-Awareness-Assistent';
  TITLES['awareness-compliance-governance'] = 'Compliance & Governance';
  TITLES['awareness-notifications'] = 'Benachrichtigungen & Erinnerungen';
  TITLES['awareness-reports'] = 'Berichte & Analyse';
  TITLES['awareness-settings'] = 'Einstellungen';

  GROUPS['awareness-command-center'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-employee'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-training-center'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-learning-platform'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-course-management'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-quiz-assessment'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-phishing-simulation'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-phishing-reporting'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-social-engineering'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-campaign-management'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-human-risk'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-learning-paths'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-certificates'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-content-library'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-calendar'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-department-analytics'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-ai-assistant'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-compliance-governance'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-notifications'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-reports'] = 'SOC SECURITY AWARENESS';
  GROUPS['awareness-settings'] = 'SOC SECURITY AWARENESS';

  function navigate(view, filters) {
    if (filters) S.filters = Object.assign({}, filters);
    if (location.hash === '#' + view) route();
    else location.hash = view;
  }

  // Ein zentraler Timer für alle Live-Views; S.timer bleibt für Filter-Debounce reserviert.
  function startAutoRefresh() {
    clearInterval(S.autoTimer);
    S.autoTimer = setInterval(() => { refreshActiveView(); }, 7000);
  }

  async function refreshActiveView() {
    if (!S.token || S.scope !== 'full' || !S.viewRefresh || S.autoBusy) return;
    if (AUTO_VIEWS.indexOf(S.view) < 0 || document.visibilityState !== 'visible') return;
    if ($('#modal-root') && !$('#modal-root').classList.contains('hidden')) return;
    S.autoBusy = true;
    try { await S.viewRefresh(); } catch (_) { /*_panel zeigt eigene Fehler an_ */ }
    finally { S.autoBusy = false; }
  }

  async function route() {
    if (!S.user) return;
    const parts = (location.hash || '#dashboard').slice(1).split('/');
    const view = TITLES[parts[0]] ? parts[0] : 'dashboard';
    const seq = ++S.routeSeq;
    S.view = view;
    S.viewRefresh = null;
    S.streamRows = S.view === 'stream' ? S.streamRows : [];
    $$('nav a').forEach(a => a.classList.toggle('active', a.dataset.view === view));
    $('#breadcrumb').innerHTML = U.breadcrumb ? U.breadcrumb(GROUPS[view], TITLES[view], parts[1] ? decodeURIComponent(parts[1]) : '') :
      esc(GROUPS[view] + ' / ' + TITLES[view]);
    document.title = TITLES[view] + ' · SecurityOps SOC';
    $('#notif-panel').classList.add('hidden');
    $('#notif-btn').setAttribute('aria-expanded', 'false');
    $('#search-results').classList.add('hidden');
    if (VIEW_ACCESS[view] && !can(VIEW_ACCESS[view])) {
      $('#main').innerHTML = empty('Keine Berechtigung für diese Ansicht');
      return;
    }
    $('#main').innerHTML = loading();
    try {
      await VIEWS[view]();
    } catch (e) {
      if (seq === S.routeSeq) $('#main').innerHTML = errorState(e.message);
    }
    if (seq === S.routeSeq) startAutoRefresh();
  }

  const VIEWS = {};

  // ---------- COMMAND CENTER ----------

  function healthPanel() {
    const h = S.health;
    if (!h) return panel('Security Health Overview',
      empty('Systemprüfung nicht verfügbar. Detailstatus benötigt analytics.read und eine erreichbare API.'));
    const label = { normal: 'NORMAL', warning: 'WARNUNG', critical: 'KRITISCH' }[h.status] || esc(h.status);
    const score = '<div class="health-score"><div class="score-label">Systemstatus</div>' +
      '<div class="score-value ' + esc(h.status) + '">' + esc(label) + '</div>' +
      '<div class="muted" style="font-size:9px;margin-top:4px">Verfügbarkeit ' +
      esc({ normal: 'Normal', warning: 'Warnung', critical: 'Kritisch' }[h.availability || h.status] || 'unbekannt') + '</div>' +
      '<div class="muted" style="font-size:9px;margin-top:4px">' + esc(short(h.generated_at)) + '</div>' +
      '<div class="muted" style="font-size:9px">Laufzeit ' + esc(U.uptime ? U.uptime(h.uptime_seconds) : h.uptime_seconds + ' s') + '</div></div>';
    const checks = '<div class="check-grid">' + (h.checks || []).map(c =>
      '<div class="check"><b>' + esc(c.label) + '</b>' + statusBadge(c.status) +
      '<span>' + esc(c.detail) + '</span></div>').join('') + '</div>';
    const findings = (h.findings && h.findings.length)
      ? '<div style="display:flex;flex-direction:column;gap:6px;margin-top:10px">' + h.findings.map(f =>
        '<div class="finding ' + esc(f.level) + '"><b>' + esc(f.title) + '</b><span class="muted">' + esc(f.detail) + '</span></div>').join('') + '</div>'
      : '<p class="muted" style="margin-top:10px">Keine auffälligen Befunde aus den regelbasierten Prüfungen.</p>';
    return panel('Security Health Overview',
      '<div class="health-summary">' + score + '<div class="health-list"><div class="health-line"><b>' +
      esc(h.counts.events_24h) + '</b> Ereignisse / 24 h · <b>' + esc(h.counts.new_alerts) +
      '</b> neue Alarme · <b>' + esc(h.counts.soar_pending) + '</b> Freigaben</div>' + checks + '</div></div>' + findings,
      '<span class="panel-sub">Regelbasiert aus Datenbank, Pipeline, WebSocket und Quellen</span>');
  }

  function periodCutoff(period) {
    const hours = { '24h': 24, '7d': 168, '30d': 720 }[period] || 0;
    if (!hours) return '';
    return new Date(Date.now() - hours * 3600000).toISOString().replace(/\.\d{3}Z$/, '+00:00');
  }

  async function loadStream() {
    const p = new URLSearchParams();
    p.set('limit', '100');
    p.set('demo', S.filters.stream_demo || 'all');
    if (S.filters.q) p.set('q', S.filters.q);
    if (S.filters.severity) p.set('severity', S.filters.severity);
    const from = periodCutoff(S.filters.stream_period);
    if (from) p.set('date_from', from);
    const d = await api('/api/events?' + p.toString());
    S.streamTotal = d.total;
    S.feed = d.items.map(x => ({
      kind: 'event', id: x.id, ts: x.ts, severity: x.severity, title: x.title,
      source: x.source, src_ip: x.src_ip, event_type: x.event_type,
      alerts: 0, is_demo: x.is_demo
    }));
    renderStream();
  }

  function renderStream() {
    const node = $('#stream-feed');
    if (!node) return;
    const mode = S.filters.stream_sort || 'new';
    const rows = S.feed.slice().sort((a, b) => {
      const ta = String(a.ts || ''), tb = String(b.ts || '');
      if (mode === 'old') return ta.localeCompare(tb);
      if (mode === 'sev') return (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || tb.localeCompare(ta);
      return tb.localeCompare(ta);
    }).slice(0, 40);
    node.innerHTML = rows.length ? rows.map(x =>
      '<div class="feed-row" data-event="' + esc(x.id) + '"><span class="ts">' + esc(short(x.ts)) + '</span>' +
      sev(x.severity) + '<span class="msg" title="' + esc(x.title) + '">' + esc(x.title) +
      (x.is_demo ? ' <span class="badge new">DEMODATEN</span>' : '') + '</span>' +
      '<span class="dim">' + esc(x.src_ip || x.source || '–') + '</span></div>').join('') :
      empty('Keine Ereignisse im gewählten Zeitraum – keine erfundenen Live-Daten');
    const count = $('#stream-count');
    if (count) count.textContent = S.streamTotal + ' Treffer gesamt · ' + rows.length + ' angezeigt';
    setLiveIndicator(S.wsConnected);
  }

  function streamToolbar() {
    return toolbar([
      { key: 'q', label: 'Suche', placeholder: 'Titel, IP, Rohdaten …' },
      { key: 'severity', label: 'Schwere', type: 'select', options: [['', 'Alle'], ['critical', 'Kritisch'], ['high', 'Hoch'], ['medium', 'Mittel'], ['low', 'Niedrig'], ['info', 'Info']] },
      { key: 'stream_period', label: 'Zeitraum', type: 'select', options: [['24h', '24 Stunden'], ['7d', '7 Tage'], ['30d', '30 Tage'], ['', 'Gesamt']] },
      { key: 'stream_sort', label: 'Sortierung', type: 'select', options: [['new', 'Neueste zuerst'], ['old', 'Älteste zuerst'], ['sev', 'Schwere zuerst']] },
      { key: 'stream_demo', label: 'Daten', type: 'select', options: [['all', 'Alle (gekennzeichnet)'], ['live', 'Nur Live'], ['only', 'Nur DEMO']] }
    ]);
  }

  VIEWS.dashboard = async function () {
    const d = await api('/api/analytics/overview');
    await fetchHealth();
    const c = d.counts, m = d.metrics;
    const today = d.alert_trend && d.alert_trend.length ? d.alert_trend[d.alert_trend.length - 1].count : c.new_alerts;
    const availability = S.health
      ? { normal: 'Normal', warning: 'Warnung', critical: 'Kritisch' }[S.health.availability || S.health.status]
      : 'nicht verfügbar';

    let incidents = empty('Keine Berechtigung für Incidents');
    if (can('incidents.read')) {
      const inc = await api('/api/incidents?limit=8');
      incidents = table([
        { t: 'ID', r: r => '<a href="#incidents/' + r.id + '" data-incident="' + r.id + '">' + esc(r.incident_uid) + '</a>' },
        { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Analyst', r: r => esc(r.assigned_to || '–') },
        { t: 'Erkannt', ts: true, r: r => short(r.detected_at) }
      ], inc.items, { empty: 'Keine Incidents erfasst' });
      const dist = Object.entries(d.incident_status || {}).map(([k, v]) =>
        '<span class="badge">' + esc(k) + ' ' + esc(v) + '</span>').join(' ');
      incidents += '<div class="tagline">' + (dist || '<span class="dim">Keine Verteilung verfügbar</span>') + '</div>';
    }

    const threat = '<div class="grid three">' +
      panel('Top Angreifer-IPs', C.bars ? C.bars((d.top_sources || []).map(x => ({
        label: x.src_ip, value: x.n, color: x.worst === 'critical' ? '#ff4d6a' : '#35d8ff',
        filterKey: 'src_ip', filterValue: x.src_ip
      }))) : empty('Keine Daten')) +
      panel('Angriffsmuster', C.bars ? C.bars((d.top_types || []).map(x => ({
        label: x.event_type, value: x.n, color: '#a98bff', filterKey: 'event_type', filterValue: x.event_type
      }))) : empty('Keine Daten')) +
      panel('Schweregrade', C.donut ? C.donut(Object.entries(d.severity_events || {}).map(([k, v]) => ({
        label: k, value: v, color: { critical: '#ff4d6a', high: '#ff9f43', medium: '#f2c94c', low: '#4b8dff', info: '#2ecc71' }[k],
        filterKey: 'severity', filterValue: k
      }))) : empty('Keine Daten')) + '</div>';

    const sourceRows = (d.sources || []).map(s => '<tr><td>' + esc(s.name) + '</td><td>' + esc(s.type) + '</td><td>' +
      statusBadge(s.status) + '</td><td class="num">' + esc(s.event_count) + '</td><td class="ts">' +
      esc(short(s.last_success)) + '</td><td>' + esc(s.last_error || '–') + '</td></tr>').join('');
    const sources = (d.sources || []).length ?
      '<div class="tblwrap compact"><table><thead><tr><th>Quelle</th><th>Typ</th><th>Status</th>' +
      '<th class="num">Ereignisse</th><th>Letzte Übertragung</th><th>Fehler</th></tr></thead><tbody>' +
      sourceRows + '</tbody></table></div>' : empty('Keine Datenquellen konfiguriert');

    const activity = table([
      { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Benutzer', r: r => esc(r.actor) },
      { t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.entity) }
    ], d.team_activity, { empty: 'Noch keine Benutzeraktivitäten protokolliert' });

    $('#main').innerHTML =
      ((c.demo_events || c.demo_alerts || c.demo_incidents)
        ? '<div class="notice">SYNTHETISCHE DEMODATEN aktiv: ' + num(c.demo_events) + ' Ereignisse, ' +
          num(c.demo_alerts) + ' Alarme, ' + num(c.demo_incidents) + ' Incidents. ' +
          (can('admin.config') ? '<button class="btn small" data-act="clear-demo">Demodaten entfernen</button>' : '') + '</div>' : '') +
      '<div class="view-head"><div><h1>SOC Lagebild</h1><div class="sub">Nachvollziehbares Lagebild aus Ereignissen, Alarmen, Incidents und echten Prüfungen. ' +
      '<span id="live-state" class="live-indicator' + (S.wsConnected ? '' : ' off') + '"></span></div></div><div class="spacer"></div>' +
      '<button class="btn" data-nav="explorer">Event Explorer</button>' +
      '<button class="btn primary" data-nav="incidents">Incident Management</button></div>' +
      '<div class="grid kpi">' +
      U.kpiCard({ label: 'Aktive Bedrohungen', value: num(c.active_threats), foot: 'letzte 24 Stunden', accent: '#ff4d6a', nav: 'live', status: c.active_threats ? 'critical' : '' }) +
      U.kpiCard({ label: 'Kritische Incidents', value: num(c.critical_incidents), foot: 'offene Vorfälle', accent: '#ff4d6a', nav: 'incidents', filterKey: 'inc_sev', filterValue: 'critical', status: c.critical_incidents ? 'critical' : '' }) +
      U.kpiCard({ label: 'Offene Incidents', value: num(c.open_incidents), foot: 'im Bearbeitungsprozess', accent: '#ff9f43', nav: 'incidents' }) +
      U.kpiCard({ label: 'Security Alerts heute', value: num(today), foot: num(c.new_alerts) + ' neue Alarme', accent: '#a98bff', nav: 'alarms', spark: spark(d.alert_trend.map(x => x.count)) }) +
      U.kpiCard({ label: 'Verarbeitete Events', value: num(c.events_total), foot: num(c.events_30d) + ' / 30 Tage', accent: '#35d8ff', nav: 'explorer', spark: spark(d.event_trend.map(x => x.count)) }) +
      U.kpiCard({ label: 'Überwachte Systeme', value: num(c.assets), foot: num(c.endpoints) + ' Endpoints · ' + num(d.network.devices) + ' Netzwerkgeräte', accent: '#4b8dff', nav: 'endpoints' }) +
      U.kpiCard({ label: 'Aktive Datenquellen', value: c.sources_connected + '/' + c.sources_total, foot: 'nur verbundene Quellen zählen', accent: '#2ecc71', nav: 'sources', status: c.sources_connected ? 'normal' : 'warning' }) +
      U.kpiCard({ label: 'Systemverfügbarkeit', value: availability, foot: 'Betrieb, nicht Alarm-/Incidentlast', accent: (S.health && (S.health.availability || S.health.status) === 'critical') ? '#ff4d6a' : '#2ecc71', status: S.health ? (S.health.availability || S.health.status) : 'warning' }) +
      '</div>' +
      '<div style="margin-top:14px">' + healthPanel() + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Live Event Stream', streamToolbar() + '<span class="pill" id="stream-count">–</span>' +
        '<div id="stream-feed" class="live-feed" style="margin-top:10px">' + loading() + '</div>',
        '<span class="panel-sub">Echtzeit aus Pipeline + WebSocket</span>') +
      panel('Incident Overview', incidents,
        '<span class="panel-sub">Top 8 nach Erkennungszeit</span>') + '</div>' +
      '<div style="margin-top:14px">' + panel('Threat Activity', threat +
        '<div style="margin-top:12px">' + table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Schwere', r: r => sev(r.severity) },
          { t: 'Alarm', r: r => esc(r.title) }, { t: 'Status', r: r => statusBadge(r.status) }
        ], d.recent_alerts, { empty: 'Keine Alarme – keine Erkennung ausgelöst' }) + '</div>') + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Data Source Health', sources,
        '<span class="panel-sub">Nicht verbunden = nicht verbunden</span>') +
      panel('SOC Activity', activity +
        '<div style="margin-top:10px"><button class="btn small" data-nav="audit">Vollständiger Audit Trail</button></div>',
        '<span class="panel-sub">Benutzeraktionen aus audit_log</span>') + '</div>';

    try { await loadStream(); } catch (e) {
      const node = $('#stream-feed');
      if (node) node.innerHTML = errorState(e.message);
    }
  };

  VIEWS.live = async function () {
    await loadStream();
    $('#main').innerHTML = '<div class="view-head"><div><h1>Live Monitoring</h1>' +
      '<div class="sub">Echtzeit-Ereignisse aus der Event-Pipeline. <span id="live-state" class="live-indicator' +
      (S.wsConnected ? '' : ' off') + '"></span> <span id="live-socket-text">' +
      (S.wsConnected ? 'WebSocket verbunden' : 'WebSocket getrennt') + '</span></div></div><div class="spacer"></div>' +
      '<button class="btn" data-act="toggle-live">' + (S.paused ? 'Fortsetzen' : 'Pause') + '</button>' +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      panel('Ereignisstrom', streamToolbar() + '<span class="pill" id="stream-count">–</span>' +
        '<div id="live-feed" class="live-feed" style="margin-top:10px"></div>');
    renderLiveFeed();
  };

  function renderLiveFeed() {
    const node = $('#live-feed');
    if (!node) return;
    if (S.paused) {
      node.innerHTML = empty('Live-Anzeige pausiert – neue Ereignisse werden weiter gepuffert');
      return;
    }
    const mode = S.filters.stream_sort || 'new';
    const rows = S.feed.slice().sort((a, b) => {
      const ta = String(a.ts || ''), tb = String(b.ts || '');
      if (mode === 'old') return ta.localeCompare(tb);
      if (mode === 'sev') return (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || tb.localeCompare(ta);
      return tb.localeCompare(ta);
    }).slice(0, 60);
    node.innerHTML = rows.length ? rows.map(x =>
      '<div class="feed-row" data-event="' + esc(x.id) + '"><span class="ts">' + esc(short(x.ts)) + '</span>' +
      sev(x.severity) + '<span class="msg" title="' + esc(x.title) + '">' + esc(x.title) +
      (x.is_demo ? ' <span class="badge new">DEMODATEN</span>' : '') + '</span>' +
      '<span class="dim">' + esc(x.src_ip || x.source || '–') + '</span></div>').join('') :
      empty('Keine passenden Live-Ereignisse');
    const count = $('#stream-count');
    if (count) count.textContent = S.streamTotal + ' Treffer gesamt · ' + rows.length + ' angezeigt';
    setLiveIndicator(S.wsConnected);
    const txt = $('#live-socket-text');
    if (txt) txt.textContent = S.wsConnected ? 'WebSocket verbunden' : 'WebSocket getrennt';
  }

  // ---------- PHASE 5: LIVE-VIEWS ----------

  function liveBadge(value) {
    const v = String(value == null || value === '' ? 'unbekannt' : value).toLowerCase();
    const good = ['connected', 'healthy', 'ok', 'normal', 'active', 'enabled', 'online', 'complete', 'connected'];
    const warn = ['degraded', 'warning', 'connecting', 'no_data', 'incomplete_config', 'disconnected', 'stale', 'in_progress'];
    const bad = ['error', 'critical', 'failed', 'offline', 'disabled', 'dead', 'invalid'];
    const cls = good.indexOf(v) >= 0 ? 'low' : warn.indexOf(v) >= 0 ? 'high' : bad.indexOf(v) >= 0 ? 'critical' : '';
    return '<span class="badge ' + cls + '">' + esc(v.replace(/_/g, ' ')) + '</span>';
  }

  function liveError(node, e) {
    if (node) node.innerHTML = errorState('API-Daten nicht verfügbar: ' + e.message);
  }

  function detailItems(pairs) {
    return '<div class="detail-grid">' + pairs.map(p =>
      '<div class="detail-item"><span>' + esc(p[0]) + '</span><b>' +
      (p[1] == null || p[1] === '' ? '–' : p[1]) + '</b></div>').join('') + '</div>';
  }

  function renderCollectorHint() {
    const node = $('#collector-hint');
    const m = S.liveCollectorNotice;
    if (!node || !m) return;
    node.innerHTML = '<div class="notice info">WebSocket-Hinweis: Collector <span class="mono">' +
      esc(m.id || '–') + '</span> meldete ' + liveBadge(m.status) + ' um ' + esc(short(m.ts)) +
      '. Status und Kennzahlen stammen weiterhin aus /api/live/collectors.</div>';
  }

  function renderCommandKpis(m) {
    const node = $('#command-kpis');
    if (!node || !m) return;
    const kpis = [
      ['Events / Sekunde', num(m.events_per_second), m.events_per_second_basis || 'aus Events der letzten Minute', '#35d8ff'],
      ['Events / Minute', num(m.events_per_minute), 'letzte 60 Sekunden', '#4b8dff'],
      ['Events / Stunde', num(m.events_per_hour), 'letzte 60 Minuten', '#a98bff'],
      ['Verarbeitet', num(m.processed_events), 'durch die Pipeline', '#2ecc71'],
      ['Fehlerhaft', num(m.failed_events_hour), 'letzte Stunde', '#ff9f43'],
      ['Verworfen', num(m.dropped_events_hour), 'ungültig oder dead', '#ff4d6a'],
      ['Wartend', num(m.waiting_events), 'Queue-Backlog', '#f2c94c'],
      ['Erkannte Ereignisse', num(m.detected_events_hour), 'Alerts + Korrelationen / h', '#a98bff'],
      ['Neue Alerts', num(m.new_alerts), 'Status „neu“', '#ff9f43'],
      ['Kritische Meldungen', num(m.critical_alerts), 'offene kritische Alarme', '#ff4d6a'],
      ['Aktive Incidents', num(m.active_incidents), 'nicht gelöst', '#ff4d6a']
    ];
    node.innerHTML = '<div class="grid kpi">' + kpis.map(k => card(k[0], k[1], esc(k[2]), k[3])).join('') + '</div>' +
      (m.data_available ? '' : '<div class="notice">Keine Ereignisse und keine verarbeiteten Datensätze vorhanden – ' +
        'die Kennzahlen sind echte Nullwerte, keine Beispieldaten.</div>');
  }

  function renderCommandTrends(m) {
    const node = $('#command-trends');
    if (!node || !m) return;
    const sev = Object.keys(m.events_by_severity || {}).map(k => ({
      label: k, value: m.events_by_severity[k], color: { critical: '#ff4d6a', high: '#ff9f43',
        medium: '#f2c94c', low: '#4b8dff', info: '#2ecc71' }[k], filterKey: 'severity', filterValue: k
    }));
    const types = (m.top_event_types || []).map(x => ({ label: x.event_type, value: x.n, color: '#a98bff' }));
    node.innerHTML = '<div class="grid two">' +
      panel('Schweregrade (24 h)', C.donut && sev.length ? C.donut(sev) :
        empty('Keine Ereignisse mit Schweregrad im Zeitraum')) +
      panel('Häufigste Ereignistypen (24 h)', C.bars && types.length ? C.bars(types) :
        empty('Keine Ereignistypen im Zeitraum')) + '</div>';
  }

  function renderCommandInfra(i, m) {
    const node = $('#command-infra');
    if (!node || !i) return;
    const q = i.queue || {};
    const w = i.worker || {};
    const ws = i.websocket || {};
    const facts = detailItems([
      ['Datenbank', liveBadge(i.database), true],
      ['Pipeline', liveBadge(i.pipeline), true],
      ['Worker', (w.alive ? liveBadge('connected') : liveBadge('error')) + ' · letzter Heartbeat ' +
        esc(short(w.last_seen)), true],
      ['WebSocket', esc((ws.clients == null ? '–' : ws.clients) + ' Clients · bound=' +
        (ws.bound ? 'ja' : 'nein'))],
      ['Queue / Backlog', esc(num(q.pending) + ' wartend / ' + num(q.max_depth) + ' Kapazität')],
      ['Verarbeitungslatenz', i.processing_latency_ms == null ? '–' : esc(i.processing_latency_ms + ' ms')],
      ['Fehlerrate (1 h)', esc(i.error_rate_hour_percent + ' %')],
      ['Letzter Empfang', esc(short(i.last_source_receive || (m && m.last_event_received_at)))],
      ['Quellen / Collector', esc((i.sources || []).length + ' Quellen · ' + (i.collectors || []).length + ' Collector')]
    ]);
    const sources = table([
      { t: 'Quelle', r: r => esc(r.name || r.id) }, { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Events', num: true, r: r => num(r.event_count) },
      { t: 'Letzter Empfang', ts: true, r: r => short(r.last_success) },
      { t: 'Fehler', r: r => esc(r.last_error || '–') }
    ], i.sources, { empty: 'Keine Datenquellen aus der API gemeldet' });
    const collectors = table([
      { t: 'Collector', r: r => esc(r.name || r.id) }, { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Events', num: true, r: r => num(r.events_total) },
      { t: 'Letzter Kontakt', ts: true, r: r => short(r.last_contact) }
    ], i.collectors, { empty: 'Keine Collector registriert' });
    const missing = (m && m.missing_sources || []).map(x =>
      '<span class="badge high">' + esc(x.name || x.id) + ': ' + esc(x.reason) + '</span>').join(' ');
    node.innerHTML = facts + '<div class="grid two" style="margin-top:12px">' +
      panel('Datenquellen', sources) + panel('Collector', collectors) + '</div>' +
      (missing ? '<div class="tagline" style="margin-top:10px">' + missing + '</div>' : '');
  }

  async function loadCommand() {
    const seq = S.routeSeq;
    const results = await Promise.allSettled([
      api('/api/live/metrics'),
      can('system.view') ? api('/api/live/infrastructure') :
        Promise.reject(new Error('Berechtigung system.view für Infrastruktur fehlt'))
    ]);
    if (seq !== S.routeSeq) return;
    const m = results[0].status === 'fulfilled' ? results[0].value : null;
    const i = results[1].status === 'fulfilled' ? results[1].value : null;
    if (m) { S.liveMetrics = m; S.liveData.command.metrics = m; renderCommandKpis(m); renderCommandTrends(m); }
    else liveError($('#command-kpis'), results[0].reason);
    if (i) { S.liveData.command.infra = i; renderCommandInfra(i, m); }
    else liveError($('#command-infra'), results[1].reason);
    setLiveIndicator(S.wsConnected);
  }

  VIEWS.command = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>SOC Command Center</h1>' +
      '<div class="sub">Live-Kennzahlen aus /api/live/metrics und Infrastrukturstatus aus ' +
      '/api/live/infrastructure. <span id="live-state" class="live-indicator' +
      (S.wsConnected ? '' : ' off') + '"></span></div></div><div class="spacer"></div>' +
      '<button class="btn" data-nav="monitoring">Live Monitoring</button>' +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      '<div id="command-kpis">' + loading() + '</div>' +
      '<div id="command-trends" style="margin-top:14px">' + loading() + '</div>' +
      '<div id="command-infra" style="margin-top:14px">' + loading() + '</div>' +
      '<div class="notice info" style="margin-top:12px">Aktualisierung alle 7 Sekunden aus den Live-APIs – ' +
      'keine Demo- oder Platzhalterwerte.</div>';
    S.viewRefresh = loadCommand;
    await loadCommand();
  };

  function renderMonitoringKpis(m) {
    const node = $('#monitoring-kpis');
    if (!node || !m) return;
    const kpis = [
      ['Events / Sekunde', num(m.events_per_second), m.events_per_second_basis || '', '#35d8ff'],
      ['Events / Minute', num(m.events_per_minute), 'letzte Minute', '#4b8dff'],
      ['Verarbeitungslatenz', m.processing_latency_ms == null ? '–' : num(m.processing_latency_ms) + ' ms',
        'aus verarbeiteten Rohdaten', '#a98bff'],
      ['Fehlerrate', num(m.error_rate_hour_percent) + ' %', 'letzte Stunde', '#ff9f43'],
      ['Backlog', num(m.waiting_events), 'wartende Ereignisse', '#f2c94c'],
      ['Letzter Empfang', esc(short(m.last_source_success)), 'letzte Quelle', '#2ecc71']
    ];
    node.innerHTML = '<div class="grid kpi">' + kpis.map(k => card(k[0], k[1], esc(k[2]), k[3])).join('') + '</div>';
  }

  function renderMonitoringInfra(i) {
    const node = $('#monitoring-infra');
    if (!node || !i) return;
    const q = i.queue || {};
    const w = i.worker || {};
    const ws = i.websocket || {};
    const sources = table([
      { t: 'Quelle', r: r => esc(r.name || r.id) }, { t: 'Typ', r: r => esc(r.type || '–') },
      { t: 'Status', r: r => liveBadge(r.status) }, { t: 'Enabled', r: r => r.enabled ? 'ja' : 'nein' },
      { t: 'Events', num: true, r: r => num(r.event_count) },
      { t: 'Letzter Empfang', ts: true, r: r => short(r.last_success) },
      { t: 'Fehler', r: r => esc(r.last_error || '–') }
    ], i.sources, { empty: 'Keine Quellen aus /api/live/infrastructure' });
    const collectors = table([
      { t: 'Collector', r: r => esc(r.name || r.id) }, { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Letzter Kontakt', ts: true, r: r => short(r.last_contact) },
      { t: 'Events', num: true, r: r => num(r.events_total) },
      { t: 'Fehler', num: true, r: r => num(r.error_count) }
    ], i.collectors, { empty: 'Keine Collector registriert' });
    node.innerHTML = detailItems([
      ['Datenbank', liveBadge(i.database), true], ['Pipeline', liveBadge(i.pipeline), true],
      ['Worker', (w.alive ? liveBadge('connected') : liveBadge('error')) +
        ' · Heartbeat ' + esc(short(w.last_seen)), true],
      ['WebSocket', esc((ws.clients == null ? '–' : ws.clients) + ' Clients')],
      ['Queue', esc(num(q.pending) + ' / ' + num(q.max_depth))],
      ['Backlog', num(i.backlog)],
      ['Latenz', i.processing_latency_ms == null ? '–' : esc(i.processing_latency_ms + ' ms')],
      ['Fehlerrate', esc(i.error_rate_hour_percent + ' %')],
      ['Generiert', esc(short(i.generated_at))]
    ]) + '<div class="grid two" style="margin-top:12px">' +
      panel('Quellen', sources) + panel('Collector', collectors) + '</div>';
  }

  function renderMonitoringHealth(d) {
    const node = $('#monitoring-health');
    if (!node) return;
    const items = (d && d.items || []);
    node.innerHTML = items.length ? table([
      { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Titel', r: r => esc(r.title) },
      { t: 'Entität', r: r => esc((r.entity_type || '') + (r.entity_id ? '/' + r.entity_id : '') || '–') },
      { t: 'Zeit', ts: true, r: r => short(r.created_at) },
      { t: 'Detail', r: r => esc(r.detail || '–') }
    ], items, { empty: 'Keine offenen Ingestion-Warnungen' }) :
      empty('Keine offenen Ingestion-Health-Warnungen aus /api/live/health');
  }

  async function loadMonitoring() {
    const seq = S.routeSeq;
    const results = await Promise.allSettled([
      api('/api/live/infrastructure'),
      api('/api/live/metrics'),
      api('/api/live/health?status=open&limit=50')
    ]);
    if (seq !== S.routeSeq) return;
    const i = results[0].status === 'fulfilled' ? results[0].value : null;
    const m = results[1].status === 'fulfilled' ? results[1].value : null;
    const h = results[2].status === 'fulfilled' ? results[2].value : null;
    if (i) { S.liveData.monitoring.infra = i; renderMonitoringInfra(i); } else liveError($('#monitoring-infra'), results[0].reason);
    if (m) { S.liveMetrics = m; S.liveData.monitoring.metrics = m; renderMonitoringKpis(m); } else liveError($('#monitoring-kpis'), results[1].reason);
    if (h) { S.liveData.monitoring.health = h; renderMonitoringHealth(h); } else liveError($('#monitoring-health'), results[2].reason);
    setLiveIndicator(S.wsConnected);
  }

  VIEWS.monitoring = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>Live Monitoring</h1>' +
      '<div class="sub">Infrastruktur, Ingestion-Pipeline und offene technische Warnungen – ' +
      'ausschließlich aus den Live-APIs. <span id="live-state" class="live-indicator' +
      (S.wsConnected ? '' : ' off') + '"></span></div></div><div class="spacer"></div>' +
      '<button class="btn" data-nav="health">Ingestion Health</button>' +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      '<div id="monitoring-kpis">' + loading() + '</div>' +
      '<div id="monitoring-infra" style="margin-top:14px">' + loading() + '</div>' +
      '<div style="margin-top:14px">' + panel('Offene Ingestion-Health-Warnungen',
        '<div id="monitoring-health">' + loading() + '</div>',
        '<button class="btn small" data-nav="health">Alle Warnungen</button>') + '</div>' +
      '<div class="notice info" style="margin-top:12px">Auto-Refresh alle 7 Sekunden; ' +
      'WebSocket-Nachrichten aktualisieren die KPIs zusätzlich.</div>';
    S.viewRefresh = loadMonitoring;
    await loadMonitoring();
  };

  // ---------- SECURITY OPERATIONS ----------

  VIEWS.alarms = async function () {
    S.filters = Object.assign({ status: 'new' }, S.filters);
    const [d, groups] = await Promise.all([
      api('/api/alerts?' + query(['severity', 'status', 'q'])),
      api('/api/alerts/groups').catch(() => ({ items: [] }))
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Alarmzentrale</h1><div class="sub">' +
      d.total + ' Alarme aus Detection Rules und Korrelationen. Dedup, Suppression, False Positive und Eskalation werden pro Alarm protokolliert.</div></div></div>' +
      toolbar([
        { key: 'q', label: 'Suche', placeholder: 'Alarm suchen …' },
        { key: 'status', label: 'Status', type: 'select', options: [['', 'Alle Status'], ['new', 'Neu'], ['acknowledged', 'Bestätigt'], ['in_progress', 'In Bearbeitung'], ['resolved', 'Gelöst']] },
        { key: 'severity', label: 'Schwere', type: 'select', options: [['', 'Alle Schweregrade'], ['critical', 'Kritisch'], ['high', 'Hoch'], ['medium', 'Mittel'], ['low', 'Niedrig']] }
      ]) +
      '<div style="margin-top:12px">' + panel('Gruppierte Alarme (echte Dedup-Schlüssel)', table([
        { t: 'Regel', r: r => esc(r.rule_id || '–') }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Gruppe', r: r => '<span class="mono dim">' + esc(r.group_key || r.dedup_key || '–') + '</span>' },
        { t: 'Alarme', r: r => num(r.count) }, { t: 'Vorfälle', r: r => num(r.occurrences) },
        { t: 'Priorität', r: r => num(r.max_priority) }
      ], groups.items, { empty: 'Keine Alarmgruppen' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('Security Alerts', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'ID', r: r => esc(r.alert_uid) },
        { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Regel', r: r => esc(r.rule_id) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Priorität', r: r => num(r.priority) }, { t: 'Vorfälle', r: r => num(r.occurrences) },
        { t: 'False Positive', r: r => r.false_positive ? '<span class="badge">ja</span>' : 'nein' },
        { t: 'Zugewiesen', r: r => esc(r.assignee || '–') },
        { t: 'Aktion', r: r => can('alerts.manage') ?
          '<div class="row-actions"><button class="btn small" data-alert-ack="' + r.id + '">Bestätigen</button>' +
          '<button class="btn small" data-alert-assign="' + r.id + '">Zuweisen</button>' +
          '<button class="btn small good" data-alert-resolve="' + r.id + '">Lösen</button>' +
          '<button class="btn small" data-alert-action="suppress" data-id="' + r.id + '">Stummschalten</button>' +
          '<button class="btn small" data-alert-action="escalate" data-id="' + r.id + '">Eskalieren</button>' +
          '<button class="btn small" data-alert-action="false-positive" data-id="' + r.id + '">False Positive</button></div>' : '–' }
      ], d.items, { empty: 'Keine Alarme – keine Erkennung ausgelöst' })) + '</div>';
  };

  VIEWS.incidents = async function () {
    const d = await api('/api/incidents?' + query(['inc_status', 'inc_sev', 'inc_q']));
    $('#main').innerHTML = '<div class="view-head"><div><h1>Incident Management</h1>' +
      '<div class="sub">Vollständiger Lebenszyklus mit Status, Zuweisung, Beweisen und Abschlussbericht.</div></div>' +
      '<div class="spacer"></div>' +
      (can('incidents.create') ? '<button class="btn primary" data-act="new-incident">Neuer Incident</button>' : '') + '</div>' +
      toolbar([
        { key: 'inc_q', label: 'Suche', placeholder: 'Incident suchen …' },
        { key: 'inc_status', label: 'Status', type: 'select', options: [['', 'Alle Status']].concat(d.statuses.map(x => [x, x])) },
        { key: 'inc_sev', label: 'Schwere', type: 'select', options: [['', 'Alle Schweregrade'], ['critical', 'Kritisch'], ['high', 'Hoch'], ['medium', 'Mittel'], ['low', 'Niedrig']] }
      ]) +
      panel('Incidents', table([
        { t: 'ID', r: r => '<a href="#incidents/' + r.id + '" data-incident="' + r.id + '">' + esc(r.incident_uid) + '</a>' },
        { t: 'Erkannt', ts: true, r: r => short(r.detected_at) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Analyst', r: r => esc(r.assigned_to || '–') }, { t: 'Systeme', r: r => esc(r.systems || '–') }
      ], d.items, { empty: 'Keine Incidents – keine Erkennung oder manuelle Anlage' }));
  };

  // Phase 6 – Alarmzentrale mit nachvollziehbarer Priorisierung
  VIEWS.alarms = async function () {
    const [stats, alerts, filters] = await Promise.all([
      api('/api/center/stats'),
      api('/api/center/alerts?' + query(['q', 'severity', 'priority', 'alert_status'])),
      can('saved_filters.manage') ? api('/api/center/saved-filters') : Promise.resolve({ items: [] })
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Alarmzentrale</h1><div class="sub">' +
      'Zentrale Priorisierung P1–P4 mit Begründung, Filterung und vollständiger Historie. ' +
      'Kennzahlen stammen ausschließlich aus der Datenbank.</div></div></div>' +
      '<div class="grid four">' +
      card('Alarme (24 h)', num(stats.alerts_24h)) + card('Offene Incidents', num(stats.open_incidents)) +
      card('SLA-Verletzungen', num(stats.sla_breaches)) +
      card('Gefilterte Alarme', num(alerts.total)) + '</div>' +
      toolbar([
        { key: 'q', label: 'Suche', placeholder: 'Titel, Beschreibung, UID …' },
        { key: 'severity', label: 'Schwere', type: 'select', options: [['', 'Alle'], ['critical', 'Kritisch'], ['high', 'Hoch'], ['medium', 'Mittel'], ['low', 'Niedrig']] },
        { key: 'priority', label: 'Priorität', type: 'select', options: [['', 'Alle'], ['P1', 'P1'], ['P2', 'P2'], ['P3', 'P3'], ['P4', 'P4']] },
        { key: 'alert_status', label: 'Status', type: 'select', options: [['', 'Alle'], ['new', 'Neu'], ['acknowledged', 'Bestätigt'], ['in_progress', 'In Bearbeitung'], ['resolved', 'Gelöst']] }
      ]) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Priorisierung nach Schweregrad', table([
        { t: 'Priorität', r: r => esc(r.priority_code || '–') }, { t: 'Alarme', r: r => num(r.n) }
      ], stats.by_priority, { empty: 'Keine priorisierten Alarme' })) +
      panel('Gespeicherte Filter', table([
        { t: 'Ansicht', r: r => esc(r.view) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Zuletzt geändert', ts: true, r: r => short(r.updated_at) }
      ], filters.items, { empty: 'Keine gespeicherten Filter' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('Alarme', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'UID', r: r => esc(r.alert_uid) },
        { t: 'Priorität', r: r => esc(r.priority_code || '–') }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Quelle', r: r => esc(r.source || '–') }, { t: 'Host', r: r => esc(r.host_name || '–') },
        { t: 'Incident', r: r => esc(r.incident_uid || '–') },
        { t: 'Begründung', r: r => can('alerts.view') ? '<button class="btn small" data-cent-priority="' + r.id + '">Anzeigen</button>' : '–' },
        { t: 'Priorität setzen', r: r => can('alerts.prioritize') ? '<button class="btn small" data-cent-priority-set="' + r.id + '">Ändern</button>' : '–' }
      ], alerts.items, { empty: 'Keine Alarme für diese Filter' })) + '</div>';
  };

  VIEWS.tasks = async function () {
    const d = await api('/api/incident-workflow/tasks');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Aufgaben</h1><div class="sub">' +
      'Maßnahmen und Aufgaben aus dem Incident-Workflow. Abschluss wird auditiert.</div></div></div>' +
      panel('Aufgaben', table([
        { t: 'Incident', r: r => '<a href="#incidents/' + r.incident_id + '" data-incident="' + r.incident_id + '">' + esc(r.incident_uid) + '</a>' },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Priorität', r: r => esc(r.priority) },
        { t: 'Zugewiesen', r: r => esc(r.assigned_to || '–') }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Fällig', ts: true, r: r => r.due_at ? short(r.due_at) : '–' },
        { t: 'Aktion', r: r => can('incidents.tasks') && r.status !== 'done' ? '<button class="btn small good" data-task-done="' + r.id + '">Abschließen</button>' : '–' }
      ], d.items, { empty: 'Keine Aufgaben erfasst' }));
  };

  VIEWS.escalations = async function () {
    const d = await api('/api/incident-workflow/escalations');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Eskalationen</h1><div class="sub">' +
      'Jede Eskalation ist mit Auslöser, Stufe und Begründung dokumentiert.</div></div></div>' +
      panel('Eskalationsprotokoll', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Incident', r: r => esc(r.incident_uid) },
        { t: 'Stufe', r: r => num(r.level) }, { t: 'Auslöser', r: r => esc(r.trigger_type || '–') },
        { t: 'Begründung', r: r => esc(r.reason || '–') }, { t: 'Ausgelöst von', r: r => esc(r.actor || 'system') }
      ], d.items, { empty: 'Keine Eskalationen erfasst' }));
  };

  VIEWS.sla = async function () {
    const [d, policies] = await Promise.all([
      api('/api/sla/overview'), api('/api/sla/policies')
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>SLA-Übersicht</h1><div class="sub">' +
      'Reaktions-, Bearbeitungs- und Lösungsfristen getrennt überwacht. Pausen und Eskalationen sind begründet und protokolliert.</div></div></div>' +
      '<div class="grid two">' +
      panel('SLA-Richtlinien', table([
        { t: 'Priorität', r: r => esc(r.priority_code) },
        { t: 'Reaktion', r: r => num(r.first_response_minutes) + ' min' },
        { t: 'Bearbeitung', r: r => num(r.work_target_minutes) + ' min' },
        { t: 'Lösung', r: r => num(r.resolution_minutes) + ' min' },
        { t: 'Zeitzone', r: r => esc(r.timezone || '–') }
      ], policies.items, { empty: 'Keine SLA-Richtlinien' })) +
      panel('Statusverteilung', table([
        { t: 'Status', r: r => statusBadge(r.state) }, { t: 'Anzahl', r: r => num(r.n) }
      ], d.summary, { empty: 'Keine SLA-Daten' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('SLA je Incident', table([
        { t: 'Incident', r: r => '<a href="#incidents/' + r.incident_id + '" data-incident="' + r.incident_id + '">' + esc(r.incident_uid) + '</a>' },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => statusBadge(r.state) },
        { t: 'Reaktion fällig', ts: true, r: r => r.first_response_due ? short(r.first_response_due) : '–' },
        { t: 'Lösung fällig', ts: true, r: r => r.resolution_due ? short(r.resolution_due) : '–' },
        { t: 'Pausiert', r: r => r.paused_minutes ? num(r.paused_minutes) + ' min' : 'nein' },
        { t: 'Eskalationsstufe', r: r => num(r.escalation_level || 0) }
      ], d.items, { empty: 'Keine aktiven SLA-Zeitdaemon' })) + '</div>';
  };

  VIEWS.notifications = async function () {
    const [list, rules, settings] = await Promise.all([
      api('/api/notification-center/notifications'),
      api('/api/notification-center/rules'),
      api('/api/notification-center/settings')
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Benachrichtigungen</h1><div class="sub">' +
      'Regelbasierte Benachrichtigungen mit Dedup, Zustellprotokoll und persönlichen Einstellungen.</div></div></div>' +
      '<div class="grid two">' +
      panel('Persönliche Einstellungen', '<div class="detail-grid">' +
        '<div class="detail-item"><span>In-App</span><b>' + (settings.in_app ? 'aktiv' : 'inaktiv') + '</b></div>' +
        '<div class="detail-item"><span>E-Mail</span><b>' + (settings.email ? 'aktiv' : 'inaktiv') + '</b></div></div>' +
        (can('notifications.view') ? '<button class="btn small" data-mact="notification-settings-toggle" style="margin-top:10px">Einstellungen ändern</button>' : '')) +
      panel('Regeln', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.event_type) },
        { t: 'Priorität', r: r => esc(r.priority_code || 'alle') }, { t: 'Aktiv', r: r => r.active ? 'ja' : 'nein' }
      ], rules.items, { empty: 'Keine Benachrichtigungsregeln' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('Benachrichtigungen', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Priorität', r: r => sev(r.priority) }, { t: 'Empfänger', r: r => esc(r.recipient) },
        { t: 'Referenz', r: r => esc(r.ref_type + (r.ref_id ? '/' + r.ref_id : '')) },
        { t: 'Gelesen', r: r => r.gelesen ? 'ja' : 'nein' }
      ], list.items, { empty: 'Keine Benachrichtigungen vorhanden' })) + '</div>';
  };

  VIEWS['incident-reports'] = async function () {
    const d = await api('/api/incident-reports/');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Incident-Berichte</h1><div class="sub">' +
      'PDF-, CSV- und JSON-Exporte mit Prüfsumme und Auditprotokoll. Exporte benötigen reports.export.</div></div></div>' +
      panel('Exporthistorie', table([
        { t: 'Zeit', ts: true, r: r => short(r.created_at) },
        { t: 'Incident', r: r => '<a href="#incidents/' + r.incident_id + '" data-incident="' + r.incident_id + '">' + esc(r.incident_uid) + '</a>' },
        { t: 'Format', r: r => esc(r.format.toUpperCase()) }, { t: 'Erstellt von', r: r => esc(r.created_by) },
        { t: 'Größe', r: r => num(r.size_bytes) + ' Bytes' },
        { t: 'SHA-256', r: r => '<span class="mono dim">' + esc((r.sha256 || '').slice(0, 16)) + '…</span>' },
        { t: 'Erneut exportieren', r: r => can('reports.export') ? '<button class="btn small" data-report-export="' + r.incident_id + '">' + esc(r.format.toUpperCase()) + '</button>' : '–' }
      ], d.items, { empty: 'Noch keine Berichte exportiert' }));
  };

  // Phase 11 – Intelligence & Risk Center. Alle Werte stammen aus eigenen
  // Tabellen; nicht verfügbare Daten werden als unbekannt ausgewiesen.
  const INTEL_ACTIONS = {
    recalculate: ['/api/intelligence/recalculate', 'Neuberechnung aus aktuellen SOC-Daten ausgeführt'],
    'feed-refresh': ['/api/intelligence/feed/refresh', 'Intelligence Feed aktualisiert'],
    'correlations-run': ['/api/intelligence/correlations/run?window_minutes=1440', 'Korrelationen ausgeführt'],
    'mitre-refresh': ['/api/intelligence/mitre/refresh', 'MITRE-Abdeckung aktualisiert'],
    'recs-refresh': ['/api/intelligence/recommendations/refresh', 'Empfehlungen erzeugt']
  };
  async function handleIntelAction(act, btn) {
    if (INTEL_ACTIONS[act]) {
      const [path, message] = INTEL_ACTIONS[act];
      try { await api(path, { method: 'POST' }); toast(message, 'ok'); }
      catch (e) { toast(e.message, 'err'); }
      await route();
      return;
    }
    if (act === 'new-case') {
      if (!can('risk_case.create')) return toast('Keine Berechtigung zum Anlegen von Risk Cases', 'err');
      return openModal(modalHead('Neuer Risk Case', 'Manuelle Risikoerfassung mit Audit') +
        '<div class="form-grid"><div><label>Titel</label><input id="rc-title" placeholder="Kurzbezeichnung"></div>' +
        '<div><label>Owner</label><input id="rc-owner" placeholder="Verantwortlich"></div>' +
        '<div><label>Priorität</label><select id="rc-priority"><option>Zeitnah</option><option>Sofort handeln</option>' +
        '<option>Hohe Priorität</option><option>Beobachten</option></select></div>' +
        '<div><label>Fällig (optional)</label><input id="rc-due" placeholder="2027-01-01"></div></div>' +
        '<div style="margin-top:8px"><label>Beschreibung</label><textarea id="rc-desc"></textarea></div>' +
        '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="rc-create">Risk Case anlegen</button></div>');
    }
  }

  VIEWS.intelligence = async function () {
    const [dash, score, posture, feed, corr, recs, mitre, cfg] = await Promise.all([
      api('/api/intelligence/dashboard'), api('/api/intelligence/score'),
      api('/api/intelligence/posture'),
      api('/api/intelligence/feed?' + query(['intel_severity', 'intel_category'])),
      api('/api/intelligence/correlations?limit=50'),
      api('/api/intelligence/recommendations?limit=50'),
      api('/api/intelligence/mitre/coverage'),
      api('/api/intelligence/config')
    ]);
    const scoreText = score.available ? num(score.score) + '/100' : 'nicht berechnet';
    $('#main').innerHTML = '<div class="view-head"><div><h1>Intelligence Center</h1><div class="sub">' +
      'Bewertungen aus echten SOC-Daten mit Faktoren, Quellen, Datenqualität und Einschränkungen. ' +
      'Fehlende Daten werden nicht als sicher gewertet.</div></div>' +
      (can('intelligence.manage') ? '<button class="btn primary" data-intel-act="recalculate">Neu berechnen</button>' : '') + '</div>' +
      '<div class="grid four">' +
      card('Security Score', scoreText, score.available ? short(score.ts) + ' · ' + esc(score.grade) : 'keine Berechnung', '--cyan') +
      card('Kritische Incidents', num(dash.critical_incidents), 'offen', '--red') +
      card('Kritische Schwachstellen', num(dash.critical_vulnerabilities), 'offen', '--orange') +
      card('Datenqualität', score.available ? num(score.data_quality) + '%' : 'unbekannt', 'Score-Aussagekraft') + '</div>' +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Security Posture', table([
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Score', r: r => num(r.score) },
        { t: 'Stufe', r: r => esc(r.level) }, { t: 'Trend', r: r => esc(r.trend) },
        { t: 'Datenqualität', r: r => num(r.data_quality) + '%' }
      ], posture.items, { empty: 'Keine Posture-Bewertung vorhanden' })) +
      panel('Settings & Modelle', (can('intelligence.manage') ? '<div class="row-actions">' +
        '<button class="btn small" data-intel-act="feed-refresh">Feed</button>' +
        '<button class="btn small" data-intel-act="correlations-run">Korrelationen</button>' +
        '<button class="btn small" data-intel-act="mitre-refresh">MITRE</button>' +
        '<button class="btn small" data-intel-act="recs-refresh">Empfehlungen</button></div>' : '') +
        table([{ t: 'Parameter', r: r => esc(r.key) }, { t: 'Wert', r: r => esc(r.value) },
          { t: 'Ändern', r: r => can('risk_config.manage') ?
            '<button class="btn small" data-intel-config="' + esc(r.key) + '">Ändern</button>' : '–' }],
        cfg.items, { empty: 'Keine Konfiguration hinterlegt' })) + '</div>' +
      panel('Central Intelligence Feed', toolbar([
        { key: 'intel_severity', label: 'Schwere', type: 'select', options: SEVERITY_OPTIONS },
        { key: 'intel_category', label: 'Kategorie', type: 'select', options: [['', 'Alle'], ['Alert', 'Alert'],
          ['Incident', 'Incident'], ['Schwachstelle', 'Schwachstelle'], ['SOAR', 'SOAR'], ['Datenquelle', 'Datenquelle']] }
      ]) + table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Modul', r: r => esc(r.source_module) },
        { t: 'Referenz', r: r => esc(r.source_ref) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Status', r: r => statusBadge(r.status) }
      ], feed.items, { empty: 'Keine verknüpften Funde in den Quellmodulen' })) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Korrelationen', table([
        { t: 'Regel', r: r => esc(r.rule) }, { t: 'Objekt', r: r => esc(r.source_ref) },
        { t: 'Konfidenz', r: r => esc(r.confidence) },
        { t: 'Signale', r: r => esc((r.evidence && r.evidence.factors || []).join(', ')) }
      ], corr.items, { empty: 'Keine Korrelation mit mehreren Signalen' })) +
      panel('Empfehlungen', table([
        { t: 'Priorität', r: r => esc(r.priority) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Ändern', r: r => can('recommendation.manage') ?
          '<button class="btn small" data-intel-rec="' + r.id + '">Status</button>' : '–' }
      ], recs.items, { empty: 'Keine Empfehlungen aus den Quelldaten' })) + '</div>' +
      panel('MITRE ATT&amp;CK Abdeckung', table([
        { t: 'Technik', r: r => esc(r.code) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Taktik', r: r => esc(r.tactic || '–') }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Regeln', r: r => esc((r.rules || []).join(', ') || '–') }
      ], mitre.items, { empty: 'Keine MITRE-Techniken erfasst' }));
      if (score.available && score.limitations && score.limitations.length) {
        $('#main').innerHTML += panel('Einschränkungen der Bewertung',
          '<ul class="muted">' + score.limitations.map(x => '<li>' + esc(x) + '</li>').join('') + '</ul>');
      }
    };

  VIEWS['risk-cases'] = async function () {
    const d = await api('/api/intelligence/risk-cases?' + query(['case_status']));
    $('#main').innerHTML = '<div class="view-head"><div><h1>Risk Cases</h1><div class="sub">' +
      'Manuelle Risikovorfälle mit Verknüpfungen, Kommentaren, Abschlussbegründung und ' +
      'genehmigungsbedürftiger Risikoakzeptanz.</div></div>' +
      (can('risk_case.create') ? '<button class="btn primary" data-intel-act="new-case">Neuer Risk Case</button>' : '') + '</div>' +
      toolbar([{ key: 'case_status', label: 'Status', type: 'select', options: [['', 'Alle']].concat(
        ['Neu', 'Analyse', 'Maßnahme erforderlich', 'In Bearbeitung', 'Beobachtung', 'Akzeptiert', 'Behoben', 'Geschlossen']
          .map(s => [s, s])) }]) +
      panel('Risk Cases', table([
        { t: 'UID', r: r => esc(r.case_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Priorität', r: r => esc(r.priority) }, { t: 'Owner', r: r => esc(r.owner || '–') },
        { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Angelegt', ts: true, r: r => short(r.ts) },
        { t: 'Detail', r: r => '<button class="btn small" data-intel-case="' + r.id + '">Öffnen</button>' }
      ], d.items, { empty: 'Keine Risk Cases erfasst' }));
  };

  async function openRiskCase(id) {
    try {
      const d = await api('/api/intelligence/risk-cases/' + id);
      window.__riskCase = d.case;
      const c = d.case;
      const editable = can('risk_case.update');
      openModal(modalHead('Risk Case ' + c.case_uid, c.title) +
        '<div class="detail-grid">' + [
          ['Status', c.status], ['Priorität', c.priority], ['Owner', c.owner || '–'],
          ['Fällig', c.due_at ? short(c.due_at) : '–'], ['Angelegt von', c.created_by]
        ].map(([k, v]) => '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        '<p class="muted">' + esc(c.description || 'Keine Beschreibung') + '</p>' +
        (c.closure_reason ? '<div class="notice">Abschluss/ACCEPTANCE: ' + esc(c.closure_reason) + '</div>' : '') +
        (editable ? '<div class="row-actions" style="margin-top:12px">' +
          '<button class="btn small" data-intel-case-act="status" data-id="' + id + '">Status ändern</button>' +
          '<button class="btn small" data-intel-case-act="comment" data-id="' + id + '">Kommentar</button>' +
          '<button class="btn small" data-intel-case-act="link" data-id="' + id + '">Verknüpfung</button>' +
          (can('risk_acceptance.approve') ?
            '<button class="btn small" data-intel-case-act="accept" data-id="' + id + '">Risiko akzeptieren</button>' : '') +
          '</div>' : '') +
        U.tabs(['links', 'actions'], 'links') + '<div id="rc-tab-body"></div>');
      window.__riskCaseDetail = d;
      renderRiskCaseTab('links');
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderRiskCaseTab(tab) {
    const d = window.__riskCaseDetail;
    if (!d) return;
    $$('#inc-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const node = $('#rc-tab-body');
    if (!node) return;
    node.innerHTML = tab === 'links' ? table([
      { t: 'Typ', r: r => esc(r.link_type) }, { t: 'Modul', r: r => esc(r.ref_module) },
      { t: 'Referenz', r: r => esc(r.ref_id) }, { t: 'Hinzugefügt', ts: true, r: r => short(r.added_at) }
    ], d.links, { empty: 'Keine Verknüpfungen' }) : table([
      { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Aktion', r: r => esc(r.action) },
      { t: 'Benutzer', r: r => esc(r.actor) }, { t: 'Detail', r: r => esc(r.detail) }
    ], d.actions, { empty: 'Keine Aktionen protokolliert' });
  }

  VIEWS.executive = async function () {
    const d = await api('/api/intelligence/executive');
    const s = d.security_score || {};
    $('#main').innerHTML = '<div class="view-head"><div><h1>Management Overview</h1><div class="sub">' +
      esc(d.statement) + '</div></div>' +
      (can('reports.export') ? '<div class="row-actions">' +
        ['json', 'csv', 'pdf'].map(f => '<button class="btn small" data-intel-export="' + f + '">' +
          f.toUpperCase() + '</button>').join('') + '</div>' : '') + '</div>' +
      '<div class="grid four">' +
      card('Security Score', s.score == null ? 'unbekannt' : num(s.score) + '/100', esc(s.grade || 'unknown')) +
      card('Posture-Kategorien', num((d.posture || []).length), 'ausgewertet') +
      card('Top-Risiken', num((d.top_risks || []).length), 'Assets mit Bewertung') +
      card('Datenqualität', s.data_quality == null ? 'unbekannt' : num(s.data_quality) + '%', 'Bewertungsgrundlage') + '</div>' +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Security Posture', table([
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Score', r: r => num(r.score) },
        { t: 'Stufe', r: r => esc(r.level) }, { t: 'Trend', r: r => esc(r.trend) }
      ], d.posture, { empty: 'Keine Posture-Daten' })) +
      panel('Top-Risiken', table([
        { t: 'Asset', r: r => esc(r.asset_id) }, { t: 'Score', r: r => num(r.score) },
        { t: 'Stufe', r: r => esc(r.level) }, { t: 'Zeit', ts: true, r: r => short(r.ts) }
      ], d.top_risks, { empty: 'Keine Risikobewertungen' })) + '</div>' +
      panel('Hinweis', '<p class="muted">Kennzahlen sind automatisch aus lokalen SOC-Daten abgeleitet ' +
        'und keine zertifizierte Sicherheitsgarantie. Nicht vorhandene Datenquellen senken die Datenqualität.</p>');
  };

  async function intelCaseAction(act, id) {
    const c = window.__riskCase;
    if (!c) return;
    let body;
    if (act === 'status') {
      const status = prompt('Neuer Status:\nNeu, Analyse, Maßnahme erforderlich, In Bearbeitung, ' +
        'Beobachtung, Akzeptiert, Behoben, Geschlossen', c.status);
      if (!status) return;
      const reason = prompt('Begründung (bei Abschluss Pflicht):', '') || '';
      body = { status: status, reason: reason };
    } else if (act === 'comment') {
      const comment = prompt('Kommentar:');
      if (!comment) return;
      await api('/api/intelligence/risk-cases/' + id + '/comment', { method: 'POST', body: JSON.stringify({ comment: comment }) });
      toast('Kommentar gespeichert', 'ok'); openRiskCase(id); return;
    } else if (act === 'link') {
      const module = prompt('Quellmodul (z. B. risk_assessments):');
      if (!module) return;
      const ref = prompt('Referenz-ID:');
      if (!ref) return;
      body = { link_type: 'manuell', ref_module: module, ref_id: ref };
    } else if (act === 'accept') {
      const reason = prompt('Begründung der Risikoakzeptanz:');
      if (!reason) return;
      const approver = prompt('Genehmiger:', S.user ? S.user.username : '');
      body = { reason: reason, approver: approver || '', expires_at: prompt('Ablaufdatum (optional):', '') || '' };
    } else return;
    try {
      await api('/api/intelligence/risk-cases/' + id + (act === 'accept' ? '/accept' :
        act === 'link' ? '/link' : '/status'), { method: 'POST', body: JSON.stringify(body) });
      toast(act === 'accept' ? 'Risikoakzeptanz genehmigt und auditiert' : 'Risk Case aktualisiert', 'ok');
      openRiskCase(id);
    } catch (e) { toast(e.message, 'err'); }
  }

  // Phase 12 – Governance, Compliance und Audit. Alle Ansichten zeigen echte
  // SOC-Nachweise. Fehlende Belege bleiben ausdrücklich „unknown“; die UI
  // behauptet keine Zertifizierung und keine Konformität.
  const GOV_SOURCE_MODULES = ['roles', 'users', 'security_policies', 'settings', 'audit_log',
    'data_sources', 'firewall_rules', 'assets', 'incidents', 'vulnerabilities',
    'detection_rules', 'rule_executions', 'correlation_results', 'soar_executions'];
  const GOV_CONTROL_STATES = ['implemented', 'partial', 'not_implemented', 'unknown', 'not_applicable'];
  const GOV_FINDING_STATES = ['offen', 'in Analyse', 'in Bearbeitung', 'behoben', 'geschlossen', 'akzeptiert'];
  const GOV_TASK_STATES = ['offen', 'in Bearbeitung', 'abgeschlossen', 'verworfen'];
  const GOV_AUDIT_STATES = ['Neu', 'Laufend', 'Abgeschlossen', 'Abgebrochen'];

  function govOptions(pairs) {
    return (pairs || []).map(p => '<option value="' + esc(p[0]) + '">' + esc(p[1]) + '</option>').join('');
  }

  function govExportButtons() {
    if (!can('reports.export')) return '';
    return '<div class="row-actions">' + ['json', 'csv', 'pdf'].map(f =>
      '<button class="btn small" data-gov-export="' + f + '">' + f.toUpperCase() + '</button>').join('') + '</div>';
  }

  async function handleGovAction(act, btn) {
    const id = btn.dataset.id || '';
    try {
      if (act === 'evaluate') {
        await api('/api/governance/controls/evaluate', { method: 'POST',
          body: JSON.stringify({ framework_id: S.filters.control_framework || '' }) });
        toast('Controls aus echten SOC-Daten bewertet', 'ok');
      } else if (act === 'monitor') {
        await api('/api/governance/monitoring/run', { method: 'POST',
          body: JSON.stringify({ framework_id: S.filters.control_framework || '' }) });
        toast('Compliance-Monitoring ausgeführt', 'ok');
      } else if (act === 'crosswalks') {
        const r = await api('/api/governance/crosswalks/refresh', { method: 'POST' });
        toast(r.added ? r.added + ' neue Crosswalks erzeugt' : 'Crosswalks sind aktuell', 'ok');
      } else if (act === 'calendar') {
        const r = await api('/api/governance/calendar/refresh', { method: 'POST' });
        toast(r.count + ' Fälligkeiten aus echten Datensätzen abgeleitet', 'ok');
      } else if (act === 'evidence') {
        const c = await api('/api/governance/controls?limit=200');
        openModal(modalHead('Compliance-Nachweis hinzufügen', 'Verweis auf ein vorhandenes SOC-Objekt') +
          '<div class="form-grid">' +
          '<div><label>Control</label><select id="gov-ev-control">' + govOptions(c.items.map(x =>
            [x.id, x.framework_id + ' · ' + x.code + ' ' + x.title])) + '</select></div>' +
          '<div><label>Quellmodul</label><select id="gov-ev-module">' + govOptions(
            GOV_SOURCE_MODULES.map(m => [m, m])) + '</select></div>' +
          '<div><label>Referenz in der SOC-Datenbank</label><input id="gov-ev-ref" placeholder="z. B. soc_admin"></div>' +
          '<div><label>Titel</label><input id="gov-ev-title" placeholder="Nachweis"></div></div>' +
          '<div style="margin-top:8px"><label>Detail</label><textarea id="gov-ev-detail"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="gov-create-evidence">Nachweis speichern</button></div>');
        return;
      } else if (act === 'new-audit') {
        const f = await api('/api/governance/frameworks');
        openModal(modalHead('Neues Compliance-Audit', 'Auditierung mit Status, Rahmenwerk und Fälligkeit') +
          '<div class="form-grid">' +
          '<div><label>Titel</label><input id="gov-audit-title" placeholder="PHASE12 / Audit"></div>' +
          '<div><label>Framework</label><select id="gov-audit-fw">' + govOptions(
            [['', 'Keines']].concat(f.items.map(x => [x.id, x.name + ' ' + x.version]))) + '</select></div>' +
          '<div><label>Prüfer</label><input id="gov-audit-auditor" placeholder="Verantwortlich"></div>' +
          '<div><label>Fällig</label><input id="gov-audit-due" placeholder="2027-01-01"></div></div>' +
          '<div style="margin-top:8px"><label>Geltungsbereich</label><textarea id="gov-audit-scope"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="gov-create-audit">Audit anlegen</button></div>');
        return;
      } else if (act === 'new-finding') {
        const [a, c] = await Promise.all([api('/api/governance/audits'), api('/api/governance/controls?limit=200')]);
        if (!a.items.length) { toast('Zuerst ein Audit anlegen', 'warn'); return; }
        openModal(modalHead('Neues Finding', 'Feststellung aus einem realen Audit') +
          '<div class="form-grid">' +
          '<div><label>Audit</label><select id="gov-fnd-audit">' + govOptions(a.items.map(x =>
            [x.id, x.audit_uid + ' · ' + x.title])) + '</select></div>' +
          '<div><label>Control (optional)</label><select id="gov-fnd-control">' + govOptions(
            [['', 'Keines']].concat(c.items.map(x => [x.id, x.framework_id + ' · ' + x.code]))) + '</select></div>' +
          '<div><label>Titel</label><input id="gov-fnd-title" placeholder="Feststellung"></div>' +
          '<div><label>Schwere</label><select id="gov-fnd-sev">' + govOptions(
            ['critical', 'high', 'medium', 'low', 'info'].map(s => [s, s])) + '</select></div>' +
          '<div><label>Owner</label><input id="gov-fnd-owner"></div>' +
          '<div><label>Fällig</label><input id="gov-fnd-due" placeholder="2027-01-01"></div></div>' +
          '<div style="margin-top:8px"><label>Beschreibung</label><textarea id="gov-fnd-desc"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="gov-create-finding">Finding anlegen</button></div>');
        return;
      } else if (act === 'new-remediation') {
        const f = await api('/api/governance/findings');
        const open = f.items.filter(x => x.status !== 'geschlossen' && x.status !== 'akzeptiert');
        if (!open.length) { toast('Kein offenes Finding für eine Maßnahme vorhanden', 'warn'); return; }
        openModal(modalHead('Neue Maßnahme', 'Maßnahme mit Begründung und Fälligkeit') +
          '<div class="form-grid">' +
          '<div><label>Finding</label><select id="gov-rem-finding">' + govOptions(open.map(x =>
            [x.id, x.finding_uid + ' · ' + x.title])) + '</select></div>' +
          '<div><label>Titel</label><input id="gov-rem-title" placeholder="Maßnahme"></div>' +
          '<div><label>Owner</label><input id="gov-rem-owner"></div>' +
          '<div><label>Priorität</label><select id="gov-rem-prio">' + govOptions(
            ['low', 'normal', 'high', 'critical'].map(p => [p, p])) + '</select></div>' +
          '<div><label>Fällig</label><input id="gov-rem-due" placeholder="2027-01-01"></div></div>' +
          '<div style="margin-top:8px"><label>Maßnahmenbeschreibung</label><textarea id="gov-rem-measures"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="gov-create-remediation">Maßnahme anlegen</button></div>');
        return;
      } else if (act === 'new-policy') {
        openModal(modalHead('Neue Compliance-Richtlinie', 'Entwurf – Freigabe erfolgt separat mit Begründung') +
          '<div class="form-grid">' +
          '<div><label>Titel</label><input id="gov-pol-title" placeholder="Richtlinie"></div>' +
          '<div><label>Geltungsbereich</label><input id="gov-pol-scope"></div>' +
          '<div><label>Version</label><input id="gov-pol-version" value="1.0"></div>' +
          '<div><label>Owner</label><input id="gov-pol-owner"></div>' +
          '<div><label>Review fällig</label><input id="gov-pol-due" placeholder="2027-01-01"></div></div>' +
          '<div style="margin-top:8px"><label>Inhalt</label><textarea id="gov-pol-content"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="gov-create-policy">Entwurf anlegen</button></div>');
        return;
      } else return;
    } catch (e) { toast(e.message, 'err'); return; }
    route();
    refreshChrome();
  }

  VIEWS.governance = async function () {
    const [dash, frameworks, controls, evidence, monitoring, crosswalks] = await Promise.all([
      api('/api/governance/dashboard'), api('/api/governance/frameworks'),
      api('/api/governance/controls?limit=50'), api('/api/governance/evidence?limit=50'),
      api('/api/governance/monitoring?limit=50'), api('/api/governance/crosswalks')
    ]);
    const fwOptions = [['', 'Alle']].concat(frameworks.items.map(f => [f.id, f.name + ' ' + f.version]));
    const manage = can('compliance.manage');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Governance Center</h1><div class="sub">' +
      'Nachweisstatus aus echten SOC-Daten. Fehlende Nachweise bleiben unbekannt; dies ist keine ' +
      'Compliance-Bestätigung und keine Zertifizierung.</div></div><div class="row-actions">' +
      (manage ? '<button class="btn primary" data-gov-act="evaluate">Controls bewerten</button>' +
        '<button class="btn" data-gov-act="monitor">Monitoring</button>' +
        '<button class="btn" data-gov-act="crosswalks">Crosswalks</button>' : '') +
      govExportButtons() + '</div></div>' +
      '<div class="grid four">' +
      card('Nachweis-Score', num(dash.score) + '/100', esc(dash.model_version), '--cyan') +
      card('Frameworks', num(dash.frameworks.length), 'aktiv') +
      card('Bewertete Controls', num(dash.assessed) + ' / ' + num(dash.total), 'aktiver Stand') +
      card('Offene Findings', num(dash.open_findings), num(dash.open_remediations) + ' Maßnahmen offen', '--orange') + '</div>' +
      panel('Hinweis zur Aussagekraft', '<p class="muted">' + esc(dash.statement) + '</p>' +
        '<p class="muted">Bewertungen sind regelbasierte Nachweise aus lokalen Tabellen. Nicht vorhandene ' +
        'Belege senken die Aussagekraft und werden nicht als Erfüllung gewertet.</p>') +
      toolbar([{ key: 'control_framework', label: 'Framework', type: 'select', options: fwOptions }]) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Frameworks', table([{ t: 'Name', r: r => esc(r.name) },
        { t: 'Version', r: r => esc(r.version || '–') }, { t: 'Scope', r: r => esc(r.scope || '–') },
        { t: 'Controls', r: r => num(r.controls) }], frameworks.items, { empty: 'Keine Frameworks aktiv' })) +
      panel('Statusverteilung', table([{ t: 'Status', r: r => statusBadge(r[0]) },
        { t: 'Anzahl', r: r => num(r[1]) }], Object.entries(dash.counts || {}),
        { empty: 'Noch keine Bewertung vorhanden' })) + '</div>' +
      panel('Letzte Control-Bewertungen', table([
        { t: 'Framework', r: r => esc(r.framework_id) }, { t: 'Code', r: r => esc(r.code) },
        { t: 'Control', r: r => esc(r.title) },
        { t: 'Status', r: r => statusBadge(r.assessment_status || 'unknown') },
        { t: 'Score', r: r => num(r.score) }, { t: 'Belege', r: r => num(r.evidence_count) }
      ], controls.items, { empty: 'Keine Control-Bewertungen vorhanden' })) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Compliance-Nachweise', (can('evidence.manage') ? '<div class="row-actions">' +
        '<button class="btn small" data-gov-act="evidence">Nachweis hinzufügen</button></div>' : '') +
        table([{ t: 'Control', r: r => esc(r.control_id) }, { t: 'Quelle', r: r => esc(r.source_module) },
          { t: 'Referenz', r: r => esc(r.source_ref) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Hash', r: r => esc((r.sha256 || '').slice(0, 12)) }], evidence.items,
          { empty: 'Keine Nachweise erfasst' })) +
      panel('Monitoring', table([{ t: 'Control', r: r => esc(r.control_id) },
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Ergebnis', r: r => statusBadge(r.result) },
        { t: 'Detail', r: r => esc(r.detail || '–') }], monitoring.items,
        { empty: 'Keine Monitoring-Läufe vorhanden' })) + '</div>' +
      panel('Control-Crosswalks', table([{ t: 'Quelle', r: r => esc(r.source_control) },
        { t: 'Ziel', r: r => esc(r.target_control) }, { t: 'Relation', r: r => esc(r.relation) },
        { t: 'Begründung', r: r => esc(r.rationale || '–') }], crosswalks.items,
        { empty: 'Keine Crosswalks vorhanden' }));
  };

  VIEWS['compliance-controls'] = async function () {
    const [fw, d, ev] = await Promise.all([
      api('/api/governance/frameworks'),
      api('/api/governance/controls?' + query(['control_framework', 'control_status']) + '&limit=200'),
      api('/api/governance/evidence?limit=100')
    ]);
    const fwOptions = [['', 'Alle']].concat(fw.items.map(f => [f.id, f.name + ' ' + f.version]));
    $('#main').innerHTML = '<div class="view-head"><div><h1>Controls &amp; Nachweise</h1><div class="sub">' +
      'Controls mehrerer Rahmenwerke mit gemeinsamem, automatisiertem Nachweis. Ein vorhandener ' +
      'Control bedeutet nicht automatisch eine wirksame Umsetzung.</div></div>' +
      (can('evidence.manage') ? '<button class="btn primary" data-gov-act="evidence">Nachweis hinzufügen</button>' : '') + '</div>' +
      toolbar([{ key: 'control_framework', label: 'Framework', type: 'select', options: fwOptions },
        { key: 'control_status', label: 'Status', type: 'select', options:
          [['', 'Alle']].concat(GOV_CONTROL_STATES.map(s => [s, s])) }]) +
      panel('Controls', table([
        { t: 'Framework', r: r => esc(r.framework_id) }, { t: 'Code', r: r => esc(r.code) },
        { t: 'Titel', r: r => esc(r.title) },
        { t: 'Status', r: r => statusBadge(r.assessment_status || 'unknown') },
        { t: 'Score', r: r => num(r.score) }, { t: 'Belege', r: r => num(r.evidence_count) },
        { t: 'Bewertet', ts: true, r: r => short(r.assessed_at) },
        { t: 'Detail', r: r => '<button class="btn small" data-gov-control="' + esc(r.id) + '">Öffnen</button>' }
      ], d.items, { empty: 'Keine Controls für diese Auswahl' })) +
      panel('Nachweise', table([{ t: 'Control', r: r => esc(r.control_id) },
        { t: 'Quelle', r: r => esc(r.source_module) }, { t: 'Referenz', r: r => esc(r.source_ref) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Zeit', ts: true, r: r => short(r.ts) },
        { t: 'Hash', r: r => esc((r.sha256 || '').slice(0, 12)) }], ev.items,
        { empty: 'Keine Nachweise vorhanden' }));
  };

  VIEWS['compliance-audits'] = async function () {
    const [audits, findings, remediations, calendar] = await Promise.all([
      api('/api/governance/audits'), api('/api/governance/findings'),
      api('/api/governance/remediation'), api('/api/governance/calendar')
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Audits &amp; Maßnahmen</h1><div class="sub">' +
      'Audits, Feststellungen, Maßnahmen und Fälligkeiten aus der eigenen SOC-Datenbank. ' +
      'Abschlüsse und Akzeptanzen benötigen eine Begründung und werden auditiert.</div></div><div class="row-actions">' +
      (can('audit.manage') ? '<button class="btn primary" data-gov-act="new-audit">Neues Audit</button>' +
        '<button class="btn" data-gov-act="new-finding">Finding</button>' : '') +
      (can('remediation.manage') ? '<button class="btn" data-gov-act="new-remediation">Maßnahme</button>' : '') +
      (can('compliance.manage') ? '<button class="btn" data-gov-act="calendar">Kalender aktualisieren</button>' : '') +
      govExportButtons() + '</div></div>' +
      '<div class="grid four">' +
      card('Audits', num(audits.items.length), 'erfasst') +
      card('Findings', num(findings.items.length), 'inklusive abgeschlossen') +
      card('Maßnahmen', num(remediations.items.length), 'mit Fristen') +
      card('Fälligkeiten', num(calendar.items.length), 'aus echten Datensätzen') + '</div>' +
      panel('Audits', table([{ t: 'UID', r: r => esc(r.audit_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Framework', r: r => esc(r.framework_id || '–') }, { t: 'Prüfer', r: r => esc(r.auditor || '–') },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Fällig', ts: true, r: r => short(r.due_at) },
        { t: 'Detail', r: r => '<button class="btn small" data-gov-audit="' + r.id + '">Öffnen</button>' }],
        audits.items, { empty: 'Keine Audits erfasst' })) +
      panel('Findings', table([{ t: 'UID', r: r => esc(r.finding_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Owner', r: r => esc(r.owner || '–') }, { t: 'Fällig', ts: true, r: r => short(r.due_at) },
        { t: 'Status ändern', r: r => can('remediation.manage') ?
          '<button class="btn small" data-gov-finding-status="' + r.id + '">Ändern</button>' : '–' }],
        findings.items, { empty: 'Keine Findings erfasst' })) +
      panel('Maßnahmen', table([{ t: 'UID', r: r => esc(r.task_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Priorität', r: r => esc(r.priority) },
        { t: 'Owner', r: r => esc(r.owner || '–') }, { t: 'Fällig', ts: true, r: r => short(r.due_at) },
        { t: 'Status ändern', r: r => can('remediation.manage') ?
          '<button class="btn small" data-gov-task-status="' + r.id + '">Ändern</button>' : '–' }],
        remediations.items, { empty: 'Keine Maßnahmen erfasst' })) +
      panel('Compliance-Kalender', table([{ t: 'Titel', r: r => esc(r.title) },
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Referenz', r: r => esc(r.ref_id) },
        { t: 'Fällig', ts: true, r: r => short(r.due_at) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Owner', r: r => esc(r.owner || '–') }], calendar.items,
        { empty: 'Keine Fälligkeiten abgeleitet' }));
  };

  VIEWS['compliance-policies'] = async function () {
    const d = await api('/api/governance/policies');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Compliance-Richtlinien</h1><div class="sub">' +
      'Richtlinien bleiben bis zur ausdrücklichen, auditierten Freigabe ein Entwurf. ' +
      'Aus security_policies abgeleitete Nachweise sind als solche gekennzeichnet.</div></div>' +
      (can('compliance.manage') ? '<button class="btn primary" data-gov-act="new-policy">Neue Richtlinie</button>' : '') + '</div>' +
      panel('Richtlinien', table([{ t: 'UID', r: r => esc(r.policy_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Version', r: r => esc(r.version) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Owner', r: r => esc(r.owner || '–') }, { t: 'Review', ts: true, r: r => short(r.review_due) },
        { t: 'Genehmigt von', r: r => esc(r.approved_by || '–') },
        { t: 'Detail', r: r => '<button class="btn small" data-gov-policy="' + r.id + '">Öffnen</button>' },
        { t: 'Freigabe', r: r => can('compliance.approve') && r.status !== 'Genehmigt' ?
          '<button class="btn small" data-gov-policy-approve="' + r.id + '">Freigeben</button>' : '–' }],
        d.items, { empty: 'Keine Richtlinien vorhanden' }));
  };

  async function openGovControl(id) {
    try {
      const d = await api('/api/governance/controls/' + encodeURIComponent(id));
      openModal(modalHead('Control ' + d.control.code, d.control.title) +
        '<p class="muted">' + esc(d.control.description || 'Keine Beschreibung') + '</p>' +
        '<div class="detail-grid">' + [['Framework', d.control.framework_id], ['Kategorie', d.control.category],
          ['Owner', d.control.owner], ['Prüfintervall', d.control.frequency_days + ' Tage'],
          ['Nachweis', d.control.check_key]].map(([k, v]) =>
          '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        panel('Bewertungshistorie', table([{ t: 'Zeit', ts: true, r: r => short(r.ts) },
          { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Score', r: r => num(r.score) },
          { t: 'Methode', r: r => esc(r.method) }, { t: 'Lücken', r: r => esc((r.gaps || []).join(', ') || '–') },
          { t: 'Einschränkungen', r: r => esc((r.limitations || []).join(', ') || '–') }],
          d.assessments, { empty: 'Keine Bewertungen vorhanden' })) +
        panel('Nachweise', table([{ t: 'Zeit', ts: true, r: r => short(r.ts) },
          { t: 'Quelle', r: r => esc(r.source_module) }, { t: 'Referenz', r: r => esc(r.source_ref) },
          { t: 'Titel', r: r => esc(r.title) }], d.evidence, { empty: 'Keine Nachweise vorhanden' })));
    } catch (e) { toast(e.message, 'err'); }
  }

  async function openGovAudit(id) {
    try {
      const d = await api('/api/governance/audits/' + id);
      openModal(modalHead('Audit ' + d.audit.audit_uid, d.audit.title) +
        '<div class="detail-grid">' + [['Status', d.audit.status], ['Framework', d.audit.framework_id || '–'],
          ['Prüfer', d.audit.auditor || '–'], ['Geltungsbereich', d.audit.scope || '–'],
          ['Fällig', d.audit.due_at ? short(d.audit.due_at) : '–'],
          ['Fazit', d.audit.conclusion || '–']].map(([k, v]) =>
          '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        panel('Findings', table([{ t: 'UID', r: r => esc(r.finding_uid) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Schwere', r: r => sev(r.severity) },
          { t: 'Status', r: r => statusBadge(r.status) },
          { t: 'Begründung', r: r => esc(r.closure_reason || '–') }], d.findings,
          { empty: 'Keine Findings in diesem Audit' })));
    } catch (e) { toast(e.message, 'err'); }
  }

  async function openGovPolicy(id) {
    try {
      const d = await api('/api/governance/policies');
      const p = d.items.find(x => String(x.id) === String(id));
      if (!p) return toast('Richtlinie nicht gefunden', 'err');
      openModal(modalHead('Richtlinie ' + p.policy_uid, p.title) +
        '<div class="detail-grid">' + [['Status', p.status], ['Version', p.version],
          ['Owner', p.owner || '–'], ['Review', p.review_due ? short(p.review_due) : '–'],
          ['Genehmigt von', p.approved_by || '–'], ['Quelle', p.source]].map(([k, v]) =>
          '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        '<pre class="muted" style="white-space:pre-wrap">' + esc(p.content || 'Kein Inhalt') + '</pre>' +
        (can('compliance.approve') && p.status !== 'Genehmigt' ? '<div class="row-actions">' +
          '<button class="btn primary" data-gov-policy-approve="' + p.id + '">Mit Begründung freigeben</button></div>' : ''));
    } catch (e) { toast(e.message, 'err'); }
  }

  async function govStatusChange(kind, id) {
    const finding = kind === 'finding';
    const states = finding ? GOV_FINDING_STATES : GOV_TASK_STATES;
    const status = prompt('Neuer Status:\n' + states.join(', '));
    if (!status) return;
    const reason = prompt('Begründung (bei Abschluss/Akzeptanz Pflicht):', '') || '';
    try {
      await api('/api/governance/' + (finding ? 'findings/' : 'remediation/') + id + '/status',
        { method: 'POST', body: JSON.stringify({ status: status, reason: reason }) });
      closeModal(); toast(finding ? 'Finding-Status auditiert' : 'Maßnahmenstatus auditiert', 'ok'); route();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function approveGovPolicy(id) {
    const reason = prompt('Begründung der Richtlinienfreigabe:');
    if (!reason) return;
    const approver = prompt('Genehmiger:', (S.user || {}).username || '');
    if (!approver) return;
    try {
      await api('/api/governance/policies/' + id + '/approve',
        { method: 'POST', body: JSON.stringify({ reason: reason, approver: approver }) });
      closeModal(); toast('Richtlinie genehmigt und auditiert', 'ok'); route();
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- PHASE 13: optionale KI-Assistenz ----------

  const AI_CONTEXTS = [['overview', 'SOC-Überblick'], ['incident', 'Incident'], ['alert', 'Alarm'],
    ['vulnerability', 'Schwachstelle'], ['risk_case', 'Risk Case'],
    ['compliance_control', 'Compliance-Control']];

  function aiOptions(pairs) {
    return (pairs || []).map(p => '<option value="' + esc(p[0]) + '">' + esc(p[1]) + '</option>').join('');
  }

  function aiRenderResult(d) {
    const node = $('#ai-result');
    if (!node) return;
    const level = d.status === 'blocked' ? 'critical' : d.status === 'ok' ? 'info' : 'info';
    node.innerHTML = '<h3>Ergebnis · ' + statusBadge(d.status || 'unbekannt') +
      (d.provider_id ? ' · <span class="muted">' + esc(d.provider_id) + ' / ' + esc(d.model || '–') + '</span>' : '') +
      '</h3><div class="notice ' + level + '">' + esc(d.answer || 'Keine Antwort erhalten') + '</div>' +
      (d.reason ? '<p class="muted">Grund: ' + esc(d.reason) + '</p>' : '') +
      (d.patterns && d.patterns.length ? '<p class="muted">Erkannte Muster: ' +
        esc(d.patterns.join(', ')) + '</p>' : '') +
      panel('Belegte Quellen', table([{ t: 'Dokument', r: r => esc(r.doc_uid) },
        { t: 'Ausschnitt', r: r => esc(r.snippet) }], d.citations || [],
        { empty: 'Keine gültigen Quellen belegt' })) +
      panel('Werkzeugvorschläge · nicht automatisch ausgeführt', table([
        { t: 'Werkzeug', r: r => esc(r.tool_name) },
        { t: 'Klasse', r: r => statusBadge(r.access_class) },
        { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Freigabe', r: r => esc(r.approval_uid || '–') }
      ], d.tool_proposals || [], { empty: 'Keine Werkzeugvorschläge' })) +
      (d.dropped_citations ? '<p class="muted">' + num(d.dropped_citations) +
        ' unbelegte Quellenangaben wurden verworfen.</p>' : '');
  }

  VIEWS['ai-copilot'] = async function () {
    const [status, sessions, tools, providers] = await Promise.all([
      api('/api/ai/status'), api('/api/ai/sessions?limit=100'), api('/api/ai/tools'),
      api('/api/ai/providers')
    ]);
    const g = status.guardrails || {};
    const eligible = providers.items.filter(p => p.effective);
    $('#main').innerHTML = '<div class="view-head"><div><h1>KI-Analyse</h1><div class="sub">' +
      'Optionale Assistenz auf Basis eigener SOC-Daten. Ohne freigegebenen und echt getesteten ' +
      'Provider antwortet das SOC ausdrücklich mit „nicht verfügbar“; alle regulären Funktionen bleiben nutzbar.</div></div>' +
      (can('ai.manage') ? '<div class="row-actions"><button class="btn" data-ai-act="new-provider">Provider anlegen</button></div>' : '') + '</div>' +
      '<div class="grid four">' +
      card('KI verfügbar', status.available ? 'Ja' : 'Nein', num(status.active_providers) + ' aktive Provider') +
      card('Sitzungen', num(status.sessions), 'lokal gespeichert') +
      card('Offene Freigaben', num(status.pending_approvals), 'Human-in-the-Loop', '--orange') +
      card('Injection-Ereignisse', num(status.injection_events), ' guardrail: ' + esc(g.injection_action || 'block')) + '</div>' +
      panel('Aussagekraft', '<p class="muted">' + esc(status.statement) + '</p>' +
        '<p class="muted">Kontextmaximum: ' + num(g.max_context_chars) + ' Zeichen · Antwortmaximum: ' +
        num(g.max_response_chars) + ' Zeichen · Suche: ' + esc(g.knowledge_search || 'lokal') +
        ' · Modellversion ' + esc(status.model_version) + '</p>') +
      panel('Analyse anfordern', '<div class="form-grid">' +
        '<div><label>Kontext</label><select id="ai-context">' + aiOptions(AI_CONTEXTS) + '</select></div>' +
        '<div><label>Referenz (ID oder UID)</label><input id="ai-context-ref" placeholder="z. B. INC-2026-0001"></div>' +
        '<div><label>Provider</label><select id="ai-provider">' + aiOptions(
          [['', 'Automatisch · nur freigegebene Provider']].concat(eligible.map(p => [p.id, p.name + ' · ' + p.model]))) +
          '</select></div>' +
        '<div><label>Sitzung</label><select id="ai-session">' + aiOptions(
          [['', 'Neue Sitzung']].concat(sessions.items.map(s => [s.id, s.session_uid + ' · ' + s.title]))) +
          '</select></div></div>' +
        '<div style="margin-top:8px"><label>Frage</label><textarea id="ai-question" rows="4" ' +
        'placeholder="Frage zu den ausgewählten echten SOC-Daten"></textarea></div>' +
        '<div class="row-actions" style="margin-top:12px">' + (can('ai.chat') ?
          '<button class="btn primary" data-ai-act="ask">Analyse anfordern</button>' :
          '<span class="muted">Keine Berechtigung für KI-Analysen</span>') + '</div>') +
      '<div id="ai-result" style="margin-top:12px"></div>' +
      panel('Lokale Sitzungen', table([{ t: 'UID', r: r => esc(r.session_uid) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Kontext', r: r => esc(r.context_type || '–') },
        { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Aktualisiert', ts: true, r: r => short(r.updated_at) },
        { t: 'Öffnen', r: r => '<button class="btn small" data-ai-act="open-session" data-id="' +
          r.id + '">Ansehen</button>' }], sessions.items, { empty: 'Noch keine KI-Sitzung vorhanden' })) +
      panel('Registrierte Werkzeuge', table([{ t: 'Name', r: r => esc(r.name) },
        { t: 'Klasse', r: r => statusBadge(r.access) }, { t: 'Berechtigung', r: r => esc(r.permission) },
        { t: 'Beschreibung', r: r => esc(r.description) }], tools.items,
        { empty: 'Keine Werkzeuge registriert' }));
  };

  VIEWS['ai-providers'] = async function () {
    const [providers, health, status] = await Promise.all([
      api('/api/ai/providers'), api('/api/ai/provider-health?limit=100'), api('/api/ai/status')
    ]);
    const manage = can('ai.manage');
    $('#main').innerHTML = '<div class="view-head"><div><h1>KI-Provider</h1><div class="sub">' +
      'Provider werden nicht automatisch verwendet. Ein Secret wird ausschließlich verschlüsselt gespeichert, ' +
      'nie im Frontend angezeigt und erst nach einem echten Verbindungscheck als verifiziert markiert.</div></div>' +
      (manage ? '<button class="btn primary" data-ai-act="new-provider">Provider anlegen</button>' : '') + '</div>' +
      panel('Schalter', '<p class="muted">Prozessschalter SOC_AI_ENABLED: ' + esc(status.ai_enabled ? 'an' : 'aus') +
        ' · externe Zugriffe: ' + esc(status.external_access_enabled ? 'an' : 'aus') +
        ' · private Ziele: ' + esc(status.private_hosts_enabled ? 'an' : 'aus') +
        '. Beide Schalter und ein verifizierter Provider müssen aktiv sein, damit KI-Antworten erfolgen.</p>') +
      panel('Konfigurierte Provider', table([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Basis-URL', r: r => esc(r.base_url) }, { t: 'Modell', r: r => esc(r.model) },
        { t: 'Aktiv', r: r => statusBadge(r.enabled ? 'aktiv' : 'inaktiv') },
        { t: 'Verifiziert', r: r => statusBadge(r.verified ? 'verifiziert' : 'unverifiziert') },
        { t: 'Wirksam', r: r => statusBadge(r.effective ? 'wirksam' : 'nicht wirksam') },
        { t: 'Secret', r: r => statusBadge(r.secret_configured ? 'hinterlegt' : 'fehlt') },
        { t: 'Letzter Fehler', r: r => esc(r.last_error || '–') },
        { t: 'Aktionen', r: r => manage ?
          '<button class="btn small" data-ai-act="test-provider" data-id="' + esc(r.id) + '">Testen</button> ' +
          '<button class="btn small" data-ai-act="disable-provider" data-id="' + esc(r.id) + '">Deaktivieren</button>' : '–' }
      ], providers.items, { empty: 'Keine KI-Provider konfiguriert – SOC arbeitet ohne KI' })) +
      panel('Verbindungsprüfungen', table([{ t: 'Provider', r: r => esc(r.provider_id) },
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Ergebnis', r: r => statusBadge(r.status) },
        { t: 'Latenz', r: r => r.latency_ms == null ? '–' : num(r.latency_ms) + ' ms' },
        { t: 'Detail', r: r => esc(r.detail || '–') }], health.items,
        { empty: 'Noch kein Verbindungscheck durchgeführt' }));
  };

  VIEWS['ai-knowledge'] = async function () {
    const docs = await api('/api/ai/knowledge?limit=200');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Wissensbasis</h1><div class="sub">' +
      'Lokale Dokumente mit deterministischer Token-Suche – keine semantischen Embeddings und keine externen ' +
      'Vektordienste. Dokumente mit Injection-Mustern werden unter Quarantäne gestellt.</div></div>' +
      (can('ai.manage') ? '<button class="btn primary" data-ai-act="new-knowledge">Dokument hinzufügen</button>' : '') + '</div>' +
      panel('Lokale Suche', '<div class="form-grid"><div><label>Suchbegriff</label><input id="ai-kb-query"></div>' +
        '<div><label>Treffer</label><input id="ai-kb-limit" type="number" value="5" min="1" max="20"></div></div>' +
        '<div class="row-actions" style="margin-top:12px"><button class="btn" data-ai-act="search-knowledge">Suchen</button></div>' +
        '<div id="ai-knowledge-result" style="margin-top:12px"></div>') +
      panel('Dokumente', table([{ t: 'UID', r: r => esc(r.doc_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Quelle', r: r => esc(r.source_module) + ' / ' + esc(r.source_ref || '–') },
        { t: 'Chunks', r: r => num(r.chunk_count) },
        { t: 'Status', r: r => statusBadge(r.active ? 'aktiv' : 'inaktiv') },
        { t: 'Hash', r: r => esc((r.sha256 || '').slice(0, 12)) },
        { t: 'Angelegt', ts: true, r: r => short(r.created_at) },
        { t: 'Aktion', r: r => can('ai.manage') && r.active ?
          '<button class="btn small" data-ai-act="disable-knowledge" data-id="' + r.id + '">Deaktivieren</button>' : '–' }
      ], docs.items, { empty: 'Keine Wissensdokumente vorhanden' }));
  };

  VIEWS['ai-guardrails'] = async function () {
    const [approvals, calls, injections, health, tools] = await Promise.all([
      api('/api/ai/approvals?limit=100'), api('/api/ai/tool-calls?limit=100'),
      api('/api/ai/injection-events?limit=100'), api('/api/ai/provider-health?limit=100'),
      api('/api/ai/tools')
    ]);
    const allowed = tools.items.filter(t => can(t.permission));
    $('#main').innerHTML = '<div class="view-head"><div><h1>KI-Guardrails</h1><div class="sub">' +
      'Werkzeuge sind nach read, write und execution getrennt. Schreib- und Ausführungsaufrufe werden nie ' +
      'automatisch ausgeführt und benötigen eine zweite, begründete menschliche Freigabe.</div></div>' +
      (allowed.length ? '<button class="btn primary" data-ai-act="new-proposal">Werkzeug vorschlagen</button>' : '') + '</div>' +
      panel('Offene und entschiedene Freigaben', table([
        { t: 'UID', r: r => esc(r.approval_uid) }, { t: 'Werkzeug', r: r => esc(r.tool_name) },
        { t: 'Klasse', r: r => statusBadge(r.access_class) },
        { t: 'Antragsteller', r: r => esc(r.requested_by || '–') },
        { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Gültig bis', ts: true, r: r => short(r.expires_at) },
        { t: 'Entscheid', r: r => can('ai.approve') && r.status === 'pending' ?
          '<button class="btn small" data-ai-act="decide" data-decision="approve" data-id="' +
          esc(r.approval_uid) + '">Freigeben</button> ' +
          '<button class="btn small" data-ai-act="decide" data-decision="reject" data-id="' +
          esc(r.approval_uid) + '">Ablehnen</button>' : esc(r.decision_reason || '–') }
      ], approvals.items, { empty: 'Keine Freigaben erfasst' })) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Werkzeugaufrufe', table([{ t: 'UID', r: r => esc(r.call_uid) },
        { t: 'Werkzeug', r: r => esc(r.tool_name) }, { t: 'Klasse', r: r => statusBadge(r.access_class) },
        { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Ausgeführt von', r: r => esc(r.approved_by || '–') },
        { t: 'Detail', r: r => esc(r.detail || '–') }], calls.items,
        { empty: 'Keine Werkzeugaufrufe vorhanden' })) +
      panel('Injection-Ereignisse', table([{ t: 'UID', r: r => esc(r.event_uid) },
        { t: 'Quelle', r: r => esc(r.source) }, { t: 'Muster', r: r => esc(r.pattern || '–') },
        { t: 'Aktion', r: r => statusBadge(r.action) },
        { t: 'Zeit', ts: true, r: r => short(r.created_at) }], injections.items,
        { empty: 'Keine Injection-Muster erkannt' })) + '</div>' +
      panel('Werkzeugkatalog', table([{ t: 'Name', r: r => esc(r.name) },
        { t: 'Klasse', r: r => statusBadge(r.access) }, { t: 'Berechtigung', r: r => esc(r.permission) },
        { t: 'Parameter', r: r => esc(Object.keys(r.fields || {}).join(', ') || 'keine') },
        { t: 'Beschreibung', r: r => esc(r.description) }], tools.items,
        { empty: 'Keine Werkzeuge registriert' })) +
      panel('Provider-Health', table([{ t: 'Provider', r: r => esc(r.provider_id) },
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Detail', r: r => esc(r.detail || '–') }], health.items,
        { empty: 'Keine Providerprüfung vorhanden' }));
  };

  async function handleAiAction(act, btn) {
    try {
      if (act === 'ask') {
        const question = fieldValue('ai-question');
        if (!question) { toast('Bitte eine Frage eingeben', 'err'); return; }
        const d = await api('/api/ai/ask', { method: 'POST', body: JSON.stringify({
          question: question, provider_id: fieldValue('ai-provider'),
          context_type: fieldValue('ai-context'), context_ref: fieldValue('ai-context-ref'),
          session_id: Number(fieldValue('ai-session') || 0)
        }) });
        aiRenderResult(d);
        toast(d.status === 'ok' ? 'Analyse aus echten SOC-Daten beantwortet' :
          d.status === 'blocked' ? 'Anfrage durch Guardrail blockiert' :
            'KI nicht verfügbar – SOC bleibt ohne KI nutzbar',
        d.status === 'ok' ? 'ok' : d.status === 'blocked' ? 'err' : 'warn');
        return;
      }
      if (act === 'open-session') {
        const d = await api('/api/ai/sessions/' + encodeURIComponent(btn.dataset.id));
        openModal(modalHead('KI-Sitzung ' + d.session.session_uid, d.session.title) +
          '<div class="detail-grid">' + [['Kontext', d.session.context_type + ' / ' + (d.session.context_ref || '–')],
            ['Status', d.session.status], ['Erstellt', short(d.session.created_at)]].map(([k, v]) =>
            '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
          panel('Nachrichten', table([{ t: 'Zeit', ts: true, r: r => short(r.created_at) },
            { t: 'Rolle', r: r => statusBadge(r.role) }, { t: 'Inhalt', r: r => esc(r.content) }],
            d.messages, { empty: 'Keine Nachrichten vorhanden' })) +
          panel('Quellen', table([{ t: 'Dokument', r: r => esc(r.document_uid) },
            { t: 'Ausschnitt', r: r => esc(r.snippet) }], d.citations,
            { empty: 'Keine Quellen belegt' })) +
          panel('Werkzeugaufrufe', table([{ t: 'Werkzeug', r: r => esc(r.tool_name) },
            { t: 'Klasse', r: r => statusBadge(r.access_class) },
            { t: 'Status', r: r => statusBadge(r.status) }], d.tool_calls,
            { empty: 'Keine Werkzeugaufrufe' })));
        return;
      }
      if (act === 'new-provider') {
        openModal(modalHead('KI-Provider anlegen', 'Secret wird verschlüsselt gespeichert und nie angezeigt') +
          '<div class="form-grid">' +
          '<div><label>ID</label><input id="ai-prov-id" placeholder="z. B. soc-llm-1"></div>' +
          '<div><label>Name</label><input id="ai-prov-name"></div>' +
          '<div><label>Basis-URL (HTTP(S))</label><input id="ai-prov-url" placeholder="https://llm.example.com/v1"></div>' +
          '<div><label>Modell</label><input id="ai-prov-model"></div>' +
          '<div><label>API-Key</label><input id="ai-prov-key" type="password" autocomplete="off"></div>' +
          '<div><label>Aktiv</label><select id="ai-prov-enabled">' + aiOptions([['0', 'Nein'], ['1', 'Ja']]) + '</select></div></div>' +
          '<p class="muted">Der Provider bleibt unverifiziert, bis ein echter Verbindungscheck erfolgreich war.</p>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="ai-create-provider">Speichern</button></div>');
        return;
      }
      if (act === 'test-provider') {
        const r = await api('/api/ai/providers/' + encodeURIComponent(btn.dataset.id) + '/test', { method: 'POST' });
        toast(r.ok ? 'Echter Verbindungscheck erfolgreich' : 'Verbindungscheck nicht erfolgreich: ' + r.message,
          r.ok ? 'ok' : 'warn');
        route(); return;
      }
      if (act === 'disable-provider') {
        if (!confirm('Provider deaktivieren und hinterlegtes Secret entfernen?')) return;
        await api('/api/ai/providers/' + encodeURIComponent(btn.dataset.id), { method: 'DELETE' });
        toast('Provider deaktiviert und Secret entfernt', 'ok'); route(); return;
      }
      if (act === 'new-knowledge') {
        openModal(modalHead('Wissensdokument hinzufügen', 'Lokaler Runbook-Inhalt, keine externen Dienste') +
          '<div class="form-grid">' +
          '<div><label>Titel</label><input id="ai-kb-title"></div>' +
          '<div><label>Quellmodul</label><input id="ai-kb-module" value="manual"></div>' +
          '<div><label>Referenz</label><input id="ai-kb-ref" placeholder="z. B. RUNBOOK-1"></div></div>' +
          '<div style="margin-top:8px"><label>Inhalt</label><textarea id="ai-kb-content" rows="6"></textarea></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="ai-create-knowledge">Aufnehmen</button></div>');
        return;
      }
      if (act === 'search-knowledge') {
        const r = await api('/api/ai/knowledge/search', { method: 'POST', body: JSON.stringify({
          query: fieldValue('ai-kb-query'), limit: Number(fieldValue('ai-kb-limit') || 5)
        }) });
        const node = $('#ai-knowledge-result');
        if (node) node.innerHTML = table([{ t: 'Dokument', r: r => esc(r.doc_uid) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Quelle', r: r => esc(r.source_module) },
          { t: 'Ausschnitt', r: r => esc(r.snippet) }, { t: 'Score', r: r => num(r.score) }],
        r.items, { empty: 'Keine Treffer in der lokalen Wissensbasis' });
        return;
      }
      if (act === 'disable-knowledge') {
        if (!confirm('Wissensdokument deaktivieren? Es wird dann nicht mehr in Prompts verwendet.')) return;
        await api('/api/ai/knowledge/' + encodeURIComponent(btn.dataset.id) + '/disable', { method: 'POST' });
        toast('Wissensdokument deaktiviert', 'ok'); route(); return;
      }
      if (act === 'new-proposal') {
        const t = await api('/api/ai/tools');
        const allowed = t.items.filter(x => can(x.permission));
        if (!allowed.length) { toast('Kein registriertes Werkzeug mit ausreichender Berechtigung', 'err'); return; }
        openModal(modalHead('Werkzeugvorschlag', 'Es wird ausschließlich eine Freigabe erstellt, kein Werkzeug ausgeführt') +
          '<div class="form-grid"><div><label>Werkzeug</label><select id="ai-prop-tool">' +
          allowed.map(x => '<option value="' + esc(x.name) + '">' + esc(x.name) + ' · ' +
            esc(x.access) + '</option>').join('') + '</select></div>' +
          '<div><label>Parameter (JSON)</label><input id="ai-prop-payload" value="{}"></div></div>' +
          '<p class="muted">Felder werden serverseitig gegen die Werkzeugregistrierung validiert.</p>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="ai-create-proposal">Freigabe anfordern</button></div>');
        return;
      }
      if (act === 'decide') {
        const reason = prompt('Begründung der Entscheidung (Pflicht):');
        if (!reason) return;
        const r = await api('/api/ai/approvals/' + encodeURIComponent(btn.dataset.id) + '/decide', {
          method: 'POST', body: JSON.stringify({ decision: btn.dataset.decision, reason: reason })
        });
        toast(r.status === 'executed' ? 'Werkzeug nach Freigabe ausgeführt · auditiert' :
          r.status === 'rejected' ? 'Freigabe abgelehnt · nicht ausgeführt' :
            'Entscheidung gespeichert: ' + r.status, r.status === 'rejected' ? 'warn' : 'ok');
        route(); return;
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  async function incidentDetail(id) {
    try {
      const i = await api('/api/incidents/' + id);
      const detail = [
        ['ID', i.incident_uid], ['Status', i.status], ['Schwere', i.severity], ['Kategorie', i.category || '–'],
        ['Erkannt', short(i.detected_at)], ['Analyst', i.assigned_to || 'nicht zugewiesen'],
        ['MTTD', i.detection_minutes == null ? '–' : i.detection_minutes + ' min'],
        ['Betroffene Systeme', i.systems || '–'], ['IP-Adressen', i.ips || '–']
      ];
      openModal(modalHead('Incident ' + i.incident_uid, i.title) +
        '<div class="detail-grid">' + detail.map(([k, v]) =>
          '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        '<p class="muted">' + esc(i.description || 'Keine Beschreibung') + '</p>' +
        U.tabs(['overview', 'events', 'comments', 'evidence', 'actions', 'escalation', 'report'], 'overview') +
        '<div id="inc-tab-body"></div>');
      window.__incident = i;
      renderIncidentTab('overview');
    } catch (e) { toast(e.message, 'err'); }
  }

  function renderIncidentTab(tab) {
    const i = window.__incident;
    if (!i) return;
    $$('#inc-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const node = $('#inc-tab-body');
    if (!node) return;
    if (tab === 'overview') {
      node.innerHTML = '<div class="grid two">' +
        panel('Status ändern', (can('incidents.update') || can('incidents.resolve') || can('incidents.escalate')) ?
          '<div class="form-grid"><div><label>Neuer Status</label><select id="inc-status">' +
          ['Neu', 'Triage', 'In Analyse', 'In Bearbeitung', 'Eskaliert', 'Eingedämmt', 'Gelöst', 'Geschlossen'].map(s =>
            '<option' + (s === i.status ? ' selected' : '') + '>' + s + '</option>').join('') +
          '</select></div><div><label>Grund</label><input id="inc-status-reason" placeholder="Optional"></div></div>' +
          '<div style="margin-top:10px"><button class="btn primary" data-mact="inc-status">Status speichern</button></div>' :
          empty('Keine Berechtigung')) +
        panel('Zuweisung', can('incidents.assign') ?
          '<div class="form-grid"><div><label>Analyst (MFA aktiviert)</label><input id="inc-assign-user" placeholder="benutzername"></div></div>' +
          '<div style="margin-top:10px"><button class="btn" data-mact="inc-assign">Zuweisen</button></div>' +
          '<div class="muted" style="margin-top:8px">Aktuell: ' + esc(i.assigned_to || '–') + '</div>' : empty('Keine Berechtigung')) + '</div>';
    } else if (tab === 'events') {
      node.innerHTML = table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Quelle/IP', r: r => esc(r.src_ip || r.source) },
        { t: 'Beschreibung', r: r => esc(r.title) }, { t: 'MITRE', r: r => esc(r.mitre || '–') }
      ], i.events, { empty: 'Keine verknüpften Ereignisse' });
    } else if (tab === 'comments') {
      node.innerHTML = (can('incidents.update') ?
        '<div class="form-grid"><div><label>Neuer Kommentar</label><textarea id="inc-comment"></textarea></div></div>' +
        '<div style="margin-top:8px"><button class="btn" data-mact="inc-comment">Kommentar speichern</button></div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Autor', r: r => esc(r.author) },
          { t: 'Text', r: r => esc(r.text) }
        ], i.comments, { empty: 'Keine Kommentare' });
    } else if (tab === 'evidence') {
      node.innerHTML = (can('incidents.update') ?
        '<div class="form-grid"><div><label>Name</label><input id="ev-name" placeholder="z. B. Logauszug"></div>' +
        '<div><label>Inhalt</label><textarea id="ev-content"></textarea></div></div>' +
        '<div style="margin-top:8px"><button class="btn" data-mact="inc-evidence">Beweis hinzufügen</button></div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Autor', r: r => esc(r.author) },
          { t: 'Name', r: r => esc(r.name) }, { t: 'Größe', r: r => esc(r.size) + ' B' },
          { t: 'Aktion', r: r => can('incidents.delete_evidence') ?
            '<button class="btn small danger" data-evidence-del="' + r.id + '">Löschen</button>' : '–' }
        ], i.evidence, { empty: 'Keine Beweise hinterlegt' });
    } else if (tab === 'actions') {
      node.innerHTML = (can('incidents.update') ?
        '<div class="form-grid"><div><label>Maßnahme</label><input id="act-name" placeholder="z. B. Passwort zurückgesetzt"></div>' +
        '<div><label>Ergebnis</label><input id="act-result" placeholder="Ergebnis"></div></div>' +
        '<div style="margin-top:8px"><button class="btn" data-mact="inc-action">Maßnahme dokumentieren</button></div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Autor', r: r => esc(r.author) },
          { t: 'Maßnahme', r: r => esc(r.action) }, { t: 'Ergebnis', r: r => esc(r.result || '–') }
        ], i.actions, { empty: 'Keine Maßnahmen dokumentiert' });
    } else if (tab === 'escalation') {
      node.innerHTML = (can('incidents.escalate') ?
        '<div class="form-grid"><div><label>Eskalationsgrund</label><input id="esc-reason" placeholder="Grund"></div></div>' +
        '<div style="margin-top:8px"><button class="btn danger" data-mact="inc-escalate">Eskalieren</button></div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Von', r: r => esc(r.from_status) },
          { t: 'Nach', r: r => esc(r.to_status) }, { t: 'Grund', r: r => esc(r.reason) },
          { t: 'Autor', r: r => esc(r.author) }
        ], i.escalations, { empty: 'Keine Eskalationen' });
    } else {
      node.innerHTML = (can('incidents.resolve') ?
        '<div class="form-grid"><div><label>Abschlussbericht</label><textarea id="inc-report" style="min-height:160px">' +
        esc(i.final_report || '') + '</textarea></div></div>' +
        '<div style="margin-top:8px"><button class="btn primary" data-mact="inc-report">Bericht speichern</button></div>' :
        empty('Keine Berechtigung zum Schreiben von Abschlussberichten')) +
        (i.final_report ? '<div class="panel" style="margin-top:10px"><h2>Gespeicherter Bericht</h2>' +
          '<pre class="mono" style="white-space:pre-wrap">' + esc(i.final_report) + '</pre></div>' : '');
    }
  }

  const EXPLORER_FILTERS = ['q', 'severity', 'event_type', 'ip', 'user', 'host', 'source',
    'date_from', 'date_to', 'sort', 'order', 'demo'];

  async function siemMetricsPanel() {
    if (!can('analytics.view')) return panel('Pipeline-Kennzahlen',
      empty('Keine Berechtigung für Kennzahlen'));
    try {
      const m = await api('/api/system/siem-metrics');
      const q = m.queue || {};
      const missing = (m.missing_sources || []).map(s =>
        '<span class="badge">' + esc(s.name || s.id) + ': ' + esc(s.reason) + '</span>').join(' ');
      const dist = Object.entries(m.events_by_severity || {}).map(([k, v]) =>
        '<span class="badge">' + esc(k) + ' ' + esc(v) + '</span>').join(' ');
      return panel('Echte Pipeline-Kennzahlen',
        '<div class="grid kpi">' +
        card('Events/s', num(m.events_per_second), esc(m.events_per_second_basis || ''), '#35d8ff') +
        card('Events heute', num(m.events_today), num(m.events_24h) + ' / 24 h', '#4b8dff') +
        card('Latenz', m.processing_latency_ms == null ? 'keine Daten' : num(m.processing_latency_ms) + ' ms',
          'Rohereignis → normalisiert', '#a98bff') +
        card('Queue-Auslastung', num(m.queue_utilization_percent) + ' %',
          num(q.pending) + ' ausstehend · ' + num(q.dead_letter) + ' DLQ', '#ff9f43') +
        '</div><div class="tagline" style="margin-top:10px">' +
        '<span class="dim">Schwereverteilung 24 h:</span> ' + (dist || '<span class="dim">keine Events</span>') +
        '</div><div class="tagline"><span class="dim">Fehlgeschlagen:</span> ' +
        esc(JSON.stringify(m.failed_events || {})) +
        '<span class="dim" style="margin-left:12px">Fehlende Quellen:</span> ' +
        (missing || '<span class="dim">keine</span>') + '</div>',
        '<span class="panel-sub">Berechnet aus Datenbank und Worker; ohne Daten keine erfundenen Werte.</span>');
    } catch (e) { return panel('Pipeline-Kennzahlen', errorState(e.message)); }
  }

  VIEWS.siem = async function () {
    const signature = JSON.stringify(EXPLORER_FILTERS.map(k => S.filters[k] || ''));
    if (S.explorerSignature !== signature || !Array.isArray(S.explorerPages)) {
      S.explorerSignature = signature;
      S.explorerPages = [''];
    }
    const params = new URLSearchParams(query(EXPLORER_FILTERS));
    params.set('limit', '50');
    const cursor = S.explorerPages[S.explorerPages.length - 1];
    if (cursor) params.set('cursor', cursor);
    const [d, metrics] = await Promise.all([
      api('/api/explorer/events?' + params.toString()), siemMetricsPanel()
    ]);
    S.explorerLastCursor = d.next_cursor || '';
    $('#main').innerHTML = '<div class="view-head"><div><h1>SIEM Event Explorer</h1>' +
      '<div class="sub">Volltextsuche, Filter und Cursor-Seiten über normalisierte Ereignisse; Rohdaten, ' +
      'Normalisierung und Anreicherung bleiben getrennt sichtbar.</div></div><div class="spacer"></div>' +
      '<button class="btn" data-nav="correlation">Korrelation</button>' +
      '<button class="btn" data-nav="queue">Queue</button></div>' +
      '<div style="margin-bottom:14px">' + metrics + '</div>' +
      panel('Ereignisexplorer', toolbar([
        { key: 'q', label: 'Volltext', placeholder: 'Nachricht, IP, User, Host …' },
        { key: 'severity', label: 'Schwere', type: 'select', options: [['', 'Alle'], ['critical', 'Kritisch'], ['high', 'Hoch'], ['medium', 'Mittel'], ['low', 'Niedrig'], ['info', 'Info']] },
        { key: 'event_type', label: 'Typ', placeholder: 'z. B. auth_failed' },
        { key: 'ip', label: 'IP', placeholder: '198.51.100.77' },
        { key: 'user', label: 'Benutzer', placeholder: 'Benutzername' },
        { key: 'host', label: 'Host', placeholder: 'Hostname' },
        { key: 'source', label: 'Quelle', placeholder: 'Quell-ID' },
        { key: 'date_from', label: 'Von', placeholder: '2026-01-01T00:00:00' },
        { key: 'date_to', label: 'Bis', placeholder: '2026-01-02T00:00:00' },
        { key: 'sort', label: 'Sortierung', type: 'select', options: [['ts', 'Zeit'], ['severity', 'Schwere'], ['id', 'ID']] },
        { key: 'order', label: 'Reihenfolge', type: 'select', options: [['desc', 'Absteigend'], ['asc', 'Aufsteigend']] },
        { key: 'demo', label: 'Daten', type: 'select', options: [['', 'Live'], ['all', 'Alle'], ['only', 'Nur DEMO']] }
      ]) + table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Quelle', r: r => esc(r.source) },
        { t: 'Src', r: r => esc(r.src_ip || '–') }, { t: 'Ziel', r: r => esc(r.dst_ip || '–') },
        { t: 'Benutzer', r: r => esc(r.user_name || '–') },
        { t: 'Beschreibung', r: r => esc(r.title) },
        { t: 'Anreicherung', r: r => esc(r.enrichment_status || '–') },
        { t: 'Details', r: r => '<button class="btn small" data-event="' + r.id + '">Ansichten</button>' }
      ], d.items, { empty: 'Keine Ereignisse für die gewählten Filter' }) +
      '<div class="row-actions" style="margin-top:10px"><span class="dim">' + num(d.total) +
      ' Treffer · Seite ' + num(S.explorerPages.length) + '</span>' +
      '<button class="btn small" data-siem-action="prev"' + (S.explorerPages.length < 2 ? ' disabled' : '') +
      '>Zurück</button><button class="btn small" data-siem-action="next"' +
      (d.next_cursor ? '' : ' disabled') + '>Weiter</button></div>');
  };
  VIEWS.explorer = VIEWS.siem;

  VIEWS.correlation = async function () {
    const [d, cfg] = await Promise.all([
      api('/api/correlation/results?limit=100'),
      can('rules.view') ? api('/api/rules/correlations/config').catch(() => ({ scenarios: {} })) : Promise.resolve({ scenarios: {} })
    ]);
    const scenarios = Object.entries(cfg.scenarios || {}).map(([name, value]) =>
      '<div class="tagline"><span class="badge">' + esc(name) + '</span> ' +
      esc(value.window_seconds) + ' s · Schwelle ' + esc(value.threshold) + ' · ' +
      esc(value.severity) + ' · Ausnahmen: ' + esc((value.exceptions || []).join(', ') || 'keine') + '</div>').join('');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Korrelation</h1>' +
      '<div class="sub">Zeitfenster, Schwellenwerte und Ausnahmen aus der lokalen Konfiguration; Treffer aus echten Ereignissen.</div></div>' +
      '<div class="spacer"></div>' + (can('rules.manage') ?
        '<button class="btn primary" data-siem-action="corr-run">Korrelation jetzt ausführen</button>' : '') + '</div>' +
      panel('Szenarien', scenarios || empty('Keine Korrelationskonfiguration verfügbar')) +
      '<div style="margin-top:14px">' + panel('Korrelationsergebnisse', table([
        { t: 'Zeit', ts: true, r: r => short(r.created_at) },
        { t: 'Szenario', r: r => esc(r.scenario) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Beschreibung', r: r => esc(r.description || '–') },
        { t: 'Events', r: r => esc((r.event_ids || []).join(', ')) }
      ], d.items, { empty: 'Keine Korrelationstreffer – keine Muster erkannt' })) + '</div>';
  };

  VIEWS.queue = async function () {
    const [q, dl] = await Promise.all([
      api('/api/system/queue'), api('/api/system/queue/dead-letter?limit=50')
    ]);
    const s = q.queue || q;
    $('#main').innerHTML = '<div class="view-head"><div><h1>Event-Queue</h1>' +
      '<div class="sub">Zustellgrenzen, Retry und Dead Letter Queue der lokalen SQLite-Pipeline.</div></div>' +
      '<div class="spacer"></div>' + (can('system.configure') ?
        '<button class="btn" data-siem-action="dlq-retry-all">Fehlgeschlagene erneut einreihen</button>' : '') + '</div>' +
      panel('Worker-Status', '<div class="grid kpi">' +
        card('Ausstehend', num(s.pending), 'neue Ereignisse', '#35d8ff') +
        card('Retry', num(s.retry), 'nächster Versuch', '#ff9f43') +
        card('Dead Letter', num(s.dead_letter), 'isoliert gespeichert', '#ff4d6a') +
        card('Verarbeitet', num(s.processed), 'max. Tiefe ' + num(s.max_depth), '#2ecc71') +
        '</div><div class="tagline">Worker ' + (q.worker_alive ? '<span class="ok">aktiv</span>' : '<span class="badge">inaktiv</span>') +
        ' · Letzter Heartbeat ' + esc(short(q.last_seen || '')) +
        ' · Rückstau ' + (q.backpressure ? '<span class="badge">erkannt</span>' : 'nein') +
        ' · max. ' + num(q.max_attempts) + ' Versuche</div>') +
      '<div style="margin-top:14px">' + panel('Dead Letter Queue', table([
        { t: 'Zeit', ts: true, r: r => short(r.received_at) },
        { t: 'Quelle', r: r => esc(r.source_id || '–') },
        { t: 'Format', r: r => esc(r.format || '–') },
        { t: 'Fehler', r: r => esc(r.error || r.last_error || '–') },
        { t: 'Versuche', r: r => num(r.attempts) },
        { t: 'Aktion', r: r => can('system.configure') ?
          '<button class="btn small" data-dlq-retry="' + r.id + '">Retry</button>' : '–' }
      ], dl.items, { empty: 'Keine fehlgeschlagenen Ereignisse' })) + '</div>';
  };

  VIEWS.intel = async function () {
    const [iocs, feeds, actors, mitre, ints] = await Promise.all([
      api('/api/intel/iocs?limit=200'), api('/api/intel/feeds'), api('/api/intel/actors'),
      api('/api/intel/mitre'),
      can('admin.integrations') ? api('/api/admin/integrations') : Promise.resolve({ items: [] })
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Threat Intelligence</h1>' +
      '<div class="sub">IoCs, Feeds, Akteure und MITRE-Mapping. Externe Dienste nur bei getesteter Verbindung.</div></div></div>' +
      '<div class="grid three">' +
      panel('IoC hinzufügen', can('intel.write') ?
        '<div class="form-grid"><div><label>Typ</label><select id="ioc-type">' +
        ['ip', 'cidr', 'domain', 'url', 'hash', 'email'].map(x => '<option>' + x + '</option>').join('') +
        '</select></div><div><label>Wert</label><input id="ioc-value" placeholder="Indikator"></div>' +
        '<div><label>Schwere</label><select id="ioc-sev"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select></div>' +
        '<div><label>Quelle</label><input id="ioc-source" placeholder="Quelle"></div></div>' +
        '<div style="margin-top:10px"><button class="btn primary" data-mact="ioc-add">IoC speichern</button></div>' : empty('Keine Schreibberechtigung')) +
      panel('Reputation abfragen', can('intel.reputation') ?
        '<div class="form-grid"><div><label>IP-Adresse</label><input id="rep-ip" placeholder="1.2.3.4"></div></div>' +
        '<div style="margin-top:10px"><button class="btn" data-mact="reputation">Abfragen</button></div>' +
        '<div id="rep-result" class="muted" style="margin-top:10px"></div>' : empty('Keine Berechtigung')) +
      panel('Integrationsstatus', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Status', r: r => statusBadge(r.status) }
      ], ints.items, { empty: 'Keine Integrationen sichtbar' }) +
        '<div class="muted" style="margin-top:8px">Nur erfolgreich getestete Integrationen liefern Reputationsdaten.</div>') + '</div>' +
      '<div style="margin-top:14px">' + panel('Indicators of Compromise', table([
        { t: 'Typ', r: r => esc(r.type) }, { t: 'Wert', r: r => esc(r.value) },
        { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Quelle', r: r => esc(r.source || '–') },
        { t: 'Konfidenz', r: r => esc(r.confidence) },
        { t: 'Aktion', r: r => can('intel.write') ? '<button class="btn small danger" data-ioc-del="' + r.id + '">Deaktivieren</button>' : '–' }
      ], iocs.items, { empty: 'Keine IoCs erfasst' })) + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Threat Feeds', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Indikatoren', r: r => esc(r.count) },
        { t: 'Aktion', r: r => can('intel.write') ? '<button class="btn small" data-feed-sync="' + esc(r.id) + '">Sync</button>' : '–' }
      ], feeds.items, { empty: 'Keine Feeds konfiguriert' }) +
        (can('intel.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>Feed-ID</label><input id="feed-id" placeholder="mein-feed"></div>' +
          '<div><label>Name</label><input id="feed-name" placeholder="Feed Name"></div>' +
          '<div><label>URL</label><input id="feed-url" placeholder="https://…"></div></div>' +
          '<button class="btn small" data-mact="feed-add" style="margin-top:8px">Feed anlegen</button>' : '')) +
      panel('Bedrohungsakteure', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Aliase', r: r => esc(r.aliases || '–') },
        { t: 'MITRE', r: r => esc(r.mitre || '–') }
      ], actors.items, { empty: 'Keine Akteure erfasst' }) +
        (can('intel.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>Akteur</label><input id="actor-name" placeholder="Name"></div>' +
          '<div><label>MITRE</label><input id="actor-mitre" placeholder="T1110"></div></div>' +
          '<button class="btn small" data-mact="actor-add" style="margin-top:8px">Akteur anlegen</button>' : '')) + '</div>' +
      '<div style="margin-top:14px">' + panel('MITRE ATT&amp;CK Techniken', table([
        { t: 'Code', r: r => esc(r.code) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Taktik', r: r => esc(r.tactic) }, { t: 'Beschreibung', r: r => esc(r.description) }
      ], mitre.items, { empty: 'Keine MITRE-Daten' })) + '</div>';
  };

  VIEWS.network = async function () {
    const [dev, conn, topo, rules] = await Promise.all([
      api('/api/network/devices'), api('/api/network/connections?limit=200'),
      api('/api/network/topology'), api('/api/network/firewall/rules')
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Network Security</h1>' +
      '<div class="sub">Geräte, Verbindungen und Firewall-Vorschläge aus erfassten Netzwerkereignissen.</div></div></div>' +
      '<div class="grid two">' + panel('Netzwerktopologie', '<svg class="topology" viewBox="0 0 800 400">' +
        topologySVG(topo) + '</svg><div class="muted">' + esc(topo.note) + '</div>') +
      panel('Geräte', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'IP', r: r => esc(r.ip || '–') }, { t: 'Status', r: r => statusBadge(r.status) },
        { t: 'Kritikalität', r: r => esc(r.criticality) }
      ], dev.items, { empty: 'Keine Netzwerkgeräte registriert' }) +
        (can('network.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>ID</label><input id="dev-id" placeholder="gw-01"></div>' +
          '<div><label>Name</label><input id="dev-name" placeholder="Gateway"></div><div><label>Typ</label><select id="dev-type">' +
          '<option>router</option><option>switch</option><option>firewall</option><option>server</option></select></div>' +
          '<div><label>IP</label><input id="dev-ip" placeholder="192.168.0.1"></div></div>' +
          '<button class="btn small" data-mact="dev-add" style="margin-top:8px">Gerät registrieren</button>' : '')) + '</div>' +
      '<div style="margin-top:14px">' + panel('Aktive / erfasste Verbindungen', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Quelle', r: r => esc(r.src_ip) },
        { t: 'Ziel', r: r => esc(r.dst_ip) }, { t: 'Port', r: r => esc(r.dst_port || '–') },
        { t: 'Protokoll', r: r => esc(r.protocol || '–') }, { t: 'Bytes', r: r => num(r.bytes) },
        { t: 'Auffällig', r: r => r.suspicious ? '<span class="badge critical">ja</span>' : '–' }
      ], conn.items, { empty: 'Keine Verbindungen erfasst' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('Firewall-Regeln (Vorschläge – keine automatische Umsetzung)', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Richtung', r: r => esc(r.direction) },
        { t: 'Aktion', r: r => esc(r.action) }, { t: 'Quelle', r: r => esc(r.src) },
        { t: 'Ziel', r: r => esc(r.dst || '–') }, { t: 'Kommentar', r: r => esc(r.comment || '–') },
        { t: 'Freigabe', r: r => r.applied ? '<span class="ok">' + esc(r.approved_by) + '</span>' : '<span class="warn">ausstehend</span>' },
        { t: 'Aktion', r: r => can('admin.config') && !r.applied ?
          '<button class="btn small good" data-fw-apply="' + r.id + '">Freigeben</button>' : '–' }
      ], rules.items, { empty: 'Keine Firewall-Regeln vorgeschlagen' }) +
        (can('network.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>Quelle</label><input id="fw-src" placeholder="IP oder Netz"></div>' +
          '<div><label>Aktion</label><select id="fw-action"><option>deny</option><option>allow</option></select></div>' +
          '<div><label>Kommentar</label><input id="fw-comment" placeholder="Grund"></div></div>' +
          '<button class="btn small" data-mact="fw-add" style="margin-top:8px">Regel vorschlagen</button>' : '')) + '</div>';
  };

  function topologySVG(topo) {
    const nodes = (topo.nodes || []).slice(0, 14);
    if (!nodes.length) return '<text x="400" y="200" text-anchor="middle" fill="#5d7185">Keine registrierten Netzwerkgeräte</text>';
    const pos = nodes.map((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2 - Math.PI / 2;
      return Object.assign({}, n, { x: 400 + Math.cos(a) * 190, y: 200 + Math.sin(a) * 140 });
    });
    const links = (topo.links || []).filter(l => l.src_node && l.dst_node).slice(0, 20).map(l => {
      const a = pos.find(p => p.id === l.src_node), b = pos.find(p => p.id === l.dst_node);
      if (!a || !b) return '';
      return '<line x1="' + a.x + '" y1="' + a.y + '" x2="' + b.x + '" y2="' + b.y +
        '" stroke="' + (l.suspicious ? '#ff4d6a' : '#2a5267') + '" stroke-width="' + (l.suspicious ? 2 : 1) + '"/>';
    }).join('');
    const circles = pos.map(p => '<g><circle cx="' + p.x + '" cy="' + p.y + '" r="14" fill="#122a38" stroke="' +
      (p.status === 'online' ? '#3dfbc0' : '#35d8ff') + '"/><text x="' + p.x + '" y="' + (p.y + 3) +
      '" text-anchor="middle" fill="#dce7f2" font-size="9">' + esc(String(p.name).slice(0, 6)) +
      '</text><text x="' + p.x + '" y="' + (p.y + 26) + '" text-anchor="middle" fill="#5d7185" font-size="8">' +
      esc(p.ip || '') + '</text></g>').join('');
    return links + circles;
  }

  VIEWS.endpoints = async function () {
    const d = await api('/api/endpoints');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Endpoint Security</h1>' +
      '<div class="sub">Registrierte Endgeräte mit Agent-Status, Betriebssystem und Incident-Zuordnung.</div></div></div>' +
      panel('Registrierte Endpoints', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'ID', r: r => esc(r.id) },
        { t: 'OS', r: r => esc(r.os || '–') }, { t: 'IP', r: r => esc(r.ip || '–') },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Agent', r: r => esc(r.agent_version || '–') },
        { t: 'Ereignisse 24h', r: r => num(r.events_24h) }, { t: 'Incidents', r: r => num((r.incidents || []).length) },
        { t: 'Aktion', r: r => '<button class="btn small" data-endpoint="' + esc(r.id) + '">Details</button>' }
      ], d.items, { empty: 'Keine Endpoints registriert' }) +
        (can('endpoints.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>ID</label><input id="ep-id" placeholder="wk-01"></div>' +
          '<div><label>Name</label><input id="ep-name" placeholder="Workstation 01"></div>' +
          '<div><label>Betriebssystem</label><input id="ep-os" placeholder="Windows 11"></div>' +
          '<div><label>IP</label><input id="ep-ip" placeholder="192.168.0.50"></div>' +
          '<div><label>Agent-Version</label><input id="ep-agent" placeholder="1.0"></div></div>' +
          '<button class="btn small" data-mact="ep-add" style="margin-top:8px">Endpoint registrieren</button>' : ''));
  };

  VIEWS.vulnerabilities = async function () {
    const [d, st] = await Promise.all([api('/api/vulnerabilities'), api('/api/vulnerabilities/stats')]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Vulnerability Management</h1>' +
      '<div class="sub">Priorisierung aus CVSS, Ausnutzbarkeit, Asset-Kritikalität und Threat-Intel-Treffern.</div></div></div>' +
      '<div class="grid cards">' + card('Offen', st.open, 'ungeschlossen', 'var(--orange)') +
      card('Kritisch', st.critical, 'sofortige Prüfung', 'var(--red)') +
      card('Überfällig', st.overdue, 'Frist überschritten', 'var(--red)') +
      card('Gesamt', d.items.length, 'Schwachstellen', 'var(--cyan)') + '</div>' +
      '<div style="margin-top:14px">' + panel('Risikobasierte Priorisierung', table([
        { t: 'Risiko', r: r => '<b class="' + (r.risk > 500 ? 'crit' : r.risk > 250 ? 'warn' : 'ok') + '">' + esc(r.risk) + '</b>' },
        { t: 'CVE', r: r => esc(r.cve) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'CVSS', r: r => esc(r.cvss) }, { t: 'Ausnutzbar', r: r => esc(r.exploitability) },
        { t: 'Asset', r: r => esc(r.asset_id || '–') }, { t: 'Patch', r: r => statusBadge(r.patch_status) },
        { t: 'Frist', r: r => esc(r.due_date || '–') }, { t: 'Verantwortlich', r: r => esc(r.owner || '–') },
        { t: 'Aktion', r: r => can('vulns.write') ? '<button class="btn small" data-mact="vuln-patch" data-id="' + r.id + '">Status</button>' : '–' }
      ], d.items, { empty: 'Keine Schwachstellen erfasst' }) +
        (can('vulns.write') ? '<div class="form-grid" style="margin-top:10px"><div><label>CVE</label><input id="vuln-cve" placeholder="CVE-2026-0001"></div>' +
          '<div><label>Titel</label><input id="vuln-title" placeholder="Schwachstelle"></div>' +
          '<div><label>CVSS</label><input id="vuln-cvss" type="number" step="0.1" value="7.5"></div>' +
          '<div><label>Asset-ID</label><input id="vuln-asset" placeholder="server-01"></div>' +
          '<div><label>Ausnutzbarkeit</label><select id="vuln-exploit"><option>unknown</option><option>local</option><option>known</option><option>public</option></select></div>' +
          '<div><label>Frist</label><input id="vuln-due" type="date"></div></div>' +
          '<button class="btn small" data-mact="vuln-add" style="margin-top:8px">Schwachstelle erfassen</button>' : '') + '</div>');
  };

  // ---------- AUTOMATION / ANALYSE ----------

  VIEWS.soar = async function () {
    const [ex, st, rules] = await Promise.all([
      api('/api/soar/executions?limit=200'), api('/api/soar/stats'), api('/api/soar/rules')
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>SOAR</h1>' +
      '<div class="sub">Automatisierte Reaktionen mit expliziter Freigabe für kritische Aktionen. Keine destruktiven Systemeingriffe ohne Operator.</div></div></div>' +
      '<div class="grid cards">' + card('Aktive Regeln', st.rules, 'regelbasiert', 'var(--cyan)') +
      card('Ausgeführt', st.executed, 'protokolliert', 'var(--green)') +
      card('Freigabe erforderlich', st.pending, 'kritische Aktionen', 'var(--red)') + '</div>' +
      '<div style="margin-top:14px">' + panel('Automatisierungs-Executions', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'Aktion', r: r => esc(r.action) }, { t: 'Ziel', r: r => esc(r.target || '–') },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Detail', r: r => esc(r.detail || '–') },
        { t: 'Freigabe', r: r => r.status === 'pending_approval' && can('soar.approve') ?
          '<div class="row-actions"><button class="btn small good" data-soar-approve="' + r.id + '">Freigeben</button>' +
          '<button class="btn small danger" data-soar-deny="' + r.id + '">Ablehnen</button></div>' : '–' }
      ], ex.items, { empty: 'Keine Executions protokolliert' })) + '</div>' +
      '<div style="margin-top:14px">' + panel('Regeln', table([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Aktiv', r: r => r.enabled ? '<span class="ok">ja</span>' : '<span class="dim">nein</span>' },
        { t: 'Trigger', r: r => '<span class="mono dim">' + esc(JSON.stringify(r.trigger).slice(0, 90)) + '</span>' },
        { t: 'Aktionen', r: r => '<span class="mono dim">' + esc(JSON.stringify(r.actions).slice(0, 90)) + '</span>' }
      ], rules.items, { empty: 'Keine SOAR-Regeln konfiguriert' })) + '</div>';
  };

  VIEWS.rules = async function () {
    const [soarRules, detectionRules] = await Promise.all([
      api('/api/soar/rules'),
      can('rules.view') ? api('/api/rules?limit=100').catch(() => ({ items: [] })) : Promise.resolve({ items: [] })
    ]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Regeln & Erkennung</h1>' +
      '<div class="sub">SOAR-Trigger als JSON-Konfiguration; Detection Rules als validierte Daten ohne Codeausführung.</div></div>' +
      '<div class="spacer"></div>' +
      (can('rules.manage') ? '<button class="btn" data-act="import-sigma">SIGMA importieren</button>' +
        '<button class="btn primary" data-act="new-detection-rule">Neue Detection Rule</button>' : '') +
      (can('soar.write') ? '<button class="btn" data-act="new-rule">Neue SOAR-Regel</button>' : '') + '</div>' +
      '<div class="grid two">' + panel('SOAR-Regeln', table([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Aktiv', r: r => r.enabled ? '<span class="ok">ja</span>' : 'nein' },
        { t: 'Aktion', r: r => r.enabled && can('soar.write') ?
          '<button class="btn small" data-rule-toggle="' + esc(r.id) + '" data-enabled="' + r.enabled + '">' +
          (r.enabled ? 'Deaktivieren' : 'Aktivieren') + '</button>' : '–' }
      ], soarRules.items, { empty: 'Keine SOAR-Regeln' })) +
      panel('Detection Rules', table([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Schwere', r: r => sev(r.severity) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Version', r: r => num(r.version) }, { t: 'Treffer', r: r => num(r.hit_count) },
        { t: 'Aktion', r: r => '<button class="btn small" data-det-test="' + esc(r.id) + '">Test</button>' +
          (can('rules.manage') ? '<button class="btn small" data-det-status="' + esc(r.id) +
            '" data-enabled="' + (r.status === 'active' ? '1' : '0') + '">' +
            (r.status === 'active' ? 'Aus' : 'An') + '</button>' : '') +
          '<button class="btn small" data-det-history="' + esc(r.id) + '">Historie</button>' }
      ], detectionRules.items, { empty: 'Keine Detection Rules angelegt' })) + '</div>';
  };

  VIEWS.playbooks = async function () {
    const [rules, ex] = await Promise.all([api('/api/soar/rules'), api('/api/soar/executions?status=pending_approval')]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Playbooks</h1>' +
      '<div class="sub">Ablaufketten aus SOAR-Regeln. Kritische Schritte bleiben freigabepflichtig.</div></div></div>' +
      '<div class="grid cards">' + card('Playbooks', rules.items.length, 'SOAR-Regeln', 'var(--cyan)') +
      card('Freigaben offen', ex.items.length, 'manuelle Entscheidung', 'var(--red)') + '</div>' +
      '<div style="margin-top:14px">' + panel('Ablaufketten', rules.items.length ? rules.items.map(r =>
        '<div class="feed-row"><span class="badge ' + (r.enabled ? 'low' : '') + '">' +
        (r.enabled ? 'AKTIV' : 'INAKTIV') + '</span><b>' + esc(r.name) + '</b><span class="msg">' +
        esc(JSON.stringify(r.actions)) + '</span><span class="dim">' + esc(r.id) + '</span></div>').join('') :
        empty('Keine Playbooks konfiguriert')) + '</div>';
  };

  VIEWS.analytics = async function () {
    const [ov, d] = await Promise.all([api('/api/analytics/overview'), api('/api/analytics/detail')]);
    $('#main').innerHTML = '<div class="view-head"><div><h1>Security Analytics</h1>' +
      '<div class="sub">Kennzahlen und Trends aus Ereignissen, Wartezeiten, Alarmen und Schwachstellen.</div></div></div>' +
      '<div class="grid cards">' + card('MTTD', ov.metrics.mttd_minutes == null ? '–' : ov.metrics.mttd_minutes + ' min', 'Erkennung', 'var(--cyan)') +
      card('MTTR', ov.metrics.mttr_minutes == null ? '–' : ov.metrics.mttr_minutes + ' min', 'Reaktion', 'var(--green)') +
      card('Erkennungsquote', ov.metrics.detection_rate + '%', 'Ereignisse mit Alarm', 'var(--purple)') +
      card('Bestätigte Vorfälle', ov.metrics.confirmed, 'Incidents gesamt', 'var(--orange)') + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Incident-Entwicklung', C.line ? C.line([{ label: 'Incidents', color: '#ffc14d', points: ov.incident_trend.map(x => ({ label: x.day, value: x.count })) }]) : empty('Keine Daten')) +
      panel('Alarmverlauf', C.line ? C.line([{ label: 'Alarme', color: '#ff4d6a', points: ov.alert_trend.map(x => ({ label: x.day, value: x.count })) }]) : empty('Keine Daten')) + '</div>' +
      '<div class="grid three" style="margin-top:14px">' +
      panel('Analysten-Auslastung', C.bars ? C.bars(d.workload.map(x => ({ label: x.analyst, value: x.n, color: '#a98bff' }))) : empty('Keine Daten')) +
      panel('Häufigste Angriffsmuster', C.bars ? C.bars(d.top_attacks.map(x => ({ label: x.event_type, value: x.n, color: '#ff4d6a' }))) : empty('Keine Daten')) +
      panel('Schwachstellenentwicklung', C.line ? C.line([{ label: 'CVEs', color: '#ffc14d', points: d.vuln_trend.map(x => ({ label: x.day, value: x.count })) }]) : empty('Keine Daten')) + '</div>' +
      '<div style="margin-top:14px">' + panel('Reaktionszeiten je Incident', table([
        { t: 'ID', r: r => esc(r.incident_uid) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Dauer (min)', r: r => num(r.minutes) }
      ], d.response, { empty: 'Keine abgeschlossenen Incidents' })) + '</div>';
  };

  VIEWS.reports = async function () {
    const ov = await api('/api/analytics/overview');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Reports</h1>' +
      '<div class="sub">Nachvollziehbare Exporte direkt aus der SOC-Datenbank.</div></div></div>' +
      '<div class="grid cards">' + card('Ereignisse', ov.counts.events_total, 'im Archiv', 'var(--cyan)') +
      card('Incidents', ov.counts.incidents, 'dokumentiert', 'var(--orange)') +
      card('Datenquellen', ov.counts.sources_connected + '/' + ov.counts.sources_total, 'verbunden', 'var(--green)') + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Lagebericht', '<p class="muted">PDF mit Kennzahlen, aktuellen Incidents, Alarmen und Datenquellenstatus.</p>' +
        '<a class="btn primary" href="/api/reports/situation.pdf" data-download="pdf">Lagebericht als PDF</a>') +
      panel('CSV-Exporte', '<div class="row-actions">' +
        ['events', 'alerts', 'incidents', 'iocs', 'assets', 'vulnerabilities', 'audit'].map(k =>
          '<a class="btn" href="/api/reports/export/' + k + '.csv" data-download="csv">' + k + '.csv</a>').join('') + '</div>' +
        '<p class="muted" style="margin-top:10px">Exporte benötigen die Berechtigung <span class="mono">reports.export</span>.</p>') + '</div>';
  };

  VIEWS.audit = async function () {
    const [a, n] = await Promise.all([
      api('/api/audit?limit=300&' + query(['audit_actor', 'audit_action', 'audit_entity'])),
      api('/api/notifications?limit=100')
    ]);
    $('#main').innerHTML = '<div class="grid two">' +
      panel('Audit Trail', toolbar([
        { key: 'audit_actor', label: 'Benutzer', placeholder: 'Benutzer …' },
        { key: 'audit_action', label: 'Aktion', placeholder: 'Aktion …' },
        { key: 'audit_entity', label: 'Objekt', placeholder: 'Objekt …' }
      ]) + table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Benutzer', r: r => esc(r.actor) },
        { t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.entity) },
        { t: 'ID', r: r => esc(r.entity_id) }, { t: 'Detail', r: r => esc(r.detail || '–') }
      ], a.items, { empty: 'Keine Audit-Einträge' })) +
      panel('Benachrichtigungen', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Priorität', r: r => sev(r.priority || 'info') },
        { t: 'Empfänger', r: r => esc(r.recipient) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Inhalt', r: r => esc(r.body) }, { t: 'Gelesen', r: r => r.read_by_user ? 'ja' : 'nein' },
        { t: 'Aktion', r: r => r.read_by_user ? '–' : '<button class="btn small" data-notif-read="' + r.id + '">Gelesen</button>' }
      ], n.items, { empty: 'Keine Benachrichtigungen' })) + '</div>';
  };

  // ---------- PHASE 5: EVENT STREAM, HEALTH, COLLECTOR, AGENTEN, LOGS ----------

  const STREAM_PARAMS = ['q', 'severity', 'event_type', 'ip', 'user', 'host', 'source',
    'date_from', 'date_to', 'status', 'limit'];

  function streamFilter(key) {
    const local = S.filters['stream_' + key];
    const value = local !== undefined ? local : S.filters[key];
    return value == null ? '' : String(value).trim();
  }

  function streamQuery(limitOverride) {
    const p = new URLSearchParams();
    STREAM_PARAMS.forEach(k => {
      if (k === 'limit') return;
      const v = streamFilter(k);
      if (v) p.set(k, v);
    });
    p.set('limit', String(limitOverride || streamFilter('limit') || 100));
    return p.toString();
  }

  function streamMatches(r) {
    const q = streamFilter('q').toLowerCase();
    const sevFilter = streamFilter('severity');
    const type = streamFilter('event_type').toLowerCase();
    const ip = streamFilter('ip');
    const user = streamFilter('user').toLowerCase();
    const host = streamFilter('host').toLowerCase();
    const source = streamFilter('source').toLowerCase();
    const status = streamFilter('status');
    const from = streamFilter('date_from');
    const to = streamFilter('date_to');
    const ts = String(r.ts || '');
    const hay = [r.title, r.description, r.source_id, r.host_name, r.event_type,
      r.user_name, r.src_ip, r.dst_ip].join(' ').toLowerCase();
    if (q && hay.indexOf(q) < 0) return false;
    if (sevFilter && r.severity !== sevFilter) return false;
    if (type && String(r.event_type || '').toLowerCase() !== type) return false;
    if (ip && r.src_ip !== ip && r.dst_ip !== ip) return false;
    if (user && String(r.user_name || '').toLowerCase().indexOf(user) < 0) return false;
    if (host && String(r.host_name || '').toLowerCase().indexOf(host) < 0) return false;
    if (source && String(r.source_id || '').toLowerCase().indexOf(source) < 0) return false;
    if (status && r.status !== status) return false;
    if (from && ts && ts < from) return false;
    if (to && ts && ts.slice(0, 16) > to) return false;
    return true;
  }

  function renderStreamTable(meta) {
    const node = $('#stream-table');
    if (!node) return;
    const limit = Math.max(1, Math.min(500, Number(streamFilter('limit')) || 100));
    const rows = S.streamRows.filter(streamMatches).slice(0, limit);
    node.innerHTML = table([
      { t: 'Zeit', ts: true, r: r => short(r.ts) },
      { t: 'Quelle', r: r => esc(r.source_id || '–') },
      { t: 'Host', r: r => esc(r.host_name || '–') },
      { t: 'Typ', r: r => esc(r.event_type || '–') },
      { t: 'User', r: r => esc(r.user_name || '–') },
      { t: 'Src-IP', r: r => esc(r.src_ip || '–') },
      { t: 'Dst-IP', r: r => esc(r.dst_ip || '–') },
      { t: 'Severity', r: r => sev(r.severity) },
      { t: 'Beschreibung', r: r => esc(r.description || r.title || '–') },
      { t: 'Verarbeitung', r: r => r.status ? statusBadge(r.status) : '<span class="dim">–</span>' },
      { t: 'Alerts', num: true, r: r => num(r.alerts || 0) },
      { t: 'Detail', r: r => '<button class="btn small" data-event="' + esc(r.id) + '">Öffnen</button>' }
    ], rows, { empty: 'Keine Ereignisse für diese Filter – Live-Daten aus /api/live/stream', compact: true });
    const count = $('#stream-count');
    if (count) count.textContent = (meta && meta.total_displayed != null ? meta.total_displayed :
      S.streamRows.length) + ' API-Treffer · ' + rows.length + ' angezeigt' +
      (S.wsConnected ? ' · WebSocket aktiv' : ' · WebSocket getrennt');
    setLiveIndicator(S.wsConnected);
  }

  async function loadStreamLive() {
    const seq = S.routeSeq;
    try {
      const d = await api('/api/live/stream?' + streamQuery());
      if (seq !== S.routeSeq) return;
      S.streamRows = d.items || [];
      renderStreamTable(d);
    } catch (e) {
      if (seq === S.routeSeq) liveError($('#stream-table'), e);
    }
  }

  VIEWS.stream = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>Event Stream</h1>' +
      '<div class="sub">Gefilterter Livestream aus /api/live/stream. WebSocket-Ereignisse ' +
      'ergänzen die Tabelle. <span id="live-state" class="live-indicator' +
      (S.wsConnected ? '' : ' off') + '"></span></div></div><div class="spacer"></div>' +
      (can('events.export') ? '<button class="btn" data-act="stream-export">CSV exportieren</button>' : '') +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      toolbar([
        { key: 'stream_q', label: 'Suche', placeholder: 'Titel, IP, Rohdaten …' },
        { key: 'stream_severity', label: 'Schwere', type: 'select', options: SEVERITY_OPTIONS },
        { key: 'stream_type', label: 'Ereignistyp', placeholder: 'z. B. auth_failed' },
        { key: 'stream_ip', label: 'IP', placeholder: 'Src oder Dst' },
        { key: 'stream_user', label: 'Benutzer', placeholder: 'user_name' },
        { key: 'stream_host', label: 'Host', placeholder: 'host_name' },
        { key: 'stream_source', label: 'Quelle', placeholder: 'source_id' },
        { key: 'stream_from', label: 'Von', type: 'datetime-local', placeholder: '' },
        { key: 'stream_to', label: 'Bis', type: 'datetime-local', placeholder: '' },
        { key: 'stream_status', label: 'Status', type: 'select', options: [
          ['', 'Alle'], ['new', 'Neu'], ['processed', 'Verarbeitet'],
          ['error', 'Fehler'], ['acknowledged', 'Bestätigt']] },
        { key: 'stream_limit', label: 'Limit', type: 'select', options: [
          ['50', '50'], ['100', '100'], ['250', '250'], ['500', '500']] }
      ]) +
      '<span class="pill" id="stream-count">–</span>' +
      '<div style="margin-top:10px" id="stream-table">' + loading() + '</div>';
    S.viewRefresh = loadStreamLive;
    await loadStreamLive();
  };

  function renderHealthView(items) {
    const node = $('#health-technical');
    if (!node) return;
    const summary = $('#health-summary');
    if (summary) {
      const byKind = {};
      items.forEach(x => { byKind[x.kind || 'sonstige'] = (byKind[x.kind || 'sonstige'] || 0) + 1; });
      summary.innerHTML = Object.keys(byKind).length ? Object.keys(byKind).map(k =>
        '<span class="badge">' + esc(k) + ' ' + num(byKind[k]) + '</span>').join(' ') :
        '<span class="dim">Keine technischen Warnungen im gewählten Status</span>';
    }
    node.innerHTML = table([
      { t: 'Schwere', r: r => sev(r.severity) },
      { t: 'Typ', r: r => esc(r.kind || '–') },
      { t: 'Titel', r: r => esc(r.title || '–') },
      { t: 'Detail', r: r => esc(r.detail || '–') },
      { t: 'Entität', r: r => esc((r.entity_type || '') + (r.entity_id ? '/' + r.entity_id : '') || '–') },
      { t: 'Zeit', ts: true, r: r => short(r.created_at) },
      { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Aktion', r: r => can('system.configure') && r.status === 'open' ?
        '<button class="btn small" data-live-act="health-resolve" data-id="' + esc(r.id) + '">Auflösen</button>' : '–' }
    ], items, { empty: 'Keine Ingestion-Health-Warnungen – keine erfundenen Meldungen' });
    if (S.liveHealthNotice) {
      const hint = $('#health-ws-hint');
      if (hint) hint.textContent = 'WebSocket-Hinweis: ' + (S.liveHealthNotice.title || 'Health-Änderung') +
        ' · ' + short(S.liveHealthNotice.ts);
    }
  }

  async function loadHealthView() {
    const seq = S.routeSeq;
    const status = S.filters.health_status || 'open';
    try {
      const d = await api('/api/live/health?status=' + encodeURIComponent(status) + '&limit=200');
      if (seq !== S.routeSeq) return;
      S.liveData.health = d.items || [];
      renderHealthView(S.liveData.health);
    } catch (e) {
      if (seq === S.routeSeq) liveError($('#health-technical'), e);
    }
  }

  VIEWS.health = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>Ingestion Health</h1>' +
      '<div class="sub">Technische Warnungen aus /api/live/health – getrennt von Security-Alerts. ' +
      '<span id="live-state" class="live-indicator' + (S.wsConnected ? '' : ' off') + '"></span></div></div>' +
      '<div class="spacer"></div>' +
      (can('system.configure') ? '<button class="btn primary" data-live-act="health-check">Prüfung ausführen</button>' : '') +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      toolbar([{ key: 'health_status', label: 'Status', type: 'select', options: [
        ['open', 'Offen'], ['resolved', 'Gelöst'], ['all', 'Alle']] }]) +
      '<div class="notice">Hier werden ausschließlich technische Ingestion-Signale angezeigt. ' +
      'Security-Alerts bleiben in der Alarmzentrale und werden nicht mit diesen Warnungen vermischt.</div>' +
      panel('Technische Ingestion-Warnungen',
        '<div class="tagline" id="health-summary" style="margin-bottom:8px"></div>' +
        '<div class="dim" id="health-ws-hint" style="font-size:10px;margin-bottom:6px"></div>' +
        '<div id="health-technical">' + loading() + '</div>') +
      '<div style="margin-top:14px">' + panel('Security-Alerts (getrennt)',
        empty('Security-Alerts sind keine Ingestion-Warnungen und nicht in diesem Endpunkt enthalten.'),
        '<button class="btn small" data-nav="alarms">Alarmzentrale öffnen</button>') + '</div>';
    S.viewRefresh = loadHealthView;
    await loadHealthView();
  };

  function renderCollectors(data) {
    const node = $('#collector-table');
    if (!node) return;
    const manage = can('sources.manage');
    node.innerHTML = table([
      { t: 'ID', r: r => '<span class="mono">' + esc(r.id) + '</span>' },
      { t: 'Name', r: r => esc(r.name || '–') },
      { t: 'Host', r: r => esc(r.host || '–') },
      { t: 'OS', r: r => esc(r.os || '–') },
      { t: 'Version', r: r => esc(r.version || '–') },
      { t: 'Status', r: r => liveBadge(r.status) + (r.enabled ? '' : ' <span class="badge">pausiert</span>') },
      { t: 'Letzter Kontakt', ts: true, r: r => short(r.last_contact) },
      { t: 'Events', num: true, r: r => num(r.events_total) },
      { t: 'Bytes', num: true, r: r => num(r.bytes_total) },
      { t: 'Fehler', num: true, r: r => num(r.error_count) + (r.last_error ? ' · ' + esc(r.last_error) : '') },
      { t: 'cred_version', num: true, r: r => num(r.cred_version) },
      { t: 'Rotiert', ts: true, r: r => short(r.rotated_at) },
      { t: 'Aktion', r: r => manage ? '<div class="row-actions">' +
        '<button class="btn small" data-live-act="collector-edit" data-id="' + esc(r.id) + '">Bearbeiten</button>' +
        '<button class="btn small" data-live-act="collector-rotate" data-id="' + esc(r.id) + '">Rotation</button>' +
        '<button class="btn small" data-live-act="collector-status" data-id="' + esc(r.id) + '" data-action="' +
        (r.enabled ? 'disable' : 'activate') + '">' + (r.enabled ? 'Deaktivieren' : 'Aktivieren') + '</button>' +
        '<button class="btn small" data-live-conn="collector:' + esc(r.id) + '">Protokoll</button></div>' : '–' }
    ], data.items, { empty: 'Keine Collector registriert', compact: true });
    renderCollectorHint();
    setLiveIndicator(S.wsConnected);
  }

  async function loadCollectors() {
    const seq = S.routeSeq;
    try {
      const d = await api('/api/live/collectors');
      if (seq !== S.routeSeq) return;
      S.liveData.collectors = d.items || [];
      renderCollectors(d);
    } catch (e) {
      if (seq === S.routeSeq) liveError($('#collector-table'), e);
    }
  }

  VIEWS.collectors = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>Collector</h1>' +
      '<div class="sub">Registrierte Collector,Credentials-Versionen und Verbindungsprotokolle aus ' +
      '/api/live/collectors. <span id="live-state" class="live-indicator' +
      (S.wsConnected ? '' : ' off') + '"></span></div></div><div class="spacer"></div>' +
      (can('sources.manage') ? '<button class="btn primary" data-live-act="collector-new">Collector anlegen</button>' : '') +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      '<div id="collector-hint"></div>' +
      panel('Collector', '<div id="collector-table">' + loading() + '</div>');
    S.viewRefresh = loadCollectors;
    await loadCollectors();
  };

  function renderAgents() {
    const node = $('#agent-table');
    if (!node) return;
    const status = S.filters.agent_status || '';
    const host = (S.filters.agent_host || '').toLowerCase();
    const rows = (S.liveData.agents || []).filter(a =>
      (!status || a.status === status) &&
      (!host || String(a.hostname || '').toLowerCase().indexOf(host) >= 0));
    node.innerHTML = table([
      { t: 'ID', r: r => '<span class="mono">' + esc(r.id) + '</span>' },
      { t: 'Hostname', r: r => esc(r.hostname || '–') },
      { t: 'OS', r: r => esc(r.os || '–') },
      { t: 'Version', r: r => esc(r.version || '–') },
      { t: 'Quelle', r: r => esc(r.source_id || '–') },
      { t: 'Collector', r: r => esc(r.collector_id || '–') },
      { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Letzter Kontakt', ts: true, r: r => short(r.last_contact) },
      { t: 'Gruppen', r: r => esc(r.groups || '–') }
    ], rows, { empty: 'Keine Agenten synchronisiert – keine erfundenen Endpunkte', compact: true });
    const count = $('#agent-count');
    if (count) count.textContent = rows.length + ' von ' + (S.liveData.agents || []).length + ' Agenten';
  }

  async function loadAgents() {
    const seq = S.routeSeq;
    try {
      const d = await api('/api/live/agents');
      if (seq !== S.routeSeq) return;
      S.liveData.agents = d.items || [];
      renderAgents();
    } catch (e) {
      if (seq === S.routeSeq) liveError($('#agent-table'), e);
    }
  }

  VIEWS.agents = async function () {
    $('#main').innerHTML = '<div class="view-head"><div><h1>Agenten</h1>' +
      '<div class="sub">Aus Wazuh synchronisierte Agenten aus /api/live/agents – ' +
      'ohne Synchronisation bleibt die Liste leer.</div></div><div class="spacer"></div>' +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      toolbar([
        { key: 'agent_status', label: 'Status', type: 'select', options: [
          ['', 'Alle'], ['active', 'Aktiv'], ['disconnected', 'Getrennt'],
          ['never_connected', 'Nie verbunden'], ['unknown', 'Unbekannt']] },
        { key: 'agent_host', label: 'Hostname', placeholder: 'Hostname suchen …' }
      ]) + '<span class="pill" id="agent-count">–</span>' +
      '<div style="margin-top:10px" id="agent-table">' + loading() + '</div>';
    S.viewRefresh = loadAgents;
    await loadAgents();
  };

  function logRows(items, logs) {
    return table([
      { t: 'Typ', r: r => esc(r.type || '–') },
      { t: 'Entität', r: r => esc((r.entity_type || r.entity || '') +
        (r.entity_id ? '/' + r.entity_id : '') || '–') },
      { t: 'Aktion', r: r => esc(r.action || '–') },
      { t: 'Status', r: r => liveBadge(r.status) },
      { t: 'Detail', r: r => esc(r.detail || '–') },
      { t: 'Actor', r: r => esc(r.actor || '–') },
      { t: 'Zeit', ts: true, r: r => short(logs ? r.created_at : r.created_at || r.ts) }
    ], items, { empty: 'Keine Protokolleinträge aus der API', compact: true });
  }

  function renderWazuhStatus(w) {
    const node = $('#wazuh-status');
    if (!node) return;
    if (!w) { node.innerHTML = errorState('Wazuh-Status nicht verfügbar'); return; }
    const connected = w.status === 'connected';
    node.innerHTML = '<div class="notice ' + (connected ? 'info' : '') + '">' +
      (connected ? 'API meldet Status „connected“.' :
        'API meldet Status „' + esc(w.status || 'unbekannt') + '“ – keine Verbindung angenommen.') + '</div>' +
      detailItems([
        ['Status', liveBadge(w.status), true],
        ['Version', esc(w.version || '–'), true],
        ['Letzter Test', esc(short(w.last_test)), true],
        ['Letzte Sync', esc(short(w.last_sync)), true],
        ['Syncs', num(w.sync_count), true],
        ['Fehler', esc(w.error || '–'), true],
        ['Indexer konfiguriert', w.indexer_configured ? 'ja' : 'nein', true],
        ['TLS-Verifizierung', w.verify_tls ? 'aktiv' : 'deaktiviert', true],
        ['Env-aktiviert', w.enabled_by_env ? 'ja' : 'nein', true],
        ['Manager-URL', esc(w.manager_url || '–'), true]
      ]);
  }

  function renderIntegrationLogs() {
    const type = (S.filters.log_type || '').toLowerCase();
    const entity = (S.filters.log_entity || '').toLowerCase();
    const match = r => (!type || String(r.type || '').toLowerCase().indexOf(type) >= 0) &&
      (!entity || (String(r.entity_type || r.entity || '') + '/' + String(r.entity_id || ''))
        .toLowerCase().indexOf(entity) >= 0);
    const logs = (S.liveData.integrationLogs || []).filter(match);
    const conns = (S.liveData.connections || []).filter(match);
    const logsNode = $('#integration-log-table');
    if (logsNode) logsNode.innerHTML = logRows(logs, true);
    const connNode = $('#connection-log-table');
    if (connNode) connNode.innerHTML = logRows(conns, true);
    renderWazuhStatus(S.liveData.wazuh);
  }

  async function loadIntegrationLogs() {
    const seq = S.routeSeq;
    const results = await Promise.allSettled([
      api('/api/live/integration-logs?limit=200'),
      api('/api/live/connections?limit=200'),
      api('/api/live/connectors/wazuh')
    ]);
    if (seq !== S.routeSeq) return;
    S.liveData.integrationLogs = results[0].status === 'fulfilled' ? results[0].value.items || [] : [];
    S.liveData.connections = results[1].status === 'fulfilled' ? results[1].value.items || [] : [];
    S.liveData.wazuh = results[2].status === 'fulfilled' ? results[2].value : null;
    renderIntegrationLogs();
    if (results[0].status === 'rejected') liveError($('#integration-log-table'), results[0].reason);
    if (results[1].status === 'rejected') liveError($('#connection-log-table'), results[1].reason);
  }

  VIEWS['integration-logs'] = async function () {
    const manage = can('integrations.manage');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Integrationsprotokolle</h1>' +
      '<div class="sub">Protokolle aus /api/live/integration-logs und /api/live/connections ' +
      'sowie Status aus /api/live/connectors/wazuh.</div></div><div class="spacer"></div>' +
      (manage ? '<button class="btn" data-live-act="wazuh-config">Wazuh konfigurieren</button>' +
        '<button class="btn" data-live-act="wazuh-test">Testen</button>' +
        '<button class="btn primary" data-live-act="wazuh-sync">Sync ausführen</button>' : '') +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      toolbar([
        { key: 'log_type', label: 'Typ', placeholder: 'connection / audit …' },
        { key: 'log_entity', label: 'Entität', placeholder: 'source / collector / wazuh …' }
      ]) +
      '<div class="grid two" style="margin-top:12px">' +
      panel('Integrationsprotokolle', '<div id="integration-log-table">' + loading() + '</div>') +
      panel('Verbindungsprotokolle', '<div id="connection-log-table">' + loading() + '</div>') + '</div>' +
      '<div style="margin-top:14px">' + panel('Wazuh-Connector',
        '<div id="wazuh-status">' + loading() + '</div>',
        '<span class="panel-sub">Status ausschließlich aus der API</span>') + '</div>';
    S.viewRefresh = loadIntegrationLogs;
    await loadIntegrationLogs();
  };

  // ---------- ADMINISTRATION ----------

  VIEWS.sources = async function () {
    const seq = S.routeSeq;
    const manage = can('sources.manage');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Datenquellen</h1>' +
      '<div class="sub">Konfiguration aus /api/admin/sources, Laufzeitdaten aus /api/live/sources. ' +
      'Nicht konfigurierte Quellen bleiben klar gekennzeichnet.</div></div><div class="spacer"></div>' +
      (manage ? '<button class="btn primary" data-live-act="source-new">Quelle anlegen</button>' : '') +
      '<button class="btn" data-act="refresh">Neu laden</button></div>' +
      '<div id="source-table">' + loading() + '</div>' +
      '<div class="notice info" style="margin-top:10px">Ingestion über <span class="mono">POST /api/ingest/token</span> mit ' +
      '<span class="mono">X-Ingest-Token</span>. Systemquellen können nicht gelöscht werden.</div>';
    S.viewRefresh = loadSourcesLive;
    await loadSourcesLive();
  };

  async function loadSourcesLive() {
    const seq = S.routeSeq;
    const results = await Promise.allSettled([api('/api/admin/sources'), api('/api/live/sources')]);
    if (seq !== S.routeSeq) return;
    const node = $('#source-table');
    if (!node) return;
    if (results[0].status === 'rejected' && results[1].status === 'rejected') {
      liveError(node, results[0].reason);
      return;
    }
    const admin = results[0].status === 'fulfilled' ? results[0].value : { items: [] };
    const live = results[1].status === 'fulfilled' ? results[1].value : { items: [], metrics: {} };
    const byId = {};
    (live.items || []).forEach(x => { byId[x.id] = x; });
    const items = (admin.items || []).map(x => Object.assign({}, x, byId[x.id] || {}));
    S.liveData.sources = items;
    const manage = can('sources.manage');
    const latency = live.metrics && live.metrics.processing_latency_ms != null ?
      live.metrics.processing_latency_ms + ' ms' : '–';
    node.innerHTML = table([
      { t: 'Name', r: r => esc(r.name || r.id) },
      { t: 'Hersteller', r: r => esc(r.vendor || '–') },
      { t: 'Produkt', r: r => esc(r.product || '–') },
      { t: 'Typ', r: r => esc(r.type || '–') },
      { t: 'Host/IP', r: r => esc(r.host || '–') },
      { t: 'Verbindung', r: r => esc(r.connection_type || '–') },
      { t: 'Konfiguration', r: r => liveBadge(r.config_status || 'unbekannt') },
      { t: 'Status', r: r => liveBadge(r.status) + (r.enabled ? '' : ' <span class="badge">pausiert</span>') },
      { t: 'Letzter Kontakt', ts: true, r: r => short(r.last_contact || r.last_success) },
      { t: 'Events', num: true, r: r => num(r.event_count) },
      { t: 'EPS', num: true, r: r => num(r.eps) },
      { t: 'Fehler', num: true, r: r => num(r.error_count) + (r.last_error ? ' · ' + esc(r.last_error) : '') },
      { t: 'Latenz', r: r => esc(latency) },
      { t: 'Erstellt', ts: true, r: r => short(r.created_at) },
      { t: 'Aktion', r: r => '<div class="row-actions">' +
        '<button class="btn small" data-live-conn="source:' + esc(r.id) + '">Protokoll</button>' +
        (manage ? '<button class="btn small" data-live-act="source-edit" data-id="' + esc(r.id) + '">Bearbeiten</button>' +
          '<button class="btn small" data-live-act="source-test" data-id="' + esc(r.id) + '">Testen</button>' +
          '<button class="btn small" data-live-act="source-status" data-id="' + esc(r.id) + '" data-action="activate">Aktivieren</button>' +
          '<button class="btn small" data-live-act="source-status" data-id="' + esc(r.id) + '" data-action="pause">Pausieren</button>' +
          '<button class="btn small" data-live-act="source-status" data-id="' + esc(r.id) + '" data-action="disable">Deaktivieren</button>' +
          (SYSTEM_SOURCES.indexOf(r.id) < 0 ? '<button class="btn small danger" data-live-act="source-delete" data-id="' +
            esc(r.id) + '">Löschen</button>' : '') : '') + '</div>' }
    ], items, { empty: 'Keine Datenquellen konfiguriert', compact: true });
  }

  VIEWS.integrations = async function () {
    const d = await api('/api/admin/integrations');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Integrationen</h1>' +
      '<div class="sub">Externe Dienste erst nach erfolgreichem Test als verbunden markiert. Secrets verschlüsselt gespeichert.</div></div></div>' +
      panel('Konfigurierte Integrationen', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Letzter Test', ts: true, r: r => short(r.last_test) },
        { t: 'Fehler', r: r => esc(r.error || '–') },
        { t: 'Konfiguration', r: r => '<span class="mono dim">' + esc(JSON.stringify(r.config).slice(0, 100)) + '</span>' },
        { t: 'Aktion', r: r => can('admin.integrations') ?
          '<div class="row-actions"><button class="btn small" data-int-config="' + esc(r.id) + '">Konfigurieren</button>' +
          '<button class="btn small" data-int-test="' + esc(r.id) + '">Testen</button></div>' : '–' }
      ], d.items, { empty: 'Keine Integrationen konfiguriert' }));
  };

  VIEWS.config = async function () {
    const d = await api('/api/admin/config');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Systemkonfiguration</h1>' +
      '<div class="sub">Laufzeitparameter, gespeicherte Einstellungen und DEMO-Datenverwaltung.</div></div></div>' +
      '<div class="grid two">' + panel('Laufzeit', '<div class="detail-grid">' +
        Object.entries(d.runtime).map(([k, v]) => '<div class="detail-item"><span>' + esc(k) +
          '</span><b>' + esc(String(v)) + '</b></div>').join('') + '</div>') +
      panel('Einstellungen', table([
        { t: 'Schlüssel', r: r => esc(r.key) }, { t: 'Wert', r: r => esc(r.value) },
        { t: 'Verschlüsselt', r: r => r.encrypted ? 'ja' : 'nein' }, { t: 'Geändert', ts: true, r: r => short(r.updated_at) }
      ], d.items, { empty: 'Keine Einstellungen gespeichert' }) +
        (can('admin.config') ? '<div class="form-grid" style="margin-top:10px"><div><label>Schlüssel</label><input id="cfg-key" placeholder="z. B. org.name"></div>' +
          '<div><label>Wert</label><input id="cfg-value" placeholder="Wert"></div></div>' +
          '<div class="row-actions" style="margin-top:8px"><button class="btn small" data-mact="cfg-save">Speichern</button>' +
          '<button class="btn small danger" data-act="seed-demo">Demodaten laden</button>' +
          '<button class="btn small" data-act="clear-demo">Demodaten entfernen</button></div>' : '')) + '</div>';
  };

  // ---------- IAM: Listen, Tabellen und Dialoge ----------

  function roleBadges(roles) {
    const list = roles || [];
    return list.length ? list.map(r => '<span class="badge">' + esc(r) + '</span>').join(' ') : '<span class="dim">–</span>';
  }

  function permBadges(list) {
    const items = list || [];
    if (!items.length) return '<span class="dim">Keine</span>';
    const shown = items.slice(0, 6).map(p => '<span class="badge">' + esc(p) + '</span>').join(' ');
    return shown + (items.length > 6 ? ' <span class="dim">+' + (items.length - 6) + '</span>' : '');
  }

  function resultBadge(value) {
    const cls = { success: 'low', ok: 'low', active: 'low', failure: 'critical', denied: 'critical',
      warning: 'high', mfa_enrollment: 'high', mfa_failed: 'high', disabled: '' }[String(value || '').toLowerCase()] || '';
    return '<span class="badge ' + cls + '">' + esc(String(value || '–').replaceAll('_', ' ')) + '</span>';
  }

  function shortId(value) {
    const s = String(value || '');
    if (!s) return '–';
    return '<span class="mono dim" title="' + esc(s) + '">' + esc(s.slice(0, 14)) + (s.length > 14 ? '…' : '') + '</span>';
  }

  function iamSessionsTable(items, withUser, own) {
    return table([
      { t: 'Benutzer', r: r => withUser ? esc(r.username || '–') : '–' },
      { t: 'Sitzung', r: r => shortId(r.jti) },
      { t: 'Erstellt', ts: true, r: r => short(r.created_at) },
      { t: 'Zuletzt gesehen', ts: true, r: r => short(r.last_seen_at) },
      { t: 'IP', r: r => esc(r.ip || '–') },
      { t: 'User-Agent', r: r => '<span class="iam-cell">' + esc(r.user_agent || '–') + '</span>' },
      { t: 'Scope', r: r => esc(r.scope || 'full') },
      { t: 'Status', r: r => r.revoked ? resultBadge('revoked') : (r.expired ? resultBadge('expired') : resultBadge('active')) },
      { t: 'Aktion', r: r => own && !r.revoked && !r.current ?
        '<button class="btn small danger" data-iam="my-session-revoke" data-sid="' + esc(r.jti) + '">Widerrufen</button>' :
        ((withUser && !r.revoked && can('sessions.revoke')) ?
          '<button class="btn small danger" data-iam="admin-session-revoke" data-id="' + esc(r.user_id) +
          '" data-sid="' + esc(r.jti) + '">Widerrufen</button>' : '–') }
    ], items, { empty: 'Keine Sitzungen erfasst', compact: true });
  }

  function loginHistoryTable(items, withUser) {
    return table([
      { t: 'Zeit', ts: true, r: r => short(r.ts) },
      { t: 'Benutzer', r: r => withUser ? esc(r.username || '–') : '–' },
      { t: 'Ergebnis', r: r => resultBadge(r.result) },
      { t: 'IP', r: r => esc(r.ip || '–') },
      { t: 'User-Agent', r: r => '<span class="iam-cell">' + esc(r.user_agent || '–') + '</span>' },
      { t: 'Methode', r: r => esc(r.method || '–') },
      { t: 'Correlation', r: r => shortId(r.correlation_id) },
      { t: 'Sitzung', r: r => shortId(r.session_id) },
      { t: 'Grund', r: r => '<span class="iam-cell">' + esc(r.failure_reason || '–') + '</span>' }
    ], items, { empty: 'Keine Anmeldungen im gewählten Filter', compact: true });
  }

  function securityTable(items, withUser) {
    return table([
      { t: 'Zeit', ts: true, r: r => short(r.ts) },
      { t: 'Benutzer', r: r => withUser ? esc(r.username || '–') : '–' },
      { t: 'Ereignis', r: r => esc(r.event_type) },
      { t: 'Ergebnis', r: r => resultBadge(r.result) },
      { t: 'IP', r: r => esc(r.ip || '–') },
      { t: 'User-Agent', r: r => '<span class="iam-cell">' + esc(r.user_agent || '–') + '</span>' },
      { t: 'Beschreibung', r: r => '<span class="iam-cell">' + esc(r.description || '–') + '</span>' },
      { t: 'Correlation', r: r => shortId(r.correlation_id) },
      { t: 'Sitzung', r: r => shortId(r.session_id) }
    ], items, { empty: 'Keine Sicherheitseinträge im gewählten Filter', compact: true });
  }

  function permissionChecklist(items, selected, id) {
    const chosen = selected || [];
    if (!items || !items.length) return empty('Kein Berechtigungskatalog verfügbar');
    return '<div class="iam-perm-list" id="' + esc(id || 'iam-perms') + '">' + items.map(p =>
      '<label class="' + (p.critical ? 'critical' : '') + '"><input type="checkbox" value="' + esc(p.permission) + '"' +
      (chosen.indexOf(p.permission) >= 0 ? ' checked' : '') + '><span><span class="mono">' +
      esc(p.permission) + '</span> – ' + esc(p.label) + (p.critical ? ' <b>(kritisch)</b>' : '') +
      '</span></label>').join('') + '</div>';
  }

  function findUser(id) {
    return (S.iam.users || []).find(u => String(u.id) === String(id)) || null;
  }

  function roleOptions(roles, primary, selected) {
    const chosen = selected || [];
    return roles.map(r => '<option value="' + esc(r.role_key) + '"' +
      (r.role_key === primary ? ' selected' : '') + '>' + esc(r.label || r.role_key) + '</option>').join('') +
      (roles.some(r => r.role_key === primary) ? '' :
        '<option value="' + esc(primary) + '" selected>' + esc(primary) + '</option>');
  }

  function roleMultiOptions(roles, selected) {
    const chosen = selected || [];
    return roles.map(r => '<option value="' + esc(r.role_key) + '"' +
      (chosen.indexOf(r.role_key) >= 0 ? ' selected' : '') + '>' + esc(r.label || r.role_key) + '</option>').join('');
  }

  function isSuperAdmin() {
    const u = S.user || {};
    return ((u.roles || []).concat([u.role])).some(r => r === 'admin' || r === 'super_admin');
  }

  function userActions(u) {
    const out = [];
    const id = esc(u.id);
    const self = String(u.id) === String((S.user || {}).id);
    if (can('users.update')) out.push('<button class="btn small" data-iam="user-edit" data-id="' + id + '">Bearbeiten</button>');
    if (can('users.reset_password') && !self) {
      out.push('<button class="btn small" data-iam="user-password-reset" data-id="' + id + '">Passwort-Reset</button>');
      out.push('<button class="btn small" data-iam="user-mfa-reset" data-id="' + id + '">MFA-Reset</button>');
    }
    if (can('users.reset_password') && !self && isSuperAdmin() &&
        ((u.roles || []).concat([u.role])).some(r => r === 'admin' || r === 'super_admin')) {
      out.push('<button class="btn small" data-iam="user-emergency-code" data-id="' + id + '">Notfallcode</button>');
    }
    if (can('users.update') && !self) {
      out.push('<button class="btn small" data-iam="user-unlock" data-id="' + id + '">Entsperren</button>');
      ['active', 'disabled', 'archived'].forEach(s => {
        if (s !== u.status) out.push('<button class="btn small" data-iam="user-status" data-id="' + id +
          '" data-status="' + s + '">' + { active: 'Aktivieren', disabled: 'Deaktivieren', archived: 'Archivieren' }[s] + '</button>');
      });
    }
    if (can('sessions.view')) out.push('<button class="btn small" data-iam="user-sessions" data-id="' + id + '">Sitzungen</button>');
    if (can('sessions.revoke')) out.push('<button class="btn small danger" data-iam="user-revoke-sessions" data-id="' + id + '">Sitzungen widerrufen</button>');
    if (can('users.view')) out.push('<button class="btn small" data-iam="user-login-history" data-id="' + id + '">Login-Historie</button>');
    if (can('permissions.view')) out.push('<button class="btn small" data-iam="user-permissions" data-id="' + id + '">Rechte</button>');
    return out.length ? '<div class="row-actions iam-actions">' + out.join('') + '</div>' : '–';
  }

  function iamRoleList() {
    if (S.iam.roleItems && S.iam.roleItems.length) return S.iam.roleItems;
    return Object.keys(S.iam.roles || {}).map(k => ({ role_key: k, label: S.iam.roles[k] }));
  }

  async function iamCatalog() {
    if (S.iam.catalog) return S.iam.catalog;
    if (!can('permissions.view')) return [];
    try { S.iam.catalog = (await api('/api/admin/permissions')).items || []; } catch (_) { S.iam.catalog = []; }
    return S.iam.catalog;
  }

  VIEWS.users = async function () {
    const d = await api('/api/admin/users');
    S.iam.users = d.items || [];
    S.iam.roles = d.roles || {};
    if (can('roles.view')) {
      try { S.iam.roleItems = (await api('/api/admin/roles')).items || []; } catch (_) { /* Rollenliste optional */ }
    }
    const roles = iamRoleList();
    const q = (S.filters.user_q || '').toLowerCase();
    const status = S.filters.user_status || '';
    const rows = S.iam.users.filter(u => {
      const hay = [u.username, u.full_name, u.email, (u.roles || []).join(' ')].join(' ').toLowerCase();
      return (!q || hay.indexOf(q) >= 0) && (!status || u.status === status);
    });
    $('#main').innerHTML = '<div class="view-head"><div><h1>Benutzerverwaltung</h1>' +
      '<div class="sub">Konten, Rollen, MFA-Status und Sitzungen aus der eigenen IAM-Datenbank.</div></div>' +
      '<div class="spacer"></div>' + (can('users.create') ?
        '<button class="btn primary" data-iam="user-new">Benutzer anlegen</button>' : '') + '</div>' +
      toolbar([
        { key: 'user_q', label: 'Suche', placeholder: 'Benutzer, Name, E-Mail, Rolle …' },
        { key: 'user_status', label: 'Status', type: 'select', options: [
          ['', 'Alle'], ['active', 'Aktiv'], ['disabled', 'Deaktiviert'], ['archived', 'Archiviert']] }
      ]) +
      panel('Benutzer (' + rows.length + ')', table([
        { t: 'Benutzername', r: r => '<b>' + esc(r.username) + '</b>' },
        { t: 'Name', r: r => esc(r.full_name || [r.first_name, r.last_name].filter(Boolean).join(' ') || '–') },
        { t: 'Rollen', r: r => roleBadges(r.roles) },
        { t: 'Primärrolle', r: r => '<span class="mono">' + esc(r.role) + '</span>' },
        { t: 'Status', r: r => resultBadge(r.status || (r.active ? 'active' : 'disabled')) },
        { t: 'MFA', r: r => r.mfa_enabled ? '<span class="badge low">aktiv</span>' :
          '<span class="badge">inaktiv</span>' + (r.mfa_required ? ' <span class="badge high">pflicht</span>' : '') },
        { t: 'Fehlversuche', num: true, r: r => num(r.failed_logins) },
        { t: 'Letzte Anmeldung', ts: true, r: r => short(r.last_login) },
        { t: 'Aktion', r: r => userActions(r) }
      ], rows, { empty: 'Keine Benutzer für die gewählten Filter' }));
  };

  VIEWS.roles = async function () {
    const d = await api('/api/admin/roles');
    S.iam.roleItems = d.items || [];
    await iamCatalog();
    $('#main').innerHTML = '<div class="view-head"><div><h1>Rollen</h1>' +
      '<div class="sub">Rollen mit Labels, Beschreibung und kanonischen Berechtigungen.</div></div>' +
      '<div class="spacer"></div>' + (can('roles.manage') ?
        '<button class="btn primary" data-iam="role-new">Rolle anlegen</button>' : '') + '</div>' +
      (can('roles.manage') ? '<div class="notice info">Rollen dürfen nur von Super Admins angelegt oder kritisch verändert werden.</div>' : '') +
      panel('Rollen', table([
        { t: 'Rolle', r: r => '<b>' + esc(r.label) + '</b>' },
        { t: 'Schlüssel', r: r => '<span class="mono">' + esc(r.role_key) + '</span>' },
        { t: 'Beschreibung', r: r => '<span class="iam-cell">' + esc(r.description || '–') + '</span>' },
        { t: 'Typ', r: r => r.system_role ? '<span class="badge">System</span>' : '<span class="badge new">custom</span>' },
        { t: 'Aktiv', r: r => r.active ? '<span class="ok">ja</span>' : '<span class="dim">nein</span>' },
        { t: 'Berechtigungen', r: r => permBadges(r.permissions) },
        { t: 'Aktion', r: r => can('roles.manage') ?
          '<button class="btn small" data-iam="role-edit" data-key="' + esc(r.role_key) + '">Bearbeiten</button>' : '–' }
      ], S.iam.roleItems, { empty: 'Keine Rollen verfügbar' }));
  };

  VIEWS.permissions = async function () {
    const d = await api('/api/admin/permissions');
    S.iam.catalog = d.items || [];
    const q = (S.filters.perm_q || '').toLowerCase();
    const critical = S.filters.perm_critical || '';
    const rows = S.iam.catalog.filter(p =>
      (!q || (p.permission + ' ' + p.label).toLowerCase().indexOf(q) >= 0) &&
      (!critical || String(!!p.critical) === critical));
    $('#main').innerHTML = '<div class="view-head"><div><h1>Berechtigungskatalog</h1>' +
      '<div class="sub">Kanonische Rechte des Servers. Kritische Rechte dürfen nur Super Admins vergeben.</div></div></div>' +
      toolbar([
        { key: 'perm_q', label: 'Suche', placeholder: 'Permission oder Label …' },
        { key: 'perm_critical', label: 'Kritikalität', type: 'select', options: [
          ['', 'Alle'], ['true', 'Nur kritische'], ['false', 'Nur normale']] }
      ]) +
      panel('Berechtigungen (' + rows.length + ')', table([
        { t: 'Permission', r: r => '<span class="mono">' + esc(r.permission) + '</span>' },
        { t: 'Bezeichnung', r: r => esc(r.label) },
        { t: 'Kritisch', r: r => r.critical ? '<span class="badge critical">ja</span>' : '<span class="dim">nein</span>' }
      ], rows, { empty: 'Keine Berechtigungen für die gewählten Filter' }));
  };

  VIEWS.policies = async function () {
    const d = await api('/api/admin/policies');
    S.iam.policies = d.items || {};
    const keys = Object.keys(S.iam.policies).sort();
    const rows = keys.map(k => {
      const v = S.iam.policies[k];
      const type = Array.isArray(v) ? 'list' : (typeof v === 'boolean' ? 'bool' : (typeof v === 'number' ? 'number' : 'text'));
      const id = 'pol-' + k.replace(/[^a-zA-Z0-9_-]/g, '_');
      let input;
      if (type === 'bool') input = '<select id="' + id + '" data-pol-type="bool"><option value="true"' +
        (v ? ' selected' : '') + '>ja</option><option value="false"' + (!v ? ' selected' : '') + '>nein</option></select>';
      else if (type === 'list') input = '<input id="' + id + '" data-pol-type="list" value="' +
        esc(v.join(', ')) + '" placeholder="kommagetrennt">';
      else input = '<input id="' + id + '" data-pol-type="' + type + '" type="' +
        (type === 'number' ? 'number' : 'text') + '" value="' + esc(String(v)) + '">';
      return '<div class="policy-row"><label for="' + id + '">' + esc(k) + ' <span class="dim">(' + type + ')</span></label>' +
        input + (can('policies.manage') ? '<button class="btn small" data-iam="policy-save" data-key="' +
          esc(k) + '">Speichern</button>' : '') + '</div>';
    }).join('');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Sicherheitsrichtlinien</h1>' +
      '<div class="sub">Zahlen, Schalter und Rollenlisten – Änderungen werden sofort serverseitig geprüft und protokolliert.</div></div></div>' +
      panel('Richtlinien', rows ? '<div class="policy-grid">' + rows + '</div>' : empty('Keine Richtlinien verfügbar'));
  };

  VIEWS.sessions = async function () {
    const p = new URLSearchParams();
    if (S.filters.sess_user) p.set('username', S.filters.sess_user);
    const d = await api('/api/admin/sessions?' + p.toString());
    $('#main').innerHTML = '<div class="view-head"><div><h1>Sitzungen</h1>' +
      '<div class="sub">Alle aktiven und widerrufenen Sitzungen – inklusive IP, User-Agent und Scope.</div></div></div>' +
      toolbar([{ key: 'sess_user', label: 'Benutzer', placeholder: 'Benutzername …' }]) +
      panel('Sitzungen (' + d.total + ')', iamSessionsTable(d.items, true));
  };

  VIEWS.login_history = async function () {
    const p = new URLSearchParams({ limit: '200' });
    if (S.filters.lh_user) p.set('username', S.filters.lh_user);
    if (S.filters.lh_result) p.set('result', S.filters.lh_result);
    const d = await api('/api/admin/login-history?' + p.toString());
    $('#main').innerHTML = '<div class="view-head"><div><h1>Anmeldehistorie</h1>' +
      '<div class="sub">Anmeldeversuche mit Ergebnis, IP, User-Agent und Correlation-ID.</div></div></div>' +
      toolbar([
        { key: 'lh_user', label: 'Benutzer', placeholder: 'Benutzername …' },
        { key: 'lh_result', label: 'Ergebnis', type: 'select', options: [
          ['', 'Alle'], ['success', 'Erfolg'], ['failure', 'Fehlgeschlagen'],
          ['mfa_enrollment', 'MFA-Einrichtung']] }
      ]) + panel('Anmeldungen (' + d.total + ')', loginHistoryTable(d.items, true));
  };

  VIEWS.security_log = async function () {
    const p = new URLSearchParams({ limit: '200' });
    if (S.filters.sl_type) p.set('event_type', S.filters.sl_type);
    if (S.filters.sl_result) p.set('result', S.filters.sl_result);
    const [d, req] = await Promise.all([
      api('/api/admin/security-log?' + p.toString()),
      can('users.reset_password') ? api('/api/admin/password-reset-requests?limit=20') : Promise.resolve({ items: [] })
    ]);
    const openRequests = (req.items || []).filter(r => r.status === 'open');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Sicherheitsprotokoll</h1>' +
      '<div class="sub">IAM-Ereignisse mit Ergebnis, Correlation-ID und verantwortlicher Sitzung.</div></div></div>' +
      toolbar([
        { key: 'sl_type', label: 'Ereignis', placeholder: 'z. B. login_success' },
        { key: 'sl_result', label: 'Ergebnis', type: 'select', options: [
          ['', 'Alle'], ['success', 'Erfolg'], ['failure', 'Fehlgeschlagen'],
          ['warning', 'Warnung'], ['denied', 'Verweigert']] }
      ]) +
      panel('Sicherheitsereignisse (' + d.total + ')', securityTable(d.items, true)) +
      '<div style="margin-top:14px">' + panel('Offene Passwort-Reset-Anfragen', table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) },
        { t: 'Benutzer', r: r => esc(r.username) },
        { t: 'IP', r: r => esc(r.ip || '–') },
        { t: 'Status', r: r => resultBadge(r.status) },
        { t: 'Aktion', r: r => can('users.reset_password') && r.user_id ?
          '<button class="btn small" data-iam="user-password-reset" data-id="' + esc(r.user_id) +
          '">Reset ausstellen</button>' : '–' }
      ], openRequests, { empty: 'Keine offenen Reset-Anfragen' })) + '</div>';
  };

  VIEWS.profile = async function () {
    const [me, sessions, hist, sec, rc] = await Promise.all([
      api('/api/auth/me'),
      api('/api/auth/sessions'),
      api('/api/auth/login-history?limit=50'),
      api('/api/auth/security-log?limit=50'),
      api('/api/auth/mfa/recovery-codes')
    ]);
    S.user = me;
    S.perms = me.permissions || S.perms;
    applyNavPermissions();
    $('#user-name').textContent = me.full_name || me.username;
    $('#user-role').textContent = me.role_label || me.role;
    const facts = [
      ['Benutzername', me.username], ['Name', me.full_name || [me.first_name, me.last_name].filter(Boolean).join(' ') || '–'],
      ['E-Mail', me.email || '–'], ['Rollen', (me.roles || []).join(', ') || me.role],
      ['Primärrolle', me.role_label || me.role], ['MFA', me.mfa_enabled ? 'aktiviert' : 'nicht aktiviert'],
      ['MFA-Pflicht', me.mfa_required ? 'ja' : 'nein'],
      ['Passwortwechsel fällig', me.must_change_password ? 'ja' : 'nein'],
      ['Letzte Anmeldung', short(me.last_login)],
      ['Recovery-Codes', rc.unused + ' unbenutzt / ' + rc.total + ' gesamt']
    ];
    $('#main').innerHTML = '<div class="view-head"><div><h1>Mein Profil</h1>' +
      '<div class="sub">Eigene Daten, MFA, Sitzungen und Anmeldeaktivität aus der IAM-Datenbank.</div></div>' +
      '<div class="spacer"></div><div class="row-actions">' +
      '<button class="btn" data-iam="profile-edit">Profil bearbeiten</button>' +
      '<button class="btn" data-act="change-password">Passwort ändern</button>' +
      (me.mfa_enabled ? '<button class="btn" data-iam="mfa-disable">MFA deaktivieren</button>' +
        '<button class="btn" data-iam="mfa-regen">Recovery-Codes neu erzeugen</button>' :
        '<button class="btn primary" data-iam="mfa-setup">MFA einrichten</button>') +
      '<button class="btn danger" data-iam="my-sessions-revoke-all">Alle Sitzungen widerrufen</button>' +
      '</div></div>' +
      '<div class="grid two">' +
      panel('Konto', '<div class="detail-grid">' + facts.map(([k, v]) =>
        '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>') +
      panel('Effektive Rechte (' + S.perms.length + ')', '<div class="tagline">' +
        S.perms.map(p => '<span class="badge">' + esc(p) + '</span>').join(' ') + '</div>') + '</div>' +
      '<div style="margin-top:14px">' + panel('Eigene Sitzungen', iamSessionsTable(sessions.items || [], false, true)) + '</div>' +
      '<div class="grid two" style="margin-top:14px">' +
      panel('Eigene Anmeldehistorie', loginHistoryTable(hist.items || [], false)) +
      panel('Eigenes Sicherheitsprotokoll', securityTable(sec.items || [], false)) + '</div>';
  };

  // ---------- IAM: Dialoge und Aktionen ----------

  function openUserModal(u) {
    const roles = iamRoleList();
    const isNew = !u;
    const prefix = isNew ? 'un' : 'ue2';
    const primary = isNew ? 'analyst_l1' : u.role;
    const selected = isNew ? [primary] : (u.roles || [primary]);
    const self = !isNew && String(u.id) === String((S.user || {}).id);
    const disabled = self ? ' disabled' : '';
    const roleSelect = '<select id="' + prefix + '-role"' + disabled + '>' +
      roleOptions(roles, primary, selected) + '</select>';
    const multiSelect = '<select id="' + prefix + '-roles" multiple size="5"' + disabled + '>' +
      roleMultiOptions(roles, selected) + '</select>';
    const body = '<div class="form-grid">' +
      (isNew ? '<div><label>Benutzername</label><input id="un-user"></div>' +
        '<div><label>Passwort (min. 12)</label><input id="un-pass" type="password"></div>' : '') +
      '<div><label>Primärrolle</label>' + roleSelect + '</div>' +
      '<div><label>Weitere Rollen (Mehrfachauswahl)</label>' + multiSelect + '</div>' +
      '<div><label>Vollständiger Name</label><input id="' + prefix + '-full" value="' + esc((u && u.full_name) || '') + '"></div>' +
      '<div><label>Vorname</label><input id="' + prefix + '-first" value="' + esc((u && u.first_name) || '') + '"></div>' +
      '<div><label>Nachname</label><input id="' + prefix + '-last" value="' + esc((u && u.last_name) || '') + '"></div>' +
      '<div><label>E-Mail</label><input id="' + prefix + '-mail" type="email" value="' + esc((u && u.email) || '') + '"></div>' +
      (isNew ? '<div><label>Aktiv</label><select id="un-active"><option value="1">ja</option>' +
        '<option value="0">nein</option></select></div>' : '') +
      '<div><label>MFA-Pflicht</label><select id="' + prefix + '-mfa-required"' + disabled + '>' +
        '<option value="0"' + (!(u && u.mfa_required) ? ' selected' : '') + '>nein</option>' +
        '<option value="1"' + ((u && u.mfa_required) ? ' selected' : '') + '>ja</option></select></div>' +
      (!isNew ? '<div><label>Status</label><select id="ue2-status"' + disabled + '>' +
        ['active', 'disabled', 'archived'].map(s => '<option value="' + s + '"' +
          (u.status === s ? ' selected' : '') + '>' + s + '</option>').join('') + '</select></div>' +
        '<div><label>Konto entsperren</label><input type="checkbox" id="ue2-unlock"' + disabled + '></div>' +
        '<div><label>Nach Speichern Sitzungen widerrufen</label><input type="checkbox" id="ue2-revoke"' + disabled + '></div>' : '') +
      '</div>' + (self ? '<div class="notice info">Eigene administrative Attribute (Rollen, Status, MFA) können nicht geändert werden.</div>' : '') +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="' +
      (isNew ? 'iam-user-create' : 'iam-user-save') + '"' + (isNew ? '' : ' data-id="' + esc(u.id) + '"') + '>' +
      (isNew ? 'Benutzer anlegen' : 'Änderungen speichern') + '</button></div>';
    openModal(modalHead(isNew ? 'Benutzer anlegen' : 'Benutzer ' + u.username,
      isNew ? 'Konto mit Rollen und MFA-Option' : 'Rollen, Status und Kontodaten') + body);
  }

  async function openUserPermsModal(id) {
    const user = findUser(id);
    const catalog = await iamCatalog();
    const d = await api('/api/admin/users/' + encodeURIComponent(id) + '/permissions');
    const grants = d.grants || [];
    const byPerm = {};
    grants.forEach(g => { byPerm[g.permission] = g.effect; });
    const catalogOptions = catalog.map(p => '<option value="' + esc(p.permission) + '">' +
      esc(p.permission) + ' – ' + esc(p.label) + '</option>').join('');
    openModal(modalHead('Rechte: ' + (user ? user.username : id), 'Direkte Grants und effektive Rechte') +
      '<h3>Direkte Zuweisungen</h3>' +
      table([
        { t: 'Permission', r: r => '<span class="mono">' + esc(r.permission) + '</span>' },
        { t: 'Wirkung', r: r => resultBadge(r.effect) },
        { t: 'Zugewiesen', ts: true, r: r => short(r.granted_at) },
        { t: 'Aktion', r: r => can('permissions.manage') && String(user && user.id) !== String((S.user || {}).id) ?
          '<button class="btn small danger" data-iam="perm-revoke" data-id="' + esc(id) +
          '" data-permission="' + esc(r.permission) + '">Entziehen</button>' : '–' }
      ], grants, { empty: 'Keine direkten Rechte zugewiesen' }) +
      (can('permissions.manage') && String(user && user.id) !== String((S.user || {}).id) ?
        '<div class="form-grid" style="margin-top:12px"><div><label>Permission</label><select id="up-perm">' +
        catalogOptions + '</select></div><div><label>Wirkung</label><select id="up-effect">' +
        '<option value="allow">allow</option><option value="deny">deny</option></select></div></div>' +
        '<div class="row-actions" style="margin-top:10px"><button class="btn primary" data-mact="iam-perm-grant" data-id="' +
        esc(id) + '">Recht vergeben</button></div>' : '') +
      '<h3 style="margin-top:16px">Rollen</h3><div class="tagline">' + roleBadges(d.roles) + '</div>' +
      '<h3 style="margin-top:14px">Effektive Rechte (' + (d.effective || []).length + ')</h3><div class="tagline">' +
      permBadges(d.effective) + '</div>');
  }

  function openRoleModal(role) {
    const isNew = !role;
    const prefix = isNew ? 'nr2' : 'ro2';
    const selected = isNew ? [] : (role.permissions || []);
    openModal(modalHead(isNew ? 'Rolle anlegen' : 'Rolle ' + role.role_key,
      isNew ? 'Neue Rolle mit Berechtigungen' : (role.description || 'Berechtigungen bearbeiten')) +
      '<div class="form-grid"><div><label>Role Key</label><input id="nr2-key"' +
      (isNew ? '' : ' disabled value="' + esc(role.role_key) + '"') + '></div>' +
      '<div><label>Label</label><input id="' + prefix + '-label" value="' + esc((role && role.label) || '') + '"></div>' +
      '<div><label>Beschreibung</label><input id="' + prefix + '-desc" value="' + esc((role && role.description) || '') + '"></div>' +
      (isNew ? '' : '<div><label>Aktiv</label><select id="ro2-active">' +
        '<option value="1"' + (role.active ? ' selected' : '') + '>ja</option>' +
        '<option value="0"' + (!role.active ? ' selected' : '') + '>nein</option></select></div>') +
      '</div><h3 style="margin-top:14px">Berechtigungen</h3>' +
      permissionChecklist(S.iam.catalog || [], selected, prefix + '-perms') +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="' +
      (isNew ? 'iam-role-create' : 'iam-role-save') + '"' + (isNew ? '' : ' data-key="' + esc(role.role_key) + '"') +
      '>' + (isNew ? 'Rolle anlegen' : 'Rolle speichern') + '</button></div>');
  }

  function openProfileModal() {
    const me = S.user || {};
    openModal(modalHead('Profil bearbeiten', 'Eigene Kontodaten') +
      '<div class="form-grid"><div><label>Vorname</label><input id="pf-first" value="' + esc(me.first_name || '') + '"></div>' +
      '<div><label>Nachname</label><input id="pf-last" value="' + esc(me.last_name || '') + '"></div>' +
      '<div><label>E-Mail</label><input id="pf-mail" type="email" value="' + esc(me.email || '') + '"></div></div>' +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="iam-profile-save">Speichern</button></div>');
  }

  function checkedPermissions(id) {
    const node = document.getElementById(id);
    if (!node) return [];
    return Array.from(node.querySelectorAll('input[type=checkbox]:checked')).map(i => i.value);
  }

  async function handleIamAction(btn) {
    const act = btn.dataset.iam;
    const id = btn.dataset.id;
    try {
      if (act === 'user-new') { openUserModal(null); return; }
      if (act === 'user-edit') { const u = findUser(id); if (u) openUserModal(u); return; }
      if (act === 'user-status') {
        if (!confirm('Status für diesen Benutzer wirklich ändern?')) return;
        const status = btn.dataset.status;
        await api('/api/admin/users/' + encodeURIComponent(id), {
          method: 'PUT', body: JSON.stringify({ status: status, active: status === 'active' })
        });
        toast('Status aktualisiert', 'ok'); route(); return;
      }
      if (act === 'user-unlock') {
        await api('/api/admin/users/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify({ unlock: true }) });
        toast('Konto entsperrt', 'ok'); route(); return;
      }
      if (act === 'user-password-reset') {
        const r = await api('/api/admin/users/' + encodeURIComponent(id) + '/password-reset', { method: 'POST' });
        oneTimeModal('Temporäres Passwort', 'Nur einmal anzeigen und sicher übermitteln', [r.temporary_password],
          r.notice || 'Das temporäre Passwort wird nicht erneut angezeigt. Der Benutzer muss es beim nächsten Login ändern.',
          '<div class="row-actions" style="margin-top:14px"><button class="btn primary" data-act="close-modal">Notiert</button>' +
          '<button class="btn" data-act="refresh">Aktualisieren</button></div>');
        toast('Temporäres Passwort einmalig erzeugt', 'warn');
        return;
      }
      if (act === 'user-emergency-code') {
        if (!confirm('Einmaligen Notfallcode für diesen Super Admin ausstellen? Alle Sessions werden widerrufen.')) return;
        const r = await api('/api/admin/users/' + encodeURIComponent(id) + '/emergency-code', { method: 'POST' });
        oneTimeModal('Einmaliger Notfallcode', 'Nur für Super Admins – nach Verwendung sofort Passwort ändern',
          [r.recovery_code],
          r.notice || 'Der Code wird nur einmal angezeigt und verfällt nach der ersten Verwendung.',
          '<div class="row-actions" style="margin-top:14px"><button class="btn primary" data-act="close-modal">Notiert</button></div>');
        return;
      }
      if (act === 'user-mfa-reset') {
        if (!confirm('MFA dieses Benutzers zurücksetzen? Alle Sessions werden widerrufen.')) return;
        await api('/api/admin/users/' + encodeURIComponent(id) + '/mfa-reset', { method: 'POST' });
        toast('MFA zurückgesetzt – Benutzer muss sie erneut einrichten', 'warn'); route(); return;
      }
      if (act === 'user-revoke-sessions') {
        if (!confirm('Alle Sitzungen dieses Benutzers widerrufen?')) return;
        const r = await api('/api/admin/users/' + encodeURIComponent(id) + '/sessions', { method: 'DELETE' });
        toast((r.revoked || 0) + ' Sitzung(en) widerrufen', 'ok'); closeModal(); route(); return;
      }
      if (act === 'user-login-history') {
        const d = await api('/api/admin/users/' + encodeURIComponent(id) + '/login-history?limit=100');
        openModal(modalHead('Login-Historie', 'Benutzer-ID ' + id) +
          loginHistoryTable(d.items || [], false));
        return;
      }
      if (act === 'user-sessions') {
        const d = await api('/api/admin/users/' + encodeURIComponent(id) + '/sessions');
        openModal(modalHead('Sitzungen', 'Benutzer-ID ' + id) +
          iamSessionsTable(d.items || [], false) +
          (can('sessions.revoke') ? '<div class="row-actions" style="margin-top:12px">' +
            '<button class="btn danger" data-iam="user-revoke-sessions" data-id="' + esc(id) +
            '">Alle Sitzungen widerrufen</button></div>' : ''));
        return;
      }
      if (act === 'user-permissions') { await openUserPermsModal(id); return; }
      if (act === 'admin-session-revoke') {
        if (!confirm('Diese Sitzung widerrufen?')) return;
        await api('/api/admin/users/' + encodeURIComponent(id) + '/sessions/' + encodeURIComponent(btn.dataset.sid),
          { method: 'DELETE' });
        toast('Sitzung widerrufen', 'ok'); route(); return;
      }
      if (act === 'perm-revoke') {
        await api('/api/admin/users/' + encodeURIComponent(id) + '/permissions/' +
          encodeURIComponent(btn.dataset.permission), { method: 'DELETE' });
        toast('Recht entzogen', 'ok'); await openUserPermsModal(id); return;
      }
      if (act === 'role-new') { await iamCatalog(); openRoleModal(null); return; }
      if (act === 'role-edit') {
        await iamCatalog();
        const role = (S.iam.roleItems || []).find(r => r.role_key === btn.dataset.key);
        if (role) openRoleModal(role);
        return;
      }
      if (act === 'policy-save') {
        const node = document.getElementById('pol-' + String(btn.dataset.key).replace(/[^a-zA-Z0-9_-]/g, '_'));
        if (!node) return;
        const type = node.dataset.polType;
        let value;
        if (type === 'bool') value = node.value === 'true';
        else if (type === 'number') value = Number(node.value);
        else if (type === 'list') value = node.value.split(',').map(s => s.trim()).filter(Boolean);
        else value = node.value;
        await api('/api/admin/policies/' + encodeURIComponent(btn.dataset.key), {
          method: 'PUT', body: JSON.stringify({ value: value })
        });
        toast('Richtlinie gespeichert', 'ok'); route(); return;
      }
      if (act === 'profile-edit') { openProfileModal(); return; }
      if (act === 'mfa-setup') { openMfaSetupModal('profile'); return; }
      if (act === 'mfa-disable') {
        openModal(modalHead('MFA deaktivieren', 'Alle Sitzungen werden widerrufen') +
          '<div class="form-grid"><div><label>Passwort</label><input id="md-pass" type="password"></div>' +
          '<div><label>MFA-Code</label><input id="md-code" inputmode="numeric"></div>' +
          '<div><label>Recovery-Code (alternativ)</label><input id="md-recovery"></div></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn danger" data-mact="mfa-disable-confirm">MFA deaktivieren</button></div>');
        return;
      }
      if (act === 'mfa-regen') {
        openModal(modalHead('Recovery-Codes neu erzeugen', 'Bisherige Codes werden ungültig') +
          '<div class="form-grid"><div><label>Passwort</label><input id="mr-pass" type="password"></div>' +
          '<div><label>MFA-Code</label><input id="mr-code" inputmode="numeric"></div></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="mfa-regen-confirm">Codes erzeugen</button></div>');
        return;
      }
      if (act === 'mfa-relogin') {
        dropSession(false);
        setLoginNotice('MFA ist aktiviert – bitte mit einem neuen Code anmelden.', true);
        setTimeout(() => { const n = $('#login-mfa'); if (n) n.focus(); }, 0);
        return;
      }
      if (act === 'my-session-revoke') {
        await api('/api/auth/sessions/' + encodeURIComponent(btn.dataset.sid), { method: 'DELETE' });
        toast('Sitzung widerrufen', 'ok'); route(); return;
      }
      if (act === 'my-sessions-revoke-all') {
        if (!confirm('Alle eigenen Sitzungen widerrufen? Sie werden anschließend abgemeldet.')) return;
        const r = await api('/api/auth/sessions', { method: 'DELETE' });
        dropSession(false);
        setLoginNotice((r.revoked || 0) + ' Sitzung(en) widerrufen – bitte neu anmelden.', true);
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- Phase 5: Dialoge und Aktionen ----------

  const SOURCE_TYPES_UI = ['syslog', 'api', 'rest', 'wazuh', 'windows', 'firewall',
    'linux', 'collector', 'generic'];
  const CONNECTION_TYPES_UI = ['syslog-udp', 'syslog-tcp', 'syslog-tls', 'https-rest',
    'wazuh-api', 'collector', 'windows-event-forwarding', 'generic'];
  const opt = (values, selected) => values.map(v => '<option value="' + esc(v) + '"' +
    (String(selected || '') === String(v) ? ' selected' : '') + '>' + esc(v) + '</option>').join('');

  function liveSourceModal(source) {
    const edit = !!source;
    const cfg = source && source.config && typeof source.config === 'object' ? source.config : {};
    const connections = CONNECTION_TYPES_UI.slice();
    if (edit && source.connection_type && connections.indexOf(source.connection_type) < 0) {
      connections.unshift(source.connection_type);
    }
    openModal(modalHead(edit ? 'Datenquelle bearbeiten' : 'Neue Datenquelle',
      'Konfiguration und Verbindung bleiben getrennt ausgewiesen') +
      '<div class="form-grid">' +
      (edit ? '' : '<div><label>ID</label><input id="ls-id" placeholder="z. B. syslog-dmz"></div>') +
      (edit ? '' : '<div><label>Typ</label><select id="ls-type">' + opt(SOURCE_TYPES_UI, 'syslog') + '</select></div>') +
      '<div><label>Name</label><input id="ls-name" value="' + esc(edit ? source.name : '') + '"></div>' +
      '<div><label>Hersteller</label><input id="ls-vendor" value="' + esc(edit ? source.vendor || '' : '') + '"></div>' +
      '<div><label>Produkt</label><input id="ls-product" value="' + esc(edit ? source.product || '' : '') + '"></div>' +
      '<div><label>Host / IP</label><input id="ls-host" value="' + esc(edit ? source.host || '' : '') + '"></div>' +
      '<div><label>Verbindungstyp</label><select id="ls-connection"><option value="">–</option>' +
      opt(connections, edit ? source.connection_type : '') + '</select></div>' +
      '<div><label>Erwartetes Intervall (s)</label><input id="ls-interval" type="number" min="60" max="86400" value="' +
      esc(edit ? source.expected_interval_seconds || 900 : 900) + '"></div>' +
      '<div><label>Aktiv</label><select id="ls-enabled"><option value="1"' +
      (!edit || source.enabled ? ' selected' : '') + '>ja</option><option value="0"' +
      (edit && !source.enabled ? ' selected' : '') + '>nein</option></select></div>' +
      '<div style="grid-column:1/-1"><label>Beschreibung</label><input id="ls-description" value="' +
      esc(edit ? source.description || '' : '') + '"></div>' +
      '<div style="grid-column:1/-1"><label>Konfiguration (JSON-Objekt)</label><textarea id="ls-config">' +
      esc(JSON.stringify(cfg, null, 2)) + '</textarea></div></div>' +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="ls-source-save" ' +
      'data-id="' + esc(edit ? source.id : '') + '">Speichern</button>' +
      '<button class="btn ghost" data-act="close-modal">Abbrechen</button></div>');
  }

  function liveCollectorModal(collector) {
    const edit = !!collector;
    const cfg = collector && collector.config && typeof collector.config === 'object' ? collector.config : {};
    openModal(modalHead(edit ? 'Collector bearbeiten' : 'Neuer Collector',
      'Das Secret wird ausschließlich direkt nach Anlegen/Rotation angezeigt') +
      '<div class="form-grid">' +
      (edit ? '' : '<div><label>ID</label><input id="lc-id" placeholder="z. B. collector-dmz-01"></div>') +
      '<div><label>Name</label><input id="lc-name" value="' + esc(edit ? collector.name : '') + '"></div>' +
      '<div><label>Host</label><input id="lc-host" value="' + esc(edit ? collector.host || '' : '') + '"></div>' +
      '<div><label>OS</label><input id="lc-os" value="' + esc(edit ? collector.os || '' : '') + '"></div>' +
      '<div><label>Version</label><input id="lc-version" value="' + esc(edit ? collector.version || '' : '') + '"></div>' +
      '<div style="grid-column:1/-1"><label>Konfiguration (JSON-Objekt)</label><textarea id="lc-config">' +
      esc(JSON.stringify(cfg, null, 2)) + '</textarea></div></div>' +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="lc-collector-save" ' +
      'data-id="' + esc(edit ? collector.id : '') + '">Speichern</button>' +
      '<button class="btn ghost" data-act="close-modal">Abbrechen</button></div>');
  }

  function wazuhConfigModal() {
    const w = S.liveData.wazuh || {};
    openModal(modalHead('Wazuh-Connector konfigurieren',
      'Leere Passwortfelder lassen die gespeicherten Werte unverändert') +
      '<div class="form-grid">' +
      '<div><label>Manager-URL (HTTPS)</label><input id="wz-url" placeholder="https://host:55000" value="' +
      esc(w.manager_url || '') + '"></div>' +
      '<div><label>Indexer-URL (HTTPS)</label><input id="wz-indexer" placeholder="https://host:9200"></div>' +
      '<div><label>API-Benutzer</label><input id="wz-user"></div>' +
      '<div><label>API-Passwort</label><input id="wz-pass" type="password" autocomplete="new-password"></div>' +
      '<div><label>Indexer-Benutzer</label><input id="wz-indexer-user"></div>' +
      '<div><label>Indexer-Passwort</label><input id="wz-indexer-pass" type="password" autocomplete="new-password"></div>' +
      '<div><label>CA-Bundle (absoluter Pfad)</label><input id="wz-ca"></div>' +
      '<div><label>TLS-Prüfung</label><select id="wz-verify"><option value="1"' +
      (w.verify_tls !== false ? ' selected' : '') + '>aktiv</option><option value="0"' +
      (w.verify_tls === false ? ' selected' : '') + '>deaktiviert</option></select></div>' +
      '<div><label>Lookback (Minuten)</label><input id="wz-lookback" type="number" min="1" max="1440" value="60"></div>' +
      '<div><label>Max. Events</label><input id="wz-max" type="number" min="1" max="1000" value="500"></div></div>' +
      '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="wz-config-save">Speichern</button>' +
      '<button class="btn ghost" data-act="close-modal">Abbrechen</button></div>');
  }

  function handleLiveModalAction(btn, val) {
    const act = btn.dataset.mact;
    if (act !== 'ls-source-save' && act !== 'lc-collector-save' && act !== 'wz-config-save') return false;
    let payload;
    if (act === 'ls-source-save') {
      if (!can('sources.manage')) return true;
      let cfg;
      try { cfg = JSON.parse(val('ls-config') || '{}'); }
      catch (_) { toast('Konfiguration muss gültiges JSON sein', 'err'); return true; }
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
        toast('Konfiguration muss ein JSON-Objekt sein', 'err'); return true;
      }
      payload = {
        name: val('ls-name'), vendor: val('ls-vendor'), product: val('ls-product'),
        host: val('ls-host'), connection_type: val('ls-connection'), config: cfg,
        expected_interval_seconds: Number(val('ls-interval') || 900),
        description: val('ls-description'), enabled: val('ls-enabled') === '1'
      };
      const id = btn.dataset.id;
      if (!id) {
        payload.id = val('ls-id');
        payload.type = val('ls-type');
      }
    } else if (act === 'lc-collector-save') {
      if (!can('sources.manage')) return true;
      let cfg;
      try { cfg = JSON.parse(val('lc-config') || '{}'); }
      catch (_) { toast('Konfiguration muss gültiges JSON sein', 'err'); return true; }
      if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
        toast('Konfiguration muss ein JSON-Objekt sein', 'err'); return true;
      }
      payload = { name: val('lc-name'), host: val('lc-host'), os: val('lc-os'),
        version: val('lc-version'), config: cfg };
      const id = btn.dataset.id;
      if (!id) payload.id = val('lc-id');
    } else {
      if (!can('integrations.manage')) return true;
      payload = {
        verify_tls: val('wz-verify') === '1',
        lookback_minutes: Number(val('wz-lookback') || 60),
        max_events: Number(val('wz-max') || 500)
      };
      [['url', 'wz-url'], ['indexer_url', 'wz-indexer'], ['username', 'wz-user'],
        ['password', 'wz-pass'], ['indexer_username', 'wz-indexer-user'],
        ['indexer_password', 'wz-indexer-pass'], ['ca_bundle', 'wz-ca']].forEach(pair => {
        if (val(pair[1])) payload[pair[0]] = val(pair[1]);
      });
    }
    handleLiveModalSave(act, btn.dataset.id || '', payload);
    return true;
  }

  async function handleLiveModalSave(act, id, payload) {
    try {
      if (act === 'ls-source-save') {
        const r = await api('/api/admin/live/sources' + (id ? '/' + encodeURIComponent(id) : ''), {
          method: id ? 'PUT' : 'POST', body: JSON.stringify(payload)
        });
        toast(r.message || (id ? 'Datenquelle aktualisiert' : 'Datenquelle angelegt'), 'ok');
      } else if (act === 'lc-collector-save') {
        const r = await api('/api/admin/live/collectors' + (id ? '/' + encodeURIComponent(id) : ''), {
          method: id ? 'PUT' : 'POST', body: JSON.stringify(payload)
        });
        closeModal();
        if (r.secret) {
          oneTimeModal('Collector-Secret', 'Nur einmal sichtbar',
            [r.secret], r.notice || 'Dieses Secret wird nicht erneut angezeigt.');
        } else toast('Collector aktualisiert', 'ok');
        route(); refreshChrome();
        return;
      } else {
        const r = await api('/api/admin/live/connectors/wazuh/config',
          { method: 'PUT', body: JSON.stringify(payload) });
        toast(r.message || 'Wazuh-Konfiguration gespeichert', 'ok');
      }
      closeModal(); route(); refreshChrome();
    } catch (e) { toast(e.message, 'err'); }
  }

  async function handleLiveClick(target) {
    const act = target.dataset.liveAct;
    const id = target.dataset.id || '';
    const conn = target.dataset.liveConn;
    try {
      if (target.dataset.act === 'stream-export') {
        if (!can('events.export')) return;
        await download('/api/live/stream/export?' + streamQuery(1000), 'soc-live-stream.csv');
        return;
      }
      if (conn) {
        const pos = conn.indexOf(':');
        const entityType = pos > 0 ? conn.slice(0, pos) : 'source';
        const entityId = pos > 0 ? conn.slice(pos + 1) : conn;
        const d = await api('/api/live/connections?entity_type=' + encodeURIComponent(entityType) +
          '&entity_id=' + encodeURIComponent(entityId) + '&limit=200');
        openModal(modalHead('Protokoll: ' + entityType, entityId) + table([
          { t: 'Zeit', ts: true, r: r => short(r.created_at) },
          { t: 'Aktion', r: r => esc(r.action) },
          { t: 'Status', r: r => liveBadge(r.status) },
          { t: 'Detail', r: r => esc(r.detail || '–') },
          { t: 'Actor', r: r => esc(r.actor || '–') }
        ], d.items, { empty: 'Keine Protokolleinträge für diese Entität' }));
        return;
      }
      if (!act) return;
      if (act === 'source-new') { if (can('sources.manage')) liveSourceModal(null); return; }
      if (act === 'collector-new') { if (can('sources.manage')) liveCollectorModal(null); return; }
      if (act === 'wazuh-config') { if (can('integrations.manage')) wazuhConfigModal(); return; }
      if (act === 'source-edit') {
        const item = (S.liveData.sources || []).find(x => String(x.id) === String(id));
        if (item && can('sources.manage')) liveSourceModal(item);
        return;
      }
      if (act === 'collector-edit') {
        const item = (S.liveData.collectors || []).find(x => String(x.id) === String(id));
        if (item && can('sources.manage')) liveCollectorModal(item);
        return;
      }
      if (!can('sources.manage') && act.indexOf('source-') === 0) return;
      if (!can('sources.manage') && act.indexOf('collector-') === 0) return;
      if (act === 'source-test') {
        const r = await api('/api/admin/live/sources/' + encodeURIComponent(id) + '/test', { method: 'POST' });
        toast(r.message || 'Test ausgeführt', r.ok ? 'ok' : 'warn');
        route(); refreshChrome();
        return;
      }
      if (act === 'source-status') {
        const r = await api('/api/admin/live/sources/' + encodeURIComponent(id) + '/status', {
          method: 'POST', body: JSON.stringify({ action: target.dataset.action || 'activate', reason: '' })
        });
        toast('Status gesetzt: ' + (r.status || target.dataset.action), 'ok');
        route(); refreshChrome();
        return;
      }
      if (act === 'source-delete') {
        if (!confirm('Datenquelle ' + id + ' löschen? Ereignisse verhindern das Löschen aus Nachvollziehbarkeitsgründen.')) return;
        await api('/api/admin/live/sources/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('Datenquelle gelöscht', 'ok'); route(); refreshChrome();
        return;
      }
      if (act === 'collector-rotate') {
        const r = await api('/api/admin/live/collectors/' + encodeURIComponent(id) + '/rotate', { method: 'POST' });
        closeModal();
        oneTimeModal('Neues Collector-Secret', 'Nur einmal sichtbar', [r.secret],
          r.notice || 'Das bisherige Secret ist ungültig. Das neue Secret wird nicht erneut angezeigt.');
        route(); refreshChrome();
        return;
      }
      if (act === 'collector-status') {
        await api('/api/admin/live/collectors/' + encodeURIComponent(id) + '/status', {
          method: 'POST', body: JSON.stringify({ action: target.dataset.action || 'disable', reason: '' })
        });
        toast('Collector-Status aktualisiert', 'ok'); route(); refreshChrome();
        return;
      }
      if (act === 'health-check') {
        if (!can('system.configure')) return;
        const r = await api('/api/live/health/check', { method: 'POST' });
        toast('Prüfung abgeschlossen: ' + (r.opened || 0) + ' neu, ' + (r.resolved || 0) + ' gelöst', 'ok');
        route(); refreshChrome();
        return;
      }
      if (act === 'health-resolve') {
        if (!can('system.configure')) return;
        await api('/api/live/health/' + encodeURIComponent(id) + '/resolve', { method: 'POST' });
        toast('Warnung aufgelöst', 'ok'); route(); refreshChrome();
        return;
      }
      if (act === 'wazuh-test' || act === 'wazuh-sync') {
        if (!can('integrations.manage')) return;
        const r = await api('/api/admin/live/connectors/wazuh/' + (act === 'wazuh-test' ? 'test' : 'sync'),
          { method: 'POST' });
        toast(r.message || 'Aktion ausgeführt', r.ok ? 'ok' : 'warn');
        route(); refreshChrome();
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- Aktionen ----------

  async function doAction(btn) {
    const act = btn.dataset.act;
    if (act === 'logout') return logout();
    if (act === 'close-modal') return closeModal();
    if (act === 'refresh') { await route(); refreshChrome(); return; }
    if (act === 'toggle-live') {
      S.paused = !S.paused;
      btn.textContent = S.paused ? 'Fortsetzen' : 'Pause';
      renderLiveFeed();
      return;
    }
    if (act === 'clear-demo') {
      if (!confirm('Alle als DEMO gekennzeichneten Daten entfernen?')) return;
      await api('/api/admin/demo/clear', { method: 'POST' });
      toast('Demodaten entfernt', 'ok');
      await route(); refreshChrome();
      return;
    }
    if (act === 'seed-demo') {
      await api('/api/admin/demo/seed', { method: 'POST' });
      toast('Demodaten erzeugt (gekennzeichnet)', 'warn');
      await route(); refreshChrome();
      return;
    }
    if (act === 'new-incident') return openModal(modalHead('Neuer Incident') +
      '<div class="form-grid"><div><label>Titel</label><input id="ni-title" placeholder="Kurztitel"></div>' +
      '<div><label>Schwere</label><select id="ni-sev"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select></div>' +
      '<div><label>Kategorie</label><input id="ni-cat" placeholder="z. B. Authentication"></div>' +
      '<div><label>Systeme</label><input id="ni-systems" placeholder="HOST-01"></div>' +
      '<div><label>IP-Adressen</label><input id="ni-ips" placeholder="1.2.3.4"></div>' +
      '<div><label>Beschreibung</label><textarea id="ni-desc"></textarea></div></div>' +
      '<div style="margin-top:12px"><button class="btn primary" data-mact="ni-save">Incident anlegen</button></div>');
    if (act === 'new-user') { await iamCatalog(); return openUserModal(null); }
    if (act === 'new-detection-rule') return openModal(modalHead('Neue Detection Rule',
      'Bedingungen sind Daten; keine Ausführung von Code oder SQL') +
      '<div class="form-grid"><div><label>ID</label><input id="dr-id" placeholder="z. B. custom-auth-failed"></div>' +
      '<div><label>Name</label><input id="dr-name"></div>' +
      '<div><label>Kategorie</label><select id="dr-category"><option>authentication</option><option>malware</option>' +
      '<option>network</option><option>endpoint</option><option>general</option></select></div>' +
      '<div><label>Schwere</label><select id="dr-sev"><option>low</option><option selected>medium</option>' +
      '<option>high</option><option>critical</option></select></div>' +
      '<div><label>Bedingungen (JSON)</label><textarea id="dr-conditions">{"event_type":["auth_failed"]}</textarea></div>' +
      '<div><label>Schwelle</label><input id="dr-threshold" type="number" value="0"></div>' +
      '<div><label>Fenster (Sekunden)</label><input id="dr-window" type="number" value="300"></div>' +
      '<div><label>Gruppierung</label><select id="dr-group"><option>src_ip</option><option>user_name</option>' +
      '<option>host_name</option><option>dst_ip</option><option>event_type</option></select></div>' +
      '<div><label>MITRE (kommagetrennt)</label><input id="dr-mitre" placeholder="T1110"></div></div>' +
      '<div style="margin-top:12px"><button class="btn primary" data-mact="dr-save">Regel anlegen</button></div>');
    if (act === 'import-sigma') return openModal(modalHead('SIGMA-Regel importieren',
      'Unterstützt wird eine begrenzte, validierte SIGMA-Teilmenge; keine Codeausführung') +
      '<div class="form-grid"><div><label>YAML</label><textarea id="sigma-yaml" style="min-height:200px" ' +
      'placeholder="title: …&#10;detection:&#10;  selection:&#10;    event.category: authentication&#10;  condition: selection"></textarea></div></div>' +
      '<div style="margin-top:12px"><button class="btn primary" data-mact="sigma-save">Importieren</button></div>');
    if (act === 'new-rule') return openModal(modalHead('Neue SOAR-Regel') +
      '<div class="form-grid"><div><label>ID</label><input id="nr-id" placeholder="rule-id"></div>' +
      '<div><label>Name</label><input id="nr-name"></div>' +
      '<div><label>Trigger (JSON)</label><textarea id="nr-trigger">{"severity":["high"],"min_count":3,"window_seconds":300}</textarea></div>' +
      '<div><label>Aktionen (JSON)</label><textarea id="nr-actions">[{"type":"notify","target":"soc-manager"}]</textarea></div></div>' +
      '<div style="margin-top:12px"><button class="btn primary" data-mact="nr-save">Regel speichern</button></div>');
    if (act === 'profile') return navigate('profile');
    if (act === 'settings') return showSettings();
    if (act === 'toggle-density') {
      S.compact = !S.compact;
      document.body.classList.toggle('compact', S.compact);
      localStorage.setItem('soc-compact', S.compact ? '1' : '0');
      return showSettings();
    }
    if (act === 'change-password') return openModal(modalHead('Passwort ändern',
      'Nach der Änderung werden alle Sitzungen widerrufen und eine automatische Neuanmeldung versucht') +
      '<div class="form-grid"><div><label>Aktuelles Passwort</label><input id="pw-old" type="password"></div>' +
      '<div><label>Neues Passwort (min. 12)</label><input id="pw-new" type="password"></div>' +
      '<div><label>Neues Passwort wiederholen</label><input id="pw-new2" type="password"></div></div>' +
      '<div style="margin-top:12px"><button class="btn primary" data-mact="pw-save">Passwort speichern</button></div>');
    if (act === 'mfa-setup') return openMfaSetupModal('profile');
    if (act === 'notif-mode') {
      S.notifMode = btn.dataset.mode || 'unread';
      $$('#notif-panel [data-act="notif-mode"]').forEach(b =>
        b.classList.toggle('primary', b.dataset.mode === S.notifMode));
      return loadNotifications(S.notifMode);
    }
    if (act === 'notif-mark-all') {
      const unread = S.notifItems.filter(n => !n.read_by_user);
      for (const n of unread) await api('/api/notifications/' + n.id + '/read', { method: 'POST' });
      if (unread.length) toast(unread.length + ' Benachrichtigung(en) als gelesen markiert', 'ok');
      await Promise.allSettled([loadNotifications(S.notifMode), refreshUnreadCount()]);
      return;
    }
    if (act === 'notif-read') {
      await api('/api/notifications/' + btn.dataset.notifRead + '/read', { method: 'POST' });
      await Promise.allSettled([loadNotifications(S.notifMode), refreshUnreadCount()]);
      if (S.view === 'audit') route();
      return;
    }
  }

  function showSettings() {
    openModal(modalHead('Einstellungen', 'Nur lokale UI-Einstellungen – keine Systemänderung') +
      '<div class="grid two">' +
      panel('Darstellung', '<p class="muted">Kompakte Darstellung für hohe Informationsdichte.</p>' +
        '<button class="btn ' + (S.compact ? 'primary' : '') + '" data-act="toggle-density">' +
        (S.compact ? 'Kompakt aktiv – deaktivieren' : 'Kompakt aktivieren') + '</button>') +
      panel('Sicherheit', '<p class="muted">Passwort und MFA werden über die eigenen Auth-Endpunkte geändert.</p>' +
        '<div class="row-actions"><button class="btn" data-act="change-password">Passwort ändern</button>' +
        '<button class="btn" data-act="mfa-setup">MFA einrichten</button></div>') + '</div>' +
      panel('Systemprüfung', S.health ?
        '<div class="check-grid">' + (S.health.checks || []).map(c => '<div class="check"><b>' + esc(c.label) + '</b>' +
          statusBadge(c.status) + '<span>' + esc(c.detail) + '</span></div>').join('') + '</div>' :
        empty('Keine Systemprüfung verfügbar')));
  }

  async function doModalAction(btn) {
    const act = btn.dataset.mact;
    const inc = window.__incident;
    const val = id => { const e = document.getElementById(id); return e ? e.value.trim() : ''; };
    try {
      if (handleLiveModalAction(btn, val)) return;
      if (String(act || '').indexOf('cmd-') === 0) { await handleCmdModal(btn, val); return; }
      if (act === 'inc-status') {
        await api('/api/incidents/' + inc.id + '/status', { method: 'POST', body: JSON.stringify({ status: val('inc-status'), reason: val('inc-status-reason') }) });
        toast('Status gespeichert', 'ok');
      } else if (act === 'inc-assign') {
        await api('/api/incidents/' + inc.id + '/assign', { method: 'POST', body: JSON.stringify({ username: val('inc-assign-user') }) });
        toast('Zugewiesen', 'ok');
      } else if (act === 'inc-comment') {
        await api('/api/incidents/' + inc.id + '/comments', { method: 'POST', body: JSON.stringify({ text: val('inc-comment') }) });
        toast('Kommentar gespeichert', 'ok');
      } else if (act === 'inc-evidence') {
        await api('/api/incidents/' + inc.id + '/evidence', { method: 'POST', body: JSON.stringify({ name: val('ev-name'), content: val('ev-content') }) });
        toast('Beweis gespeichert', 'ok');
      } else if (act === 'inc-action') {
        await api('/api/incidents/' + inc.id + '/actions', { method: 'POST', body: JSON.stringify({ action: val('act-name'), result: val('act-result') }) });
        toast('Maßnahme dokumentiert', 'ok');
      } else if (act === 'inc-escalate') {
        await api('/api/incidents/' + inc.id + '/escalate', { method: 'POST', body: JSON.stringify({ text: val('esc-reason') }) });
        toast('Eskaliert', 'warn');
      } else if (act === 'inc-report') {
        await api('/api/incidents/' + inc.id + '/report', { method: 'PUT', body: JSON.stringify({ final_report: val('inc-report') }) });
        toast('Bericht gespeichert', 'ok');
      } else if (act === 'ioc-add') {
        await api('/api/intel/iocs', { method: 'POST', body: JSON.stringify({ type: val('ioc-type'), value: val('ioc-value'), severity: val('ioc-sev'), source: val('ioc-source') }) });
        toast('IoC gespeichert', 'ok');
      } else if (act === 'reputation') {
        const r = await api('/api/intel/reputation', { method: 'POST', body: JSON.stringify({ ip: val('rep-ip') }) });
        $('#rep-result').textContent = r.connected ? r.provider + ': ' + JSON.stringify(r) : (r.message || 'Keine Verbindung');
        return;
      } else if (act === 'feed-add') {
        await api('/api/intel/feeds', { method: 'POST', body: JSON.stringify({ id: val('feed-id'), name: val('feed-name'), url: val('feed-url'), type: 'json' }) });
        toast('Feed angelegt', 'ok');
      } else if (act === 'actor-add') {
        await api('/api/intel/actors', { method: 'POST', body: JSON.stringify({ name: val('actor-name'), mitre: val('actor-mitre') }) });
        toast('Akteur angelegt', 'ok');
      } else if (act === 'dev-add') {
        await api('/api/network/devices', { method: 'POST', body: JSON.stringify({ id: val('dev-id'), name: val('dev-name'), type: val('dev-type'), ip: val('dev-ip') }) });
        toast('Gerät registriert', 'ok');
      } else if (act === 'fw-add') {
        await api('/api/network/firewall/rules', { method: 'POST', body: JSON.stringify({ src: val('fw-src'), action: val('fw-action'), comment: val('fw-comment') }) });
        toast('Regel vorgeschlagen – Freigabe erforderlich', 'warn');
      } else if (act === 'ep-add') {
        await api('/api/endpoints', { method: 'POST', body: JSON.stringify({ id: val('ep-id'), name: val('ep-name'), os: val('ep-os'), ip: val('ep-ip'), agent_version: val('ep-agent') }) });
        toast('Endpoint registriert', 'ok');
      } else if (act === 'vuln-add') {
        await api('/api/vulnerabilities', { method: 'POST', body: JSON.stringify({ cve: val('vuln-cve'), title: val('vuln-title'), cvss: Number(val('vuln-cvss') || 0), asset_id: val('vuln-asset'), exploitability: val('vuln-exploit'), due_date: val('vuln-due') }) });
        toast('Schwachstelle erfasst', 'ok');
      } else if (act === 'vuln-patch') {
        const s = prompt('Neuer Patch-Status (open/in_progress/patched/closed):', 'in_progress');
        if (s) { await api('/api/vulnerabilities/' + encodeURIComponent(btn.dataset.id), { method: 'PUT', body: JSON.stringify({ patch_status: s }) }); toast('Status aktualisiert', 'ok'); }
        return;
      } else if (act === 'dr-save') {
        let conditions;
        try { conditions = JSON.parse(val('dr-conditions')); }
        catch (_) { toast('Bedingungen sind kein gültiges JSON', 'err'); return; }
        await api('/api/rules', { method: 'POST', body: JSON.stringify({
          id: val('dr-id'), name: val('dr-name'), description: '', category: val('dr-category'),
          severity: val('dr-sev'), action: 'alert', conditions: conditions,
          threshold: Number(val('dr-threshold') || 0), window_seconds: Number(val('dr-window') || 300),
          group_by: val('dr-group'), exceptions: [], mitre: val('dr-mitre').split(',').map(s => s.trim()).filter(Boolean)
        }) });
        toast('Detection Rule angelegt', 'ok'); closeModal(); route(); return;
      } else if (act === 'sigma-save') {
        const r = await api('/api/rules/sigma/import', { method: 'POST', body: JSON.stringify({ yaml: val('sigma-yaml') }) });
        toast('SIGMA-Regel ' + (r.rule && r.rule.id || '') + ' importiert', 'ok');
        closeModal(); route(); return;
      } else if (act === 'cfg-save') {
        await api('/api/admin/config/' + encodeURIComponent(val('cfg-key')), { method: 'PUT', body: JSON.stringify({ value: val('cfg-value') }) });
        toast('Einstellung gespeichert', 'ok');
      } else if (act === 'ni-save') {
        await api('/api/incidents', { method: 'POST', body: JSON.stringify({ title: val('ni-title'), severity: val('ni-sev'), category: val('ni-cat'), systems: val('ni-systems'), ips: val('ni-ips'), description: val('ni-desc') }) });
        closeModal(); toast('Incident angelegt', 'ok');
      } else if (act === 'nr-save') {
        await api('/api/soar/rules', { method: 'POST', body: JSON.stringify({ id: val('nr-id'), name: val('nr-name'), trigger: JSON.parse(val('nr-trigger')), actions: JSON.parse(val('nr-actions')) }) });
        closeModal(); toast('Regel gespeichert', 'ok');
      } else if (act === 'iam-user-create') {
        const rawPass = document.getElementById('un-pass');
        const primary = val('un-role');
        const roles = Array.from(new Set([primary].concat(selectedValues('un-roles')))).filter(Boolean);
        await api('/api/admin/users', { method: 'POST', body: JSON.stringify({
          username: val('un-user'), password: rawPass ? rawPass.value : '',
          role: primary, roles: roles, full_name: val('un-full'),
          first_name: val('un-first'), last_name: val('un-last'), email: val('un-mail'),
          active: val('un-active') === '1', mfa_required: val('un-mfa-required') === '1'
        }) });
        closeModal(); toast('Benutzer angelegt', 'ok');
      } else if (act === 'iam-user-save') {
        const id = btn.dataset.id;
        const self = String(id) === String((S.user || {}).id);
        const payload = {
          full_name: val('ue2-full'), first_name: val('ue2-first'),
          last_name: val('ue2-last'), email: val('ue2-mail')
        };
        if (!self) {
          const primary = val('ue2-role');
          payload.role = primary;
          payload.roles = Array.from(new Set([primary].concat(selectedValues('ue2-roles')))).filter(Boolean);
          payload.status = val('ue2-status');
          payload.active = payload.status === 'active';
          payload.mfa_required = val('ue2-mfa-required') === '1';
          const unlock = document.getElementById('ue2-unlock');
          const revoke = document.getElementById('ue2-revoke');
          payload.unlock = !!(unlock && unlock.checked);
          payload.revoke_sessions = !!(revoke && revoke.checked);
        }
        await api('/api/admin/users/' + encodeURIComponent(id), { method: 'PUT', body: JSON.stringify(payload) });
        closeModal(); toast('Benutzer aktualisiert', 'ok');
      } else if (act === 'iam-perm-grant') {
        await api('/api/admin/users/' + encodeURIComponent(btn.dataset.id) + '/permissions', {
          method: 'POST', body: JSON.stringify({ permission: val('up-perm'), effect: val('up-effect') })
        });
        toast('Recht vergeben', 'ok'); await openUserPermsModal(btn.dataset.id); return;
      } else if (act === 'iam-role-create') {
        await api('/api/admin/roles', { method: 'POST', body: JSON.stringify({
          role_key: val('nr2-key'), label: val('nr2-label'), description: val('nr2-desc'),
          permissions: checkedPermissions('nr2-perms')
        }) });
        closeModal(); toast('Rolle angelegt', 'ok');
      } else if (act === 'iam-role-save') {
        const node = document.getElementById('ro2-active');
        await api('/api/admin/roles/' + encodeURIComponent(btn.dataset.key), { method: 'PATCH', body: JSON.stringify({
          label: val('ro2-label'), description: val('ro2-desc'),
          active: node ? node.value === '1' : true, permissions: checkedPermissions('ro2-perms')
        }) });
        closeModal(); toast('Rolle gespeichert', 'ok');
      } else if (act === 'iam-profile-save') {
        await api('/api/auth/profile', { method: 'PATCH', body: JSON.stringify({
          first_name: val('pf-first'), last_name: val('pf-last'), email: val('pf-mail')
        }) });
        closeModal(); toast('Profil gespeichert', 'ok');
      } else if (act === 'pw-save') {
        const pwNode = document.getElementById('pw-new');
        const newPw = pwNode ? pwNode.value : '';
        const confirmNode = document.getElementById('pw-new2');
        if (confirmNode && confirmNode.value !== newPw) throw new Error('Neue Passwörter stimmen nicht überein');
        await api('/api/auth/password', { method: 'POST', body: JSON.stringify({
          old_password: rawFieldValue('pw-old'), new_password: newPw
        }) });
        closeModal();
        const username = (S.user && S.user.username) || (S.pendingAuth && S.pendingAuth.username) || '';
        toast('Passwort geändert – Neuanmeldung läuft', 'ok');
        await finishReauth(username, newPw);
        return;
      } else if (act === 'mfa-generate') {
        const payload = { password: rawFieldValue('mfa-pass') };
        if (fieldValue('mfa-current-code')) payload.code = fieldValue('mfa-current-code');
        if (fieldValue('mfa-current-recovery')) payload.recovery_code = fieldValue('mfa-current-recovery');
        const r = await api('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify(payload) });
        openModal(modalHead('MFA-Secret', 'QR-Code scannen, Secret prüfen und mit einem frischen Code bestätigen') +
          '<div class="qr-box">' + safeSvg(r.qr_svg) + '</div>' +
          '<div class="notice info">Secret: <span class="mono">' + esc(r.secret) + '</span></div>' +
          '<p class="muted mono">URI: ' + esc(r.uri) + '</p>' +
          '<div class="form-grid"><div><label>6-stelliger Code aus der App</label><input id="mfa-code" inputmode="numeric"></div></div>' +
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-mact="mfa-enable">MFA aktivieren</button>' +
          '<button class="btn ghost" data-act="close-modal">Abbrechen</button></div>');
        return;
      } else if (act === 'mfa-enable') {
        const r = await api('/api/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code: val('mfa-code') }) });
        const enrollment = S.iam.mfaMode === 'enrollment';
        recoveryCodesModal(r.recovery_codes, '<div class="row-actions" style="margin-top:14px">' +
          (enrollment ? '<button class="btn primary" data-iam="mfa-relogin">Neu anmelden</button>' :
            '<button class="btn primary" data-mact="mfa-done">Fertig</button>') + '</div>');
        toast('MFA aktiviert', 'ok');
        return;
      } else if (act === 'mfa-done') {
        closeModal(); route(); refreshChrome(); return;
      } else if (act === 'mfa-regen-confirm') {
        const r = await api('/api/auth/mfa/recovery-codes', { method: 'POST', body: JSON.stringify({
          password: rawFieldValue('mr-pass'), code: fieldValue('mr-code')
        }) });
        recoveryCodesModal(r.recovery_codes);
        return;
      } else if (act === 'mfa-disable-confirm') {
        const password = rawFieldValue('md-pass');
        const payload = { password: password, code: fieldValue('md-code'), recovery_code: fieldValue('md-recovery') };
        const r = await api('/api/auth/mfa/disable', { method: 'POST', body: JSON.stringify(payload) });
        toast('MFA deaktiviert', 'ok');
        if (r.relogin_required) await finishReauth((S.user || {}).username || '', password);
        else { closeModal(); route(); }
        return;
      } else if (act === 'int-save') {
        const payload = {};
        if (val('int-url')) payload.url = val('int-url');
        if (val('int-key')) payload.api_key = val('int-key');
        if (val('int-user')) payload.username = val('int-user');
        if (val('int-pass')) payload.password = val('int-pass');
        const r = await api('/api/admin/integrations/' + encodeURIComponent(btn.dataset.id), { method: 'PUT', body: JSON.stringify(payload) });
        toast(r.message || 'Integration gespeichert', 'ok');
        return;
      } else if (act === 'ep-status') {
        await api('/api/endpoints/' + encodeURIComponent(btn.dataset.id), { method: 'PUT', body: JSON.stringify({ status: val('ep-status') }) });
        toast('Endpoint-Status aktualisiert', 'ok');
        closeModal(); route();
        return;
      } else if (act === 'gov-create-evidence') {
        await api('/api/governance/evidence', { method: 'POST', body: JSON.stringify({
          control_id: val('gov-ev-control'), source_module: val('gov-ev-module'),
          source_ref: val('gov-ev-ref'), title: val('gov-ev-title'), detail: val('gov-ev-detail')
        }) });
        closeModal(); toast('Nachweis verknüpft und auditiert', 'ok'); route(); return;
      } else if (act === 'gov-create-audit') {
        await api('/api/governance/audits', { method: 'POST', body: JSON.stringify({
          title: val('gov-audit-title'), framework_id: val('gov-audit-fw'),
          auditor: val('gov-audit-auditor'), due_at: val('gov-audit-due'), scope: val('gov-audit-scope')
        }) });
        closeModal(); toast('Audit angelegt und auditiert', 'ok'); route(); return;
      } else if (act === 'gov-create-finding') {
        await api('/api/governance/findings', { method: 'POST', body: JSON.stringify({
          audit_id: Number(val('gov-fnd-audit')), control_id: val('gov-fnd-control'),
          title: val('gov-fnd-title'), severity: val('gov-fnd-sev'), owner: val('gov-fnd-owner'),
          due_at: val('gov-fnd-due'), description: val('gov-fnd-desc')
        }) });
        closeModal(); toast('Finding erfasst und auditiert', 'ok'); route(); return;
      } else if (act === 'gov-create-remediation') {
        await api('/api/governance/remediation', { method: 'POST', body: JSON.stringify({
          finding_id: Number(val('gov-rem-finding')), title: val('gov-rem-title'),
          owner: val('gov-rem-owner'), priority: val('gov-rem-prio'),
          due_at: val('gov-rem-due'), measures: val('gov-rem-measures')
        }) });
        closeModal(); toast('Maßnahme erfasst und auditiert', 'ok'); route(); return;
      } else if (act === 'gov-create-policy') {
        await api('/api/governance/policies', { method: 'POST', body: JSON.stringify({
          title: val('gov-pol-title'), scope: val('gov-pol-scope'), version: val('gov-pol-version'),
          owner: val('gov-pol-owner'), review_due: val('gov-pol-due'), content: val('gov-pol-content')
        }) });
        closeModal(); toast('Richtlinienentwurf angelegt', 'ok'); route(); return;
      } else if (act === 'ai-create-provider') {
        const r = await api('/api/ai/providers', { method: 'POST', body: JSON.stringify({
          id: val('ai-prov-id'), name: val('ai-prov-name'), base_url: val('ai-prov-url'),
          model: val('ai-prov-model'), api_key: rawFieldValue('ai-prov-key'),
          enabled: val('ai-prov-enabled') === '1'
        }) });
        closeModal(); toast('Provider angelegt – verifiziert erst nach echtem Test', 'ok'); route(); return;
      } else if (act === 'ai-create-knowledge') {
        const r = await api('/api/ai/knowledge', { method: 'POST', body: JSON.stringify({
          title: val('ai-kb-title'), content: rawFieldValue('ai-kb-content'),
          source_module: val('ai-kb-module') || 'manual', source_ref: val('ai-kb-ref')
        }) });
        closeModal(); toast(r.quarantined ? 'Dokument unter Quarantäne gestellt' :
          'Wissensdokument lokal aufgenommen', r.quarantined ? 'warn' : 'ok'); route(); return;
      } else if (act === 'ai-create-proposal') {
        let payload;
        try { payload = JSON.parse(rawFieldValue('ai-prop-payload') || '{}'); }
        catch (_) { throw new Error('Parameter müssen gültiges JSON sein'); }
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
          throw new Error('Parameter müssen ein JSON-Objekt sein');
        }
        await api('/api/ai/tools/proposals', { method: 'POST', body: JSON.stringify({
          tool_name: val('ai-prop-tool'), payload: payload, session_id: 0
        }) });
        closeModal(); toast('Freigabe angefordert – kein Werkzeug automatisch ausgeführt', 'ok'); route(); return;
      } else if (act === 'rc-create') {
        await api('/api/intelligence/risk-cases', { method: 'POST', body: JSON.stringify({
          title: val('rc-title'), owner: val('rc-owner'), priority: val('rc-priority'),
          due_at: val('rc-due'), description: val('rc-desc')
        }) });
        closeModal(); toast('Risk Case angelegt', 'ok'); route();
        return;
      } else return;

      if (act.indexOf('inc-') === 0 && inc) {
        const fresh = await api('/api/incidents/' + inc.id);
        window.__incident = fresh;
        const active = $('#inc-tabs button.active');
        renderIncidentTab(active ? active.dataset.tab : 'overview');
      }
      route();
      refreshChrome();
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- Benachrichtigungen & Suche ----------

  async function refreshUnreadCount() {
    try {
      const d = await api('/api/notifications?unread_only=true&limit=1');
      const badge = $('#notif-count');
      badge.textContent = String(d.total || 0);
      badge.classList.toggle('hidden', !d.total);
    } catch (_) { /* Zähler bleibt ausgeblendet */ }
  }

  async function loadNotifications(mode) {
    try {
      const p = new URLSearchParams({ limit: '100' });
      if (mode === 'unread') p.set('unread_only', 'true');
      const d = await api('/api/notifications?' + p.toString());
      S.notifItems = d.items || [];
      renderNotifications();
    } catch (e) {
      $('#notif-list').innerHTML = errorState(e.message);
    }
  }

  function renderNotifications() {
    const node = $('#notif-list');
    if (!node) return;
    node.innerHTML = S.notifItems.length ? S.notifItems.map(n =>
      '<div class="notif-row' + (n.read_by_user ? '' : ' unread') + '">' +
      sev(n.priority || 'info') +
      '<div class="notif-body"><div class="notif-title">' + esc(n.title) + '</div>' +
      '<div class="notif-text">' + esc(n.body) + '</div>' +
      '<div class="notif-actions" style="margin-top:4px">' +
      (n.ref_type && n.ref_id ? '<button class="btn ghost small" data-notif-open="' + esc(n.ref_type) +
        '" data-ref-id="' + esc(n.ref_id) + '">Öffnen</button>' : '') +
      (n.read_by_user ? '' : '<button class="btn ghost small" data-act="notif-read" data-notif-read="' + n.id + '">Gelesen</button>') +
      '</div></div><div class="notif-time">' + esc(short(n.ts)) + '</div></div>').join('') :
      empty(S.notifMode === 'unread' ? 'Keine ungelesenen Benachrichtigungen' : 'Kein Benachrichtigungsverlauf');
  }

  const NOTIF_ROUTES = {
    incident: ['incidents', 'inc_q'], alert: ['alarms', 'q'], event: ['explorer', 'q'],
    source: ['sources', ''], soar: ['soar', ''], system: ['dashboard', '']
  };
  function openNotificationRef(type, refId) {
    const routeEntry = NOTIF_ROUTES[type] || ['dashboard', ''];
    const filters = routeEntry[1] ? { [routeEntry[1]]: refId } : {};
    closeModalAndPanels();
    navigate(routeEntry[0], filters);
  }

  function closeModalAndPanels() {
    $('#notif-panel').classList.add('hidden');
    $('#notif-btn').setAttribute('aria-expanded', 'false');
    $('#search-results').classList.add('hidden');
  }

  async function runSearch(term) {
    const box = $('#search-results');
    const value = term.trim();
    if (value.length < 2) {
      box.innerHTML = value ? '<div class="search-empty">Mindestens zwei Zeichen eingeben.</div>' : '';
      box.classList.toggle('hidden', !value);
      return;
    }
    box.classList.remove('hidden');
    box.innerHTML = '<div class="loading-state"><span class="spinner"></span><span>Suche …</span></div>';
    try {
      const r = await api('/api/search?q=' + encodeURIComponent(value));
      if ($('#global-search').value.trim() !== value) return;
      if (!r.groups || !r.groups.length) {
        box.innerHTML = '<div class="search-empty">Keine Treffer in den für Sie verfügbaren Datenquellen.</div>';
        return;
      }
      box.innerHTML = r.groups.map(g =>
        '<div class="search-group"><div class="search-label">' + esc(g.label) + ' · ' + g.items.length + '</div>' +
        g.items.map(i => {
          const filterKey = g.filter_key || '';
          return '<button type="button" class="search-item" data-search-view="' + esc(g.view) + '"' +
            ' data-search-filter="' + esc(filterKey) + '" data-search-value="' + esc(i.ref || i.title) + '">' +
            (i.badge ? '<span class="badge ' + esc(String(i.badge).toLowerCase()) + '">' + esc(i.badge) + '</span>' : '') +
            '<span class="title">' + esc(i.title) + '</span><span class="meta">' + esc(i.meta) + '</span></button>';
        }).join('') + '</div>').join('');
    } catch (e) {
      if ($('#global-search').value.trim() === value) box.innerHTML = errorState(e.message);
    }
  }

  // ---------- Phase 14: Mission Control ----------

  const CMD_KINDS = [['', 'Alle'], ['event', 'Ereignis'], ['alert', 'Alarm'],
    ['incident', 'Incident'], ['task', 'Aufgabe'], ['notification', 'Benachrichtigung'],
    ['audit', 'Audit'], ['handover', 'Übergabe']];
  const CMD_SEVERITIES = [['', 'Alle'], ['critical', 'Kritisch'], ['high', 'Hoch'],
    ['medium', 'Mittel'], ['low', 'Niedrig'], ['info', 'Info'], ['P1', 'P1'], ['P2', 'P2'],
    ['P3', 'P3'], ['P4', 'P4']];
  const CMD_TASK_STATUSES = [['', 'Alle'], ['open', 'Offen'], ['in_progress', 'In Arbeit'],
    ['blocked', 'Blockiert'], ['done', 'Erledigt']];
  const CMD_TASK_PRIORITIES = [['', 'Alle'], ['P1', 'P1'], ['P2', 'P2'], ['P3', 'P3'], ['P4', 'P4']];
  const CMD_ANALYST_STATUSES = ['unknown', 'available', 'busy', 'on_incident', 'offline'];
  const CMD_AVAILABILITY_STATUSES = ['available', 'unavailable', 'on_call', 'offline'];
  const CMD_COMMAND_ROLES = ['incident_commander', 'operations_lead', 'planning_lead',
    'logistics_lead', 'communications_lead', 'scribe'];
  const CMD_RULE_TRIGGERS = ['response_warning', 'response_breach', 'work_warning',
    'work_breach', 'resolution_warning', 'resolution_breach'];
  const CMD_EVENT_TYPES = ['incident_created', 'incident_assigned', 'sla_warning', 'sla_breach',
    'incident_escalated', 'incident_status', 'incident_closed', 'comment_mention', 'task_due',
    'report_exported'];
  const CMD_ROLES = ['admin', 'soc_admin', 'soc_manager', 'analyst_l1', 'analyst_l2',
    'analyst_l3', 'auditor', 'read_only'];
  const CMD_CHANNELS = ['in_app', 'email'];

  function cmdIso(value) {
    if (!value) return '';
    const d = new Date(value);
    return isNaN(d.getTime()) ? '' : d.toISOString().replace(/\.\d{3}Z$/, '+00:00');
  }
  function cmdHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' +
      esc(sub) + '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function cmdNote(items, kind) {
    if (!items || !items.length) return '';
    return '<div class="cmd-note ' + esc(kind || 'warn') + '">' +
      items.map(x => '<div>' + esc(x) + '</div>').join('') + '</div>';
  }
  function cmdOptions(items, selected, valueKey, labelKey) {
    return (items || []).map(x => {
      let v, l;
      if (Array.isArray(x) && !valueKey) { v = x[0]; l = x[1]; }
      else {
        v = valueKey ? x[valueKey] : x;
        l = labelKey ? (typeof labelKey === 'function' ? labelKey(x) : x[labelKey]) : x;
      }
      return '<option value="' + esc(v) + '"' + (String(v) === String(selected) ? ' selected' : '') +
        '>' + esc(l) + '</option>';
    }).join('');
  }
  async function cmdUserOptions(selected) {
    const d = await api('/api/command/analysts');
    return cmdOptions(d.items || [], selected, 'id', 'username');
  }
  async function cmdIncidentOptions(selected) {
    const d = await api('/api/incidents?limit=100');
    S.cmdIncidents = d.items || [];
    return '<option value="">Incident wählen …</option>' +
      cmdOptions(S.cmdIncidents, selected, 'id', r => (r.incident_uid || r.id) + ' · ' + r.title);
  }
  function cmdRefresh() { return '<button class="btn" data-act="refresh">Neu laden</button>'; }
  function cmdGuard(permission) { return can(permission) ? '' : ' disabled'; }
  function scheduleCmdWallRefresh() {
    const now = Date.now();
    if (now - (S.cmdWallSeq || 0) < 1200) return;
    S.cmdWallSeq = now;
    clearTimeout(S.cmdTimer);
    S.cmdTimer = setTimeout(() => { if (S.view === 'cmd-wall') refreshActiveView(); }, 300);
  }
  async function cmdToggleFullscreen() {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else {
        document.body.classList.add('cmd-wall-full');
        await document.documentElement.requestFullscreen();
      }
    } catch (_) {
      document.body.classList.remove('cmd-wall-full');
      toast('Vollbildmodus ist in diesem Browser nicht verfügbar', 'warn');
    }
  }
  document.addEventListener('fullscreenchange', () => {
    if (!document.fullscreenElement) document.body.classList.remove('cmd-wall-full');
  });

  async function loadCmdDashboard() {
    const node = $('#cmd-dash-content');
    if (!node) return;
    try {
      const [o, s] = await Promise.all([
        api('/api/command/overview'), api('/api/command/status')
      ]);
      const k = o.kpis || {};
      const cards = [
        card('Neue Alarme', num(k.alerts_new), 'aktuell offen', '#ff9f43'),
        card('Offene Incidents', num(k.incidents_open), 'kritisch: ' + num(k.incidents_critical), '#ff5f56'),
        card('Offene Aufgaben', num(k.tasks_open), 'überfällig: ' + num(k.tasks_overdue), '#35d8ff'),
        card('SLA-Verletzungen', num(k.sla_breaches), 'aus sla_tracking', '#ff5f56'),
        card('Ereignisse 24 h', num(k.events_24h), 'Gesamt: ' + num(k.events_total), '#4b8dff'),
        card('Freigaben', num(k.pending_approvals), 'SOAR ausstehend', '#a98bff')
      ].join('');
      node.innerHTML = '<div class="cmd-status-banner ' + esc(s.status) + '">' +
        '<div><span class="cmd-dot"></span><b>Lage: ' + esc(s.status) + '</b></div>' +
        '<span>' + esc((s.reasons || []).join(' · ')) + '</span></div>' +
        '<div class="grid kpi">' + cards + '</div>' +
        '<div class="grid two" style="margin-top:14px">' +
        panel('Datenbasis', '<div class="detail-grid">' + [
          ['Letztes Ereignis', short(o.latest && o.latest.event)],
          ['Letzter Incident', short(o.latest && o.latest.incident)],
          ['Letztes Audit', short(o.latest && o.latest.audit)],
          ['Verbindungen', (o.sources_connected || []).join(', ') || 'unbekannt']
        ].map(([a, b]) => '<div class="detail-item"><span>' + esc(a) + '</span><b>' + esc(b) + '</b></div>').join('') + '</div>' +
          cmdNote(o.limitations)) +
        panel('Regelprüfung', '<div class="detail-grid">' +
          Object.keys(s.inputs || {}).map(x => '<div class="detail-item"><span>' + esc(x) +
            '</span><b>' + num(s.inputs[x]) + '</b></div>').join('') + '</div>' +
          '<p class="muted" style="margin-top:10px">Bewertet: ' + esc(short(s.evaluated_at)) + '</p>') +
        '</div>';
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-dashboard'] = async function () {
    const actions = [cmdRefresh()];
    if (can('command_center.manage')) actions.unshift(
      '<button class="btn" data-cmd="cmd-situation-set">Lage setzen</button>',
      '<button class="btn" data-cmd="cmd-settings-open">Schwellenwerte</button>');
    $('#main').innerHTML = cmdHead('Command Dashboard',
      'Aktuelle Lage aus eigenen Event-, Incident-, Aufgaben- und SLA-Daten.', actions) +
      '<div id="cmd-dash-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdDashboard;
    await loadCmdDashboard();
  };

  async function loadCmdWall() {
    const node = $('#cmd-wall-content');
    if (!node) return;
    try {
      const d = await api('/api/command/wall?' + query([
        'cmd_wall_kind', 'cmd_wall_severity', 'cmd_wall_q', 'cmd_wall_limit', 'cmd_wall_offset'
      ]).toString());
      S.cmdWall = d;
      const offset = Number(S.filters.cmd_wall_offset || 0);
      const pageSize = Number(S.filters.cmd_wall_limit || 50);
      node.innerHTML = toolbar([
        { key: 'cmd_wall_kind', label: 'Typ', type: 'select', options: CMD_KINDS },
        { key: 'cmd_wall_severity', label: 'Schwere', type: 'select', options: CMD_SEVERITIES },
        { key: 'cmd_wall_q', label: 'Suche', placeholder: 'Titel oder Referenz' },
        { key: 'cmd_wall_limit', label: 'Zeilen', type: 'select',
          options: [['25', '25'], ['50', '50'], ['100', '100'], ['250', '250'], ['500', '500']] }
      ]) + '<div class="cmd-wall-meta">' +
        '<span>' + num(d.total) + ' Einträge · ' + num(d.items.length) + ' geladen</span>' +
        '<span>Letzter Eintrag: ' + esc(short(d.last_updated_at)) + '</span>' +
        '<span>Erzeugt: ' + esc(short(d.generated_at)) + '</span>' +
        '<span class="badge ' + (d.stale ? 'high' : 'low') + '">' +
        (d.stale ? 'veraltet' : 'aktuell') + '</span>' +
        '<span id="cmd-ws-state" class="badge ' + (S.wsConnected ? 'low' : 'high') + '">' +
        (S.wsConnected ? 'Live verbunden' : 'Verbindung getrennt – Wiederverbindung läuft') + '</span>' +
        '<button class="btn ghost small" data-cmd="cmd-wall-prev"' + (offset <= 0 ? ' disabled' : '') +
        '>Zurück</button>' +
        '<button class="btn ghost small" data-cmd="cmd-wall-next"' +
        (offset + d.items.length >= d.total ? ' disabled' : '') + '>Weiter</button></div>' +
        (d.stale ? '<div class="cmd-note warn">Keine aktuellen Signale innerhalb der letzten fünf Minuten. ' +
          'Die Wall zeigt weiterhin echte, aber nicht mehr aktuelle Daten.</div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) },
          { t: 'Typ', r: r => sev(r.kind) },
          { t: 'Schwere', r: r => sev(r.severity) },
          { t: 'Titel', r: r => esc(r.title) },
          { t: 'Status', r: r => statusBadge(r.status || '–') },
          { t: 'Referenz', r: r => esc(r.ref_id || '–') },
          { t: 'Detail', r: r => '<button class="btn ghost small" data-cmd="cmd-wall-open" data-id="' +
            esc(r.id) + '" data-kind="' + esc(r.kind) + '">Öffnen</button>' }
        ], d.items, { empty: 'Keine Einträge im Zeitfenster – echte Daten, keine Platzhalter.' });
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-wall'] = async function () {
    $('#main').innerHTML = cmdHead('Live Operations Wall',
      'Gebündelte operative Signale aus Events, Alarmen, Incidents, Aufgaben und Benachrichtigungen.',
      ['<button class="btn" data-cmd="cmd-wall-fullscreen">Vollbild</button>', cmdRefresh()]) +
      '<p class="muted">WebSocket-Signale werden gebündelt und höchstens alle 1,2 Sekunden nachgeladen; ' +
      'die Verbindung verbindet sich automatisch erneut.</p><div id="cmd-wall-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdWall;
    await loadCmdWall();
  };

  async function loadCmdSituation() {
    const node = $('#cmd-situation-content');
    if (!node) return;
    try {
      const [s, o] = await Promise.all([
        api('/api/command/status'), api('/api/command/overview')
      ]);
      node.innerHTML = '<div class="cmd-status-banner ' + esc(s.status) + '">' +
        '<div><span class="cmd-dot"></span><b>' + esc(s.status) + '</b></div>' +
        '<span>' + esc((s.reasons || []).join(' · ')) + '</span></div>' +
        '<div class="grid three">' +
        panel('Manueller Status', s.manual_status ?
          '<div class="detail-grid">' + [
            ['Status', s.manual_status.status], ['Grund', s.manual_status.reason],
            ['Benutzer', s.manual_status.actor], ['Zeit', short(s.manual_status.ts)]
          ].map(([a, b]) => '<div class="detail-item"><span>' + esc(a) + '</span><b>' + esc(b) + '</b></div>').join('') + '</div>' :
          empty('Noch kein manueller Lagebericht erstellt')) +
        panel('Systemprüfung', '<div class="detail-grid">' + [
          ['Health', s.health && s.health.status], ['Befunde', s.health && s.health.findings]
        ].map(([a, b]) => '<div class="detail-item"><span>' + esc(a) + '</span><b>' + esc(b) + '</b></div>').join('') + '</div>') +
        panel('Datenverfügbarkeit', '<p>' + (o.data_available ?
          'Echte Daten aus Event-, Alarm- und Incident-Tabellen vorhanden.' :
          'Keine Ereignisse, Alarme oder Incidents vorhanden – Nullwerte sind echte Werte.') + '</p>' +
          cmdNote(o.limitations)) +
        '</div>' +
        panel('Eingangsgrößen der Regelprüfung', table([
          { t: 'Größe', r: r => esc(r[0]) }, { t: 'Wert', num: true, r: r => num(r[1]) }
        ], Object.entries(s.inputs || {})));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-situation'] = async function () {
    const actions = [cmdRefresh()];
    if (can('command_center.manage')) actions.unshift(
      '<button class="btn primary" data-cmd="cmd-situation-set">Lagebericht setzen</button>');
    $('#main').innerHTML = cmdHead('Sicherheitslage',
      'Regelbasierte Lagebewertung aus echten Kennzahlen; manuelle Bewertungen sind auditiert.', actions) +
      '<div id="cmd-situation-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdSituation;
    await loadCmdSituation();
  };

  async function loadCmdAnalysts() {
    const node = $('#cmd-analysts-content');
    if (!node) return;
    try {
      const [a, t] = await Promise.all([
        api('/api/command/analysts'), api('/api/command/teams')
      ]);
      const analystRows = (a.items || []).map(x => [
        esc(x.username), esc(x.full_name), statusBadge(x.status),
        x.availability ? esc(x.availability.status) + ' · ' + esc(short(x.availability.starts_at)) : 'unbekannt',
        num(x.open_incidents), num(x.open_tasks),
        '<button class="btn ghost small" data-cmd="cmd-analyst-status" data-id="' + esc(x.id) + '">Status</button>' +
        '<button class="btn ghost small" data-cmd="cmd-availability-add" data-id="' + esc(x.id) + '">Verfügbarkeit</button>' +
        (x.availability ? '<button class="btn ghost small danger" data-cmd="cmd-availability-del" data-id="' +
          esc(x.availability.id) + '">Entfernen</button>' : '')
      ]);
      node.innerHTML = panel('Analysten', table([
        { t: 'Benutzer', r: r => r[0] }, { t: 'Name', r: r => r[1] },
        { t: 'Status', r: r => r[2] }, { t: 'Verfügbarkeit', r: r => r[3] },
        { t: 'Incidents', num: true, r: r => r[4] }, { t: 'Aufgaben', num: true, r: r => r[5] },
        { t: 'Aktionen', r: r => r[6] }
      ], analystRows, { empty: 'Keine aktiven Analysten mit SOC-Rolle vorhanden.' })) +
        panel('Teams', (can('teams.manage') ?
          '<div class="row-actions" style="margin-bottom:8px"><button class="btn" data-cmd="cmd-team-new">Team anlegen</button></div>' : '') +
          table([
            { t: 'Team', r: r => esc(r.name) + '<div class="muted">' + esc(r.id) + '</div>' },
            { t: 'Mitglieder', r: r => (r.members || []).map(m => esc(m.username) + ' (' + esc(m.role) + ')').join(', ') || '–' },
            { t: 'Offene Incidents', num: true, r: r => num(r.open_incidents) },
            { t: 'Aktionen', r: r => can('teams.manage') ?
              '<button class="btn ghost small" data-cmd="cmd-team-member" data-id="' + esc(r.id) + '">Mitglied</button>' +
              (r.members || []).map(m => '<button class="btn ghost small danger" data-cmd="cmd-team-member-del" ' +
                'data-id="' + esc(m.id) + '" data-value="' + esc(r.id) + '">− ' + esc(m.username) + '</button>').join('') : '–' }
          ], t.items, { empty: 'Keine Teams angelegt.' }));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-analysts'] = async function () {
    $('#main').innerHTML = cmdHead('Analysten & Teams',
      'Verfügbarkeit, Auslastung und Zuständigkeiten aus Benutzern, Teams und Incidents.', [cmdRefresh()]) +
      '<div id="cmd-analysts-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdAnalysts;
    await loadCmdAnalysts();
  };

  async function loadCmdPlanning() {
    const node = $('#cmd-planning-content');
    if (!node) return;
    try {
      const [t, s] = await Promise.all([
        api('/api/command/tasks?' + query([
          'cmd_task_status', 'cmd_task_priority', 'cmd_task_q', 'cmd_task_incident'
        ]).toString()),
        api('/api/command/shifts?' + query(['cmd_shift_from', 'cmd_shift_to']).toString())
      ]);
      node.innerHTML = panel('Einsatzaufgaben', toolbar([
        { key: 'cmd_task_status', label: 'Status', type: 'select', options: CMD_TASK_STATUSES },
        { key: 'cmd_task_priority', label: 'Priorität', type: 'select', options: CMD_TASK_PRIORITIES },
        { key: 'cmd_task_q', label: 'Suche', placeholder: 'Titel' }
      ]) + (can('tasks.manage') ?
        '<div class="row-actions" style="margin-bottom:8px"><button class="btn primary" data-cmd="cmd-task-new">Aufgabe anlegen</button></div>' : '') +
        table([
          { t: 'Titel', r: r => esc(r.title) },
          { t: 'Incident', num: true, r: r => num(r.incident_id) },
          { t: 'Priorität', r: r => sev(r.priority) },
          { t: 'Status', r: r => statusBadge(r.status) },
          { t: 'Zugewiesen', r: r => esc(r.assigned_to || '–') },
          { t: 'Fällig', ts: true, r: r => short(r.due_at) },
          { t: 'Abhängigkeiten', r: r => (r.depends_on || []).map(x => '#' + esc(x)).join(', ') || '–' },
          { t: 'Aktionen', r: r => (can('tasks.manage') ?
            '<button class="btn ghost small" data-cmd="cmd-task-edit" data-id="' + esc(r.id) + '">Bearbeiten</button>' +
            '<button class="btn ghost small" data-cmd="cmd-task-complete" data-id="' + esc(r.id) + '">Abschließen</button>' +
            '<button class="btn ghost small" data-cmd="cmd-task-dep-add" data-id="' + esc(r.id) + '">Abhängigkeit</button>' +
            (r.depends_on || []).map(d => '<button class="btn ghost small danger" data-cmd="cmd-task-dep-del" ' +
              'data-id="' + esc(r.id) + '" data-value="' + esc(d) + '">−#' + esc(d) + '</button>').join('') : '') +
            (can('tasks.assign') ? '<button class="btn ghost small" data-cmd="cmd-task-assign" data-id="' +
              esc(r.id) + '">Zuweisen</button>' : '') }
        ], t.items, { empty: 'Keine Aufgaben für diese Filter vorhanden.' })) +
        panel('Schichtplanung & Übergaben', (can('shift_management.manage') ?
          '<div class="row-actions" style="margin-bottom:8px"><button class="btn" data-cmd="cmd-shift-new">Schicht anlegen</button></div>' : '') +
          table([
            { t: 'Schicht', r: r => esc(r.name) + '<div class="muted">' + esc(r.id) + '</div>' },
            { t: 'Zeitraum', r: r => esc(short(r.starts_at)) + ' – ' + esc(short(r.ends_at)) },
            { t: 'Team', r: r => esc(r.team_id || '–') },
            { t: 'Besetzung', r: r => (r.assignments || []).map(x => esc(x.username) + ' (' + esc(x.role) + ')').join(', ') || '–' },
            { t: 'Übergaben', r: r => (r.handovers || []).map(h => statusBadge(h.status) + ' ' +
              esc(short(h.created_at)) + (can('shift_management.manage') && h.status === 'pending' ?
                ' <button class="btn ghost small" data-cmd="cmd-handover-confirm" data-id="' +
                esc(h.id) + '">Bestätigen</button>' : '')).join(' ') || '–' },
            { t: 'Aktionen', r: r => can('shift_management.manage') ?
              '<button class="btn ghost small" data-cmd="cmd-shift-assign" data-id="' + esc(r.id) + '">Besetzen</button>' +
              '<button class="btn ghost small" data-cmd="cmd-handover-new" data-id="' + esc(r.id) + '">Übergabe</button>' : '–' }
          ], s.items, { empty: 'Keine Schichten im Planungszeitraum.' }));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-planning'] = async function () {
    $('#main').innerHTML = cmdHead('Einsatzplanung',
      'Aufgaben mit Abhängigkeiten sowie Schichten und Übergaben – alle Änderungen auditiert.', [cmdRefresh()]) +
      '<div id="cmd-planning-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdPlanning;
    await loadCmdPlanning();
  };

  async function loadCmdIncident() {
    const node = $('#cmd-incident-content');
    if (!node) return;
    try {
      const options = await cmdIncidentOptions(S.filters.cmd_task_incident);
      const selected = S.filters.cmd_task_incident || (S.cmdIncidents[0] ? String(S.cmdIncidents[0].id) : '');
      if (!selected) {
        node.innerHTML = '<label class="field"><span>Incident</span><select data-filter="cmd_task_incident">' +
          options + '</select></label>' + empty('Keine Incidents vorhanden.');
        return;
      }
      const d = await api('/api/command/incidents/' + encodeURIComponent(selected) + '/command');
      node.innerHTML = '<label class="field"><span>Incident</span><select data-filter="cmd_task_incident">' +
        options + '</select></label>' +
        panel('Kommandorollen', (can('incidents.coordinate') ?
          '<div class="row-actions" style="margin-bottom:8px"><button class="btn" data-cmd="cmd-role-assign" data-id="' +
          esc(selected) + '">Rolle besetzen</button></div>' : '') +
          table([
            { t: 'Rolle', r: r => esc(r.role) }, { t: 'Benutzer', r: r => esc(r.username) },
            { t: 'Name', r: r => esc(r.full_name || '–') },
            { t: 'Zugewiesen', ts: true, r: r => short(r.assigned_at) },
            { t: 'Aktion', r: r => can('incidents.coordinate') ?
              '<button class="btn ghost small danger" data-cmd="cmd-role-del" data-id="' + esc(selected) +
              '" data-value="' + esc(r.role) + '">Freigeben</button>' : '–' }
          ], d.roles, { empty: 'Noch keine Kommandorollen besetzt.' })) +
        panel('Offene Rollen', d.unassigned && d.unassigned.length ?
          d.unassigned.map(r => '<span class="badge">' + esc(r) + '</span>').join(' ') :
          empty('Alle Rollen besetzt.'));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-incident'] = async function () {
    $('#main').innerHTML = cmdHead('Incident Coordination',
      'Kommandorollen für bestehende Incidents aus der Incident-Verwaltung.', [cmdRefresh()]) +
      '<div id="cmd-incident-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdIncident;
    await loadCmdIncident();
  };

  async function loadCmdEscalation() {
    const node = $('#cmd-escalation-content');
    if (!node) return;
    try {
      const [r, e] = await Promise.all([
        api('/api/command/escalation/rules'), api('/api/command/escalation/events?limit=100')
      ]);
      node.innerHTML = panel('Eskalationsregeln', (can('operations.manage') ?
        '<div class="row-actions" style="margin-bottom:8px">' +
        '<button class="btn" data-cmd="cmd-rule-new">Neue Regel</button>' +
        '<button class="btn" data-cmd="cmd-rule-simulate">Regel prüfen</button></div>' : '') +
        table([
          { t: 'Name', r: r => esc(r.name) },
          { t: 'Auslöser', r: r => esc(r.trigger_type) },
          { t: 'Priorität', r: r => sev(r.priority_code || 'info') },
          { t: 'Stufe', num: true, r: r => num(r.level) + ' / ' + num(r.max_level) },
          { t: 'Cooldown', num: true, r: r => num(r.cooldown_minutes) + ' min' },
          { t: 'Ziel', r: r => esc([r.target_team, r.target_role,
            (JSON.parse(r.target_users || '[]') || []).join(', ')].filter(Boolean).join(' · ') || '–') },
          { t: 'Status', r: r => statusBadge(r.active ? 'active' : 'disabled') },
          { t: 'Aktionen', r: r => '<button class="btn ghost small" data-cmd="cmd-rule-simulate" data-id="' +
            esc(r.id) + '">Simulation</button>' + (can('operations.manage') ?
            '<button class="btn ghost small" data-cmd="cmd-rule-edit" data-id="' + esc(r.id) + '">Bearbeiten</button>' +
            '<button class="btn ghost small" data-cmd="cmd-rule-toggle" data-id="' + esc(r.id) +
            '" data-value="' + esc(r.active) + '">' + (r.active ? 'Deaktivieren' : 'Aktivieren') + '</button>' : '') }
        ], r.items, { empty: 'Keine Eskalationsregeln vorhanden.' })) +
        panel('Eskalationsereignisse', table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) },
          { t: 'Incident', r: r => esc(r.incident_uid || r.incident_id) },
          { t: 'Auslöser', r: r => esc(r.trigger_type) },
          { t: 'Stufe', num: true, r: r => num(r.level) },
          { t: 'Grund', r: r => esc(r.reason || '–') }
        ], e.items, { empty: 'Keine Eskalationen protokolliert.' }));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-escalation'] = async function () {
    $('#main').innerHTML = cmdHead('Eskalationsmanagement',
      'Bestehende SLA-Eskalationsregeln mit Zyklus-, Doppel- und Cooldown-Schutz.', [cmdRefresh()]) +
      '<div id="cmd-escalation-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdEscalation;
    await loadCmdEscalation();
  };

  async function loadCmdInfrastructure() {
    const node = $('#cmd-infrastructure-content');
    if (!node) return;
    try {
      const d = await api('/api/command/infrastructure');
      node.innerHTML = '<div class="grid three">' +
        panel('Systemzustand', '<div class="cmd-status-banner ' + esc(d.health.status) + '">' +
          '<b>' + esc(d.health.status) + '</b><span>' + num((d.health.findings || []).length) + ' Befunde</span></div>' +
          '<p class="muted">Verifizierte Integrationen: ' +
          esc((d.integration_types || []).join(', ') || 'unbekannt') + '</p>') +
        panel('Befunde', table([
          { t: 'Schwere', r: r => sev(r.level || r.severity) },
          { t: 'Titel', r: r => esc(r.title) },
          { t: 'Detail', r: r => esc(r.detail || '–') }
        ], d.health.findings, { empty: 'Keine Befunde aus der regelbasierten Prüfung.' })) +
        panel('Komponenten', table([
          { t: 'Bereich', r: r => esc(r.label) },
          { t: 'Gesamt', num: true, r: r => num(r.total) },
          { t: 'Auffällig', num: true, r: r => num(r.issues) }
        ], d.groups)) + '</div>' + cmdNote(d.limitations);
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-infrastructure'] = async function () {
    $('#main').innerHTML = cmdHead('Infrastrukturübersicht',
      'Technischer Zustand aus Quellen, Collectorn, Endpunkten, Assets und Healthprüfung.', [cmdRefresh()]) +
      '<div id="cmd-infrastructure-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdInfrastructure;
    await loadCmdInfrastructure();
  };

  async function loadCmdAnalytics() {
    const node = $('#cmd-analytics-content');
    if (!node) return;
    try {
      const d = await api('/api/command/analytics?' + query(['cmd_analytics_days']).toString());
      const metric = (label, value) => card(label,
        value.available ? num(value.average_minutes) + ' min' : 'unbekannt',
        value.available ? 'Median ' + num(value.median_minutes) + ' min · n=' + num(value.sample) :
          (value.reason || 'keine belastbaren Zeitpunkte'), '#35d8ff');
      node.innerHTML = '<label class="field"><span>Zeitraum</span><select data-filter="cmd_analytics_days">' +
        cmdOptions([['7', '7 Tage'], ['30', '30 Tage'], ['90', '90 Tage']], d.days) + '</select></label>' +
        '<div class="grid kpi" style="margin-top:10px">' +
        metric('MTTD', d.mtd) + metric('MTTA', d.mtta) + metric('MTTR', d.mttr) + metric('MTR', d.mtr) + '</div>' +
        '<div class="grid two" style="margin-top:14px">' +
        panel('SLA', '<div class="detail-grid">' + [
          ['Erfasst', d.sla.tracked], ['Verletzungen', d.sla.breaches],
          ['Einhaltung', d.sla.compliance_percent == null ? 'unbekannt' : num(d.sla.compliance_percent) + ' %'],
          ['Incidents im Fenster', d.incidents_in_window]
        ].map(([a, b]) => '<div class="detail-item"><span>' + esc(a) + '</span><b>' + esc(b) + '</b></div>').join('') + '</div>') +
        panel('Tagesverlauf', table([
          { t: 'Tag', r: r => esc(r.day) }, { t: 'Ereignisse', num: true, r: r => num(r.events_n) },
          { t: 'Alarme', num: true, r: r => num(r.alerts_n) },
          { t: 'Incidents', num: true, r: r => num(r.incidents_n) }
        ], d.trend, { empty: 'Keine Daten im gewählten Zeitraum.' })) + '</div>' +
        cmdNote(d.limitations);
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-analytics'] = async function () {
    $('#main').innerHTML = cmdHead('Operations Analytics',
      'MTTD, MTTA, MTTR und MTR ausschließlich aus belegten Zeitpunkten bestehender Incidents.', [cmdRefresh()]) +
      '<div id="cmd-analytics-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdAnalytics;
    await loadCmdAnalytics();
  };

  async function loadCmdNotifications() {
    const node = $('#cmd-notifications-content');
    if (!node) return;
    try {
      const [n, r] = await Promise.all([
        api('/api/command/notifications?' + query(['cmd_notif_role', 'cmd_notif_q']).toString()),
        api('/api/command/notifications/routes')
      ]);
      node.innerHTML = panel('Benachrichtigungen', toolbar([
        { key: 'cmd_notif_role', label: 'Rolle', type: 'select',
          options: [['', 'Alle']].concat(CMD_ROLES.map(x => [x, x])) },
        { key: 'cmd_notif_q', label: 'Suche', placeholder: 'Titel oder Empfänger' }
      ]) + (can('notifications.manage') ?
        '<div class="row-actions" style="margin-bottom:8px"><button class="btn primary" data-cmd="cmd-notify-send">Benachrichtigung senden</button></div>' : '') +
        table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) },
          { t: 'Empfänger', r: r => esc(r.recipient) },
          { t: 'Titel', r: r => esc(r.title) },
          { t: 'Priorität', r: r => sev(r.priority) },
          { t: 'Typ', r: r => esc(r.event_type || r.ref_type || '–') }
        ], n.items, { empty: 'Keine Benachrichtigungen für diese Filter.' })) +
        panel('Rollenrouten', (can('notifications.manage') ?
          '<div class="row-actions" style="margin-bottom:8px"><button class="btn" data-cmd="cmd-route-new">Route anlegen</button></div>' : '') +
          table([
            { t: 'Ereignis', r: r => esc(r.event_type) },
            { t: 'Rolle', r: r => esc(r.role) },
            { t: 'Kanäle', r: r => esc((JSON.parse(r.channels || '[]') || []).join(', ')) },
            { t: 'Status', r: r => statusBadge(r.active ? 'active' : 'disabled') },
            { t: 'Aktionen', r: r => can('notifications.manage') ?
              '<button class="btn ghost small" data-cmd="cmd-route-edit" data-id="' + esc(r.id) + '">Bearbeiten</button>' +
              '<button class="btn ghost small danger" data-cmd="cmd-route-del" data-id="' + esc(r.id) + '">Löschen</button>' : '–' }
          ], r.items, { empty: 'Keine Rollenrouten konfiguriert.' }));
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-notifications'] = async function () {
    $('#main').innerHTML = cmdHead('Benachrichtigungen',
      'Zentrale Benachrichtigungen und rollenabhängige Routen der bestehenden Infrastruktur.', [cmdRefresh()]) +
      '<div id="cmd-notifications-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdNotifications;
    await loadCmdNotifications();
  };

  async function loadCmdSettings() {
    const node = $('#cmd-settings-content');
    if (!node) return;
    try {
      const [s, status] = await Promise.all([
        api('/api/command/settings'), api('/api/command/status')
      ]);
      const fields = [
        ['status.warning_new_alerts', 'Warnschwelle neue Alarme'],
        ['status.critical_open_incidents', 'Kritische Incidents ab'],
        ['wall.default_limit', 'Standardzeilen der Wall'],
        ['shift.handover_required', 'Übergabe erforderlich (1/0)']
      ];
      node.innerHTML = panel('Command-Center-Schwellenwerte',
        '<div class="form-grid">' + fields.map(([key, label]) =>
          '<div><label>' + esc(label) + '</label><input type="number" min="0" max="100000" id="cmd-set-' +
          esc(key) + '" value="' + esc(s[key]) + '"></div>').join('') + '</div>' +
        (can('command_center.manage') ?
          '<div class="row-actions" style="margin-top:12px"><button class="btn primary" data-cmd="cmd-settings-save">Speichern</button>' +
          '<button class="btn" data-cmd="cmd-situation-set">Lagebericht setzen</button></div>' : '')) +
        panel('Aktuelle Lage', '<div class="detail-grid">' + [
          ['Status', status.status], ['Letzter manueller Eintrag', status.manual_status ?
            status.manual_status.actor + ' · ' + short(status.manual_status.ts) : '–'],
          ['Health', status.health && status.health.status]
        ].map(([a, b]) => '<div class="detail-item"><span>' + esc(a) + '</span><b>' + esc(b) + '</b></div>').join('') + '</div>');
    } catch (e) { node.innerHTML = errorState(e.message); }
  }
  VIEWS['cmd-settings'] = async function () {
    $('#main').innerHTML = cmdHead('Command Center Einstellungen',
      'Nur explizit freigegebene Schwellenwerte; jede Änderung wird mit alt/neu und Grund auditiert.', [cmdRefresh()]) +
      '<div id="cmd-settings-content">' + loading() + '</div>';
    S.viewRefresh = loadCmdSettings;
    await loadCmdSettings();
  };

  // ---------- Phase 14: Dialoge und Aktionen ----------

  function cmdModal(title, sub, body, save) {
    openModal(modalHead(title, sub) + body +
      '<div class="row-actions" style="margin-top:14px">' +
      '<button class="btn ghost" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary" data-mact="' + esc(save.act) + '"' +
      (save.id ? ' data-id="' + esc(save.id) + '"' : '') +
      (save.value ? ' data-value="' + esc(save.value) + '"' : '') + '>' + esc(save.label) + '</button></div>');
  }
  function cmdStatusModal() {
    cmdModal('Lagebericht setzen', 'Manuelle Bewertung mit Begründung – wird im audit_log protokolliert.',
      '<div class="form-grid"><div><label>Status</label><select id="cs-status">' +
      cmdOptions(['operational', 'degraded', 'critical', 'maintenance', 'unknown']) + '</select></div>' +
      '<div><label>Begründung</label><textarea id="cs-reason" placeholder="Mindestens 3 Zeichen"></textarea></div></div>',
      { act: 'cmd-status-save', label: 'Lage setzen' });
  }
  function cmdRuleFields(rule, prefix) {
    rule = rule || {};
    const field = (id, label, value, type) => '<div><label>' + esc(label) + '</label><input ' +
      (type ? 'type="' + type + '" ' : '') + 'id="' + prefix + '-' + id + '" value="' + esc(value == null ? '' : value) + '"></div>';
    return '<div class="form-grid">' +
      field('name', 'Name', rule.name) +
      '<div><label>Auslöser</label><select id="' + prefix + '-trigger_type">' +
      cmdOptions(CMD_RULE_TRIGGERS, rule.trigger_type) + '</select></div>' +
      '<div><label>Priorität</label><select id="' + prefix + '-priority_code">' +
      cmdOptions([['', 'Alle']].concat(['P1', 'P2', 'P3', 'P4'].map(x => [x, x])), rule.priority_code || '') +
      '</select></div>' +
      field('threshold_minutes', 'Schwelle (min)', rule.threshold_minutes == null ? 0 : rule.threshold_minutes, 'number') +
      field('level', 'Stufe', rule.level == null ? 1 : rule.level, 'number') +
      field('max_level', 'Maximale Stufe', rule.max_level == null ? 3 : rule.max_level, 'number') +
      field('cooldown_minutes', 'Cooldown (min)', rule.cooldown_minutes == null ? 0 : rule.cooldown_minutes, 'number') +
      field('target_team', 'Zielteam', rule.target_team) +
      '<div><label>Zielrolle</label><select id="' + prefix + '-target_role">' +
      cmdOptions([['', 'Keine']].concat(CMD_ROLES.map(x => [x, x])), rule.target_role || '') + '</select></div>' +
      field('target_users', 'Zielbenutzer (kommagetrennt)',
        (function () { try { return (JSON.parse(rule.target_users || '[]') || []).join(', '); } catch (_) { return ''; } } )()) +
      field('next_rule_id', 'Folgeregel-ID', rule.next_rule_id || '', 'number') +
      '</div>';
  }
  function cmdRulePayload(val, prefix) {
    return {
      name: val(prefix + '-name'), trigger_type: val(prefix + '-trigger_type'),
      priority_code: val(prefix + '-priority_code'),
      threshold_minutes: Number(val(prefix + '-threshold_minutes') || 0),
      level: Number(val(prefix + '-level') || 1), max_level: Number(val(prefix + '-max_level') || 3),
      cooldown_minutes: Number(val(prefix + '-cooldown_minutes') || 0),
      target_team: val(prefix + '-target_team'), target_role: val(prefix + '-target_role'),
      target_users: val(prefix + '-target_users').split(',').map(x => x.trim()).filter(Boolean),
      next_rule_id: val(prefix + '-next_rule_id')
    };
  }
  function cmdRouteFields(route) {
    route = route || {};
    let channels = [];
    try { channels = JSON.parse(route.channels || '[]') || []; } catch (_) { channels = []; }
    return '<div class="form-grid">' +
      '<div><label>Ereignis</label><select id="cr-event_type">' +
      cmdOptions(CMD_EVENT_TYPES, route.event_type) + '</select></div>' +
      '<div><label>Rolle</label><select id="cr-role">' + cmdOptions(CMD_ROLES, route.role) + '</select></div>' +
      '<div><label>Kanäle</label>' + CMD_CHANNELS.map(c =>
        '<label><input type="checkbox" data-cmd-channel value="' + c + '"' +
        (channels.indexOf(c) >= 0 ? ' checked' : '') + '> ' + c + '</label>').join('') + '</div></div>';
  }
  function cmdRoutePayload(val) {
    const channels = $$('#modal-box [data-cmd-channel]:checked').map(x => x.value);
    return { event_type: val('cr-event_type'), role: val('cr-role'), channels: channels, active: 1 };
  }

  async function handleCmdModal(btn, val) {
    const act = btn.dataset.mact;
    const id = btn.dataset.id;
    if (act === 'cmd-status-save') {
      await api('/api/command/status', { method: 'POST', body: JSON.stringify({
        status: val('cs-status'), reason: val('cs-reason') }) });
      toast('Lagebericht gespeichert und auditiert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-analyst-status') {
      await api('/api/command/analysts/' + encodeURIComponent(id) + '/status', { method: 'PATCH',
        body: JSON.stringify({ status: val('as-status'), note: val('as-note') }) });
      toast('Analystenstatus geändert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-availability') {
      await api('/api/command/analysts/' + encodeURIComponent(id) + '/availability', { method: 'POST',
        body: JSON.stringify({ starts_at: cmdIso(val('av-start')), ends_at: cmdIso(val('av-end')),
          status: val('av-status'), reason: val('av-reason') }) });
      toast('Verfügbarkeit gespeichert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-team-new') {
      await api('/api/command/teams', { method: 'POST', body: JSON.stringify({
        id: val('nt-id'), name: val('nt-name'), description: val('nt-desc') }) });
      toast('Team angelegt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-team-member') {
      await api('/api/command/teams/' + encodeURIComponent(id) + '/members', { method: 'POST',
        body: JSON.stringify({ user_id: Number(val('tm-user')), role: val('tm-role') }) });
      toast('Teammitglied gespeichert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-task-new') {
      await api('/api/command/tasks', { method: 'POST', body: JSON.stringify({
        incident_id: Number(val('nt-incident')), title: val('nt-title'), description: val('nt-desc'),
        assigned_to: val('nt-assignee'), due_at: cmdIso(val('nt-due')), priority: val('nt-priority') }) });
      toast('Aufgabe angelegt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-task-edit') {
      await api('/api/command/tasks/' + encodeURIComponent(id), { method: 'PATCH', body: JSON.stringify({
        updates: { title: val('et-title'), status: val('et-status'), priority: val('et-priority'),
          due_at: cmdIso(val('et-due')) } }) });
      toast('Aufgabe aktualisiert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-task-assign') {
      await api('/api/command/tasks/' + encodeURIComponent(id) + '/assign', { method: 'POST',
        body: JSON.stringify({ assigned_to: val('ta-user') }) });
      toast('Aufgabe zugewiesen', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-task-dependency') {
      await api('/api/command/tasks/' + encodeURIComponent(id) + '/dependencies', { method: 'POST',
        body: JSON.stringify({ depends_on: Number(val('td-depends')) }) });
      toast('Abhängigkeit gespeichert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-role-assign') {
      await api('/api/command/incidents/' + encodeURIComponent(id) + '/command/roles', { method: 'POST',
        body: JSON.stringify({ role: val('rr-role'), user_id: Number(val('rr-user')) }) });
      toast('Kommandorolle besetzt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-rule-save') {
      const payload = cmdRulePayload(val, 'nr');
      const url = id ? '/api/command/escalation/rules/' + encodeURIComponent(id) : '/api/command/escalation/rules';
      await api(url, { method: id ? 'PATCH' : 'POST', body: JSON.stringify(payload) });
      toast(id ? 'Eskalationsregel aktualisiert' : 'Eskalationsregel angelegt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-rule-simulate-run') {
      const r = await api('/api/command/escalation/rules/simulate', { method: 'POST',
        body: JSON.stringify(cmdRulePayload(val, 'nr')) });
      openModal(modalHead('Simulationsergebnis', 'Keine Eskalation wurde ausgeführt') +
        '<div class="cmd-status-banner ' + (r.valid ? 'operational' : 'critical') + '">' +
        '<b>' + (r.valid ? 'Regel gültig' : 'Regel nicht gültig') + '</b></div>' +
        panel('Hinweise', r.warnings && r.warnings.length ?
          '<ul>' + r.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul>' :
          empty('Keine Warnungen')) +
        panel('Empfänger', '<p>' + esc((r.recipients || []).join(', ') || 'keine') + '</p>'));
      return;
    }
    if (act === 'cmd-route-save') {
      const payload = cmdRoutePayload(val);
      const url = id ? '/api/command/notifications/routes/' + encodeURIComponent(id) : '/api/command/notifications/routes';
      await api(url, { method: id ? 'PATCH' : 'POST', body: JSON.stringify(payload) });
      toast(id ? 'Route aktualisiert' : 'Route angelegt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-notify-send') {
      await api('/api/command/notifications/send', { method: 'POST', body: JSON.stringify({
        event_type: val('sn-event'), title: val('sn-title'), body: val('sn-body'),
        recipient: val('sn-recipient'), role: val('sn-role'), priority: val('sn-priority') }) });
      toast('Benachrichtigung(en) erstellt und auditiert', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-shift-new') {
      await api('/api/command/shifts', { method: 'POST', body: JSON.stringify({
        id: val('ns-id'), name: val('ns-name'), team_id: val('ns-team'),
        starts_at: cmdIso(val('ns-start')), ends_at: cmdIso(val('ns-end')), notes: val('ns-notes') }) });
      toast('Schicht angelegt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-shift-assign') {
      await api('/api/command/shifts/' + encodeURIComponent(id) + '/assign', { method: 'POST',
        body: JSON.stringify({ user_id: Number(val('sa-user')), role: val('sa-role') }) });
      toast('Schicht besetzt', 'ok'); closeModal(); await route(); return;
    }
    if (act === 'cmd-handover') {
      await api('/api/command/shifts/' + encodeURIComponent(id) + '/handovers', { method: 'POST',
        body: JSON.stringify({ from_user_id: Number(val('ho-from')), to_user_id: Number(val('ho-to')),
          summary: val('ho-summary'), open_items: val('ho-items').split('\n').map(x => x.trim()).filter(Boolean) }) });
      toast('Schichtübergabe erstellt', 'ok'); closeModal(); await route(); return;
    }
  }

  async function handleCmdClick(el) {
    const act = el.dataset.cmd;
    const id = el.dataset.id;
    try {
      if (act === 'cmd-situation-set' || act === 'cmd-status-set') cmdStatusModal();
      else if (act === 'cmd-settings-open') navigate('cmd-settings');
      else if (act === 'cmd-settings-save') {
        const updates = {};
        $$('#cmd-settings-content input[id^="cmd-set-"]').forEach(input => {
          updates[input.id.replace('cmd-set-', '')] = Number(input.value);
        });
        await api('/api/command/settings', { method: 'POST', body: JSON.stringify({ updates: updates }) });
        toast('Schwellenwerte gespeichert und auditiert', 'ok'); await route();
      }
      else if (act === 'cmd-wall-fullscreen') await cmdToggleFullscreen();
      else if (act === 'cmd-wall-prev' || act === 'cmd-wall-next') {
        const size = Number(S.filters.cmd_wall_limit || 50);
        const current = Number(S.filters.cmd_wall_offset || 0);
        const next = act === 'cmd-wall-next' ? current + size : Math.max(0, current - size);
        S.filters.cmd_wall_offset = String(next);
        await route();
      }
      else if (act === 'cmd-wall-open') {
        const item = (S.cmdWall.items || []).find(x => String(x.id) === String(id));
        if (!item) return toast('Eintrag nicht mehr verfügbar – bitte neu laden', 'warn');
        openModal(modalHead('Wall-Eintrag ' + esc(item.kind), 'Direkt aus der API der Operations Wall') +
          '<div class="detail-grid">' + Object.keys(item).map(k =>
            '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(item[k]) + '</b></div>').join('') + '</div>');
      }
      else if (act === 'cmd-analyst-status') {
        const d = await api('/api/command/analysts');
        const user = (d.items || []).find(x => String(x.id) === String(id)) || {};
        cmdModal('Analystenstatus', esc(user.username || ''),
          '<div class="form-grid"><div><label>Status</label><select id="as-status">' +
          cmdOptions(CMD_ANALYST_STATUSES, user.status) + '</select></div>' +
          '<div><label>Notiz</label><input id="as-note" value="' + esc(user.note || '') + '"></div></div>',
          { act: 'cmd-analyst-status', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-availability-add') {
        cmdModal('Verfügbarkeit erfassen', 'Zeitraum und Grund werden auditiert.',
          '<div class="form-grid"><div><label>Von</label><input id="av-start" type="datetime-local"></div>' +
          '<div><label>Bis</label><input id="av-end" type="datetime-local"></div>' +
          '<div><label>Status</label><select id="av-status">' +
          cmdOptions(CMD_AVAILABILITY_STATUSES, 'on_call') + '</select></div>' +
          '<div><label>Grund</label><input id="av-reason"></div></div>',
          { act: 'cmd-availability', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-availability-del') {
        await api('/api/command/analysts/availability/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('Verfügbarkeit entfernt', 'ok'); await route();
      }
      else if (act === 'cmd-team-new') {
        cmdModal('Team anlegen', 'Neues Team in der bestehenden Teamverwaltung.',
          '<div class="form-grid"><div><label>ID</label><input id="nt-id" placeholder="soc-alpha"></div>' +
          '<div><label>Name</label><input id="nt-name"></div>' +
          '<div><label>Beschreibung</label><input id="nt-desc"></div></div>',
          { act: 'cmd-team-new', label: 'Anlegen' });
      }
      else if (act === 'cmd-team-member') {
        cmdModal('Teammitglied hinzufügen', esc(id),
          '<div class="form-grid"><div><label>Benutzer-ID</label><select id="tm-user">' +
          await cmdUserOptions() + '</select></div><div><label>Rolle</label><select id="tm-role">' +
          cmdOptions(['lead', 'member', 'backup'], 'member') + '</select></div></div>',
          { act: 'cmd-team-member', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-team-member-del') {
        await api('/api/command/teams/' + encodeURIComponent(el.dataset.value) + '/members/' +
          encodeURIComponent(id), { method: 'DELETE' });
        toast('Teammitglied entfernt', 'ok'); await route();
      }
      else if (act === 'cmd-task-new') {
        cmdModal('Aufgabe anlegen', 'Aufgaben gehören zu bestehenden Incidents.',
          '<div class="form-grid"><div><label>Incident</label><select id="nt-incident">' +
          await cmdIncidentOptions() + '</select></div>' +
          '<div><label>Titel</label><input id="nt-title"></div>' +
          '<div><label>Priorität</label><select id="nt-priority">' +
          cmdOptions(['P1', 'P2', 'P3', 'P4'], 'P3') + '</select></div>' +
          '<div><label>Zugewiesen an</label><input id="nt-assignee" placeholder="Benutzername"></div>' +
          '<div><label>Fällig</label><input id="nt-due" type="datetime-local"></div>' +
          '<div><label>Beschreibung</label><textarea id="nt-desc"></textarea></div></div>',
          { act: 'cmd-task-new', label: 'Anlegen' });
      }
      else if (act === 'cmd-task-edit') {
        const d = await api('/api/command/tasks?limit=500');
        const task = (d.items || []).find(x => String(x.id) === String(id)) || {};
        cmdModal('Aufgabe bearbeiten', 'ID ' + esc(id),
          '<div class="form-grid"><div><label>Titel</label><input id="et-title" value="' + esc(task.title || '') + '"></div>' +
          '<div><label>Status</label><select id="et-status">' +
          cmdOptions(['open', 'in_progress', 'blocked', 'done'], task.status) + '</select></div>' +
          '<div><label>Priorität</label><select id="et-priority">' +
          cmdOptions(['P1', 'P2', 'P3', 'P4'], task.priority) + '</select></div>' +
          '<div><label>Fällig</label><input id="et-due" type="datetime-local"></div></div>',
          { act: 'cmd-task-edit', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-task-assign') {
        cmdModal('Aufgabe zuweisen', 'ID ' + esc(id),
          '<div class="form-grid"><div><label>Benutzername</label><input id="ta-user"></div></div>',
          { act: 'cmd-task-assign', id: id, label: 'Zuweisen' });
      }
      else if (act === 'cmd-task-complete') {
        await api('/api/command/tasks/' + encodeURIComponent(id) + '/complete', { method: 'POST' });
        toast('Aufgabe abgeschlossen – Abhängigkeiten geprüft', 'ok'); await route();
      }
      else if (act === 'cmd-task-dep-add') {
        cmdModal('Abhängigkeit hinzufügen', 'Nur innerhalb desselben Incidents; Zyklen werden abgelehnt.',
          '<div class="form-grid"><div><label>Vorausgehende Aufgabe-ID</label><input id="td-depends" type="number"></div></div>',
          { act: 'cmd-task-dependency', id: id, label: 'Hinzufügen' });
      }
      else if (act === 'cmd-task-dep-del') {
        await api('/api/command/tasks/' + encodeURIComponent(id) + '/dependencies/' +
          encodeURIComponent(el.dataset.value), { method: 'DELETE' });
        toast('Abhängigkeit entfernt', 'ok'); await route();
      }
      else if (act === 'cmd-role-assign') {
        cmdModal('Kommandorolle besetzen', 'Incident ' + esc(id),
          '<div class="form-grid"><div><label>Rolle</label><select id="rr-role">' +
          cmdOptions(CMD_COMMAND_ROLES) + '</select></div><div><label>Benutzer-ID</label><select id="rr-user">' +
          await cmdUserOptions() + '</select></div></div>',
          { act: 'cmd-role-assign', id: id, label: 'Besetzen' });
      }
      else if (act === 'cmd-role-del') {
        await api('/api/command/incidents/' + encodeURIComponent(id) + '/command/roles/' +
          encodeURIComponent(el.dataset.value), { method: 'DELETE' });
        toast('Kommandorolle freigegeben', 'ok'); await route();
      }
      else if (act === 'cmd-rule-new' || act === 'cmd-rule-simulate') {
        cmdModal(act === 'cmd-rule-new' ? 'Eskalationsregel anlegen' : 'Eskalationsregel prüfen',
          'Zyklus-, Doppel- und Zielprüfung erfolgen serverseitig.', cmdRuleFields(null, 'nr'),
          { act: act === 'cmd-rule-new' ? 'cmd-rule-save' : 'cmd-rule-simulate-run',
            label: act === 'cmd-rule-new' ? 'Anlegen' : 'Prüfen' });
      }
      else if (act === 'cmd-rule-edit') {
        const d = await api('/api/command/escalation/rules');
        const rule = (d.items || []).find(x => String(x.id) === String(id)) || {};
        cmdModal('Eskalationsregel bearbeiten', 'ID ' + esc(id), cmdRuleFields(rule, 'nr'),
          { act: 'cmd-rule-save', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-rule-toggle') {
        await api('/api/command/escalation/rules/' + encodeURIComponent(id) + '/toggle', { method: 'POST',
          body: JSON.stringify({ active: el.dataset.value !== '1' }) });
        toast('Regelstatus geändert', 'ok'); await route();
      }
      else if (act === 'cmd-route-new') {
        cmdModal('Benachrichtigungsroute anlegen', 'Rollenabhängige Zustellung über die bestehende Infrastruktur.',
          cmdRouteFields(null), { act: 'cmd-route-save', label: 'Anlegen' });
      }
      else if (act === 'cmd-route-edit') {
        const d = await api('/api/command/notifications/routes');
        const route = (d.items || []).find(x => String(x.id) === String(id)) || {};
        cmdModal('Route bearbeiten', 'ID ' + esc(id), cmdRouteFields(route),
          { act: 'cmd-route-save', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-route-del') {
        await api('/api/command/notifications/routes/' + encodeURIComponent(id), { method: 'DELETE' });
        toast('Route gelöscht', 'ok'); await route();
      }
      else if (act === 'cmd-notify-send') {
        cmdModal('Benachrichtigung senden', 'Empfänger oder Rolle ist erforderlich.',
          '<div class="form-grid"><div><label>Ereignis</label><select id="sn-event">' +
          cmdOptions(CMD_EVENT_TYPES) + '</select></div>' +
          '<div><label>Priorität</label><select id="sn-priority">' +
          cmdOptions(['info', 'low', 'medium', 'high', 'critical'], 'info') + '</select></div>' +
          '<div><label>Titel</label><input id="sn-title"></div>' +
          '<div><label>Benutzer (optional)</label><input id="sn-recipient"></div>' +
          '<div><label>Rolle (optional)</label><select id="sn-role">' +
          cmdOptions([['', 'Keine']].concat(CMD_ROLES.map(x => [x, x]))) + '</select></div>' +
          '<div><label>Text</label><textarea id="sn-body"></textarea></div></div>',
          { act: 'cmd-notify-send', label: 'Senden' });
      }
      else if (act === 'cmd-shift-new') {
        cmdModal('Schicht anlegen', 'Planungsfenster und Teamzuordnung werden validiert.',
          '<div class="form-grid"><div><label>ID</label><input id="ns-id" placeholder="shift-2026-11-30"></div>' +
          '<div><label>Name</label><input id="ns-name"></div>' +
          '<div><label>Team (optional)</label><input id="ns-team"></div>' +
          '<div><label>Von</label><input id="ns-start" type="datetime-local"></div>' +
          '<div><label>Bis</label><input id="ns-end" type="datetime-local"></div>' +
          '<div><label>Notizen</label><textarea id="ns-notes"></textarea></div></div>',
          { act: 'cmd-shift-new', label: 'Anlegen' });
      }
      else if (act === 'cmd-shift-assign') {
        cmdModal('Schicht besetzen', esc(id),
          '<div class="form-grid"><div><label>Benutzer-ID</label><select id="sa-user">' +
          await cmdUserOptions() + '</select></div><div><label>Rolle</label><select id="sa-role">' +
          cmdOptions(['lead', 'member', 'backup'], 'member') + '</select></div></div>',
          { act: 'cmd-shift-assign', id: id, label: 'Speichern' });
      }
      else if (act === 'cmd-handover-new') {
        cmdModal('Schichtübergabe erfassen', esc(id),
          '<div class="form-grid"><div><label>Von (Benutzer-ID)</label><select id="ho-from">' +
          await cmdUserOptions() + '</select></div><div><label>An (Benutzer-ID)</label><select id="ho-to">' +
          await cmdUserOptions() + '</select></div>' +
          '<div><label>Zusammenfassung</label><textarea id="ho-summary"></textarea></div>' +
          '<div><label>Offene Punkte (eine pro Zeile)</label><textarea id="ho-items"></textarea></div></div>',
          { act: 'cmd-handover', id: id, label: 'Erstellen' });
      }
      else if (act === 'cmd-handover-confirm') {
        await api('/api/command/handovers/' + encodeURIComponent(id) + '/confirm', { method: 'POST' });
        toast('Übergabe bestätigt', 'ok'); await route();
      }
    } catch (e) { toast(e.message || 'Aktion fehlgeschlagen', 'err'); }
  }

  // ---------- Event-Details & globale Handler ----------

  async function showEventDetail(eventId) {
    try {
      const [d, views, x] = await Promise.all([
        api('/api/events/' + eventId),
        api('/api/explorer/events/' + eventId + '/views').catch(() => null),
        api('/api/explorer/events/' + eventId).catch(() => null)
      ]);
      const pre = v => '<pre class="mono" style="white-space:pre-wrap;background:#0b141c;padding:10px;border-radius:6px">' +
        esc(typeof v === 'string' ? v : JSON.stringify(v == null ? {} : v, null, 2)) + '</pre>';
      openModal(modalHead('Ereignis ' + d.event_uid, d.is_demo ? 'DEMODATEN · Quelle DEMO-FEED' : 'Live-Ereignis') +
        '<div class="detail-grid">' + [
          ['Zeit', short(d.ts)], ['Empfangen', short(d.received_at || x && x.received_at)],
          ['Schwere', d.severity], ['Typ', d.event_type],
          ['Aktion', x && x.normalized && x.normalized.event && x.normalized.event.action || '–'],
          ['Ergebnis', x && x.normalized && x.normalized.event && x.normalized.event.outcome || '–'],
          ['Quelle', d.source],
          ['Src-IP', d.src_ip || '–'], ['Ziel-IP', d.dst_ip || '–'], ['Port', d.dst_port || '–'],
          ['Benutzer', d.user_name || '–'], ['Host', d.host_name || '–'],
          ['MITRE', d.mitre || '–'], ['Status', d.status], ['DEMO', d.is_demo ? 'JA' : 'nein']
        ].map(([k, v]) => '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v || '–') + '</b></div>').join('') + '</div>' +
        '<h3 style="margin-top:12px">' + esc(d.title) + '</h3><p class="muted">' + esc(d.description) + '</p>' +
        '<h3>Original (unverändert)</h3>' + pre(views ? views.raw : d.raw) +
        '<h3>Normalisiert (ECS/OCSF)</h3>' + pre(views ? views.normalized : {}) +
        '<h3>Enrichment (getrennt gespeichert)</h3>' + pre(views ? views.enrichment : []) +
        (x && x.related_events && x.related_events.length ? '<h3>Verwandte Ereignisse</h3>' + table([
          { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Typ', r: r => esc(r.event_type) },
          { t: 'Schwere', r: r => sev(r.severity) }, { t: 'IP', r: r => esc(r.src_ip || r.dst_ip || '–') },
          { t: 'Detail', r: r => '<button class="btn small" data-event="' + r.id + '">Öffnen</button>' }
        ], x.related_events, { empty: 'Keine verwandten Ereignisse' }) : '') +
        (x && x.correlations && x.correlations.length ? '<h3>Korrelationen</h3>' + table([
          { t: 'Szenario', r: r => esc(r.scenario) }, { t: 'Schwere', r: r => sev(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }
        ], x.correlations, { empty: 'Keine Korrelationen' }) : '') +
        (d.alerts && d.alerts.length ? '<h3 style="margin-top:12px">Alarme</h3>' + table([
          { t: 'ID', r: r => esc(r.alert_uid) }, { t: 'Schwere', r: r => sev(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => statusBadge(r.status) }
        ], d.alerts, { empty: 'Keine Alarme' }) : '') +
        (d.incidents && d.incidents.length ? '<h3 style="margin-top:12px">Incidents</h3>' + table([
          { t: 'ID', r: r => esc(r.incident_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Status', r: r => statusBadge(r.status) }
        ], d.incidents, { empty: 'Keine Incidents' }) : '') +
        (can('events.ack') && d.status !== 'acknowledged' ?
          '<button class="btn" data-ack-event="' + d.id + '" style="margin-top:12px">Bestätigen</button>' : ''));
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- P15: SOC QUALITY ASSURANCE ----------

  const QA_REPORT_KINDS = ['all', 'overview', 'modules', 'detection', 'data', 'integration',
    'soar', 'performance', 'slo', 'issues', 'tests'];
  const QA_SLO_METRICS = ['pipeline.latency_ms', 'pipeline.queue_utilization_percent',
    'ingestion.error_rate_hour_percent', 'detection.hit_rate_percent',
    'integration.connected_percent', 'quality.test_success_rate_percent'];

  function qaHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function qaRefresh() {
    return '<button class="btn ghost small" type="button" data-act="refresh">Aktualisieren</button>';
  }
  function qaNote(items) {
    if (!items || !items.length) return '';
    return '<div class="cmd-note warn">' + items.map(x => '<div>' + esc(x) + '</div>').join('') + '</div>';
  }
  function qaJson(value) {
    return esc(JSON.stringify(value == null ? {} : value, null, 2));
  }
  function qaKV(rows) {
    return table([{ t: 'Feld', r: r => esc(r[0]) }, { t: 'Wert', r: r => esc(r[1]) }],
      Object.entries(rows || {}).map(x => [x[0], x[1] == null ? 'unbekannt' : x[1]]),
      { empty: 'Keine Daten' });
  }
  function qaBar(value) {
    if (value == null) return '<span class="muted">unbekannt</span>';
    const pct = Math.max(0, Math.min(100, Number(value) * (Number(value) <= 1 ? 100 : 1)));
    return '<div class="qa-bar"><span style="width:' + pct.toFixed(1) + '%"></span></div>' +
      '<span class="num">' + esc(value) + '</span>';
  }
  function qaModal(title, body) {
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' + body);
  }
  function qaForm(title, fields, submitFn) {
    S.qaSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-qa-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-qa-field="' + esc(f.id) + '" rows="3">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-qa-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    qaModal(title, '<form id="qa-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function qaReasonField() {
    return { id: 'reason', label: 'Begründung', type: 'textarea', required: true };
  }

  async function qaRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#qa-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#qa-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = qaHead(title, sub, [qaRefresh()].concat(actions || [])) +
      '<div id="qa-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  function qaKpis(kpis) {
    return '<div class="grid kpi">' + kpis.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1], k[2] || '', k[3] || '')).join('') + '</div>';
  }

  async function loadQaDashboard() {
    return qaRender('Quality Dashboard',
      'Qualitätslage aus realen SOC-Daten; Testläufe und Reviews bleiben explizit gekennzeichnet.', [],
      ['/api/quality/overview'], d => {
        const c = d.counts || {};
        return qaKpis([
          ['Aktive Issues', c.active_issues, 'offen/in Bearbeitung', '--orange'],
          ['Fehlgeschlagene Testläufe', c.failed_test_runs, 'aus isolierten Läufen', '--red'],
          ['Laufende Tests', c.running_test_runs, '', '--cyan'],
          ['SLO-Ziele', c.slo_targets, 'aktiv', '--green'],
          ['Detection Reviews', c.detection_reviews, 'analystisch', '--cyan'],
          ['Qualitätsberichte', c.reports, 'gespeichert', '--cyan']
        ]) + qaNote(d.limitations) +
          '<div class="grid two">' +
          panel('System- und Pipeline-Status', qaKV({
            'Systemstatus': d.health.status, 'Verfügbarkeit': d.health.availability,
            'Pipeline': d.pipeline.status, 'Events 24h': d.pipeline.events_24h,
            'Latenz ms': d.pipeline.latency_ms,
            'Queue-Auslastung %': d.pipeline.queue_utilization_percent,
            'Datenstand': d.generated_at
          })) +
          panel('Modulqualität', table([
            { t: 'Modul', r: r => esc(r.module) },
            { t: 'Wert', r: r => qaBar(r.value) },
            { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
            { t: 'Grund', r: r => esc(r.reason) }
          ], d.modules, { empty: 'Keine Modulbewertung vorhanden' })) + '</div>';
      });
  }
  VIEWS['qa-dashboard'] = loadQaDashboard;

  VIEWS['qa-modules'] = async function () {
    return qaRender('Modulqualität', 'Bewertung je Modul auf Basis vorhandener Daten; unbekannt bleibt unbekannt.',
      [], ['/api/quality/modules'], d => qaKpis([
        ['Module', d.items.length, '', '--cyan'],
        ['Zeitraum', d.window_days + ' Tage', '', '--cyan']
      ]) + panel('Modulbewertungen', table([
        { t: 'Modul', r: r => esc(r.module) },
        { t: 'Wert', r: r => qaBar(r.value) },
        { t: 'Status', r: r => esc(r.status) },
        { t: 'Begründung', r: r => esc(r.reason) }
      ], d.items, { empty: 'Keine Modulbewertung' })));
  };

  VIEWS['qa-tests'] = async function () {
    return qaRender('Test Management', 'Erfasste Testfälle und tatsächliche Testläufe mit Ergebnis und Begründung.',
      [], ['/api/quality/test/cases', '/api/quality/test/runs'], (cases, runs) =>
      qaKpis([['Testfälle', cases.total_tests, cases.items.length + ' Dateien', '--cyan'],
        ['Testläufe', runs.total, '', '--cyan']]) +
      '<div class="grid two">' + panel('Testfälle', table([
        { t: 'Datei', r: r => esc(r.file) }, { t: 'Tests', r: r => num(r.tests), num: true },
        { t: 'Marker', r: r => esc((r.markers || []).join(', ')) },
        { t: 'PHASE15', r: r => r.phase15 ? 'ja' : 'nein' }
      ], cases.items, { empty: 'Keine Testdateien' })) +
      panel('Testläufe', table([
        { t: 'ID', r: r => '<button class="btn ghost small" type="button" data-qa="run-detail" data-id="' + esc(r.run_uid) + '">' + esc(r.run_uid) + '</button>' },
        { t: 'Profil', r: r => esc(r.profile) },
        { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
        { t: 'Dauer', r: r => esc(r.duration_ms == null ? '–' : r.duration_ms + ' ms') },
        { t: 'Angefordert', r: r => esc(r.requested_by) },
        { t: 'Zeit', r: r => esc(short(r.started_at)), ts: true }
      ], runs.items, { empty: 'Noch keine Testläufe' })) + '</div>');
  };

  VIEWS['qa-runner'] = async function () {
    const actions = can('quality.test.run') ? [] :
      ['<span class="pill">Keine Startberechtigung</span>'];
    return qaRender('Test Runner',
      'Nur serverseitig freigegebene Profile, isoliertes SOC_DATA_DIR, keine freien Shell-Befehle.',
      actions, ['/api/quality/test/profiles', '/api/quality/test/runs'], (profiles, runs) =>
      qaNote(['Profile sind eine feste Allowlist; benutzerdefinierte Argumente sind nicht erlaubt.']) +
      panel('Freigegebene Profile', table([
        { t: 'Profil', r: r => esc(r.id) }, { t: 'Bezeichnung', r: r => esc(r.label) },
        { t: 'Beschreibung', r: r => esc(r.description) },
        { t: 'Marker', r: r => esc(r.marker) }, { t: 'Timeout', r: r => esc(r.timeout_seconds) + ' s' },
        { t: 'Aktion', r: r => can('quality.test.run') ?
          '<button class="btn small" type="button" data-qa="start-run" data-id="' + esc(r.id) + '">Starten</button>' : '–' }
      ], profiles.items, { empty: 'Keine Profile' })) +
      panel('Letzte Läufe', table([
        { t: 'ID', r: r => '<button class="btn ghost small" type="button" data-qa="run-detail" data-id="' + esc(r.run_uid) + '">' + esc(r.run_uid) + '</button>' },
        { t: 'Profil', r: r => esc(r.profile) },
        { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
        { t: 'Ergebnis', r: r => qaJson(r.summary).slice(0, 180) },
        { t: 'Aktion', r: r => (can('quality.test.cancel') && ['queued', 'running'].includes(r.status)) ?
          '<button class="btn ghost small danger" type="button" data-qa="cancel-run" data-id="' + esc(r.run_uid) + '">Abbrechen</button>' : '–' }
      ], runs.items, { empty: 'Noch keine Testläufe' })));
  };

  VIEWS['qa-detection'] = async function () {
    const actions = can('quality.review') ?
      ['<button class="btn" type="button" data-qa="new-review">Detection Review erfassen</button>'] : [];
    return qaRender('Detection Quality',
      'Regelausführung und False-Positive-Rate aus echten Regel- und Alarmdaten; Reviews ändern keine Produktivregeln.',
      actions, ['/api/quality/detection'], d => qaNote(d.limitations) + qaKpis([
        ['Regeln', d.total, '', '--cyan'], ['Reviews', (d.reviews || []).length, '', '--cyan']
      ]) + panel('Regelqualität', table([
        { t: 'Regel', r: r => esc(r.name) }, { t: 'Severity', r: r => esc(r.severity) },
        { t: 'Evals', r: r => num(r.eval_count), num: true },
        { t: 'Hits', r: r => num(r.hit_count), num: true },
        { t: 'Hit-Rate %', r: r => esc(r.hit_rate_percent == null ? 'unbekannt' : r.hit_rate_percent) },
        { t: 'FP-Rate %', r: r => esc(r.false_positive_rate_percent == null ? 'unbekannt' : r.false_positive_rate_percent) }
      ], d.items, { empty: 'Keine Regeln vorhanden' })) +
      panel('Detection Reviews', table([
        { t: 'Alert', r: r => esc(r.alert_id) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Urteil', r: r => esc(r.verdict) }, { t: 'Prüfer', r: r => esc(r.reviewer) },
        { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.reviews, { empty: 'Noch keine Reviews' })));
  };

  VIEWS['qa-data'] = async function () {
    return qaRender('Data Quality', 'Rohereignisse, Normalisierung und Datenquellen aus der bestehenden SIEM-Pipeline.',
      [], ['/api/quality/data'], d => qaNote(d.limitations) + qaKpis([
        ['Events', d.events, 'im Zeitraum', '--cyan'],
        ['Unnormalisiert', d.unnormalized_events, '', '--orange'],
        ['Unenrichiert', d.unenriched_events, '', '--orange'],
        ['Ungültige Events %', d.invalid_event_rate_percent, '', '--red']
      ]) + '<div class="grid two">' +
      panel('Rohereignis-Status', qaKV(d.raw_events || {})) +
      panel('Datenquellen', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Letzter Erfolg', r: r => esc(short(r.last_success)) },
        { t: 'Fehler', r: r => esc(r.last_error || '–') },
        { t: 'Events', r: r => num(r.event_count), num: true }
      ], d.sources, { empty: 'Keine Datenquellen' })) + '</div>' +
      panel('Offene Health Events', table([
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Level', r: r => esc(r.level) },
        { t: 'Status', r: r => esc(r.status) }, { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.health_events, { empty: 'Keine offenen Health Events' })));
  };

  VIEWS['qa-integrations'] = async function () {
    return qaRender('Integration Reliability', 'Verbindungsstatus und Alter des letzten Tests; keine Simulation von Erfolgen.',
      [], ['/api/quality/integrations'], d => qaNote(d.limitations) + qaKpis([
        ['Verfügbarkeit %', d.availability_percent, '', '--cyan'],
        ['Integrationen', (d.items || []).length, '', '--cyan']
      ]) + panel('Integrationen', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
        { t: 'Letzter Test', r: r => esc(short(r.last_test)) },
        { t: 'Alter s', r: r => esc(r.last_check_age_seconds == null ? 'unbekannt' : r.last_check_age_seconds) },
        { t: 'Fehler', r: r => esc(r.error || '–') }
      ], d.items, { empty: 'Keine Integrationen konfiguriert' })) +
      panel('Verbundene Typen', '<pre class="json-view">' + qaJson(d.connected_types) + '</pre>'));
  };

  VIEWS['qa-soar'] = async function () {
    return qaRender('SOAR Quality', 'Ausführungsstatus aus echten SOAR-Läufen; kritische Aktionen bleiben freigabepflichtig.',
      [], ['/api/quality/soar'], d => qaNote(d.limitations) + qaKpis([
        ['Ausführungen', d.total, '', '--cyan'],
        ['Kritisch ausstehend', d.critical_actions_pending, 'manuelle Freigabe', '--orange']
      ]) + panel('Statusverteilung', qaKV(d.statuses || {})) +
      panel('Ausführungen', table([
        { t: 'Zeit', r: r => esc(short(r.ts)), ts: true }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'Aktion', r: r => esc(r.action) }, { t: 'Ziel', r: r => esc(r.target) },
        { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
        { t: 'Freigegeben von', r: r => esc(r.approved_by || '–') }
      ], d.items, { empty: 'Keine SOAR-Ausführungen' })));
  };

  VIEWS['qa-performance'] = async function () {
    return qaRender('Performance Monitoring', 'Performancewerte aus SIEM-Metriken und Worker-Status, ohne erfundene Messwerte.',
      [], ['/api/quality/performance'], d => qaNote(d.limitations) + qaKpis([
        ['Events/s', d.events_per_second, '', '--cyan'],
        ['Events/h', d.events_per_hour, '', '--cyan'],
        ['Latenz ms', d.processing_latency_ms, '', '--cyan'],
        ['Queue %', d.queue_utilization_percent, '', '--orange'],
        ['Worker aktiv', d.worker_alive ? 'ja' : 'nein', '', d.worker_alive ? '--green' : '--red']
      ]) + '<div class="grid two">' + panel('Kennzahlen', qaKV({
        'Pipeline': d.pipeline_status, 'Fehlerrate/h %': d.error_rate_hour_percent,
        'WebSocket-Clients': d.websocket_clients, 'Datenstand': d.generated_at
      })) + panel('Worker-Queue', '<pre class="json-view">' + qaJson(d.queue) + '</pre>') + '</div>');
  };

  VIEWS['qa-slo'] = async function () {
    const actions = can('quality.slo.manage') ? [
      '<button class="btn" type="button" data-qa="new-slo">SLO-Ziel anlegen</button>',
      '<button class="btn ghost" type="button" data-qa="evaluate-slo">Auswerten</button>'] : [];
    return qaRender('SLA & SLO', 'SLO-Ziele werden aus verfügbaren Metriken bewertet; fehlende Daten bleiben unbekannt.',
      actions, ['/api/quality/slo'], d => qaKpis([
        ['Ziele', (d.targets || []).length, '', '--cyan'],
        ['Auswertungen', (d.evaluations || []).length, '', '--cyan']
      ]) + '<div class="grid two">' + panel('Ziele', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Metrik', r: r => esc(r.metric_key) },
        { t: 'Vergleich', r: r => esc(r.comparator) }, { t: 'Ziel', r: r => esc(r.target_value) },
        { t: 'Fenster min', r: r => esc(r.window_minutes) },
        { t: 'Aktiv', r: r => r.enabled ? 'ja' : 'nein' }
      ], d.targets, { empty: 'Keine SLO-Ziele' })) +
      panel('Incident-SLA', table([
        { t: 'Status', r: r => esc(r.state) }, { t: 'Anzahl', r: r => num(r.n), num: true }
      ], d.incident_sla, { empty: 'Keine SLA-Daten' })) + '</div>' +
      panel('Auswertungen', table([
        { t: 'Ziel', r: r => esc(r.name) }, { t: 'Beobachtet', r: r => esc(r.observed_value == null ? 'unbekannt' : r.observed_value) },
        { t: 'Zielwert', r: r => esc(r.target_value) }, { t: 'Erfüllt', r: r => r.met ? 'ja' : 'nein' },
        { t: 'Daten verfügbar', r: r => r.data_available ? 'ja' : 'nein' },
        { t: 'Zeit', r: r => esc(short(r.evaluated_at)), ts: true }
      ], d.evaluations, { empty: 'Noch keine Auswertungen' })));
  };

  VIEWS['qa-security'] = async function () {
    return qaRender('Security Quality', 'Audit-, Auth- und KI-Sicherheitslage; KI-Empfehlungen sind rein beratend.',
      [], ['/api/quality/security', '/api/quality/ai/recommendations'], (sec, ai) => qaNote(sec.limitations) +
      qaKpis([
        ['Audit-Ereignisse', sec.audit_events, '', '--cyan'],
        ['Auth-Ereignisse', sec.auth_events, '', '--cyan'],
        ['Fehlgeschlagene Logins', sec.failed_logins, '', '--orange'],
        ['MFA-Nutzer', sec.mfa_users, 'von ' + sec.active_users, '--green'],
        ['Kritische Rechte', sec.critical_permission_grants, 'Zuweisungen', '--orange'],
        ['KI-Injektionen', sec.ai_injections, '', '--red']
      ]) + panel('Health Findings', table([
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Level', r: r => esc(r.level) },
        { t: 'Status', r: r => esc(r.status) }
      ], sec.health_findings, { empty: 'Keine Findings' })) +
      panel('KI-Empfehlungen (optional, kein Auto-Apply)', table([
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Kategorie', r: r => esc(r.category) },
        { t: 'Priorität', r: r => esc(r.priority) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Quelle', r: r => esc(r.source) }, { t: 'KI', r: r => r.ai_generated ? 'ja' : 'nein' }
      ], ai.items, { empty: 'Keine Empfehlungen' })));
  };

  VIEWS['qa-issues'] = async function () {
    const actions = can('quality.issue.manage') ?
      ['<button class="btn" type="button" data-qa="new-issue">Issue erfassen</button>'] : [];
    return qaRender('Quality Issues', 'Qualitätsprobleme mit Nachweis, Verantwortlicher und auditierter Statusänderung.',
      actions, ['/api/quality/issues'], d => qaKpis([['Issues', d.total, '', '--cyan']]) +
      panel('Quality Issues', table([
        { t: 'ID', r: r => '<button class="btn ghost small" type="button" data-qa="issue-detail" data-id="' + esc(r.issue_uid) + '">' + esc(r.issue_uid) + '</button>' },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Kategorie', r: r => esc(r.category) },
        { t: 'Severity', r: r => '<span class="pill ' + esc(r.severity) + '">' + esc(r.severity) + '</span>' },
        { t: 'Status', r: r => esc(r.status) }, { t: 'Owner', r: r => esc(r.owner || 'unbekannt') },
        { t: 'Aktion', r: r => can('quality.issue.manage') ?
          '<button class="btn ghost small" type="button" data-qa="issue-status" data-id="' + esc(r.issue_uid) + '">Status</button>' : '–' }
      ], d.items, { empty: 'Keine Quality Issues' })));
  };

  VIEWS['qa-rca'] = async function () {
    const actions = can('quality.rca.manage') ?
      ['<button class="btn" type="button" data-qa="new-rca">RCA erfassen</button>'] : [];
    return qaRender('Root Cause Analysis', 'Ursachenanalysen bleiben getrennt von automatischen Produktivänderungen.',
      actions, ['/api/quality/rcas'], d => qaKpis([['RCAs', d.total, '', '--cyan']]) +
      panel('Root Cause Analysen', table([
        { t: 'ID', r: r => esc(r.rca_uid) }, { t: 'Issue', r: r => esc(r.issue_title || r.issue_id) },
        { t: 'Methode', r: r => esc(r.method) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Konfidenz', r: r => esc(r.confidence) },
        { t: 'Aktion', r: r => can('quality.rca.manage') ?
          '<button class="btn ghost small" type="button" data-qa="rca-status" data-id="' + esc(r.rca_uid) + '">Status</button>' : '–' }
      ], d.items, { empty: 'Keine RCA erfasst' })));
  };

  VIEWS['qa-improvements'] = async function () {
    const actions = can('quality.improvement.manage') ?
      ['<button class="btn" type="button" data-qa="new-improvement">Maßnahme erfassen</button>'] : [];
    return qaRender('Continuous Improvement', 'Verbesserungsmaßnahmen mit Erfolgskriterien und dokumentierter Wirkung.',
      actions, ['/api/quality/improvements'], d => qaKpis([['Maßnahmen', d.total, '', '--cyan']]) +
      panel('Verbesserungen', table([
        { t: 'ID', r: r => esc(r.improvement_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Priorität', r: r => esc(r.priority) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Owner', r: r => esc(r.owner || 'unbekannt') },
        { t: 'Erfolgskriterium', r: r => esc(r.success_criteria || '–') },
        { t: 'Aktion', r: r => can('quality.improvement.manage') ?
          '<button class="btn ghost small" type="button" data-qa="improvement-status" data-id="' + esc(r.improvement_uid) + '">Status</button>' : '–' }
      ], d.items, { empty: 'Keine Maßnahmen' })));
  };

  VIEWS['qa-changes'] = async function () {
    const actions = can('quality.change.manage') ?
      ['<button class="btn" type="button" data-qa="new-change">Änderung dokumentieren</button>'] : [];
    return qaRender('Regression & Change', 'Änderungen werden dokumentiert; Freigabe und Verifikation bleiben getrennt.',
      actions, ['/api/quality/changes'], d => qaKpis([['Änderungen', d.total, '', '--cyan']]) +
      panel('Änderungen', table([
        { t: 'ID', r: r => esc(r.change_uid) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Typ', r: r => esc(r.change_type) }, { t: 'Risiko', r: r => esc(r.risk) },
        { t: 'Verifikation', r: r => '<span class="pill ' + esc(r.verification_result) + '">' + esc(r.verification_result) + '</span>' },
        { t: 'Rollback', r: r => r.rollback_available ? 'vorhanden' : 'nicht dokumentiert' },
        { t: 'Aktion', r: r => can('quality.change.manage') ?
          '<button class="btn ghost small" type="button" data-qa="change-verify" data-id="' + esc(r.change_uid) + '">Verifizieren</button>' : '–' }
      ], d.items, { empty: 'Keine Änderungen dokumentiert' })));
  };

  VIEWS['qa-reports'] = async function () {
    const actions = can('quality.report.manage') ?
      ['<button class="btn" type="button" data-qa="new-report">Bericht erzeugen</button>'] : [];
    return qaRender('Quality Reports', 'Berichte werden aus bestehenden SOC-Daten erzeugt und mit Datenstand gespeichert.',
      actions, ['/api/quality/reports'], d => qaKpis([['Berichte', d.total, '', '--cyan']]) +
      panel('Gespeicherte Berichte', table([
        { t: 'ID', r: r => esc(r.report_uid) }, { t: 'Typ', r: r => esc(r.kind) },
        { t: 'Format', r: r => esc(r.format) }, { t: 'Datei', r: r => esc(r.filename) },
        { t: 'Größe', r: r => num(r.size) + ' B' },
        { t: 'Erstellt', r: r => esc(short(r.created_at)), ts: true },
        { t: 'Download', r: r => can('quality.report.manage') ?
          '<button class="btn ghost small" type="button" data-qa="report-download" data-id="' + esc(r.report_uid) + '">' + esc(r.format) + '</button>' : '–' }
      ], d.items, { empty: 'Noch keine Berichte' })));
  };

  VIEWS['qa-settings'] = async function () {
    const actions = can('quality.settings.manage') ?
      ['<button class="btn" type="button" data-qa="save-settings">Einstellungen speichern</button>'] : [];
    return qaRender('Einstellungen', 'Quality-Ausrüstung; automatische KI-Änderungen sind serverseitig gesperrt.',
      actions, ['/api/quality/settings'], d => panel('Einstellungen', table([
        { t: 'Schlüssel', r: r => esc(r.key) },
        { t: 'Wert', r: r => '<input type="number" data-qa-setting="' + esc(r.key) + '" value="' + esc(r.value) + '"' +
          (can('quality.settings.manage') ? '' : ' disabled') + '>' },
        { t: 'Quelle', r: r => esc(r.source) }
      ], d.items, { empty: 'Keine Einstellungen' })) +
      qaNote(['quality.ai.auto_apply bleibt dauerhaft 0; Änderungen werden auditiert.']));
  };

  async function qaRunDetail(uid) {
    try {
      const d = await api('/api/quality/test/runs/' + encodeURIComponent(uid));
      qaModal('Testlauf ' + d.run_uid, '<div class="qa-detail">' + qaKV({
        'Profil': d.profile, 'Status': d.status, 'Befehl': d.command,
        'Dauer ms': d.duration_ms, 'Exit-Code': d.exit_code, 'Begründung': d.reason,
        'Ergebnis': JSON.stringify(d.summary), 'Datenverzeichnis': d.data_dir
      }) + '<h3>stdout</h3><pre class="json-view">' + esc(d.stdout || '–') + '</pre>' +
        '<h3>stderr</h3><pre class="json-view">' + esc(d.stderr || '–') + '</pre></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  async function qaIssueDetail(uid) {
    try {
      const d = await api('/api/quality/issues/' + encodeURIComponent(uid));
      qaModal('Issue ' + d.issue_uid, '<div class="qa-detail">' + qaKV({
        'Titel': d.title, 'Beschreibung': d.description, 'Kategorie': d.category,
        'Severity': d.severity, 'Status': d.status, 'Owner': d.owner,
        'Nachweis': JSON.stringify(d.evidence), 'Empfehlung': d.recommendation,
        'Datenqualität': d.data_quality, 'Erstellt': d.created_at
      }) + '<h3>Verlauf</h3>' + table([
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Notiz', r: r => esc(r.note) },
        { t: 'Actor', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.events, { empty: 'Keine Ereignisse' }) +
        (can('quality.issue.manage') ? '<div class="row-actions"><button class="btn small" type="button" data-qa="issue-comment" data-id="' + esc(d.issue_uid) + '">Kommentar ergänzen</button></div>' : '') +
        '</div>');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function handleQaClick(el) {
    const act = el.dataset.qa;
    const id = el.dataset.id;
    try {
      if (act === 'start-run') {
        qaForm('Isolierten Testlauf starten', [
          { id: 'profile', label: 'Profil', type: 'select', value: id,
            options: [[id, id]] },
          qaReasonField()
        ], async p => qaPost('/api/quality/test/runs', { profile: id, reason: p.reason }));
      } else if (act === 'cancel-run') {
        qaForm('Testlauf abbrechen', [qaReasonField()], async p =>
          qaPost('/api/quality/test/runs/' + encodeURIComponent(id) + '/cancel', { reason: p.reason }));
      } else if (act === 'run-detail') await qaRunDetail(id);
      else if (act === 'new-review') {
        qaForm('Detection Review', [
          { id: 'alert_id', label: 'Alert-ID', type: 'number', required: true },
          { id: 'verdict', label: 'Urteil', type: 'select',
            options: [['true_positive', 'True Positive'], ['false_positive', 'False Positive'],
              ['needs_tuning', 'Tuning erforderlich'], ['uncertain', 'Unsicher']] },
          { id: 'proposed_tuning', label: 'Vorgeschlagene Anpassung' },
          qaReasonField()
        ], async p => qaPost('/api/quality/detection/reviews', {
          alert_id: Number(p.alert_id), verdict: p.verdict,
          proposed_tuning: p.proposed_tuning, reason: p.reason
        }));
      } else if (act === 'new-slo') {
        qaForm('SLO-Ziel anlegen', [
          { id: 'name', label: 'Name', required: true },
          { id: 'metric_key', label: 'Metrik', type: 'select', options: QA_SLO_METRICS.map(x => [x, x]) },
          { id: 'comparator', label: 'Vergleich', type: 'select', options: [['min', 'mindestens'], ['max', 'höchstens']] },
          { id: 'target_value', label: 'Zielwert', type: 'number', required: true },
          { id: 'window_minutes', label: 'Fenster (Minuten)', type: 'number', value: 60 },
          { id: 'owner', label: 'Verantwortlicher' },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          qaReasonField()
        ], async p => qaPost('/api/quality/slo/targets', Object.assign({}, p, {
          target_value: Number(p.target_value), window_minutes: Number(p.window_minutes)
        })));
      } else if (act === 'evaluate-slo') {
        qaForm('SLO auswerten', [qaReasonField()], async p =>
          qaPost('/api/quality/slo/evaluate', { reason: p.reason }));
      } else if (act === 'new-issue') {
        qaForm('Quality Issue erfassen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'category', label: 'Kategorie', value: 'general' },
          { id: 'severity', label: 'Severity', type: 'select',
            options: [['critical', 'kritisch'], ['high', 'hoch'], ['medium', 'mittel'], ['low', 'niedrig']] },
          { id: 'owner', label: 'Verantwortlicher' },
          { id: 'recommendation', label: 'Empfehlung', type: 'textarea' },
          { id: 'data_quality', label: 'Datenqualität', value: 'unknown' },
          qaReasonField()
        ], async p => qaPost('/api/quality/issues', p));
      } else if (act === 'issue-detail') await qaIssueDetail(id);
      else if (act === 'issue-comment') {
        qaForm('Kommentar ergänzen', [{ id: 'note', label: 'Kommentar', type: 'textarea', required: true }, qaReasonField()],
          async p => qaPost('/api/quality/issues/' + encodeURIComponent(id) + '/comments', p));
      } else if (act === 'issue-status') {
        qaForm('Issue-Status ändern', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['open', 'offen'], ['in_progress', 'in Bearbeitung'], ['resolved', 'gelöst'], ['closed', 'geschlossen']] },
          { id: 'note', label: 'Notiz', type: 'textarea' },
          qaReasonField()
        ], async p => api('/api/quality/issues/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p)
        }));
      } else if (act === 'new-rca') {
        const issues = await api('/api/quality/issues?limit=100');
        qaForm('Root-Cause-Analyse erfassen', [
          { id: 'issue_id', label: 'Issue', type: 'select', required: true,
            options: issues.items.map(x => [x.id, x.issue_uid + ' – ' + x.title]) },
          { id: 'problem_statement', label: 'Problemstellung', type: 'textarea', required: true },
          { id: 'method', label: 'Methode', value: '5_why' },
          { id: 'root_cause', label: 'Root Cause', type: 'textarea' },
          { id: 'corrective_action', label: 'Korrekturmaßnahme', type: 'textarea' },
          { id: 'confidence', label: 'Konfidenz', value: 'unknown' },
          qaReasonField()
        ], async p => qaPost('/api/quality/rcas', Object.assign({}, p, { issue_id: Number(p.issue_id) })));
      } else if (act === 'rca-status') {
        qaForm('RCA-Status ändern', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['draft', 'Entwurf'], ['in_progress', 'in Bearbeitung'], ['confirmed', 'bestätigt']] },
          { id: 'root_cause', label: 'Root Cause', type: 'textarea' },
          qaReasonField()
        ], async p => api('/api/quality/rcas/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p)
        }));
      } else if (act === 'new-improvement') {
        qaForm('Verbesserungsmaßnahme erfassen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'priority', label: 'Priorität', type: 'select',
            options: [['critical', 'kritisch'], ['high', 'hoch'], ['medium', 'mittel'], ['low', 'niedrig']] },
          { id: 'owner', label: 'Verantwortlicher' },
          { id: 'success_criteria', label: 'Erfolgskriterium', type: 'textarea' },
          { id: 'due_at', label: 'Fällig (ISO)' },
          qaReasonField()
        ], async p => qaPost('/api/quality/improvements', p));
      } else if (act === 'improvement-status') {
        qaForm('Maßnahmenstatus ändern', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['planned', 'geplant'], ['in_progress', 'in Bearbeitung'], ['done', 'abgeschlossen'], ['cancelled', 'abgebrochen']] },
          { id: 'measured_effect', label: 'Gemessene Wirkung', type: 'textarea' },
          qaReasonField()
        ], async p => api('/api/quality/improvements/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p)
        }));
      } else if (act === 'new-change') {
        qaForm('Änderung dokumentieren', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'change_type', label: 'Typ', value: 'configuration' },
          { id: 'scope', label: 'Umfang' },
          { id: 'risk', label: 'Risiko', type: 'select', options: [['unknown', 'unbekannt'], ['low', 'niedrig'], ['medium', 'mittel'], ['high', 'hoch']] },
          { id: 'detail', label: 'Details', type: 'textarea' },
          { id: 'implemented_at', label: 'Umgesetzt (ISO)' },
          qaReasonField()
        ], async p => qaPost('/api/quality/changes', p));
      } else if (act === 'change-verify') {
        qaForm('Änderung verifizieren', [
          { id: 'verification_result', label: 'Ergebnis', type: 'select',
            options: [['unknown', 'unbekannt'], ['passed', 'bestanden'], ['failed', 'fehlgeschlagen']] },
          qaReasonField()
        ], async p => api('/api/quality/changes/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p)
        }));
      } else if (act === 'new-report') {
        qaForm('Qualitätsbericht erzeugen', [
          { id: 'kind', label: 'Typ', type: 'select', options: QA_REPORT_KINDS.map(x => [x, x]) },
          { id: 'format', label: 'Format', type: 'select', options: [['pdf', 'PDF'], ['csv', 'CSV'], ['json', 'JSON']] },
          { id: 'days', label: 'Zeitraum (Tage)', type: 'number', value: 7 },
          qaReasonField()
        ], async p => {
          await qaPost('/api/quality/reports', Object.assign({}, p, { days: Number(p.days) }));
        });
      } else if (act === 'report-download') {
        download('/api/quality/reports/' + encodeURIComponent(id) + '/download', id);
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-qa-setting]').forEach(input => { updates[input.dataset.qaSetting] = Number(input.value); });
        qaForm('Einstellungen speichern', [qaReasonField()], async p =>
          qaPost('/api/quality/settings', { updates: updates, reason: p.reason }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  async function qaPost(path, payload) {
    return api(path, { method: 'POST', body: JSON.stringify(payload || {}) });
  }

  document.addEventListener('click', async e => {
    const dl = e.target.closest('[data-download]');
    if (dl) {
      e.preventDefault();
      const name = dl.textContent.trim().replace(/\.csv$/, '') + (dl.dataset.download === 'pdf' ? '.pdf' : '.csv');
      await download(dl.getAttribute('href'), name);
      return;
    }
    const navLink = e.target.closest('nav a[data-view]');
    if (navLink) {
      $('#sidebar').classList.remove('open');
      S.filters = {};
      return;
    }
    const nav = e.target.closest('[data-nav]');
    if (nav) {
      const filters = {};
      if (nav.dataset.filterKey) filters[nav.dataset.filterKey] = nav.dataset.filterValue;
      navigate(nav.dataset.nav, Object.keys(filters).length ? filters : {});
      return;
    }
    const liveTarget = e.target.closest('[data-live-act],[data-live-conn],[data-act="stream-export"]');
    if (liveTarget) { await handleLiveClick(liveTarget); return; }
    const qaTarget = e.target.closest('[data-qa]');
    if (qaTarget) { await handleQaClick(qaTarget); return; }
    const rngTarget = e.target.closest('[data-rng]');
    if (rngTarget) { await handleRngClick(rngTarget); return; }
    const cloudTarget = e.target.closest('[data-cloud]');
    if (cloudTarget) { await handleCloudClick(cloudTarget); return; }
    const webTarget = e.target.closest('[data-web]');
    if (webTarget) { await handleWebClick(webTarget); return; }
    const emlTarget = e.target.closest('[data-eml]');
    if (emlTarget) { await handleEmlClick(emlTarget); return; }
    const idnTarget = e.target.closest('[data-idn]');
    if (idnTarget) { await handleIdnClick(idnTarget); return; }
    const assTarget = e.target.closest('[data-ass]');
    if (assTarget) { await handleAssClick(assTarget); return; }
    const frnTarget = e.target.closest('[data-frn]');
    if (frnTarget) { await handleFrnClick(frnTarget); return; }
    const cmdTarget = e.target.closest('[data-cmd]');
    if (cmdTarget) { await handleCmdClick(cmdTarget); return; }
    const siemAction = e.target.closest('[data-siem-action]');
    if (siemAction) {
      const action = siemAction.dataset.siemAction;
      if (action === 'next' || action === 'prev') {
        if (!Array.isArray(S.explorerPages)) S.explorerPages = [''];
        if (action === 'next' && S.explorerLastCursor) S.explorerPages.push(S.explorerLastCursor);
        else if (action === 'prev' && S.explorerPages.length > 1) S.explorerPages.pop();
        await route();
        return;
      }
      if (action === 'corr-run') {
        const r = await api('/api/correlation/run?limit=200', { method: 'POST', body: '{}' });
        toast(r.evaluated + ' Events ausgewertet, ' + r.results.length + ' Treffer', 'ok');
        await route(); return;
      }
      if (action === 'dlq-retry-all') {
        const r = await api('/api/system/queue/retry-all', { method: 'POST' });
        toast(r.retried + ' Einträge erneut eingereiht', 'warn');
        await route(); return;
      }
    }
    const dlqRetry = e.target.closest('[data-dlq-retry]');
    if (dlqRetry) {
      await api('/api/system/queue/' + dlqRetry.dataset.dlqRetry + '/retry', { method: 'POST' });
      toast('Eintrag erneut eingereiht', 'ok'); await route(); return;
    }
    const chart = e.target.closest('[data-filter-key]');
    if (chart && chart.dataset.filterKey) {
      navigate('explorer', { [chart.dataset.filterKey]: chart.dataset.filterValue });
      return;
    }
    const searchItem = e.target.closest('[data-search-view]');
    if (searchItem) {
      const filters = searchItem.dataset.searchFilter ? { [searchItem.dataset.searchFilter]: searchItem.dataset.searchValue } : {};
      $('#global-search').value = '';
      navigate(searchItem.dataset.searchView, filters);
      return;
    }
    const notifOpen = e.target.closest('[data-notif-open]');
    if (notifOpen) { openNotificationRef(notifOpen.dataset.notifOpen, notifOpen.dataset.refId); return; }
    const iamBtn = e.target.closest('[data-iam]');
    if (iamBtn) { await handleIamAction(iamBtn); return; }
    const intelAct = e.target.closest('[data-intel-act]');
    if (intelAct) { await handleIntelAction(intelAct.dataset.intelAct, intelAct); return; }
    const intelCfg = e.target.closest('[data-intel-config]');
    if (intelCfg) {
      if (!can('risk_config.manage')) return toast('Keine Berechtigung zur Konfigurationsänderung', 'err');
      const value = prompt('Neuer numerischer Wert für ' + intelCfg.dataset.intelConfig + ':');
      if (value == null) return;
      try {
        await api('/api/intelligence/config/' + encodeURIComponent(intelCfg.dataset.intelConfig),
          { method: 'PUT', body: JSON.stringify({ value: String(value).trim() }) });
        toast('Konfiguration geändert und auditiert', 'ok'); route();
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const intelRec = e.target.closest('[data-intel-rec]');
    if (intelRec) {
      const status = prompt('Neuer Status: offen, in Bearbeitung, abgeschlossen, verworfen');
      if (!status) return;
      const reason = prompt('Begründung:', '') || '';
      try {
        await api('/api/intelligence/recommendations/' + intelRec.dataset.intelRec + '/status',
          { method: 'POST', body: JSON.stringify({ status: status, reason: reason }) });
        toast('Empfehlungsstatus geändert', 'ok'); route();
      } catch (err) { toast(err.message, 'err'); }
      return;
    }
    const intelCase = e.target.closest('[data-intel-case]');
    if (intelCase) { await openRiskCase(intelCase.dataset.intelCase); return; }
    const intelCaseAct = e.target.closest('[data-intel-case-act]');
    if (intelCaseAct) { await intelCaseAction(intelCaseAct.dataset.intelCaseAct, intelCaseAct.dataset.id); return; }
    const intelExport = e.target.closest('[data-intel-export]');
    if (intelExport) {
      const f = intelExport.dataset.intelExport;
      download('/api/intelligence/reports/export?format=' + encodeURIComponent(f) + '&period_days=30',
        'soc-intelligence.' + f);
      return;
    }
    const govAct = e.target.closest('[data-gov-act]');
    if (govAct) { await handleGovAction(govAct.dataset.govAct, govAct); return; }
    const govExport = e.target.closest('[data-gov-export]');
    if (govExport) {
      download('/api/governance/reports/export?format=' + encodeURIComponent(govExport.dataset.govExport) +
        '&period_days=30', 'soc-governance.' + govExport.dataset.govExport);
      return;
    }
    const govControl = e.target.closest('[data-gov-control]');
    if (govControl) { await openGovControl(govControl.dataset.govControl); return; }
    const govAudit = e.target.closest('[data-gov-audit]');
    if (govAudit) { await openGovAudit(govAudit.dataset.govAudit); return; }
    const govPolicy = e.target.closest('[data-gov-policy]');
    if (govPolicy) { await openGovPolicy(govPolicy.dataset.govPolicy); return; }
    const govPolicyApprove = e.target.closest('[data-gov-policy-approve]');
    if (govPolicyApprove) { await approveGovPolicy(govPolicyApprove.dataset.govPolicyApprove); return; }
    const govFindingStatus = e.target.closest('[data-gov-finding-status]');
    if (govFindingStatus) { await govStatusChange('finding', govFindingStatus.dataset.govFindingStatus); return; }
    const govTaskStatus = e.target.closest('[data-gov-task-status]');
    if (govTaskStatus) { await govStatusChange('task', govTaskStatus.dataset.govTaskStatus); return; }
    const aiAct = e.target.closest('[data-ai-act]');
    if (aiAct) { await handleAiAction(aiAct.dataset.aiAct, aiAct); return; }
    const btn = e.target.closest('[data-act]');
    if (btn) { await doAction(btn); return; }
    const mb = e.target.closest('[data-mact]');
    if (mb) { await doModalAction(mb); return; }
    const tab = e.target.closest('[data-tab]');
    if (tab) {
      if (window.__riskCaseDetail && $('#modal-root') && $('#modal-root').contains(tab)) renderRiskCaseTab(tab.dataset.tab);
      else renderIncidentTab(tab.dataset.tab);
      return;
    }
    const inc = e.target.closest('[data-incident]');
    if (inc) { e.preventDefault(); incidentDetail(inc.dataset.incident); return; }
    const ev = e.target.closest('[data-event]');
    if (ev) { showEventDetail(ev.dataset.event); return; }
    const ackE = e.target.closest('[data-ack-event]');
    if (ackE) {
      await api('/api/events/' + ackE.dataset.ackEvent + '/ack', { method: 'POST' });
      closeModal(); toast('Ereignis bestätigt', 'ok'); route(); refreshChrome();
      return;
    }
    const alertAction = e.target.closest('[data-alert-action]');
    if (alertAction) {
      const action = alertAction.dataset.alertAction;
      const id = alertAction.dataset.id;
      if (action === 'suppress') {
        const minutes = Number(prompt('Stummschaltung für wie viele Minuten?', '60') || 0);
        if (!Number.isInteger(minutes) || minutes <= 0 || minutes > 10080) {
          toast('Bitte eine ganze Zahl zwischen 1 und 10080 Minuten angeben', 'warn');
          return;
        }
        await api('/api/alerts/' + id + '/suppress',
          { method: 'POST', body: JSON.stringify({ minutes: minutes, reason: 'Stummschaltung über SOC-UI' }) });
        toast('Alarm stummgeschaltet', 'warn');
      } else {
        const reason = prompt('Begründung:', '') || 'Über SOC-UI';
        await api('/api/alerts/' + id + '/' + action,
          { method: 'POST', body: JSON.stringify({ reason: reason }) });
        toast(action === 'escalate' ? 'Alarm eskaliert' : 'Als False Positive markiert', 'ok');
      }
      route(); refreshChrome(); return;
    }
    const aAck = e.target.closest('[data-alert-ack]');
    if (aAck) { await api('/api/alerts/' + aAck.dataset.alertAck + '/ack', { method: 'POST' }); toast('Alarm bestätigt', 'ok'); route(); refreshChrome(); return; }
    const aRes = e.target.closest('[data-alert-resolve]');
    if (aRes) { await api('/api/alerts/' + aRes.dataset.alertResolve + '/resolve', { method: 'POST' }); toast('Alarm gelöst', 'ok'); route(); refreshChrome(); return; }
    const aAss = e.target.closest('[data-alert-assign]');
    if (aAss) {
      const u = prompt('Analyst (Benutzername):');
      if (u) { await api('/api/alerts/' + aAss.dataset.alertAssign + '/assign', { method: 'POST', body: JSON.stringify({ assignee: u }) }); toast('Zugewiesen', 'ok'); route(); refreshChrome(); }
      return;
    }
    const cp = e.target.closest('[data-cent-priority]');
    if (cp) {
      try {
        const p = await api('/api/center/alerts/' + cp.dataset.centPriority + '/priority');
        const f = (p.explanation && p.explanation.factors || []).map(x =>
          x.label + ': ' + x.weight + '/' + x.maximum + ' – ' + x.detail).join('\n');
        openModal(modalHead('Priorisierung ' + (p.priority_code || '–'),
          'Score ' + num(p.priority_score) + ' · ' + esc(p.priority_source || 'auto')) +
          '<pre class="mono">' + esc(f || 'Keine Begründung gespeichert') + '</pre>' +
          (p.history && p.history.length ? '<h3>Historie</h3><pre class="mono">' +
            esc(p.history.map(h => h.ts + ' ' + h.actor + ' ' + h.code + ' ' + (h.reason || '')).join('\n')) + '</pre>' : ''));
      } catch (err) { toast(err.message || 'Priorisierung nicht verfügbar', 'err'); }
      return;
    }
    const cps = e.target.closest('[data-cent-priority-set]');
    if (cps) {
      const code = prompt('Neue Priorität (P1–P4):', 'P2');
      if (!code) return;
      const reason = prompt('Begründung (mindestens 3 Zeichen):');
      if (!reason) return;
      try {
        await api('/api/center/alerts/' + cps.dataset.centPrioritySet + '/priority',
          { method: 'POST', body: JSON.stringify({ code: code, reason: reason }) });
        toast('Priorität gesetzt und auditiert', 'ok'); route();
      } catch (err) { toast(err.message || 'Priorität nicht gesetzt', 'err'); }
      return;
    }
    const td = e.target.closest('[data-task-done]');
    if (td) {
      await api('/api/incident-workflow/tasks/' + td.dataset.taskDone + '/complete', { method: 'POST' });
      toast('Aufgabe abgeschlossen', 'ok'); route(); return;
    }
    const rex = e.target.closest('[data-report-export]');
    if (rex) {
      try {
        const res = await fetch('/api/incident-reports/incidents/' + rex.dataset.reportExport +
          '/export?format=pdf', { method: 'POST',
          headers: S.token ? { Authorization: 'Bearer ' + S.token } : {} });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const blob = await res.blob();
        const href = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = href;
        a.download = 'incident-' + rex.dataset.reportExport + '.pdf';
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(href), 2000);
        toast('Bericht exportiert', 'ok');
      } catch (err) { toast('Export fehlgeschlagen: ' + err.message, 'err'); }
      return;
    }
    const ns = e.target.closest('[data-mact="notification-settings-toggle"]');
    if (ns) {
      const now = await api('/api/notification-center/settings');
      await api('/api/notification-center/settings', { method: 'PUT',
        body: JSON.stringify({ in_app: !now.in_app, email: !!now.email, channels: now.channels || ['in_app'] }) });
      toast('Benachrichtigungseinstellungen aktualisiert', 'ok'); route(); return;
    }
    const iocD = e.target.closest('[data-ioc-del]');
    if (iocD) { await api('/api/intel/iocs/' + iocD.dataset.iocDel, { method: 'DELETE' }); toast('IoC deaktiviert', 'ok'); route(); return; }
    const feedS = e.target.closest('[data-feed-sync]');
    if (feedS) {
      const r = await api('/api/intel/feeds/' + encodeURIComponent(feedS.dataset.feedSync) + '/sync', { method: 'POST' });
      toast(r.message || 'Feed synchronisiert', r.ok ? 'ok' : 'err'); route();
      return;
    }
    const fwA = e.target.closest('[data-fw-apply]');
    if (fwA) {
      if (!confirm('Freigabe für diese Firewall-Regel erteilen? Es wird keine externe Firewall verändert.')) return;
      await api('/api/network/firewall/rules/' + fwA.dataset.fwApply + '/apply', { method: 'POST' });
      toast('Freigabe protokolliert', 'ok'); route();
      return;
    }
    const sT = e.target.closest('[data-source-toggle]');
    if (sT) {
      await api('/api/admin/sources/' + encodeURIComponent(sT.dataset.sourceToggle), {
        method: 'PUT', body: JSON.stringify({ enabled: !(sT.dataset.enabled === '1' || sT.dataset.enabled === 'true') })
      });
      toast('Quelle aktualisiert', 'ok'); route(); refreshChrome();
      return;
    }
    const sTest = e.target.closest('[data-source-test]');
    if (sTest) {
      const r = await api('/api/admin/sources/' + encodeURIComponent(sTest.dataset.sourceTest) + '/test', { method: 'POST' });
      toast(r.message || 'Test ausgeführt', r.ok ? 'ok' : 'warn'); refreshChrome();
      return;
    }
    const iC = e.target.closest('[data-int-config]');
    if (iC) {
      const id = iC.dataset.intConfig;
      openModal(modalHead('Integration ' + id) +
        '<div class="form-grid"><div><label>URL</label><input id="int-url" placeholder="https://…"></div>' +
        '<div><label>API-Key / Token</label><input id="int-key" type="password"></div>' +
        '<div><label>Username (optional)</label><input id="int-user"></div>' +
        '<div><label>Passwort (optional)</label><input id="int-pass" type="password"></div></div>' +
        '<div style="margin-top:12px"><button class="btn primary" data-mact="int-save" data-id="' + esc(id) + '">Speichern</button></div>');
      return;
    }
    const iTest = e.target.closest('[data-int-test]');
    if (iTest) {
      const r = await api('/api/admin/integrations/' + encodeURIComponent(iTest.dataset.intTest) + '/test', { method: 'POST' });
      toast(r.message || 'Test ausgeführt', r.ok ? 'ok' : 'err'); route();
      return;
    }
    const uE = e.target.closest('[data-user-edit]');
    if (uE) {
      const d = await api('/api/admin/users');
      const u = d.items.find(x => String(x.id) === uE.dataset.userEdit);
      if (u) { S.iam.users = d.items; S.iam.roles = d.roles || {}; openUserModal(u); }
      return;
    }
    const detStatus = e.target.closest('[data-det-status]');
    if (detStatus) {
      const status = detStatus.dataset.enabled === '1' ? 'inactive' : 'active';
      await api('/api/rules/' + encodeURIComponent(detStatus.dataset.detStatus) + '/status',
        { method: 'POST', body: JSON.stringify({ status: status }) });
      toast('Regelstatus: ' + status, 'ok'); route(); return;
    }
    const detTest = e.target.closest('[data-det-test]');
    if (detTest) {
      const r = await api('/api/rules/' + encodeURIComponent(detTest.dataset.detTest) + '/test',
        { method: 'POST', body: JSON.stringify({ limit: 200 }) });
      openModal(modalHead('Trockenlauf ' + r.rule_id, 'Keine Alarme, keine Statusänderung') +
        '<div class="detail-grid">' + [['Geprüfte Events', r.evaluated], ['Treffer', r.matches]].map(([k, v]) =>
          '<div class="detail-item"><span>' + esc(k) + '</span><b>' + num(v) + '</b></div>').join('') + '</div>' +
        table([{ t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Event', r: r => esc(r.event_uid) },
          { t: 'Grund', r: r => esc(r.reason) }], r.samples, { empty: 'Keine Treffer im geprüften Zeitraum' }));
      return;
    }
    const detHistory = e.target.closest('[data-det-history]');
    if (detHistory) {
      const r = await api('/api/rules/' + encodeURIComponent(detHistory.dataset.detHistory) + '/history');
      openModal(modalHead('Regelhistorie', num(r.total) + ' Änderungen') + table([
        { t: 'Version', r: r => num(r.version) }, { t: 'Aktion', r: r => esc(r.action) },
        { t: 'Benutzer', r: r => esc(r.changed_by) }, { t: 'Zeit', ts: true, r: r => short(r.changed_at) },
        { t: 'Detail', r: r => esc(r.detail || '–') }
      ], r.items, { empty: 'Keine Historie' }));
      return;
    }
    const rT = e.target.closest('[data-rule-toggle]');
    if (rT) {
      await api('/api/soar/rules/' + encodeURIComponent(rT.dataset.ruleToggle) + '/enabled', {
        method: 'PUT', body: JSON.stringify({ enabled: !(rT.dataset.enabled === '1' || rT.dataset.enabled === 'true') })
      });
      toast('Regel aktualisiert', 'ok'); route();
      return;
    }
    const sA = e.target.closest('[data-soar-approve]');
    if (sA) {
      await api('/api/soar/executions/' + sA.dataset.soarApprove + '/approve', {
        method: 'POST', body: JSON.stringify({ reason: 'Freigabe über SOC-UI' })
      });
      toast('Freigabe erteilt – keine Systemänderung ausgeführt', 'warn'); route(); refreshChrome();
      return;
    }
    const sD = e.target.closest('[data-soar-deny]');
    if (sD) {
      await api('/api/soar/executions/' + sD.dataset.soarDeny + '/deny', {
        method: 'POST', body: JSON.stringify({ reason: 'Abgelehnt über SOC-UI' })
      });
      toast('Aktion abgelehnt', 'ok'); route(); refreshChrome();
      return;
    }
    const eD = e.target.closest('[data-endpoint]');
    if (eD) {
      const d = await api('/api/endpoints');
      const ep = d.items.find(x => x.id === eD.dataset.endpoint);
      if (!ep) return;
      openModal(modalHead('Endpoint ' + ep.name) + '<div class="detail-grid">' + [
        ['ID', ep.id], ['OS', ep.os || '–'], ['IP', ep.ip || '–'], ['Status', ep.status],
        ['Agent', ep.agent_version || '–'], ['Ereignisse 24h', ep.events_24h]
      ].map(([k, v]) => '<div class="detail-item"><span>' + esc(k) + '</span><b>' + esc(v) + '</b></div>').join('') + '</div>' +
        (can('endpoints.write') ? '<div style="margin-top:12px"><label>Status</label><select id="ep-status">' +
          ['online', 'offline', 'quarantined', 'unknown'].map(s => '<option' + (s === ep.status ? ' selected' : '') + '>' + s + '</option>').join('') +
          '</select><button class="btn" data-mact="ep-status" data-id="' + esc(ep.id) + '" style="margin-left:8px">Speichern</button></div>' : '') +
        '<div style="margin-top:12px"><button class="btn" data-endpoint-events="' + esc(ep.id) + '">Ereignisse anzeigen</button></div>');
      return;
    }
    const epEvents = e.target.closest('[data-endpoint-events]');
    if (epEvents) {
      const d = await api('/api/endpoints/' + encodeURIComponent(epEvents.dataset.endpointEvents) + '/events');
      openModal(modalHead('Endpoint-Ereignisse') + table([
        { t: 'Zeit', ts: true, r: r => short(r.ts) }, { t: 'Schwere', r: r => sev(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Quelle/IP', r: r => esc(r.src_ip || r.source) }
      ], d.items, { empty: 'Keine Ereignisse für diesen Endpoint' }));
      return;
    }
    const evD = e.target.closest('[data-evidence-del]');
    if (evD && window.__incident) {
      await api('/api/incidents/' + window.__incident.id + '/evidence/' + evD.dataset.evidenceDel, { method: 'DELETE' });
      toast('Beweis gelöscht', 'ok');
      window.__incident = await api('/api/incidents/' + window.__incident.id);
      renderIncidentTab('evidence');
      return;
    }
    const nR = e.target.closest('[data-notif-read]');
    if (nR) { await doAction(nR); return; }
    const group = e.target.closest('[data-nav-group]');
    if (group) {
      const open = group.getAttribute('aria-expanded') === 'true';
      group.setAttribute('aria-expanded', open ? 'false' : 'true');
      return;
    }
    if (e.target.closest('.modal-backdrop')) closeModal();
    if (!e.target.closest('.global-search') && !e.target.closest('#notif-btn') &&
        !e.target.closest('.notif-panel')) closeModalAndPanels();
  });

  function applyLiveFilter(key) {
    if (S.view === 'stream' && key.indexOf('stream_') === 0) return loadStreamLive();
    if (S.view === 'health' && key === 'health_status') return loadHealthView();
    if (S.view === 'agents' && key.indexOf('agent_') === 0) { renderAgents(); return Promise.resolve(); }
    if (S.view === 'integration-logs' && (key === 'log_type' || key === 'log_entity')) {
      renderIntegrationLogs(); return Promise.resolve();
    }
    return route();
  }

  document.addEventListener('input', e => {
    const f = e.target.closest('[data-filter]');
    if (f) {
      S.filters[f.dataset.filter] = f.value;
      if (S.view === 'live' && ['q', 'severity', 'stream_sort', 'stream_period', 'stream_demo'].includes(f.dataset.filter)) {
        clearTimeout(S.timer);
        S.timer = setTimeout(() => route(), 320);
        return;
      }
      clearTimeout(S.timer);
      S.timer = setTimeout(() => applyLiveFilter(f.dataset.filter), 300);
      return;
    }
    if (e.target.id === 'global-search') {
      clearTimeout(S.searchTimer);
      const term = e.target.value;
      S.searchTimer = setTimeout(() => runSearch(term), 260);
    }
  });

  document.addEventListener('change', e => {
    const f = e.target.closest('[data-filter]');
    if (!f) return;
    S.filters[f.dataset.filter] = f.value;
    clearTimeout(S.timer);
    S.timer = setTimeout(() => applyLiveFilter(f.dataset.filter), 40);
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'qa-form') return;
    e.preventDefault();
    const payload = {};
    $$('#qa-form [data-qa-field]').forEach(field => { payload[field.dataset.qaField] = field.value.trim(); });
    const fn = S.qaSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.qaSubmit = null;
      toast('Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P16: SOC CYBER RANGE ----------

  function rngHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function rngRefresh() {
    return '<button class="btn ghost small" type="button" data-act="refresh">Aktualisieren</button>';
  }
  function rngNote(items) {
    if (!items || !items.length) return '';
    return '<div class="cmd-note warn">' + items.map(x => '<div>' + esc(x) + '</div>').join('') + '</div>';
  }
  function rngKV(rows) {
    return table([{ t: 'Feld', r: r => esc(r[0]) }, { t: 'Wert', r: r => esc(r[1]) }],
      Object.entries(rows || {}).map(x => [x[0], x[1] == null ? 'unbekannt' : x[1]]),
      { empty: 'Keine Daten' });
  }
  function rngModal(title, body) {
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' + body);
  }
  function rngForm(title, fields, submitFn) {
    S.rngSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-rng-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-rng-field="' + esc(f.id) + '" rows="3">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-rng-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    rngModal(title, '<form id="rng-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function rngReason() {
    return { id: 'reason', label: 'Begründung', type: 'textarea', required: true };
  }
  async function rngRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#rng-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#rng-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = rngHead(title, sub, [rngRefresh()].concat(actions || [])) +
      '<div id="rng-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function rngLatest(title, sub, actions, pathFn, renderer) {
    const load = async () => {
      try {
        const node = $('#rng-content');
        const runs = await api('/api/range/runs?limit=1');
        if (!runs.items.length) {
          node.innerHTML = '<div class="cmd-note">Noch keine Simulation vorhanden. Simulationsergebnisse entstehen erst nach einem autorisierten Lauf.</div>';
          return;
        }
        const run = runs.items[0];
        const data = await pathFn(run.run_uid);
        node.innerHTML = renderer(run, data);
      } catch (e) {
        const node = $('#rng-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = rngHead(title, sub + ' (letzter Lauf)', [rngRefresh()].concat(actions || [])) +
      '<div id="rng-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  function rngKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1], k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function rngNum(v) { return v == null ? 'unbekannt' : Number(v).toFixed(v < 10 ? 3 : 1); }
  function rngPct(v) { return v == null ? 'unbekannt' : (Number(v) * 100).toFixed(1) + '%'; }

  VIEWS['range-dashboard'] = async function () {
    const actions = can('range.simulate') ? [] : ['<span class="pill">Keine Simulationsberechtigung</span>'];
    return rngRender('Cyber Range Dashboard',
      'Harmlose, reproduzierbare Simulationen mit echter Ground-Truth-Validierung; kein Egress, keine destruktiven Aktionen.',
      actions, ['/api/range/overview', '/api/range/runs?limit=10', '/api/range/metrics?limit=10'],
      (d, runs, metrics) => rngKpis([
        ['Szenarien', d.scenarios, '', '--cyan'], ['Regeln', d.rules, '', '--cyan'],
        ['Läufe', d.runs, '', '--cyan'], ['Generierte Events', d.events, 'synthetisch', '--cyan'],
        ['Precision', rngPct(d.precision), '', '--green'], ['Recall', rngPct(d.recall), '', '--green'],
        ['F1', rngNum(d.f1), '', '--green'], ['Coverage', rngPct(d.coverage), '', '--cyan'],
        ['Detektionslatenz', d.latency_ms == null ? 'unbekannt' : Math.round(d.latency_ms) + ' ms', '', '--cyan']
      ]) + rngNote(['Alle angezeigten Events sind synthetisch und wurden nicht über ein Netzwerk gesendet.']) +
      panel('Isolation', rngKV(d.isolation)) +
      panel('Letzte Läufe', table([
        { t: 'Lauf', r: r => esc(r.run_uid) }, { t: 'Szenario', r: r => esc(r.scenario_uid) },
        { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
        { t: 'Namespace', r: r => esc(r.namespace) },
        { t: 'Zeit', r: r => esc(short(r.started_at)), ts: true }
      ], runs.items, { empty: 'Noch keine Simulation gelaufen' })));
  };

  VIEWS['range-scenarios'] = async function () {
    const actions = can('range.simulate') ?
      ['<button class="btn" type="button" data-rng="start-run">Simulation starten</button>'] : [];
    return rngRender('Simulation Scenarios', 'Nur freigegebene, harmlose Szenarien mit dokumentierten TEST-NET-Adressen.',
      actions, ['/api/range/scenarios'], d => rngKpis([['Szenarien', d.total, '', '--cyan']]) +
      panel('Szenarien', table([
        { t: 'ID', r: r => esc(r.scenario_uid) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwierigkeit', r: r => esc(r.difficulty) },
        { t: 'MITRE', r: r => esc((r.mitre || []).join(', ')) },
        { t: 'Events', r: r => num(r.event_count), num: true },
        { t: 'Erwartungen', r: r => num(r.expected_count), num: true },
        { t: 'Aktion', r: r => can('range.simulate') ?
          '<button class="btn small" type="button" data-rng="start-run" data-id="' + esc(r.scenario_uid) + '">Starten</button>' : '–' }
      ], d.items, { empty: 'Keine Szenarien freigegeben' })));
  };

  VIEWS['range-runs'] = async function () {
    return rngRender('Simulation Runs', 'Läufe mit Namespace, Seed, Status und auditiertem Abschluss.',
      [], ['/api/range/runs'], d => rngKpis([['Läufe', d.total, '', '--cyan']]) +
      panel('Läufe', table([
        { t: 'Lauf', r: r => '<button class="btn ghost small" type="button" data-rng="run-detail" data-id="' + esc(r.run_uid) + '">' + esc(r.run_uid) + '</button>' },
        { t: 'Szenario', r: r => esc(r.scenario_uid) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Seed', r: r => num(r.seed), num: true }, { t: 'Namespace', r: r => esc(r.namespace) },
        { t: 'Actor', r: r => esc(r.requested_by) }, { t: 'Grund', r: r => esc(r.reason) },
        { t: 'Zeit', r: r => esc(short(r.started_at)), ts: true },
        { t: 'Aktion', r: r => (can('range.cancel') && ['queued', 'running'].includes(r.status)) ?
          '<button class="btn ghost small danger" type="button" data-rng="cancel-run" data-id="' + esc(r.run_uid) + '">Abbrechen</button>' : '–' }
      ], d.items, { empty: 'Noch keine Läufe' })));
  };

  VIEWS['range-events'] = async function () {
    return rngLatest('Generated Events', 'Synthetische Ereignisse mit Sequence, Ziel und Nachweis.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid) + '/events?limit=200'),
      (run, d) => panel('Events (' + esc(run.run_uid) + ')', table([
        { t: 'Seq', r: r => num(r.sequence), num: true }, { t: 'Zeit', r: r => esc(short(r.ts)), ts: true },
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Quell-IP', r: r => esc(r.source_ip) }, { t: 'Ziel', r: r => esc(r.target_host) },
        { t: 'Severity', r: r => esc(r.severity) }, { t: 'MITRE', r: r => esc(r.mitre) },
        { t: 'Namespace', r: r => esc(r.namespace) }
      ], d.items, { empty: 'Keine Events generiert' })));
  };

  VIEWS['range-expected'] = async function () {
    return rngLatest('Ground Truth', 'Erwartete Detections sind vor dem Lauf festgelegt und nicht aus Ergebnissen abgeleitet.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid)),
      (run, d) => panel('Erwartete Detections', table([
        { t: 'ID', r: r => esc(r.expectation_uid) }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'MITRE', r: r => esc(r.mitre) }, { t: 'Severity', r: r => esc(r.severity) },
        { t: 'Fenster s', r: r => num(r.window_seconds), num: true },
        { t: 'Begründung', r: r => esc(r.rationale) }
      ], d.expected, { empty: 'Keine Ground Truth vorhanden' })));
  };

  VIEWS['range-detections'] = async function () {
    return rngLatest('Actual Detections', 'Tatsächliche Erkennungen aus der bestehenden Detection-Bedingungslogik.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid)),
      (run, d) => panel('Detections', table([
        { t: 'ID', r: r => esc(r.detection_uid) }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'Event', r: r => esc(r.event_uid) }, { t: 'Alert', r: r => esc(r.alert_id || '–') },
        { t: 'Latenz ms', r: r => num(r.latency_ms), num: true },
        { t: 'Alert erzeugt', r: r => r.alert_generated ? 'ja' : 'nein' },
        { t: 'Begründung', r: r => esc(r.reason) }
      ], d.actual, { empty: 'Keine Detections' })));
  };

  VIEWS['range-validation'] = async function () {
    return rngLatest('Validation Results', 'TP/FP/FN/TN je Erwartung; TN zählt harmlose Events ohne Erwartung und ohne Detection.',
      [], uid => api('/api/range/validation?run_uid=' + encodeURIComponent(uid)),
      (run, d) => panel('Validierung', table([
        { t: 'Ergebnis', r: r => '<span class="pill ' + esc(r.outcome) + '">' + esc(r.outcome) + '</span>' },
        { t: 'Regel', r: r => esc(r.rule_id) }, { t: 'Detail', r: r => esc(r.detail) },
        { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.items, { empty: 'Keine Validierung' })));
  };

  VIEWS['range-metrics'] = async function () {
    return rngRender('Detection Metrics', 'Precision, Recall, F1, Latenz, Coverage und Alert-Erfolg aus echten Simulationsergebnissen.',
      [], ['/api/range/metrics'], d => panel('Metriken je Lauf', table([
        { t: 'Lauf', r: r => esc(r.run_uid) }, { t: 'Szenario', r: r => esc(r.scenario_uid) },
        { t: 'TP', r: r => num(r.true_positive), num: true }, { t: 'FP', r: r => num(r.false_positive), num: true },
        { t: 'FN', r: r => num(r.false_negative), num: true }, { t: 'TN', r: r => num(r.true_negative), num: true },
        { t: 'Precision', r: r => rngPct(r.precision) }, { t: 'Recall', r: r => rngPct(r.recall) },
        { t: 'F1', r: r => rngNum(r.f1) }, { t: 'Latenz', r: r => r.detection_latency_ms == null ? 'unbekannt' : Math.round(r.detection_latency_ms) + ' ms' },
        { t: 'Coverage', r: r => rngPct(r.coverage) }, { t: 'Alert-Erfolg', r: r => rngPct(r.alert_generation_success_rate) }
      ], d.items, { empty: 'Noch keine Metriken berechnet' })));
  };

  VIEWS['range-mitre'] = async function () {
    return rngRender('MITRE ATT&CK Matrix', 'Techniken mit erwarteten, erkannten und verpassten Detections.',
      [], ['/api/range/mitre/matrix'], d => panel('Matrix', table([
        { t: 'Taktik', r: r => esc(r.tactic) }, { t: 'Code', r: r => esc(r.code) },
        { t: 'Technik', r: r => esc(r.name) }, { t: 'Erwartet', r: r => num(r.expected), num: true },
        { t: 'Erkannt', r: r => num(r.detected), num: true }, { t: 'Verpasst', r: r => num(r.missed), num: true }
      ], d.items, { empty: 'Keine Techniken katalogisiert' })));
  };

  VIEWS['range-gaps'] = async function () {
    return rngRender('Detection Gaps', 'Lücken entstehen nur aus tatsächlich verpassten oder grundlosen Detections.',
      [], ['/api/range/mitre/matrix', '/api/range/validation?limit=200'], (matrix, validation) =>
      rngKpis([['Technik-Lücken', matrix.gaps.length, '', '--orange'],
        ['False Negatives', validation.items.filter(x => x.outcome === 'false_negative').length, '', '--red'],
        ['False Positives', validation.items.filter(x => x.outcome === 'false_positive').length, '', '--orange']]) +
      panel('Technik-Lücken', table([
        { t: 'Code', r: r => esc(r.code) }, { t: 'Technik', r: r => esc(r.name) },
        { t: 'Taktik', r: r => esc(r.tactic) }, { t: 'Erwartet', r: r => num(r.expected), num: true }
      ], matrix.gaps, { empty: 'Keine Technik-Lücke festgestellt' })) +
      panel('Fehlklassifikationen', table([
        { t: 'Ergebnis', r: r => esc(r.outcome) }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'Detail', r: r => esc(r.detail) }
      ], validation.items.filter(x => x.outcome !== 'true_positive' && x.outcome !== 'true_negative'),
      { empty: 'Keine Fehlklassifikation' })));
  };

  VIEWS['range-timeline'] = async function () {
    return rngLatest('Simulation Timeline', 'Chronologie aus generierten Events und tatsächlichen Detections.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid) + '/timeline'),
      (run, d) => panel('Timeline ' + esc(run.run_uid), table([
        { t: 'Zeit', r: r => esc(short(r.ts)), ts: true }, { t: 'Art', r: r => esc(r.kind) },
        { t: 'Typ/Regel', r: r => esc(r.event_type || r.rule_id || '–') },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Severity', r: r => esc(r.severity) },
        { t: 'MITRE', r: r => esc(r.mitre || '–') }, { t: 'Detail', r: r => esc(r.detail || r.id || '') }
      ], d.steps, { empty: 'Keine Timeline' })));
  };

  VIEWS['range-replay'] = async function () {
    return rngLatest('Replay', 'Schrittweise Wiedergabe bereits aufgezeichneter Simulationsergebnisse ohne erneute Ausführung.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid) + '/replay', { method: 'POST', body: '{}' }),
      (run, d) => rngNote(['Replay zeigt nur aufgezeichnete Schritte; es werden keine Events erneut erzeugt.']) +
      panel('Replay ' + esc(run.run_uid), table([
        { t: 'Schritt', r: r => num(r.step), num: true }, { t: 'Zeit', r: r => esc(short(r.ts)), ts: true },
        { t: 'Art', r: r => esc(r.kind) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Ergebnis', r: r => esc(r.detail || r.id || '–') }
      ], d.replay, { empty: 'Keine Replay-Schritte' })));
  };

  VIEWS['range-rules'] = async function () {
    const actions = can('range.rule.manage') ? [] : ['<span class="pill">Nur Lesen</span>'];
    return rngRender('Simulation Rules', 'Regeln nutzen die bestehende Detection-Bedingungslogik; keine zweite Engine.',
      actions, ['/api/range/rules'], d => panel('Regeln', table([
        { t: 'ID', r: r => esc(r.rule_id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Severity', r: r => esc(r.severity) },
        { t: 'MITRE', r: r => esc(r.mitre) }, { t: 'Version', r: r => num(r.version), num: true },
        { t: 'Aktiv', r: r => r.enabled ? 'ja' : 'nein' },
        { t: 'Aktion', r: r => can('range.rule.manage') ?
          '<button class="btn ghost small" type="button" data-rng="toggle-rule" data-id="' + esc(r.rule_id) +
          '" data-enabled="' + (r.enabled ? '0' : '1') + '">' + (r.enabled ? 'Deaktivieren' : 'Aktivieren') + '</button>' : '–' }
      ], d.items, { empty: 'Keine Regeln' })));
  };

  VIEWS['range-rule-history'] = async function () {
    return rngRender('Rule History', 'Änderungen an Simulationsregeln mit Actor und Begründung im zentralen Audit.',
      [], ['/api/range/rules/history'], d => panel('Historie', table([
        { t: 'Regel', r: r => esc(r.rule_id) }, { t: 'Aktion', r: r => esc(r.action) },
        { t: 'Alt', r: r => esc(r.old_value) }, { t: 'Neu', r: r => esc(r.new_value) },
        { t: 'Actor', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.items, { empty: 'Keine Regeländerungen' })));
  };

  VIEWS['range-alerts'] = async function () {
    return rngLatest('Synthetic Alerts', 'Kontrollierte Alerts mit PHASE16-Namespace; keine SOAR-Ausführung.',
      [], uid => api('/api/range/runs/' + encodeURIComponent(uid)),
      (run, d) => panel('Alerts', table([
        { t: 'Alert-ID', r: r => esc(r.alert_id) }, { t: 'Regel', r: r => esc(r.rule_id) },
        { t: 'Event', r: r => esc(r.event_uid) }, { t: 'Erzeugt', r: r => esc(short(r.detected_at)), ts: true },
        { t: 'Begründung', r: r => esc(r.reason) }
      ], d.actual.filter(x => x.alert_id), { empty: 'Keine Alerts erzeugt' })));
  };

  VIEWS['range-reports'] = async function () {
    return rngRender('Range Reports', 'Validierungsbericht mit Datenstand, Zeitraum und Bewertungsmethode.',
      [], ['/api/range/reports?days=7'], d => rngKpis([
        ['Zeitraum', d.window_days + ' Tage', '', '--cyan'],
        ['Läufe', d.runs.length, '', '--cyan'],
        ['MITRE-Techniken', d.mitre.length, '', '--cyan']
      ]) + rngNote(d.sources) + panel('Läufe im Bericht', table([
        { t: 'Lauf', r: r => esc(r.run_uid) }, { t: 'Szenario', r: r => esc(r.scenario_uid) },
        { t: 'Status', r: r => esc(r.status) }, { t: 'Ergebnis', r: r => esc(JSON.stringify(r.summary)).slice(0, 160) }
      ], d.runs, { empty: 'Keine Läufe im Zeitraum' })));
  };

  VIEWS['range-audit'] = async function () {
    return rngRender('Range Audit', 'Range-spezifische Ereignisse; zusätzlich schreibt jeder Schritt ins zentrale audit_log.',
      [], ['/api/range/audit'], d => panel('Audit-Ereignisse', table([
        { t: 'Lauf', r: r => esc(r.run_uid) }, { t: 'Aktion', r: r => esc(r.action) },
        { t: 'Actor', r: r => esc(r.actor) }, { t: 'Detail', r: r => esc(r.detail) },
        { t: 'Zeit', r: r => esc(short(r.created_at)), ts: true }
      ], d.items, { empty: 'Keine Range-Audit-Ereignisse' })));
  };

  VIEWS['range-settings'] = async function () {
    const actions = can('range.settings.manage') ?
      ['<button class="btn" type="button" data-rng="save-settings">Einstellungen speichern</button>'] : [];
    return rngRender('Settings', 'Egress, destruktive Aktionen und simulated_only sind serverseitig dauerhaft gesperrt.',
      actions, ['/api/range/settings'], d => rngNote([
        'Egress: ' + (d.egress_allowed ? 'erlaubt' : 'deaktiviert'),
        'Destruktive Aktionen: ' + (d.destructive_actions_allowed ? 'erlaubt' : 'deaktiviert'),
        'Simulated only: ' + (d.simulated_only ? 'ja' : 'nein')
      ]) + panel('Einstellungen', table([
        { t: 'Schlüssel', r: r => esc(r.key) },
        { t: 'Wert', r: r => '<input type="number" data-rng-setting="' + esc(r.key) + '" value="' + esc(r.value) + '"' +
          (can('range.settings.manage') ? '' : ' disabled') + '>' },
        { t: 'Quelle', r: r => esc(r.source) }
      ], d.items, { empty: 'Keine Einstellungen' })));
  };

  async function rngRunDetail(uid) {
    try {
      const d = await api('/api/range/runs/' + encodeURIComponent(uid));
      rngModal('Lauf ' + d.run_uid, '<div class="qa-detail">' + rngKV({
        'Szenario': d.scenario_uid, 'Status': d.status, 'Namespace': d.namespace,
        'Seed': d.seed, 'Actor': d.requested_by, 'Begründung': d.reason,
        'Egress': d.egress_enabled ? 'ja' : 'nein',
        'Destruktive Aktionen': d.destructive_actions_allowed ? 'ja' : 'nein',
        'Ergebnis': JSON.stringify(d.summary)
      }) + '</div>');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function handleRngClick(el) {
    const act = el.dataset.rng;
    const id = el.dataset.id;
    try {
      if (act === 'start-run') {
        const scenarios = await api('/api/range/scenarios');
        rngForm('Harmlose Simulation starten', [
          { id: 'scenario_uid', label: 'Szenario', type: 'select', value: id || (scenarios.items[0] || {}).scenario_uid,
            options: scenarios.items.map(s => [s.scenario_uid, s.name]), required: true },
          rngReason()
        ], async p => api('/api/range/runs', { method: 'POST',
          body: JSON.stringify({ scenario_uid: p.scenario_uid, reason: p.reason }) }));
      } else if (act === 'cancel-run') {
        rngForm('Simulation abbrechen', [rngReason()], async p =>
          api('/api/range/runs/' + encodeURIComponent(id) + '/cancel',
            { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'run-detail') await rngRunDetail(id);
      else if (act === 'toggle-rule') {
        rngForm('Simulationsregel ändern', [rngReason()], async p =>
          api('/api/range/rules/' + encodeURIComponent(id), { method: 'PATCH',
            body: JSON.stringify({ enabled: el.dataset.enabled === '1', reason: p.reason }) }));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-rng-setting]').forEach(input => { updates[input.dataset.rngSetting] = Number(input.value); });
        rngForm('Einstellungen speichern', [rngReason()], async p =>
          api('/api/range/settings', { method: 'POST',
            body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  // ---------- P17 – SOC DIGITAL FORENSICS ----------

  const FRN_CASES = () => '/api/forensics/cases?limit=200';
  function frnHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function frnRefresh() {
    return '<button class="btn ghost small" type="button" data-act="refresh">Aktualisieren</button>';
  }
  function frnKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1], k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function frnNote(text) {
    return '<div class="cmd-note">' + esc(text) + '</div>';
  }
  function frnCaseBtn(id, title) {
    return '<button class="btn ghost small" type="button" data-frn="case-detail" data-id="' +
      esc(id) + '">' + esc(title || id) + '</button>';
  }
  function frnEvidenceBtn(id) {
    return '<button class="btn ghost small" type="button" data-frn="evidence-detail" data-id="' +
      esc(id) + '">' + esc(id) + '</button>';
  }
  function frnForm(title, fields, submitFn, upload) {
    S.frnSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-frn-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-frn-field="' + esc(f.id) + '" rows="3">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-frn-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    const fileField = upload ? '<label class="field"><span>Beweismitteldatei *</span>' +
      '<input type="file" id="frn-file"></label>' : '';
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="frn-form" class="qa-form">' + body + fileField +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function frnReason() {
    return { id: 'reason', label: 'Begründung', type: 'textarea', required: true };
  }
  async function frnRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#frn-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#frn-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = frnHead(title, sub, [frnRefresh()].concat(actions || [])) +
      '<div id="frn-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function frnLatest(title, sub, actions, pathFn, renderer) {
    const load = async () => {
      try {
        const node = $('#frn-content');
        const cases = await api(FRN_CASES());
        if (!cases.items.length) {
          node.innerHTML = frnNote('Noch kein forensischer Fall vorhanden. Fälle und Beweismittel entstehen nur durch autorisierte Erhebungen.');
          return;
        }
        const c = cases.items[0];
        node.innerHTML = renderer(c, await pathFn(c.case_uid));
      } catch (e) {
        $('#frn-content').innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = frnHead(title, sub + ' (letzter Fall)', [frnRefresh()].concat(actions || [])) +
      '<div id="frn-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function frnCaseDetail(uid) {
    try {
      const c = await api('/api/forensics/cases/' + encodeURIComponent(uid));
      const body = '<div class="qa-detail">' + '<h3>Fall</h3><div class="json-view">' +
        esc(JSON.stringify(c, null, 2, (k, v) => k === 'summary' ? undefined : v).slice(0, 4000)) +
        '</div></div>';
      openModal('<div class="modal-heading"><div><h2>' + esc(uid) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' + body);
    } catch (e) { toast(e.message, 'err'); }
  }
  async function frnEvidenceDetail(uid) {
    try {
      const e = await api('/api/forensics/evidence/' + encodeURIComponent(uid));
      openModal('<div class="modal-heading"><div><h2>' + esc(uid) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><h3>SHA-256</h3><div class="json-view">' + esc(e.hash_sha256) +
        '</div><h3>Beweiskette</h3><div class="json-view">' +
        esc(JSON.stringify(e.custody || [], null, 2).slice(0, 2000)) + '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }

  VIEWS['forensics-dashboard'] = async function () {
    return frnRender('Digital Forensics Dashboard',
      'Forensische Fälle mit kanonischem SHA-256, Beweiskette, Analysen und Berichten aus echten SOC-Daten.',
      can('forensics.case.manage') ? ['<button class="btn primary small" type="button" data-frn="create-case">Fall eröffnen</button>'] : [],
      ['/api/forensics/overview', '/api/forensics/cases?limit=10', '/api/forensics/evidence?limit=10'],
      (d, cases, evidence) => frnKpis([
        ['Fälle', d.cases, 'davon offen: ' + d.open_cases], ['Beweismittel', d.evidence, 'letzte 7 Tage: ' + d.evidence_recent],
        ['Verifiziert', d.verified, 'unverifiziert: ' + d.unverified], ['Integritätsfehler', d.mismatch, 'Abweichungen'],
        ['Beweiskette', d.custody_events, 'Ereignisse'], ['Analysen', d.analyses, 'Befunde: ' + d.findings],
        ['Artefakte', d.artifacts, 'extrahierte Indikatoren'], ['Aufbewahrung', d.legal_holds, 'aktive Verfügungen']
      ]) + '<div class="grid two"><section class="panel"><h2>Aktuelle Fälle</h2>' +
        table([{ t: 'Fall', r: r => frnCaseBtn(r.case_uid, r.case_uid) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
               { t: 'Beweismittel', r: r => esc(r.evidence_count) }], cases.items, { empty: 'Keine Fälle' }) +
        '</section><section class="panel"><h2>Letzte Beweismittel</h2>' +
        table([{ t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) }, { t: 'Quelle', r: r => esc(r.source_type) },
               { t: 'Hashstatus', r: r => '<span class="pill ' + esc(r.hash_status) + '">' + esc(r.hash_status) + '</span>' },
               { t: 'Aufgenommen', r: r => esc(short(r.acquired_at)) }], evidence.items, { empty: 'Keine Beweismittel' }) +
        '</section></div>');
  };

  VIEWS['forensics-cases'] = async function () {
    const actions = [];
    if (can('forensics.case.manage')) actions.push('<button class="btn primary small" type="button" data-frn="create-case">Neuer Fall</button>');
    return frnRender('Investigation Cases', 'Fälle mit Status, Priorität, Verknüpfung zu Incidents und Fallsummary aus echten Daten.',
      actions, [FRN_CASES() + '&status=' + encodeURIComponent(S.filters.frn_status || '')],
      cases => '<div class="panel"><h2>Fälle (' + esc(cases.total) + ')</h2>' +
        table([{ t: 'Fall', r: r => frnCaseBtn(r.case_uid, r.case_uid) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'Typ', r: r => esc(r.case_type) }, { t: 'Priorität', r: r => esc(r.priority) },
               { t: 'Status', r: r => '<span class="pill ' + esc(r.status) + '">' + esc(r.status) + '</span>' },
               { t: 'Beweismittel', r: r => esc(r.evidence_count) }, { t: 'Erstellt', r: r => esc(short(r.created_at)) }],
          cases.items, { empty: 'Keine Fälle vorhanden' }) + '</div>');
  };

  function frnEvidenceTable(items, actions) {
    const cols = [{ t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) },
      { t: 'Titel', r: r => esc(r.title) }, { t: 'Quelle', r: r => esc(r.source_type) },
      { t: 'SHA-256', r: r => esc(String(r.hash_sha256 || '').slice(0, 16)) },
      { t: 'Status', r: r => '<span class="pill ' + esc(r.hash_status) + '">' + esc(r.hash_status) + '</span>' },
      { t: 'Größe', r: r => esc(r.size_bytes) + ' B' }];
    if (actions) cols.push({ t: 'Aktion', r: r => actions(r) });
    return table(cols, items, { empty: 'Keine Beweismittel vorhanden' });
  }

  VIEWS['forensics-evidence'] = async function () {
    const actions = [];
    if (can('forensics.evidence.collect')) actions.push(
      '<button class="btn primary small" type="button" data-frn="acquire">Datensatz erheben</button>',
      '<button class="btn small" type="button" data-frn="upload">Datei beweisen</button>');
    if (can('forensics.evidence.verify')) actions.push('<button class="btn small" type="button" data-frn="verify-all">Alle prüfen</button>');
    return frnRender('Evidence Vault', 'Beweismittel mit festgehaltenem Fingerabdruck, Quelle, Erhebungsactor und Primärdatei unter SOC_DATA_DIR.',
      actions, ['/api/forensics/evidence?limit=200'],
      d => '<div class="panel"><h2>Beweismittel (' + esc(d.total) + ')</h2>' +
        frnEvidenceTable(d.items, r => can('forensics.evidence.verify') ?
          '<button class="btn ghost small" type="button" data-frn="verify" data-id="' + esc(r.evidence_uid) + '">Prüfen</button>' : '–') + '</div>');
  };

  VIEWS['forensics-integrity'] = async function () {
    return frnRender('Integrity Verification', 'Abweichungen zwischen erhobenem und aktuellem SHA-256 werden explizit als mismatch oder missing angezeigt.',
      can('forensics.evidence.verify') ? ['<button class="btn primary small" type="button" data-frn="verify-all">Alle prüfen</button>'] : [],
      ['/api/forensics/overview', '/api/forensics/evidence?hash_status=mismatch&limit=200', '/api/forensics/evidence?hash_status=unverified&limit=200'],
      (d, mismatch, unverified) => frnKpis([
        ['Verifiziert', d.verified], ['Abweichungen', d.mismatch], ['Unverifiziert', d.unverified],
        ['Hashalgorithmus', d.hash_algorithm]]) +
        '<div class="grid two"><section class="panel"><h2>Abweichungen</h2>' +
        frnEvidenceTable(mismatch.items) + '</section><section class="panel"><h2>Unverifiziert</h2>' +
        frnEvidenceTable(unverified.items) + '</section></div>');
  };

  VIEWS['forensics-verifications'] = async function () {
    return frnRender('Verification Log', 'Jede Integritätsprüfung mit erwartetem und tatsächlichem Hash, Actor und Begründung.',
      [], ['/api/forensics/verifications?limit=200'],
      d => '<div class="panel"><h2>Prüfprotokoll</h2>' +
        table([{ t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) }, { t: 'Ergebnis', r: r => '<span class="pill ' + esc(r.outcome) + '">' + esc(r.outcome) + '</span>' },
               { t: 'Erwartet', r: r => esc(String(r.expected_hash).slice(0, 16)) },
               { t: 'Actual', r: r => esc(String(r.actual_hash || 'nicht verfügbar').slice(0, 16)) },
               { t: 'Actor', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)) },
               { t: 'Grund', r: r => esc(r.reason) }], d.items, { empty: 'Noch keine Prüfung durchgeführt' }) + '</div>');
  };

  VIEWS['forensics-custody'] = async function () {
    const actions = [];
    if (can('forensics.custody.manage')) actions.push('<button class="btn small" type="button" data-frn="transfer" data-id="">Beweismittel übergeben</button>');
    return frnRender('Chain of Custody', 'Lückenlose Übergaben, Siegel und Prüfungen je Beweismittel mit Actor, IP und Begründung.',
      actions, ['/api/forensics/custody?limit=200'],
      d => '<div class="panel"><h2>Beweiskette</h2>' +
        table([{ t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) }, { t: 'Aktion', r: r => esc(r.action) },
               { t: 'Von', r: r => esc(r.holder_from || 'unbekannt') }, { t: 'An', r: r => esc(r.holder_to || 'unbekannt') },
               { t: 'Actor', r: r => esc(r.actor) }, { t: 'IP', r: r => esc(r.ip || 'unbekannt') },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }, { t: 'Grund', r: r => esc(r.reason) }],
          d.items, { empty: 'Noch keine Beweiskettenereignisse' }) + '</div>');
  };

  VIEWS['forensics-analysis'] = async function () {
    const actions = [];
    if (can('forensics.analysis.manage')) actions.push('<button class="btn primary small" type="button" data-frn="analyze">Analyse starten</button>');
    return frnRender('Analysis Jobs', 'Metadaten, Indikatoren, Strings, Entropie, Timeline und Korrelation ausschließlich auf erhobenen Beweismitteln.',
      actions, ['/api/forensics/analyses?limit=200'],
      d => '<div class="panel"><h2>Analysen</h2>' +
        table([{ t: 'Analyse', r: r => esc(r.analysis_uid) }, { t: 'Typ', r: r => esc(r.analysis_type) },
               { t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) }, { t: 'Befunde', r: r => esc((r.result || {}).findings == null ? 'unbekannt' : r.result.findings) },
               { t: 'Actor', r: r => esc(r.created_by) }, { t: 'Zeit', r: r => esc(short(r.created_at)) }],
          d.items, { empty: 'Noch keine Analysen ausgeführt' }) + '</div>');
  };

  VIEWS['forensics-findings'] = async function () {
    return frnRender('Findings', 'Regelbasierte Befunde aus echten Analysen – ohne KI-Bewertung ohne Beleg.',
      [], ['/api/forensics/findings?limit=200'],
      d => '<div class="panel"><h2>Befunde</h2>' +
        table([{ t: 'Art', r: r => esc(r.kind) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'Detail', r: r => esc(r.detail) }, { t: 'Schwere', r: r => '<span class="pill ' + esc(r.severity) + '">' + esc(r.severity) + '</span>' },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }], d.items, { empty: 'Keine Befunde' }) + '</div>');
  };

  VIEWS['forensics-artifacts'] = async function () {
    return frnRender('Artifacts & IOC', 'Extrahierte IPs, Domains, E-Mails und Strings mit Herkunftsbeweismittel.',
      [], ['/api/forensics/artifacts?limit=200'],
      d => '<div class="panel"><h2>Artefakte</h2>' +
        table([{ t: 'Typ', r: r => esc(r.artifact_type) }, { t: 'Wert', r: r => esc(r.value) },
               { t: 'Quelle', r: r => esc(r.source) }, { t: 'Zuerst gesehen', r: r => esc(short(r.first_seen)) }],
          d.items, { empty: 'Keine Artefakte extrahiert' }) + '</div>');
  };

  VIEWS['forensics-metadata'] = async function () {
    return frnRender('Metadata & File Types', 'Metadaten und anhand der Magic Bytes erkannte Dateitypen – keine Datei wird ausgeführt.',
      [], ['/api/forensics/evidence?limit=200'],
      d => '<div class="panel"><h2>Metadaten</h2>' +
        frnEvidenceTable(d.items) + '</div>');
  };

  VIEWS['forensics-timeline'] = async function () {
    return frnLatest('Case Timeline', 'Ereignisse aus Beweismitteln und Fallereignissen, sortiert nach Zeitstempel.',
      [], uid => api('/api/forensics/timeline?case_uid=' + encodeURIComponent(uid) + '&limit=500'),
      (c, d) => '<div class="panel"><h2>' + esc(c.case_uid) + '</h2>' +
        table([{ t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Quelle', r: r => esc(r.source_type) },
               { t: 'Titel', r: r => esc(r.title) }, { t: 'Detail', r: r => esc(r.detail) },
               { t: 'Actor', r: r => esc(r.actor) }], d.items, { empty: 'Keine Timeline-Einträge' }) + '</div>');
  };

  VIEWS['forensics-correlation'] = async function () {
    return frnLatest('Evidence Correlation', 'Artefakte eines Beweismittels werden gegen die Payloads weiterer Beweismittel desselben Falls geprüft.',
      [], uid => api('/api/forensics/analyses?case_uid=' + encodeURIComponent(uid) + '&limit=200'),
      (c, d) => '<div class="panel"><h2>Korrelationsanalysen: ' + esc(c.case_uid) + '</h2>' +
        table([{ t: 'Analyse', r: r => esc(r.analysis_uid) }, { t: 'Beweis', r: r => frnEvidenceBtn(r.evidence_uid) },
               { t: 'Treffer', r: r => esc((r.result || {}).match_count == null ? 'unbekannt' : r.result.match_count) },
               { t: 'Ergebnis', r: r => '<div class="json-view">' + esc(JSON.stringify(r.result || {}).slice(0, 600)) + '</div>' }],
          (d.items || []).filter(x => x.analysis_type === 'correlation'),
          { empty: 'Noch keine Korrelationsanalyse ausgeführt' }) + '</div>');
  };

  VIEWS['forensics-holds'] = async function () {
    const actions = [];
    if (can('forensics.legal_hold.manage')) actions.push('<button class="btn primary small" type="button" data-frn="hold">Verfügung erlassen</button>');
    return frnRender('Legal Holds', 'Aufbewahrungsverfügungen mit Actor, Grund und expliziter Aufhebung.',
      actions, ['/api/forensics/holds?limit=200'],
      d => '<div class="panel"><h2>Aufbewahrungsverfügungen</h2>' +
        table([{ t: 'Verfügung', r: r => esc(r.hold_uid) }, { t: 'Fall', r: r => esc(r.case_uid || 'unbekannt') },
               { t: 'Beweis', r: r => esc(r.evidence_uid || 'gesamter Fall') }, { t: 'Grund', r: r => esc(r.reason) },
               { t: 'Actor', r: r => esc(r.actor) }, { t: 'Aktiv', r: r => esc(r.released_at ? 'nein' : 'ja') },
               { t: 'Aktion', r: r => r.released_at ? '–' : (can('forensics.legal_hold.manage') ?
                 '<button class="btn ghost small" type="button" data-frn="release-hold" data-id="' + esc(r.hold_uid) + '">Aufheben</button>' : '–') }],
          d.items, { empty: 'Keine Verfügungen vorhanden' }) + '</div>');
  };

  VIEWS['forensics-alerts'] = async function () {
    return frnLatest('Linked Alerts', 'Alarme zu Events, die als Beweismittel in den Fall aufgenommen wurden.',
      [], uid => api('/api/forensics/linked/alerts?case_uid=' + encodeURIComponent(uid) + '&limit=200'),
      (c, d) => '<div class="panel"><h2>Alarme: ' + esc(c.case_uid) + '</h2>' +
        table([{ t: 'Alarm', r: r => esc(r.alert_uid) }, { t: 'Event', r: r => esc(r.event_title || 'unbekannt') },
               { t: 'Schwere', r: r => esc(r.severity) }, { t: 'Status', r: r => esc(r.status) },
               { t: 'Zeit', r: r => esc(short(r.created_at || r.detected_at)) }], d.items,
          { empty: 'Keine verknüpften Alarme' }) + '</div>');
  };

  VIEWS['forensics-incidents'] = async function () {
    return frnLatest('Linked Incidents', 'Incidents, die direkt mit einem forensischen Fall verknüpft sind.',
      [], uid => api('/api/forensics/linked/incidents?case_uid=' + encodeURIComponent(uid)),
      (c, d) => '<div class="panel"><h2>Incidents: ' + esc(c.case_uid) + '</h2>' +
        table([{ t: 'Incident', r: r => esc(r.incident_uid) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'Schwere', r: r => esc(r.severity) }, { t: 'Status', r: r => esc(r.status) }], d.items,
          { empty: 'Kein Incident verknüpft' }) + '</div>');
  };

  VIEWS['forensics-search'] = async function () {
    const q = S.filters.frn_q || '';
    const path = '/api/forensics/search?q=' + encodeURIComponent(q) + '&limit=100';
    const searchBox = '<div class="panel"><h2>Suche</h2><div class="row-actions">' +
      '<input id="frn-q" type="search" value="' + esc(q) + '" placeholder="Mindestens zwei Zeichen">' +
      '<button class="btn primary small" type="button" data-frn="search">Suchen</button></div></div>';
    await frnRender('Forensic Search',
      'Suche über Fälle, Beweismittel, Artefakte, Befunde und Timeline – mindestens zwei Zeichen.',
      [], q.length >= 2 ? [path] : [],
      (...values) => {
        if (q.length < 2) return frnNote('Bitte einen Suchbegriff mit mindestens zwei Zeichen eingeben.');
        const d = values[0];
        return '<div class="grid two">' + ['cases', 'evidence', 'artifacts', 'findings', 'timeline'].map(key =>
          '<section class="panel"><h2>' + esc(key) + '</h2>' +
          table([{ t: 'Treffer', r: r => esc(r.title || r.value || r.detail || r.evidence_uid || r.case_uid || JSON.stringify(r).slice(0, 80)) },
                 { t: 'Status/Typ', r: r => esc(r.status || r.hash_status || r.artifact_type || r.kind || r.source_type || '') }],
            d[key] || [], { empty: 'Keine Treffer' }) + '</section>').join('') + '</div>';
      });
    const content = $('#frn-content');
    if (content) content.insertAdjacentHTML('afterbegin', searchBox);
  };

  VIEWS['forensics-reports'] = async function () {
    const actions = can('forensics.report.manage') ? ['<button class="btn primary small" type="button" data-frn="create-report">Bericht erstellen</button>'] : [];
    return frnRender('Case Reports', 'Fallberichte aus Fall, Beweismittel, Beweiskette, Prüfungen, Befunden und Timeline.',
      actions, ['/api/forensics/reports?limit=200'],
      d => '<div class="panel"><h2>Berichte</h2>' +
        table([{ t: 'Bericht', r: r => esc(r.report_uid) }, { t: 'Fall', r: r => esc(r.case_uid || 'unbekannt') },
               { t: 'Format', r: r => esc(r.format) }, { t: 'Datei', r: r => esc(r.filename) },
               { t: 'Erstellt', r: r => esc(short(r.created_at)) },
               { t: 'Download', r: r => can('forensics.report.manage') ?
                 '<button class="btn ghost small" type="button" data-frn="download-report" data-id="' + esc(r.report_uid) + '">Herunterladen</button>' : '–' }],
          d.items, { empty: 'Keine Berichte erzeugt' }) + '</div>');
  };

  VIEWS['forensics-exports'] = async function () {
    const actions = can('forensics.report.manage') ? ['<button class="btn primary small" type="button" data-frn="create-export">Export erstellen</button>'] : [];
    return frnRender('Forensic Exports', 'Forensische Exporte mit Actor, Zeitpunkt und Begründung.',
      actions, ['/api/forensics/exports?limit=200'],
      d => '<div class="panel"><h2>Exporte</h2>' +
        table([{ t: 'Export', r: r => esc(r.export_uid) }, { t: 'Fall', r: r => esc(r.case_uid || 'unbekannt') },
               { t: 'Format', r: r => esc(r.format) }, { t: 'Erstellt', r: r => esc(short(r.created_at)) },
               { t: 'Download', r: r => can('forensics.report.manage') ?
                 '<button class="btn ghost small" type="button" data-frn="download-export" data-id="' + esc(r.export_uid) + '">Herunterladen</button>' : '–' }],
          d.items, { empty: 'Keine Exporte erzeugt' }) + '</div>');
  };

  VIEWS['forensics-audit'] = async function () {
    return frnRender('Forensics Audit', 'Forensikspezifische Auditkette zusätzlich zum zentralen audit_log.',
      [], ['/api/forensics/audit?limit=200'],
      d => '<div class="panel"><h2>Auditereignisse</h2>' +
        table([{ t: 'Aktion', r: r => esc(r.action) }, { t: 'Fall', r: r => esc(r.case_uid || 'unbekannt') },
               { t: 'Beweis', r: r => esc(r.evidence_uid || 'unbekannt') }, { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }, { t: 'Detail', r: r => '<div class="json-view">' + esc(String(r.detail).slice(0, 400)) + '</div>' }],
          d.items, { empty: 'Keine Auditereignisse' }) + '</div>');
  };

  VIEWS['forensics-settings'] = async function () {
    const actions = can('forensics.settings.manage') ? ['<button class="btn primary small" type="button" data-frn="save-settings">Einstellungen speichern</button>'] : [];
    return frnRender('Forensics Settings', 'Grenzwerte und zulässige Dateitypen; Hashalgorithmus ist fest SHA-256.',
      actions, ['/api/forensics/settings'],
      d => frnKpis([['Hashalgorithmus', d.hash_algorithm], ['Upload-Verzeichnis', d.upload_dir],
                    ['Erlaubte Typen', d.allowed_extensions.length]]) +
        '<div class="panel"><h2>Grenzwerte</h2>' +
        table([{ t: 'Schlüssel', r: r => esc(r.key) },
               { t: 'Wert', r: r => can('forensics.settings.manage') && /max_upload_bytes|max_evidence_per_case|retention_days/.test(r.key) ?
                 '<input type="number" data-frn-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' : esc(r.value) }],
          d.items, { empty: 'Keine Einstellungen' }) + '</div>');
  };

  async function handleFrnClick(el) {
    const act = el.dataset.frn;
    const id = el.dataset.id;
    try {
      if (act === 'case-detail') return await frnCaseDetail(id);
      if (act === 'search') {
        const input = $('#frn-q');
        const term = input ? input.value.trim() : '';
        if (term.length < 2) throw new Error('Suchbegriff muss mindestens zwei Zeichen enthalten');
        S.filters.frn_q = term;
        await route();
        return;
      }
      if (act === 'evidence-detail') return await frnEvidenceDetail(id);
      if (act === 'create-case') {
        const cases = await api(FRN_CASES());
        const incidents = await api('/api/incidents?limit=200');
        frnForm('Forensischen Fall eröffnen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'case_type', label: 'Typ', type: 'select', options: [['investigation', 'investigation'], ['malware', 'malware'], ['phishing', 'phishing'], ['intrusion', 'intrusion']] },
          { id: 'priority', label: 'Priorität', type: 'select', options: [['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          { id: 'incident_id', label: 'Incident', type: 'select', value: '', options: [['', 'kein Incident']].concat((incidents.items || []).map(i => [i.id, i.incident_uid + ' – ' + i.title])) },
          { id: 'lead', label: 'Fallleitung' }, frnReason()
        ], async p => api('/api/forensics/cases', { method: 'POST', body: JSON.stringify({
          title: p.title, description: p.description, case_type: p.case_type, priority: p.priority,
          incident_id: p.incident_id || null, lead: p.lead, reason: p.reason }) }));
      } else if (act === 'acquire') {
        const cases = await api(FRN_CASES());
        if (!cases.items.length) throw new Error('Zuerst einen forensischen Fall eröffnen');
        frnForm('Datensatz als Beweismittel erheben', [
          { id: 'case_uid', label: 'Fall', type: 'select', value: id || cases.items[0].case_uid,
            options: cases.items.map(c => [c.case_uid, c.case_uid + ' – ' + c.title]) },
          { id: 'source_type', label: 'Quelltyp', type: 'select', options: [['event', 'event'], ['alert', 'alert'], ['incident', 'incident'], ['audit', 'audit'], ['range_event', 'range_event']] },
          { id: 'source_ref', label: 'Quell-ID (UID)', required: true }, frnReason()
        ], async p => api('/api/forensics/cases/' + encodeURIComponent(p.case_uid) + '/acquire',
          { method: 'POST', body: JSON.stringify({ source_type: p.source_type, source_ref: p.source_ref, reason: p.reason }) }));
      } else if (act === 'upload') {
        const cases = await api(FRN_CASES());
        if (!cases.items.length) throw new Error('Zuerst einen forensischen Fall eröffnen');
        frnForm('Datei als Beweismittel sichern', [
          { id: 'case_uid', label: 'Fall', type: 'select', value: id || cases.items[0].case_uid,
            options: cases.items.map(c => [c.case_uid, c.case_uid + ' – ' + c.title]) }, frnReason()
        ], async p => {
          const file = $('#frn-file');
          if (!file || !file.files || !file.files[0]) throw new Error('Bitte eine Datei auswählen');
          const form = new FormData();
          form.append('file', file.files[0]);
          const url = '/api/forensics/cases/' + encodeURIComponent(p.case_uid) + '/upload?reason=' + encodeURIComponent(p.reason);
          return await api(url, { method: 'POST', body: form });
        }, true);
      } else if (act === 'verify') {
        frnForm('Integrität prüfen', [frnReason()], async p => api(
          '/api/forensics/evidence/' + encodeURIComponent(id) + '/verify',
          { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'verify-all') {
        frnForm('Alle Beweismittel prüfen', [frnReason()], async p => api('/api/forensics/evidence/verify-all',
          { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'transfer') {
        const evidence = await api('/api/forensics/evidence?limit=200');
        if (!evidence.items.length) throw new Error('Kein Beweismittel zur Übergabe vorhanden');
        frnForm('Beweismittel übergeben', [
          { id: 'evidence_uid', label: 'Beweismittel', type: 'select', value: id || evidence.items[0].evidence_uid,
            options: evidence.items.map(e => [e.evidence_uid, e.evidence_uid + ' – ' + e.title]) },
          { id: 'holder_to', label: 'Neuer Inhaber', required: true }, frnReason()
        ], async p => api('/api/forensics/evidence/' + encodeURIComponent(p.evidence_uid) + '/transfer',
          { method: 'POST', body: JSON.stringify({ holder_to: p.holder_to, reason: p.reason }) }));
      } else if (act === 'analyze') {
        const evidence = await api('/api/forensics/evidence?limit=200');
        if (!evidence.items.length) throw new Error('Zuerst Beweismittel erheben');
        frnForm('Forensische Analyse starten', [
          { id: 'evidence_uid', label: 'Beweismittel', type: 'select', value: id || evidence.items[0].evidence_uid,
            options: evidence.items.map(e => [e.evidence_uid, e.evidence_uid + ' – ' + e.title]) },
          { id: 'analysis_type', label: 'Analyse', type: 'select', options: ['metadata', 'indicators', 'strings', 'entropy', 'timeline', 'correlation'].map(t => [t, t]) },
          frnReason()
        ], async p => api('/api/forensics/analyses?evidence_uid=' + encodeURIComponent(p.evidence_uid),
          { method: 'POST', body: JSON.stringify({ analysis_type: p.analysis_type, reason: p.reason }) }));
      } else if (act === 'hold') {
        const cases = await api(FRN_CASES());
        if (!cases.items.length) throw new Error('Zuerst einen forensischen Fall eröffnen');
        const evidence = await api('/api/forensics/evidence?limit=200');
        frnForm('Aufbewahrungsverfügung erlassen', [
          { id: 'case_uid', label: 'Fall', type: 'select', value: cases.items[0].case_uid,
            options: cases.items.map(c => [c.case_uid, c.case_uid + ' – ' + c.title]) },
          { id: 'evidence_uid', label: 'Beweismittel', type: 'select', value: '',
            options: [['', 'gesamter Fall']].concat(evidence.items.map(e => [e.evidence_uid, e.evidence_uid + ' – ' + e.title])) },
          frnReason()
        ], async p => api('/api/forensics/cases/' + encodeURIComponent(p.case_uid) + '/holds',
          { method: 'POST', body: JSON.stringify({ evidence_uid: p.evidence_uid, reason: p.reason }) }));
      } else if (act === 'release-hold') {
        frnForm('Aufbewahrungsverfügung aufheben', [frnReason()], async p => api(
          '/api/forensics/holds/' + encodeURIComponent(id) + '/release',
          { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'create-report' || act === 'create-export') {
        const cases = await api(FRN_CASES());
        if (!cases.items.length) throw new Error('Zuerst einen forensischen Fall eröffnen');
        const isExport = act === 'create-export';
        frnForm(isExport ? 'Forensischen Export erstellen' : 'Fallbericht erstellen', [
          { id: 'case_uid', label: 'Fall', type: 'select', value: cases.items[0].case_uid,
            options: cases.items.map(c => [c.case_uid, c.case_uid + ' – ' + c.title]) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] }, frnReason()
        ], async p => api('/api/forensics/cases/' + encodeURIComponent(p.case_uid) + '/' + (isExport ? 'exports' : 'reports'),
          { method: 'POST', body: JSON.stringify({ format: p.format, reason: p.reason }) }));
      } else if (act === 'download-report') {
        download('/api/forensics/reports/' + encodeURIComponent(id) + '/download', id);
      } else if (act === 'download-export') {
        download('/api/forensics/exports/' + encodeURIComponent(id) + '/download', id);
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-frn-setting]').forEach(input => { updates[input.dataset.frnSetting] = Number(input.value); });
        frnForm('Einstellungen speichern', [frnReason()], async p => api('/api/forensics/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'rng-form') return;
    e.preventDefault();
    const payload = {};
    $$('#rng-form [data-rng-field]').forEach(field => { payload[field.dataset.rngField] = field.value.trim(); });
    const fn = S.rngSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.rngSubmit = null;
      toast('Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'frn-form') return;
    e.preventDefault();
    const payload = {};
    $$('#frn-form [data-frn-field]').forEach(field => { payload[field.dataset.frnField] = field.value.trim(); });
    const fn = S.frnSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.frnSubmit = null;
      toast('Forensische Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P18 – ASSET INTELLIGENCE / CMDB / EASM ----------

  function assHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function assRefresh() { return '<button class="btn ghost small" type="button" data-act="refresh">Aktualisieren</button>'; }
  function assKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1], k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function assBtn(uid, title) {
    return '<button class="btn ghost small" type="button" data-ass="item-detail" data-id="' +
      esc(uid) + '">' + esc(title || uid) + '</button>';
  }
  function assForm(title, fields, submitFn) {
    S.assSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-ass-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-ass-field="' + esc(f.id) + '" rows="3">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-ass-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="ass-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function assReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  async function assRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#ass-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#ass-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = assHead(title, sub, [assRefresh()].concat(actions || [])) +
      '<div id="ass-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function assItemDetail(uid) {
    try {
      const item = await api('/api/assets/items/' + encodeURIComponent(uid));
      openModal('<div class="modal-heading"><div><h2>' + esc(uid) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><h3>CI</h3><div class="json-view">' +
        esc(JSON.stringify({ item: item, vulnerabilities: item.vulnerabilities, risk: item.risk }, null, 2).slice(0, 6000)) +
        '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  function assStatus(v) {
    return '<span class="pill ' + esc(v == null ? 'unknown' : v) + '">' +
      esc(v == null ? 'unbekannt' : v) + '</span>';
  }
  function assDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }

  VIEWS['assets-dashboard'] = async function () {
    return assRender('Asset Intelligence Dashboard',
      'CMDB und EASM aus echten SOC-Tabellen; Discovery nur über lokale Daten oder explizite Importe.',
      can('assets.ci.manage') ? ['<button class="btn primary small" type="button" data-ass="sync-assets">Assets synchronisieren</button>'] : [],
      ['/api/assets/overview', '/api/assets/items?limit=10', '/api/assets/gaps?limit=10'],
      (d, items, gaps) => assKpis([
        ['Configuration Items', d.ci_total, 'verifiziert: ' + d.ci_verified],
        ['unverifizierte CIs', d.ci_unverified, 'explizit gekennzeichnet'],
        ['Abhängigkeiten', d.relations], ['Discovery-Quellen', d.sources, 'verifiziert: ' + d.sources_verified],
        ['Discovery-Funde', d.discovered], ['Exposures', d.exposures, 'verifiziert: ' + d.exposures_verified],
        ['lokale Assets', d.local_assets], ['Schwachstellen', d.local_vulnerabilities],
        ['Netzwerkverbindungen', d.local_network_connections], ['Lücken', d.gaps]]) +
        '<div class="grid two"><section class="panel"><h2>CMDB Auszug</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid) }, { t: 'Typ', r: r => esc(r.ci_type) },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') }, { t: 'Status', r: r => assStatus(r.status) }],
          items.items, { empty: 'Keine CIs – Assets synchronisieren' }) + '</section>' +
        '<section class="panel"><h2>Lücken</h2>' +
        table([{ t: 'CI', r: r => esc(r.ci_uid) }, { t: 'Fehlt', r: r => esc(r.missing.join(', ')) }],
          gaps.items, { empty: 'Keine Lücken ausgewiesen' }) + '</section></div>');
  };

  VIEWS['assets-cmdb'] = async function () {
    const actions = [];
    if (can('assets.ci.manage')) actions.push('<button class="btn primary small" type="button" data-ass="create-ci">CI anlegen</button>');
    return assRender('Configuration Items', 'CMDB mit Herkunft, Verifikationsstatus, Attributen und echten Verknüpfungen.',
      actions, ['/api/assets/items?limit=200'],
      d => '<div class="panel"><h2>CMDB (' + esc(d.total) + ')</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid, r.ci_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'Typ', r: r => esc(r.ci_type) }, { t: 'IP', r: r => esc(r.ip || 'unbekannt') },
               { t: 'Owner', r: r => esc(r.owner) }, { t: 'Kritikalität', r: r => assStatus(r.criticality) },
               { t: 'Quelle', r: r => esc(r.source) },
               { t: 'verifiziert', r: r => assStatus(r.verified ? 'verified' : 'unverified') },
               { t: 'Aktionen', r: r => can('assets.ci.manage') ?
                 '<button class="btn ghost small" type="button" data-ass="update-ci" data-id="' + esc(r.ci_uid) + '">Bearbeiten</button>' : '–' }],
          d.items, { empty: 'Keine Configuration Items' }) + '</div>');
  };

  VIEWS['assets-sync'] = async function () {
    return assRender('Asset Sync', 'Übernimmt vorhandene Assets aus assets in die CMDB – ohne Netzwerkzugriff und ohne Erfindung.',
      can('assets.ci.manage') ? ['<button class="btn primary small" type="button" data-ass="sync-assets">Jetzt synchronisieren</button>'] : [],
      ['/api/assets/overview', '/api/assets/changes?limit=20'],
      (d, changes) => assKpis([['assets', d.local_assets], ['CIs', d.ci_total],
        ['verifiziert', d.ci_verified], ['Änderungen', changes.items.length]]) +
        '<div class="panel"><h2>Letzte Änderungen</h2>' +
        table([{ t: 'CI', r: r => esc(r.ci_uid) }, { t: 'Aktion', r: r => esc(r.action) },
               { t: 'Feld', r: r => esc(r.field) }, { t: 'alt', r: r => esc(r.old_value) },
               { t: 'neu', r: r => esc(r.new_value) }, { t: 'Grund', r: r => esc(r.reason) }],
          changes.items, { empty: 'Keine Änderungen' }) + '</div>');
  };

  VIEWS['assets-relations'] = async function () {
    const actions = [];
    if (can('assets.relation.manage')) actions.push('<button class="btn primary small" type="button" data-ass="add-relation">Abhängigkeit hinzufügen</button>');
    return assRender('CI Dependencies', 'Abhängigkeiten mit Typ, Kritikalität und Zyklusprüfung.',
      actions, ['/api/assets/relations?limit=200'],
      d => '<div class="panel"><h2>Abhängigkeiten</h2>' +
        table([{ t: 'Von', r: r => assBtn(r.from_uid) }, { t: 'Nach', r: r => assBtn(r.to_uid) },
               { t: 'Typ', r: r => esc(r.relation_type) }, { t: 'Kritikalität', r: r => assStatus(r.criticality) },
               { t: 'Beschreibung', r: r => esc(r.description) },
               { t: 'Aktion', r: r => can('assets.relation.manage') ?
                 '<button class="btn ghost small danger" type="button" data-ass="del-relation" data-id="' + esc(r.relation_uid) + '">Löschen</button>' : '–' }],
          d.items, { empty: 'Keine Abhängigkeiten gepflegt' }) + '</div>');
  };

  VIEWS['assets-service-map'] = async function () {
    return assRender('Service Map', 'Knoten und Kanten ausschließlich aus gepflegten CMDB-Daten.',
      [], ['/api/assets/service-map'],
      d => '<div class="grid two"><section class="panel"><h2>Knoten (' + esc(d.nodes.length) + ')</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'Typ', r: r => esc(r.ci_type) }, { t: 'Kritikalität', r: r => assStatus(r.criticality) }],
          d.nodes, { empty: 'Keine Knoten' }) + '</section><section class="panel"><h2>Kanten (' + esc(d.edges.length) + ')</h2>' +
        table([{ t: 'Von', r: r => esc(r.from_uid) }, { t: 'Nach', r: r => esc(r.to_uid) },
               { t: 'Typ', r: r => esc(r.relation_type) }], d.edges, { empty: 'Keine Kanten' }) +
        '</section></div><div class="cmd-note">' + esc(d.note) + '</div>');
  };

  VIEWS['assets-changes'] = async function () {
    return assRender('Change History', 'Jede CMDB-Änderung mit altem und neuem Wert, Actor, Zeit und Begründung.',
      [], ['/api/assets/changes?limit=200'],
      d => '<div class="panel"><h2>Änderungen</h2>' +
        table([{ t: 'CI', r: r => esc(r.ci_uid) }, { t: 'Aktion', r: r => esc(r.action) },
               { t: 'Feld', r: r => esc(r.field) }, { t: 'alt', r: r => esc(r.old_value) },
               { t: 'neu', r: r => esc(r.new_value) }, { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }, { t: 'Grund', r: r => esc(r.reason) }],
          d.items, { empty: 'Keine Änderungen' }) + '</div>');
  };

  VIEWS['assets-sources'] = async function () {
    const actions = [];
    if (can('assets.discovery.manage')) actions.push('<button class="btn primary small" type="button" data-ass="create-source">Quelle anlegen</button>');
    return assRender('Discovery Sources', 'Quellen sind vorbereitet, standardmäßig deaktiviert und nicht verifiziert. Keine Outbound-Verbindungen.',
      actions, ['/api/assets/sources'],
      d => '<div class="panel"><h2>Quellen</h2>' +
        table([{ t: 'Quelle', r: r => esc(r.source_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'Typ', r: r => esc(r.kind) }, { t: 'Endpoint', r: r => esc(r.endpoint || 'kein aktiver Zugriff') },
               { t: 'Status', r: r => assStatus(r.status) }, { t: 'Funde', r: r => esc(r.discovered) },
               { t: 'letzter Import', r: r => esc(short(r.last_import_at)) },
               { t: 'Hinweis', r: r => esc(r.note) }], d.items, { empty: 'Keine Quelle vorbereitet' }) + '</div>');
  };

  VIEWS['assets-discovered'] = async function () {
    return assRender('Discovered Assets', 'Importierte Funde aus nicht vertrauenswürdigen Daten; ohne externe Verifikation immer unverifiziert.',
      [], ['/api/assets/discovered?limit=200'],
      d => '<div class="panel"><h2>Funde (' + esc(d.total) + ')</h2>' +
        table([{ t: 'Fund', r: r => esc(r.discovery_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') }, { t: 'Typ', r: r => esc(r.ci_type) },
               { t: 'OS', r: r => esc(r.os) }, { t: 'Ports', r: r => esc((r.ports || []).join(', ') || 'unbekannt') },
               { t: 'Quelle', r: r => esc(r.source_uid) }, { t: 'Beleg', r: r => esc(r.evidence || 'keiner') }],
          d.items, { empty: 'Keine Funde importiert' }) + '</div>');
  };

  VIEWS['assets-imports'] = async function () {
    const actions = [];
    if (can('assets.discovery.manage')) actions.push('<button class="btn primary small" type="button" data-ass="import-records">Import durchführen</button>');
    return assRender('Untrusted Imports', 'JSON-Import wird validiert, nie ausgeführt und nie als verifiziert markiert.',
      actions, ['/api/assets/scans?limit=100', '/api/assets/sources'],
      (scans, sources) => '<div class="panel"><h2>Importläufe</h2>' +
        table([{ t: 'Scan', r: r => esc(r.scan_uid) }, { t: 'Quelle', r: r => esc(r.source_uid || 'lokal') },
               { t: 'Art', r: r => esc(r.kind) }, { t: 'Ergebnis', r: r => '<div class="json-view">' + esc(r.result) + '</div>' },
               { t: 'Actor', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)) }],
          scans.items, { empty: 'Keine Importläufe' }) + '</div><div class="cmd-note">' +
          esc(sources.items.length + ' vorbereitete Quellen; keine ausgehenden Scans') + '</div>');
  };

  VIEWS['assets-exposures'] = async function () {
    const actions = [];
    if (can('assets.reconcile')) actions.push('<button class="btn primary small" type="button" data-ass="refresh-exposures">Exposures ableiten</button>');
    return assRender('EASM Exposures', 'Abgeleitet aus echten Schwachstellen, Netzwerkverbindungen und Events; Importfunde bleiben unverifiziert.',
      actions, ['/api/assets/exposures?limit=200'],
      d => '<div class="panel"><h2>Exposures</h2>' +
        table([{ t: 'Exposition', r: r => esc(r.kind) }, { t: 'Wert', r: r => esc(r.value) },
               { t: 'CI', r: r => esc(r.ci_uid || 'nicht zugeordnet') }, { t: 'Schwere', r: r => assStatus(r.severity) },
               { t: 'Quelle', r: r => esc(r.source) }, { t: 'Beleg', r: r => esc(r.evidence) },
               { t: 'verifiziert', r: r => assStatus(r.verified ? 'verified' : 'unverified') }],
          d.items, { empty: 'Keine Exposures abgeleitet' }) + '</div>');
  };

  VIEWS['assets-vulnerabilities'] = async function () {
    return assRender('Vulnerability Correlation', 'Schwachstellen aus P8, verknüpft mit CMDB und Assets.',
      [], ['/api/assets/vulnerabilities?limit=200'],
      d => '<div class="panel"><h2>Schwachstellen</h2>' +
        table([{ t: 'CVE', r: r => esc(r.cve) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'CVSS', r: r => esc(r.cvss) }, { t: 'Asset', r: r => esc(r.asset_name || r.asset_id) },
               { t: 'CI', r: r => esc(r.ci_uid || 'nicht zugeordnet') }, { t: 'Status', r: r => assStatus(r.patch_status) }],
          d.items, { empty: 'Keine Schwachstellen vorhanden' }) + '</div>');
  };

  VIEWS['assets-network'] = async function () {
    return assRender('Network Dependencies', 'Echte Netzwerkverbindungen aus network_connections mit CMDB-Zuordnung.',
      [], ['/api/assets/network?limit=200'],
      d => '<div class="panel"><h2>Verbindungen</h2>' +
        table([{ t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Quelle', r: r => esc(r.src_ip) },
               { t: 'Ziel', r: r => esc(r.dst_ip) }, { t: 'Port', r: r => esc(r.dst_port || 'unbekannt') },
               { t: 'Asset', r: r => esc(r.asset_name || r.asset_id || 'unbekannt') },
               { t: 'verdächtig', r: r => assStatus(r.suspicious ? 'high' : 'info') }],
          d.items, { empty: 'Keine Netzwerkverbindungen' }) + '</div>');
  };

  VIEWS['assets-risk'] = async function () {
    return assRender('Risk Correlation', 'Risikoprofile aus P11, nach Asset und Configuration Item korreliert.',
      [], ['/api/assets/risk?limit=200'],
      d => '<div class="panel"><h2>Risikoprofile</h2>' +
        table([{ t: 'Asset', r: r => esc(r.asset_name || r.asset_id) }, { t: 'CI', r: r => esc(r.ci_uid || 'nicht zugeordnet') },
               { t: 'Score', r: r => esc(r.risk_score) }, { t: 'Level', r: r => assStatus(r.risk_level) },
               { t: 'Datenqualität', r: r => esc(r.data_quality) }, { t: 'Zeit', r: r => esc(short(r.ts)) }],
          d.items, { empty: 'Keine Risikoprofile' }) + '</div>');
  };

  VIEWS['assets-reconciliation'] = async function () {
    const actions = [];
    if (can('assets.reconcile')) actions.push('<button class="btn primary small" type="button" data-ass="reconcile">Abgleich ausführen</button>');
    return assRender('CMDB Reconciliation', ' Gleiche IP oder gleicher Name gelten als Treffer; ohne Treffer bleibt der Fund unmatched.',
      actions, ['/api/assets/gaps?limit=200', '/api/assets/discovered?limit=200'],
      (gaps, discovered) => assKpis([['Lücken', gaps.items.length],
        ['unmatched Funde', gaps.unmatched_discoveries.length], ['Discovery-Funde', discovered.total]]) +
        '<div class="grid two"><section class="panel"><h2>Unmatched</h2>' +
        table([{ t: 'Fund', r: r => esc(r.discovery_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') },
               { t: 'Aktion', r: r => can('assets.reconcile') ?
                 '<button class="btn ghost small" type="button" data-ass="adopt" data-id="' + esc(r.discovery_uid) + '">Übernehmen</button>' : '–' }],
          gaps.unmatched_discoveries, { empty: 'Keine unmatched Funde' }) + '</section>' +
        '<section class="panel"><h2>CMDB-Lücken</h2>' +
        table([{ t: 'CI', r: r => esc(r.ci_uid) }, { t: 'Fehlt', r: r => esc(r.missing.join(', ')) }],
          gaps.items, { empty: 'Keine Lücken' }) + '</section></div>');
  };

  VIEWS['assets-gaps'] = async function () {
    return assRender('Coverage Gaps', 'Explizit ausgewiesene unbekannte Felder und fehlende Beziehungen – keine stillen Platzhalter.',
      [], ['/api/assets/gaps?limit=200'],
      d => '<div class="panel"><h2>Lücken</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid) }, { t: 'Fehlt', r: r => esc(r.missing.join(', ')) },
               { t: 'verifiziert', r: r => assStatus(r.verified ? 'verified' : 'unverified') }],
          d.items, { empty: 'Keine Lücken' }) + '</div>');
  };

  VIEWS['assets-scans'] = async function () {
    return assRender('Import Runs', 'Jeder nicht vertrauenswürdige Import wird als Scan-Eintrag mit Actor und Ergebnis protokolliert.',
      [], ['/api/assets/scans?limit=200'],
      d => '<div class="panel"><h2>Läufe</h2>' +
        table([{ t: 'Scan', r: r => esc(r.scan_uid) }, { t: 'Art', r: r => esc(r.kind) },
               { t: 'Eingabe', r: r => '<div class="json-view">' + esc(r.input) + '</div>' },
               { t: 'Ergebnis', r: r => '<div class="json-view">' + esc(r.result) + '</div>' },
               { t: 'Actor', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)) }],
          d.items, { empty: 'Keine Läufe' }) + '</div>');
  };

  VIEWS['assets-adoption'] = async function () {
    return assRender('Discovery Adoption', 'Übernommene Funde bleiben unverifiziert, bis echte Belege vorliegen.',
      [], ['/api/assets/items?limit=200', '/api/assets/discovered?limit=200'],
      (items, discovered) => assKpis([['CIs aus Import', items.items.filter(x => x.source === 'untrusted_import').length],
        ['Funde', discovered.total], ['unverifizierte CIs', items.items.filter(x => !x.verified).length]]) +
        '<div class="panel"><h2>Importierte CIs</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'Quelle', r: r => esc(r.source_ref) }, { t: 'verifiziert', r: r => assStatus(r.verified ? 'verified' : 'unverified') }],
          items.items.filter(x => x.source === 'untrusted_import'),
          { empty: 'Keine Funde übernommen' }) + '</div>');
  };

  VIEWS['assets-reports'] = async function () {
    const actions = can('assets.export') ? ['<button class="btn primary small" type="button" data-ass="report">Bericht erstellen</button>'] : [];
    return assRender('Asset Reports', 'Berichte aus CMDB, Exposures und Lücken; Exporte mit RBAC und Audit.',
      actions, ['/api/assets/items?limit=1'],
      items => '<div class="panel"><h2>Berichtsobjekte</h2>' +
        table([{ t: 'CI', r: r => assBtn(r.ci_uid) }, { t: 'Name', r: r => esc(r.name) },
               { t: 'Aktion', r: r => can('assets.export') ?
                 '<button class="btn ghost small" type="button" data-ass="export" data-id="' + esc(r.ci_uid) + '">Export</button>' : '–' }],
          items.items, { empty: 'Kein CI als Berichtsobjekt vorhanden' }) + '</div>');
  };

  VIEWS['assets-audit'] = async function () {
    return assRender('Asset Audit', 'Asset-spezifische Kette zusätzlich zum zentralen audit_log – Actor, Aktion, Grund und alt/neu.',
      [], ['/api/assets/audit', '/api/audit?limit=200&action=assets'],
      (own, central) => '<div class="grid two"><section class="panel"><h2>Asset Audit</h2>' +
        table([{ t: 'Aktion', r: r => esc(r.action) }, { t: 'CI', r: r => esc(r.ci_uid || 'system') },
               { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Details', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }], own.items, { empty: 'Keine Asset-Audits' }) +
        '</section><section class="panel"><h2>Zentraler Audit Trail</h2>' +
        table([{ t: 'Aktion', r: r => esc(r.action) }, { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Objekt', r: r => esc(r.entity_id) },
               { t: 'Zeit', r: r => esc(short(r.ts)) }], central.items, { empty: 'Keine zentralen Einträge' }) +
        '</section></div>');
  };

  VIEWS['assets-settings'] = async function () {
    const actions = can('assets.settings.manage') ? ['<button class="btn primary small" type="button" data-ass="save-settings">Einstellungen speichern</button>'] : [];
    return assRender('Asset Settings', 'Grenzwerte für CMDB und Import; ausgehende Scans bleiben dauerhaft deaktiviert.',
      actions, ['/api/assets/settings'],
      d => assKpis([['Outbound', d.outbound_allowed ? 'erlaubt' : 'deaktiviert'], ['Hinweis', d.note]]) +
        '<div class="panel"><h2>Grenzwerte</h2>' +
        table([{ t: 'Schlüssel', r: r => esc(r.key) },
               { t: 'Wert', r: r => can('assets.settings.manage') && /max_ci|max_import_records|retention_days/.test(r.key) ?
                 '<input type="number" data-ass-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' : esc(r.value) }],
          d.items, { empty: 'Keine Einstellungen' }) + '</div>');
  };

  async function handleAssClick(el) {
    const act = el.dataset.ass;
    const id = el.dataset.id;
    try {
      if (act === 'item-detail') return await assItemDetail(id);
      if (act === 'create-ci' || act === 'update-ci') {
        let current = {};
        if (act === 'update-ci') current = await api('/api/assets/items/' + encodeURIComponent(id));
        assForm(act === 'create-ci' ? 'Configuration Item anlegen' : 'CI bearbeiten', [
          { id: 'name', label: 'Name', value: current.name, required: true },
          { id: 'ci_type', label: 'Typ', value: current.ci_type || 'unknown' },
          { id: 'ip', label: 'IP', value: current.ip },
          { id: 'environment', label: 'Umgebung', value: current.environment || 'unbekannt' },
          { id: 'owner', label: 'Owner', value: current.owner || 'unbekannt' },
          { id: 'criticality', label: 'Kritikalität', type: 'select', value: current.criticality || 'unknown',
            options: [['unknown', 'unbekannt'], ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          { id: 'status', label: 'Status', type: 'select', value: current.status || 'unknown',
            options: [['unknown', 'unbekannt'], ['active', 'active'], ['inactive', 'inactive'], ['retired', 'retired']] },
          { id: 'attributes_json', label: 'Attribute (JSON)', type: 'textarea',
            value: JSON.stringify(current.attributes || {}, null, 2) }, assReason()
        ], async p => {
          const attributes = JSON.parse(p.attributes_json || '{}');
          if (act === 'create-ci') return api('/api/assets/items', { method: 'POST', body: JSON.stringify({
            name: p.name, ci_type: p.ci_type, ip: p.ip, environment: p.environment, owner: p.owner,
            criticality: p.criticality, status: p.status, attributes: attributes, reason: p.reason }) });
          const updates = { name: p.name, ci_type: p.ci_type, ip: p.ip, environment: p.environment,
            owner: p.owner, criticality: p.criticality, status: p.status, attributes: attributes };
          return api('/api/assets/items/' + encodeURIComponent(id), { method: 'PATCH',
            body: JSON.stringify({ updates: updates, reason: p.reason }) });
        });
      } else if (act === 'sync-assets' || act === 'refresh-exposures' || act === 'reconcile') {
        const path = act === 'sync-assets' ? '/api/assets/sync-assets' :
          act === 'refresh-exposures' ? '/api/assets/exposures/refresh' : '/api/assets/reconciliation';
        assForm(act === 'sync-assets' ? 'Assets synchronisieren' : act === 'refresh-exposures' ?
          'Exposures aus echten Daten ableiten' : 'CMDB-Abgleich ausführen', [assReason()],
          async p => api(path, { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'add-relation') {
        const items = await api('/api/assets/items?limit=200');
        if (items.items.length < 2) throw new Error('Mindestens zwei CIs erforderlich');
        assForm('Abhängigkeit hinzufügen', [
          { id: 'from_uid', label: 'Von', type: 'select', value: id || items.items[0].ci_uid,
            options: items.items.map(x => [x.ci_uid, x.name]) },
          { id: 'to_uid', label: 'Nach', type: 'select', value: items.items[1].ci_uid,
            options: items.items.map(x => [x.ci_uid, x.name]) },
          { id: 'relation_type', label: 'Typ', required: true },
          { id: 'criticality', label: 'Kritikalität', type: 'select', options: [['unknown', 'unbekannt'], ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          { id: 'description', label: 'Beschreibung' }, assReason()
        ], async p => api('/api/assets/relations', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'del-relation') {
        assForm('Abhängigkeit löschen', [assReason()], async p => api(
          '/api/assets/relations/' + encodeURIComponent(id), { method: 'DELETE',
            body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'create-source') {
        assForm('Discovery-Quelle vorbereiten', [
          { id: 'name', label: 'Name', required: true },
          { id: 'kind', label: 'Typ', type: 'select', options: [['import', 'import'], ['manual', 'manual'], ['local_tables', 'local_tables']] },
          { id: 'endpoint', label: 'Endpoint (inaktiv, nur Dokumentation)' }, assReason()
        ], async p => api('/api/assets/sources', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'import-records') {
        const sources = await api('/api/assets/sources');
        if (!sources.items.length) throw new Error('Zuerst eine Quelle vorbereiten');
        assForm('Nicht vertrauenswürdige Importe übernehmen', [
          { id: 'source_uid', label: 'Quelle', type: 'select', value: sources.items[0].source_uid,
            options: sources.items.map(s => [s.source_uid, s.name]) },
          { id: 'records_json', label: 'Datensätze (JSON-Liste)', type: 'textarea', required: true,
            value: '[{"name":"range-asset-1","ip":"192.0.2.30","ci_type":"server","ports":[443],"evidence":"PHASE18 Import"}]' },
          assReason()
        ], async p => api('/api/assets/sources/' + encodeURIComponent(p.source_uid) + '/import',
          { method: 'POST', body: JSON.stringify({ records: JSON.parse(p.records_json), reason: p.reason }) }));
      } else if (act === 'adopt') {
        assForm('Fund als CI übernehmen', [assReason()], async p => api(
          '/api/assets/discovered/' + encodeURIComponent(id) + '/adopt',
          { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'report' || act === 'export') {
        const items = await api('/api/assets/items?limit=200');
        if (!items.items.length) throw new Error('Kein CI für einen Bericht vorhanden');
        assForm(act === 'report' ? 'Asset-Bericht erstellen' : 'Asset-Export erstellen', [
          { id: 'ci_uid', label: 'CI', type: 'select', value: id || items.items[0].ci_uid,
            options: items.items.map(x => [x.ci_uid, x.name]) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] }, assReason()
        ], async p => assDownload('/api/assets/items/' + encodeURIComponent(p.ci_uid) +
          (act === 'report' ? '/report' : '/export'), { format: p.format, reason: p.reason },
          p.ci_uid + '.' + p.format));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-ass-setting]').forEach(input => { updates[input.dataset.assSetting] = Number(input.value); });
        assForm('Einstellungen speichern', [assReason()], async p => api('/api/assets/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }


  document.addEventListener('submit', async e => {
    if (e.target.id !== 'ass-form') return;
    e.preventDefault();
    const payload = {};
    $$('#ass-form [data-ass-field]').forEach(field => { payload[field.dataset.assField] = field.value.trim(); });
    const fn = S.assSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.assSubmit = null;
      toast('Asset-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P19 – IDENTITY INTELLIGENCE & ACCESS SECURITY ----------

  function idnHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function idnRefresh() { return '<button class="btn ghost small" type="button" data-act="refresh">Aktualisieren</button>'; }
  function idnKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1], k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function idnBtn(id, title) {
    return '<button class="btn ghost small" type="button" data-idn="identity-detail" data-id="' +
      esc(id) + '">' + esc(title) + '</button>';
  }
  function idnPill(value) {
    const key = String(value == null ? 'unbekannt' : value);
    return '<span class="pill ' + esc(key) + '">' + esc(key) + '</span>';
  }
  function idnForm(title, fields, submitFn) {
    S.idnSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-idn-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-idn-field="' + esc(f.id) + '" rows="3">' + esc(value) + '</textarea>';
      } else if (f.type === 'number') {
        input = '<input type="number" data-idn-field="' + esc(f.id) + '" value="' + esc(value) + '">';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-idn-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="idn-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function idnReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  async function idnRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#idn-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#idn-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = idnHead(title, sub, [idnRefresh()].concat(actions || [])) +
      '<div id="idn-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function idnIdentityDetail(id) {
    try {
      const d = await api('/api/identity/identities/' + encodeURIComponent(id));
      openModal('<div class="modal-heading"><div><h2>' + esc(d.username) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><h3>Identity</h3><div class="json-view">' +
        esc(JSON.stringify({ identity: d, note: 'Keine Passwort-, MFA-, Session- oder Geheimniswerte' }, null, 2).slice(0, 7000)) +
        '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  function idnDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }
  function idnRisk(r) {
    return '<span class="pill ' + (r === 'critical' || r === 'high' ? 'mismatch' :
      r === 'medium' ? 'missing' : 'good') + '">' + esc(r || 'unbekannt') + '</span>';
  }

  VIEWS['identity-dashboard'] = async function () {
    const actions = [];
    if (can('identity.review.manage')) {
      actions.push('<button class="btn primary small" type="button" data-idn="refresh">Analyse aktualisieren</button>');
      actions.push('<button class="btn small" type="button" data-idn="sync-links">Systeme abgleichen</button>');
    }
    return idnRender('Identity Intelligence Dashboard',
      'Identitäten, Berechtigungen, Anmeldungen, Systeme und Risiken aus P3/P4/P11/P18 – ohne Kontenänderungen.',
      actions, ['/api/identity/overview', '/api/identity/identities?limit=10', '/api/identity/findings?limit=10'],
      (d, users, findings) => idnKpis([
        ['Identitäten', d.users_total, 'aktiv: ' + d.users_active],
        ['Rollen', d.roles], ['Berechtigungen', d.permissions_catalog],
        ['Privilegiert', d.privileged_users], ['MFA-Lücke', d.mfa_required_gap],
        ['aktive Sessions', d.active_sessions], ['Logins 24h', d.logins_24h],
        ['Systeme', d.systems, 'unverifiziert: ' + d.unverified_systems],
        ['Geheimnisse', d.secrets_tracked, 'nur Metadaten'],
        ['offene Findings', d.findings_open], ['Reviews', d.reviews_open],
        ['hohes Risiko', d.high_risk_identities]]) +
        '<div class="grid two"><section class="panel"><h2>Identitäten</h2>' +
        table([{ t: 'Benutzer', r: r => idnBtn(r.id, r.username) }, { t: 'Rolle', r: r => esc(r.role) },
               { t: 'Risiko', r: r => idnRisk(r.risk_level) }, { t: 'MFA', r: r => idnPill(r.mfa_enabled ? 'enabled' : 'disabled') }],
          users.items, { empty: 'Keine Identitäten' }) + '</section>' +
        '<section class="panel"><h2>Findings</h2>' +
        table([{ t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => idnPill(r.severity) },
               { t: 'Benutzer', r: r => esc(r.username) }, { t: 'Status', r: r => idnPill(r.status) }],
          findings.items, { empty: 'Keine Findings' }) + '</section></div>' +
        '<div class="cmd-note">' + esc(d.note || 'P19 ändert keine Konten, MFA oder Berechtigungen') + '</div>');
  };

  VIEWS['identity-inventory'] = async function () {
    return idnRender('Identity Inventory', 'Schreibgeschützte Ansicht der P3-Benutzer inklusive abgeleitetem Risiko.',
      [], ['/api/identity/identities?limit=500'],
      d => '<div class="panel"><h2>Identitäten (' + esc(d.total) + ')</h2>' +
        table([{ t: 'Benutzer', r: r => idnBtn(r.id, r.username) }, { t: 'Name', r: r => esc(r.full_name) },
               { t: 'Rolle', r: r => esc(r.role) }, { t: 'Status', r: r => idnPill(r.status) },
               { t: 'MFA', r: r => idnPill(r.mfa_required && !r.mfa_enabled ? 'mfa_gap' : r.mfa_enabled ? 'enabled' : 'disabled') },
               { t: 'Letzter Login', r: r => esc(short(r.last_login)) },
               { t: 'Risiko', r: r => idnRisk(r.risk_level) }, { t: 'Score', r: r => esc(r.risk_score) }],
          d.items, { empty: 'Keine Identitäten' }) + '</div>');
  };

  VIEWS['role-catalog'] = async function () {
    return idnRender('Role Catalog', 'Rollen aus iam_catalog und P3-Rollentabelle, mit kritischen Rechten.',
      [], ['/api/identity/roles'],
      d => '<div class="panel"><h2>Rollen</h2>' +
        table([{ t: 'Rolle', r: r => esc(r.role_key) }, { t: 'Label', r: r => esc(r.label) },
               { t: 'Berechtigungen', r: r => esc(r.permissions) },
               { t: 'kritisch', r: r => esc(r.critical_permissions) },
               { t: 'Benutzer', r: r => esc(r.users) }, { t: 'Systemrolle', r: r => idnPill(r.system_role ? 'true' : 'false') }],
          d.items, { empty: 'Keine Rollen' }) + '</div>');
  };

  VIEWS['permission-catalog'] = async function () {
    return idnRender('Permission Catalog', 'Zentraler Berechtigungskatalog; P19 vergibt keine Rechte.',
      [], ['/api/identity/permissions?limit=500'],
      d => '<div class="panel"><h2>Berechtigungen (' + esc(d.total) + ')</h2>' +
        table([{ t: 'Berechtigung', r: r => esc(r.permission) }, { t: 'Beschreibung', r: r => esc(r.label) },
               { t: 'kritisch', r: r => idnPill(r.critical ? 'high' : 'false') },
               { t: 'Rollen', r: r => esc(r.roles) }], d.items, { empty: 'Keine Berechtigungen' }) + '</div>');
  };

  VIEWS['effective-access'] = async function () {
    const users = await api('/api/identity/identities?limit=500');
    const first = users.items[0];
    let d = null;
    if (first) d = await api('/api/identity/effective-access?user_id=' + encodeURIComponent(first.id));
    const all = users.items;
    const load = async (id) => {
      if (!id) return;
      const data = await api('/api/identity/effective-access?user_id=' + encodeURIComponent(id));
      const node = $('#idn-content');
      if (node) node.innerHTML = '<div class="panel"><h2>Effective Access: ' + esc(data.username) + '</h2>' +
        '<div class="json-view">' + esc(JSON.stringify(data, null, 2).slice(0, 12000)) + '</div></div>';
    };
    $('#main').innerHTML = idnHead('Effective Access',
      'Rollen plus direkte Allow/Deny-Regeln; nur Lesen – keine Rechterteilung.', [idnRefresh()]) +
      '<div class="row-actions"><select id="idn-user-select">' + all.map(u =>
        '<option value="' + esc(u.id) + '">' + esc(u.username) + '</option>').join('') +
      '</select><button class="btn primary small" type="button" data-idn="effective-access">Anzeigen</button></div>' +
      '<div id="idn-content">' + (d ? '<div class="panel"><h2>Effective Access: ' + esc(d.username) +
        '</h2><div class="json-view">' + esc(JSON.stringify(d, null, 2).slice(0, 12000)) +
        '</div></div>' : loading()) + '</div>';
    S.idnEffective = load;
  };

  VIEWS['privileged-access'] = async function () {
    return idnRender('Privileged Access', 'Konten mit kritischen Berechtigungen, inklusive Risiko und Begründungsbedarf.',
      [], ['/api/identity/privileged'],
      d => '<div class="panel"><h2>Privilegierte Identitäten</h2>' +
        table([{ t: 'Benutzer', r: r => idnBtn(r.user_id, r.username) }, { t: 'Rolle', r: r => esc(r.role) },
               { t: 'Risiko', r: r => idnRisk(r.risk) },
               { t: 'kritische Rechte', r: r => '<div class="json-view">' + esc((r.critical_permissions || []).join('\n')) + '</div>' }],
          d.items, { empty: 'Keine privilegierten Identitäten' }) + '</div>');
  };

  VIEWS['mfa-posture'] = async function () {
    return idnRender('MFA Posture', 'MFA-Status ohne Secret-Werte; P19 aktiviert und deaktiviert nichts.',
      [], ['/api/identity/mfa-posture'],
      d => '<div class="panel"><h2>MFA-Status</h2>' +
        table([{ t: 'Benutzer', r: r => idnBtn(r.user_id, r.username) }, { t: 'Rolle', r: r => esc(r.role) },
               { t: 'MFA aktiv', r: r => idnPill(r.mfa_enabled ? 'enabled' : 'disabled') },
               { t: 'MFA erforderlich', r: r => idnPill(r.mfa_required ? 'true' : 'false') },
               { t: 'Status', r: r => idnPill(r.posture) }, { t: 'Secret', r: r => esc(r.secret) },
               { t: 'Hinweis', r: r => esc(r.note) }], d.items, { empty: 'Keine MFA-Daten' }) + '</div>');
  };

  VIEWS['session-monitor'] = async function () {
    return idnRender('Session Monitor', 'Sessions mit maskiertem JTI und ohne CSRF-Hash.',
      [], ['/api/identity/sessions?active_only=true&limit=200'],
      d => '<div class="panel"><h2>Aktive Sessions</h2>' +
        table([{ t: 'JTI', r: r => esc(r.jti) }, { t: 'Benutzer', r: r => esc(r.username || 'unbekannt') },
               { t: 'Erstellt', r: r => esc(short(r.created_at)) }, { t: 'Ablauf', r: r => esc(short(r.expires_at)) },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') }, { t: 'Scope', r: r => esc(r.scope) },
               { t: 'Zuletzt gesehen', r: r => esc(short(r.last_seen_at)) }],
          d.items, { empty: 'Keine aktiven Sessions' }) + '</div>');
  };

  VIEWS['login-activity'] = async function () {
    return idnRender('Login Activity', 'Anmeldungen aus P3; Begründungen werden redigiert.',
      [], ['/api/identity/logins?limit=200'],
      d => '<div class="panel"><h2>Anmeldungen</h2>' +
        table([{ t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Benutzer', r: r => esc(r.username) },
               { t: 'Ergebnis', r: r => idnPill(r.result) }, { t: 'Methode', r: r => esc(r.method || 'unbekannt') },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') },
               { t: 'Grund', r: r => esc(r.failure_reason || '–') }], d.items, { empty: 'Keine Anmeldungen' }) + '</div>');
  };

  VIEWS['auth-events'] = async function () {
    return idnRender('Auth Events', 'Authentifizierungsereignisse mit redigierten Metadaten.',
      [], ['/api/identity/auth-events?limit=200'],
      d => '<div class="panel"><h2>Auth Events</h2>' +
        table([{ t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Typ', r: r => esc(r.event_type) },
               { t: 'Ergebnis', r: r => idnPill(r.result) }, { t: 'Benutzer', r: r => esc(r.username) },
               { t: 'IP', r: r => esc(r.ip || 'unbekannt') },
               { t: 'Beschreibung', r: r => esc(r.description || '–') },
               { t: 'Metadata', r: r => esc(r.metadata || '[REDACTED]') }], d.items, { empty: 'Keine Auth Events' }) + '</div>');
  };

  VIEWS['identity-systems'] = async function () {
    const actions = can('identity.review.manage') ?
      ['<button class="btn primary small" type="button" data-idn="create-link">System verknüpfen</button>',
       '<button class="btn small" type="button" data-idn="sync-links">Aus Anmeldungen ableiten</button>'] : [];
    return idnRender('Identity Systems', 'Verknüpfungen zu Assets und CMDB; automatische Treffer sind verifiziert, manuelle nicht.',
      actions, ['/api/identity/links?limit=200'],
      d => '<div class="panel"><h2>Systemzugriffe</h2>' +
        table([{ t: 'Benutzer', r: r => esc(r.username || r.user_id) }, { t: 'Typ', r: r => esc(r.system_type) },
               { t: 'Referenz', r: r => esc(r.system_ref) }, { t: 'Name', r: r => esc(r.system_name) },
               { t: 'Zugriff', r: r => esc(r.access_level) }, { t: 'Quelle', r: r => esc(r.source) },
               { t: 'Beleg', r: r => esc(r.evidence) },
               { t: 'verifiziert', r: r => idnPill(r.verified ? 'verified' : 'unverified') }],
          d.items, { empty: 'Keine Systemverknüpfungen' }) + '</div>');
  };

  VIEWS['access-dependencies'] = async function () {
    const actions = can('identity.review.manage') ?
      ['<button class="btn primary small" type="button" data-idn="create-dependency">Abhängigkeit anlegen</button>'] : [];
    return idnRender('Access Dependencies', 'Eigene Abhängigkeiten und CMDB-Kanten aus P18.',
      actions, ['/api/identity/dependencies?limit=200'],
      d => '<div class="panel"><h2>Abhängigkeiten</h2>' +
        table([{ t: 'Quelle', r: r => esc(r.source) }, { t: 'Von', r: r => esc(r.from_ref) },
               { t: 'Nach', r: r => esc(r.to_ref) }, { t: 'Typ', r: r => esc(r.relation_type) },
               { t: 'Kritikalität', r: r => idnPill(r.criticality) },
               { t: 'Aktion', r: r => r.source === 'identity' && can('identity.review.manage') ?
                 '<button class="btn ghost small danger" type="button" data-idn="del-dependency" data-id="' +
                 esc(r.dependency_uid) + '">Löschen</button>' : '–' }], d.items, { empty: 'Keine Abhängigkeiten' }) + '</div>');
  };

  VIEWS['secrets-inventory'] = async function () {
    return idnRender('Secrets Inventory', 'Nur Metadaten zu Tokens und Zugangsdaten; keine Klartextwerte oder Hashes.',
      [], ['/api/identity/secrets?limit=200'],
      d => '<div class="panel"><h2>Geheimnisse</h2>' +
        table([{ t: 'ID', r: r => esc(r.secret_uid) }, { t: 'Typ', r: r => esc(r.kind) },
               { t: 'Label', r: r => esc(r.label) }, { t: 'Owner', r: r => esc(r.owner) },
               { t: 'Quelle', r: r => esc(r.source_id) }, { t: 'Alter', r: r => esc(r.age_days == null ? 'unbekannt' : r.age_days + ' Tage') },
               { t: 'Rotation', r: r => idnPill(r.rotation_state) }, { t: 'Wert', r: r => esc(r.value) }],
          d.items, { empty: 'Keine Geheimnis-Metadaten' }) + '</div><div class="cmd-note">' + esc(d.note) + '</div>');
  };

  VIEWS['secret-rotation'] = async function () {
    return idnRender('Secret Rotation', 'Auswertung veralteter Geheimnisse; Rotation erfolgt nicht durch P19.',
      [], ['/api/identity/rotation?limit=200'],
      d => idnKpis([['aktive Geheimnisse', d.items.length], ['veraltet', d.stale]]) +
        '<div class="panel"><h2>Rotationsstatus</h2>' +
        table([{ t: 'ID', r: r => esc(r.secret_uid) }, { t: 'Label', r: r => esc(r.label) },
               { t: 'Erstellt', r: r => esc(short(r.created_at)) },
               { t: 'Zuletzt genutzt', r: r => esc(short(r.last_used_at)) },
               { t: 'Status', r: r => idnPill(r.rotation_state) }], d.items, { empty: 'Keine Geheimnisse' }) +
        '</div><div class="cmd-note">' + esc(d.note) + '</div>');
  };

  VIEWS['dormant-accounts'] = async function () {
    return idnRender('Dormant Accounts', 'Konten ohne aktuellen Login; unbekannte Zeitpunkte werden explizit ausgewiesen.',
      [], ['/api/identity/dormant?limit=200'],
      d => '<div class="panel"><h2>Inaktive Konten (Grenze ' + esc(d.threshold_days) + ' Tage)</h2>' +
        table([{ t: 'Benutzer', r: r => idnBtn(r.user_id, r.username) }, { t: 'Rolle', r: r => esc(r.role) },
               { t: 'Status', r: r => idnPill(r.status) }, { t: 'Letzter Login', r: r => esc(short(r.last_login)) },
               { t: 'Tage', r: r => r.days == null ? 'unbekannt' : esc(r.days) },
               { t: 'Klasse', r: r => idnPill(r.classification) }], d.items, { empty: 'Keine inaktiven Konten' }) + '</div>');
  };

  VIEWS['risk-scoring'] = async function () {
    return idnRender('Risk Scoring', 'Nachvollziehbare Risiko-Snapshots mit Faktoren aus echten P3/P4-Daten.',
      [], ['/api/identity/risk-snapshots?limit=200', '/api/identity/snapshots?limit=20'],
      (risk, snapshots) => '<div class="grid two"><section class="panel"><h2>Risiko-Snapshots</h2>' +
        table([{ t: 'Benutzer', r: r => esc(r.username) }, { t: 'Score', r: r => esc(r.risk_score) },
               { t: 'Level', r: r => idnRisk(r.risk_level) },
               { t: 'Faktoren', r: r => '<div class="json-view">' + esc(r.factors) + '</div>' },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }], risk.items, { empty: 'Keine Risiko-Snapshots' }) +
        '</section><section class="panel"><h2>Identity-Snapshots</h2>' +
        table([{ t: 'Benutzer', r: r => esc(r.username) }, { t: 'Risiko', r: r => esc(r.risk_level) },
               { t: 'Datenqualität', r: r => esc(r.data_quality) }], snapshots.items,
          { empty: 'Keine Identity-Snapshots' }) + '</section></div>');
  };

  VIEWS['identity-findings'] = async function () {
    const actions = can('identity.review.manage') ?
      ['<button class="btn primary small" type="button" data-idn="refresh">Findings neu berechnen</button>'] : [];
    return idnRender('Identity Findings', 'Regelbasierte Findings; das Schließen dokumentiert nur die Entscheidung.',
      actions, ['/api/identity/findings?limit=200'],
      d => '<div class="panel"><h2>Findings</h2>' +
        table([{ t: 'Finding', r: r => esc(r.finding_uid) }, { t: 'Kategorie', r: r => esc(r.category) },
               { t: 'Schwere', r: r => idnPill(r.severity) }, { t: 'Benutzer', r: r => esc(r.username) },
               { t: 'Titel', r: r => esc(r.title) }, { t: 'Beleg', r: r => esc(r.evidence) },
               { t: 'Status', r: r => idnPill(r.status) },
               { t: 'Aktion', r: r => can('identity.review.manage') && r.status !== 'closed' ?
                 '<button class="btn ghost small" type="button" data-idn="resolve-finding" data-id="' +
                 esc(r.finding_uid) + '">Entscheiden</button>' : '–' }], d.items, { empty: 'Keine Findings' }) + '</div>');
  };

  VIEWS['access-reviews'] = async function () {
    const actions = can('identity.review.manage') ?
      ['<button class="btn primary small" type="button" data-idn="create-review">Review starten</button>'] : [];
    return idnRender('Access Reviews', 'Reviews und Entscheidungen; propose_revoke erzeugt nur eine Empfehlung.',
      actions, ['/api/identity/reviews?limit=100', '/api/identity/reviews/items?limit=500',
                '/api/identity/recommendations?limit=200'],
      (reviews, items, recommendations) => '<div class="grid two"><section class="panel"><h2>Reviews</h2>' +
        table([{ t: 'Review', r: r => esc(r.review_uid) }, { t: 'Titel', r: r => esc(r.title) },
               { t: 'Scope', r: r => esc(r.scope) }, { t: 'Status', r: r => idnPill(r.status) },
               { t: 'Einträge', r: r => esc(r.items_total) }, { t: 'offen', r: r => esc(r.items_pending) },
               { t: 'Aktionen', r: r => r.status === 'open' && can('identity.review.manage') ?
                 '<button class="btn primary small" type="button" data-idn="decide-review" data-id="' +
                 esc(r.review_uid) + '">Entscheiden</button>' +
                 '<button class="btn ghost small" type="button" data-idn="close-review" data-id="' +
                 esc(r.review_uid) + '">Abschließen</button>' : '–' }], reviews.items, { empty: 'Keine Reviews' }) +
        '</section><section class="panel"><h2>Empfehlungen</h2>' +
        table([{ t: 'Empfehlung', r: r => esc(r.recommendation_uid) }, { t: 'Aktion', r: r => esc(r.action) },
               { t: 'Benutzer-ID', r: r => esc(r.user_id) }, { t: 'Status', r: r => idnPill(r.status) },
               { t: 'Begründung', r: r => esc(r.rationale) },
               { t: 'Aktion', r: r => can('identity.review.manage') && r.status === 'proposed' ?
                 '<button class="btn ghost small" type="button" data-idn="decide-recommendation" data-id="' +
                 esc(r.recommendation_uid) + '">Entscheiden</button>' : '–' }],
          recommendations.items, { empty: 'Keine Empfehlungen' }) + '</section></div>' +
        '<div class="panel"><h2>Review-Einträge (' + esc(items.items.length) + ')</h2>' +
        table([{ t: 'Eintrag', r: r => esc(r.review_item_uid) }, { t: 'Benutzer', r: r => esc(r.username) },
               { t: 'Rolle', r: r => esc(r.role) }, { t: 'Entscheidung', r: r => idnPill(r.decision) },
               { t: 'Prüfer', r: r => esc(r.reviewer || '–') }], items.items, { empty: 'Keine Einträge' }) + '</div>');
  };

  VIEWS['identity-audit'] = async function () {
    return idnRender('Identity Audit', 'Identity-Kette zusätzlich zum zentralen audit_log – ohne Geheimniswerte.',
      can('identity.export') ? ['<button class="btn primary small" type="button" data-idn="report">Bericht erstellen</button>'] : [],
      ['/api/identity/audit', '/api/audit?limit=200&action=identity'],
      (own, central) => '<div class="grid two"><section class="panel"><h2>Identity Audit</h2>' +
        table([{ t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.object_uid || 'system') },
               { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Details', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' },
               { t: 'Zeit', r: r => esc(short(r.created_at)) }], own.items, { empty: 'Keine Identity-Audits' }) +
        '</section><section class="panel"><h2>Zentraler Audit Trail</h2>' +
        table([{ t: 'Aktion', r: r => esc(r.action) }, { t: 'Actor', r: r => esc(r.actor) },
               { t: 'Objekt', r: r => esc(r.entity_id) },
               { t: 'Zeit', r: r => esc(short(r.ts)) }], central.items, { empty: 'Keine zentralen Einträge' }) +
        '</section></div>');
  };

  VIEWS['identity-settings'] = async function () {
    const actions = can('identity.settings.manage') ?
      ['<button class="btn primary small" type="button" data-idn="save-settings">Einstellungen speichern</button>'] : [];
    return idnRender('Identity Settings', 'Grenzwerte für Analyse und Reviews; Kontenänderungen bleiben dauerhaft deaktiviert.',
      actions, ['/api/identity/settings'],
      d => idnKpis([['Kontenänderungen', d.account_changes_allowed ? 'erlaubt' : 'deaktiviert'],
                    ['Hinweis', d.note]]) +
        '<div class="panel"><h2>Grenzwerte</h2>' +
        table([{ t: 'Schlüssel', r: r => esc(r.key) },
               { t: 'Wert', r: r => can('identity.settings.manage') && /dormant_days|secret_stale_days|review_days|risk_high/.test(r.key) ?
                 '<input type="number" data-idn-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' : esc(r.value) }],
          d.items, { empty: 'Keine Einstellungen' }) + '</div>');
  };

  async function handleIdnClick(el) {
    const act = el.dataset.idn;
    const id = el.dataset.id;
    try {
      if (act === 'identity-detail') return await idnIdentityDetail(id);
      if (act === 'refresh' || act === 'sync-links') {
        const path = act === 'refresh' ? '/api/identity/refresh' : '/api/identity/links/sync';
        idnForm(act === 'refresh' ? 'Identity-Analyse aktualisieren' : 'Systemverknüpfungen ableiten',
          [idnReason()], async p => api(path, { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'effective-access') {
        await S.idnEffective($('#idn-user-select') ? $('#idn-user-select').value : '');
      } else if (act === 'create-link') {
        const users = await api('/api/identity/identities?limit=500');
        if (!users.items.length) throw new Error('Keine Identität vorhanden');
        idnForm('System verknüpfen', [
          { id: 'user_id', label: 'Benutzer', type: 'select', value: users.items[0].id,
            options: users.items.map(u => [u.id, u.username]) },
          { id: 'system_type', label: 'Systemtyp', type: 'select',
            options: [['asset', 'asset'], ['ci', 'ci'], ['system', 'system']] },
          { id: 'system_ref', label: 'Referenz', required: true },
          { id: 'access_level', label: 'Zugriffs niveau' },
          { id: 'evidence', label: 'Beleg', type: 'textarea' }, idnReason()
        ], async p => api('/api/identity/links', { method: 'POST', body: JSON.stringify({
          user_id: Number(p.user_id), system_type: p.system_type, system_ref: p.system_ref,
          access_level: p.access_level, evidence: p.evidence, reason: p.reason }) }));
      } else if (act === 'create-dependency') {
        idnForm('Abhängigkeit anlegen', [
          { id: 'from_type', label: 'Von Typ', required: true, value: 'user' },
          { id: 'from_ref', label: 'Von Referenz', required: true },
          { id: 'to_type', label: 'Nach Typ', required: true, value: 'ci' },
          { id: 'to_ref', label: 'Nach Referenz', required: true },
          { id: 'relation_type', label: 'Beziehung', required: true, value: 'accesses' },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: [['unknown', 'unbekannt'], ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          { id: 'description', label: 'Beschreibung' }, idnReason()
        ], async p => api('/api/identity/dependencies', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'del-dependency') {
        idnForm('Abhängigkeit löschen', [idnReason()], async p => api(
          '/api/identity/dependencies/' + encodeURIComponent(id), { method: 'DELETE',
            body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'resolve-finding') {
        idnForm('Finding entscheiden', [
          { id: 'status', label: 'Status', type: 'select', options: [['acknowledged', 'acknowledged'], ['closed', 'closed']] },
          idnReason()
        ], async p => api('/api/identity/findings/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'create-review') {
        idnForm('Access Review starten', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'scope', label: 'Scope', type: 'select', value: 'all',
            options: [['all', 'alle'], ['active', 'aktiv'], ['inactive', 'inaktiv'],
                      ['privileged', 'privilegiert'], ['mfa_gap', 'MFA-Lücke']] },
          { id: 'owner', label: 'Verantwortlich', value: 'unbekannt' },
          { id: 'due_date', label: 'Fällig bis (ISO)' }, idnReason()
        ], async p => api('/api/identity/reviews', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'decide-review') {
        const items = await api('/api/identity/reviews/items?review_uid=' + encodeURIComponent(id) + '&limit=500');
        const pending = items.items.filter(x => x.decision === 'pending');
        if (!pending.length) throw new Error('Keine offenen Review-Einträge');
        idnForm('Review-Eintrag entscheiden', [
          { id: 'review_item_uid', label: 'Eintrag', type: 'select', value: pending[0].review_item_uid,
            options: pending.map(x => [x.review_item_uid, x.username + ' (' + x.role + ')']) },
          { id: 'decision', label: 'Entscheidung', type: 'select',
            options: [['keep', 'keep'], ['escalate', 'escalate'], ['propose_revoke', 'propose_revoke']] },
          idnReason()
        ], async p => api('/api/identity/reviews/items/' + encodeURIComponent(p.review_item_uid),
          { method: 'PATCH', body: JSON.stringify({ decision: p.decision, reason: p.reason }) }));
      } else if (act === 'close-review') {
        idnForm('Review abschließen', [idnReason()], async p => api(
          '/api/identity/reviews/' + encodeURIComponent(id) + '/close',
          { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'decide-recommendation') {
        idnForm('Empfehlung entscheiden', [
          { id: 'decision', label: 'Entscheidung', type: 'select', options: [['accepted', 'accepted'], ['rejected', 'rejected']] },
          idnReason()
        ], async p => api('/api/identity/recommendations/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ decision: p.decision, reason: p.reason }) }));
      } else if (act === 'report') {
        const users = await api('/api/identity/identities?limit=500');
        if (!users.items.length) throw new Error('Kein Benutzer für einen Bericht vorhanden');
        idnForm('Identity-Bericht erstellen', [
          { id: 'user_id', label: 'Benutzer', type: 'select', value: users.items[0].id,
            options: users.items.map(u => [u.id, u.username]) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] }, idnReason()
        ], async p => idnDownload('/api/identity/identities/' + encodeURIComponent(p.user_id) + '/report',
          { format: p.format, reason: p.reason }, 'PHASE19-identity.' + p.format));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-idn-setting]').forEach(input => { updates[input.dataset.idnSetting] = Number(input.value); });
        idnForm('Einstellungen speichern', [idnReason()], async p => api('/api/identity/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }


  // ---------- P20 – EMAIL SECURITY & PHISHING INTELLIGENCE ----------

  function emlHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function emlKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function emlPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    return '<span class="pill ' + esc(key) + '">' + esc(key) + '</span>';
  }
  function emlRisk(value) {
    const key = String(value || 'unbekannt');
    return '<span class="pill ' + (key === 'critical' || key === 'high' ? 'mismatch' :
      key === 'medium' ? 'missing' : 'good') + '">' + esc(key) + '</span>';
  }
  function emlBtn(uid, title) {
    return '<button class="btn ghost small" type="button" data-eml="message-detail" data-id="' +
      esc(uid) + '">' + esc(title) + '</button>';
  }
  function emlTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function emlForm(title, fields, submitFn) {
    S.emlSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-eml-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-eml-field="' + esc(f.id) + '" rows="4">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-eml-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="eml-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function emlReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  function emlRefresh() {
    return '<button class="btn ghost small" type="button" data-eml="refresh">Aktualisieren</button>';
  }
  async function emlRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#eml-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#eml-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    const refresh = can('email.analyze') ? [emlRefresh()] : [];
    $('#main').innerHTML = emlHead(title, sub, refresh.concat(actions || [])) +
      '<div id="eml-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function emlMessageDetail(uid) {
    try {
      const d = await api('/api/email/messages/' + encodeURIComponent(uid));
      const safe = { message_uid: d.message_uid, received_at: d.received_at, subject: d.subject,
        sender: d.sender, sender_domain: d.sender_domain, recipients: d.recipients,
        classification: d.classification, risk_score: d.risk_score, risk_level: d.risk_level,
        body_text: d.body_text, headers: d.headers, attachments: d.attachments, urls: d.urls,
        findings: d.findings, identity_links: d.identity_links, activity: d.activity,
        ioc_matches: d.ioc_matches, injections: d.injections, event: d.event, alerts: d.alerts,
        responses: d.responses, note: 'HTML wurde zu Text reduziert; Geheimnisse sind maskiert' };
      openModal('<div class="modal-heading"><div><h2>' + esc(d.subject || d.message_uid) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><div class="json-view">' +
        esc(JSON.stringify(safe, null, 2).slice(0, 12000)) + '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  async function emlCampaignDetail(uid) {
    try {
      const d = await api('/api/email/campaigns/' + encodeURIComponent(uid) + '/messages');
      openModal('<div class="modal-heading"><div><h2>' + esc(uid) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail">' + emlTable([
          { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
          { t: 'Betreff', r: r => esc(r.subject) }, { t: 'Absenderdomäne', r: r => esc(r.sender_domain) },
          { t: 'Risiko', r: r => emlRisk(r.risk_level) }, { t: 'Zeit', r: r => esc(short(r.received_at)) }
        ], d.items, 'Keine Nachrichten in dieser Kampagne') + '</div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  function emlDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }
  function emlMessageOptions(messages) {
    return (messages.items || []).map(m => [m.message_uid, (m.subject || m.message_uid).slice(0, 80)]);
  }

  VIEWS['email-dashboard'] = async function () {
    const actions = can('email.message.ingest') ?
      ['<button class="btn primary small" type="button" data-eml="ingest">Nachricht aufnehmen</button>'] : [];
    return emlRender('Email Security Dashboard',
      'Lokale EML-/HTML-Analyse mit Korrelation zu P4, P7, P10, P18 und P19 – kein Postfachzugriff, kein URL-Abruf.',
      actions, ['/api/email/overview', '/api/email/messages?limit=10', '/api/email/findings?limit=10',
                '/api/email/injections?limit=10'],
      (d, messages, findings, injections) => emlKpis([
        ['Nachrichten', d.messages], ['Hohes Risiko', d.high_risk],
        ['Offene Findings', d.open_findings], ['Kampagnen', d.campaigns],
        ['URLs', d.urls, 'privat: ' + d.private_urls], ['Anhänge', d.attachments],
        ['Identitätsverknüpfungen', d.identity_links], ['Benutzeraktivitäten', d.activities],
        ['IOC-Treffer', d.ioc_matches], ['Prompt-Injections', d.injections],
        ['Ereignisse', d.events], ['Alerts', d.alerts], ['Response-Aktionen', d.responses]]) +
        '<div class="grid two"><section class="panel"><h2>Nachrichten</h2>' + emlTable([
          { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
          { t: 'Betreff', r: r => esc(r.subject) }, { t: 'Absender', r: r => esc(r.sender) },
          { t: 'Risiko', r: r => emlRisk(r.risk_level) },
          { t: 'Klasse', r: r => emlPill(r.classification) }], messages.items, 'Keine Nachrichten') +
        '</section><section class="panel"><h2>Findings</h2>' + emlTable([
          { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => emlPill(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => emlPill(r.status) }],
          findings.items, 'Keine Findings') + '</section></div>' +
        '<div class="grid two"><section class="panel"><h2>Entfernte Anweisungen</h2>' + emlTable([
          { t: 'Muster', r: r => esc(r.pattern) }, { t: 'Ausschnitt', r: r => esc(r.snippet) },
          { t: 'Aktion', r: r => esc(r.action) }], injections.items, 'Keine Injection-Muster') +
        '</section><section class="panel"><h2>Grenzen</h2><div class="notice">' +
        esc(d.note || 'URL-Fetch und externe Ingestion sind deaktiviert.') +
        '</div><div class="cmd-note">Letzte Ansicht: ' + esc(short(d.generated_at)) + '</div></section></div>');
  };

  VIEWS['email-messages'] = async function () {
    const actions = can('email.message.ingest') ?
      ['<button class="btn primary small" type="button" data-eml="ingest">Nachricht aufnehmen</button>'] : [];
    return emlRender('Message Inbox', 'Lokal aufgenommene Nachrichten mit Risiko, Klasse und Detection-Verknüpfung.',
      actions, ['/api/email/messages?limit=500'],
      d => '<div class="panel"><h2>Nachrichten (' + esc(d.total) + ')</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Empfangen', r: r => esc(short(r.received_at)) }, { t: 'Betreff', r: r => esc(r.subject) },
        { t: 'Absender', r: r => esc(r.sender) }, { t: 'Domäne', r: r => esc(r.sender_domain) },
        { t: 'Score', r: r => esc(r.risk_score) }, { t: 'Risiko', r: r => emlRisk(r.risk_level) },
        { t: 'Klasse', r: r => emlPill(r.classification) }, { t: 'Event', r: r => r.event_id ? esc(r.event_id) : '–' }],
        d.items, 'Keine Nachrichten') + '</div>');
  };

  VIEWS['email-headers'] = async function () {
    return emlRender('Header Analysis', 'Nur auffällige Header – Werte werden vor der Speicherung maskiert.',
      [], ['/api/email/headers?limit=500'],
      d => '<div class="panel"><h2>Auffällige Header</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Header', r: r => esc(r.header_name) }, { t: 'Wert', r: r => esc(r.header_value) },
        { t: 'Verdächtig', r: r => r.suspicious ? '<span class="ok">ja</span>' : 'nein' }],
        d.items, 'Keine auffälligen Header') + '</div>');
  };

  VIEWS['email-bodies'] = async function () {
    return emlRender('Safe Body Text', 'HTML wird ohne Ausführung zu Text reduziert; aktive Inhalte werden verworfen.',
      [], ['/api/email/bodies?limit=200'],
      d => '<div class="panel"><h2>Sichere Textkörper</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Betreff', r: r => esc(r.subject) }, { t: 'Absender', r: r => esc(r.sender) },
        { t: 'Text', r: r => '<div class="json-view">' + esc(String(r.body_text || '').slice(0, 300)) + '</div>' },
        { t: 'Hash', r: r => '<span class="mono">' + esc(String(r.body_hash || '').slice(0, 16)) + '</span>' },
        { t: 'Risiko', r: r => emlRisk(r.risk_level) }], d.items, 'Keine Textkörper') +
        '<div class="cmd-note">' + esc(d.note) + '</div></div>');
  };

  VIEWS['email-attachments'] = async function () {
    return emlRender('Attachments', 'Anhänge werden nur gehasht und klassifiziert – niemals gespeichert oder ausgeführt.',
      [], ['/api/email/attachments?limit=500'],
      d => '<div class="panel"><h2>Anhänge</h2>' + emlTable([
        { t: 'UID', r: r => esc(r.attachment_uid) },
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Dateiname', r: r => esc(r.filename) }, { t: 'Typ', r: r => esc(r.content_type) },
        { t: 'Größe', r: r => esc(r.size_bytes) }, { t: 'Flags', r: r => esc(r.flags) }],
        d.items, 'Keine Anhänge') + '</div>');
  };

  VIEWS['email-hashes'] = async function () {
    return emlRender('Attachment Hashes', 'Kanonischer SHA-256 über unveränderte Anhangsbytes ohne Dateiablage.',
      [], ['/api/email/hashes?limit=500'],
      d => '<div class="panel"><h2>Hash-Inventar</h2>' + emlTable([
        { t: 'Anhang', r: r => esc(r.attachment_uid) },
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Dateiname', r: r => esc(r.filename) },
        { t: 'SHA-256', r: r => '<span class="mono">' + esc(r.sha256) + '</span>' },
        { t: 'Größe', r: r => esc(r.size_bytes) }, { t: 'Flags', r: r => esc(r.flags) }],
        d.items, 'Keine Hashes') + '<div class="cmd-note">' + esc(d.note) + '</div></div>');
  };

  VIEWS['email-urls'] = async function () {
    return emlRender('Extracted URLs', 'Links aus Text und HTML werden nur normalisiert und bewertet, nie abgerufen.',
      [], ['/api/email/urls?limit=500'],
      d => '<div class="panel"><h2>Extrahierte URLs</h2>' + emlTable([
        { t: 'UID', r: r => esc(r.url_uid) },
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'URL', r: r => '<span class="mono">' + esc(r.url) + '</span>' },
        { t: 'Host', r: r => esc(r.host) }, { t: 'Schema', r: r => esc(r.scheme) },
        { t: 'Privat', r: r => r.is_private ? '<span class="pill mismatch">ja</span>' : 'nein' },
        { t: 'Flags', r: r => esc(r.risk_flags) }, { t: 'Score', r: r => esc(r.risk_score) }],
        d.items, 'Keine URLs') + '</div>');
  };

  VIEWS['email-url-risk'] = async function () {
    return emlRender('URL Risk (no fetch)', 'SSRF-Schutz: private Ziele, IP-Literale, Shortener und blockierte Schemata.',
      [], ['/api/email/url-risk?limit=500'],
      d => '<div class="panel"><h2>Auffällige URL-Ziele</h2>' + emlTable([
        { t: 'URL', r: r => '<span class="mono">' + esc(r.url) + '</span>' },
        { t: 'Host', r: r => esc(r.host) }, { t: 'Privat', r: r => r.is_private ? 'ja' : 'nein' },
        { t: 'IP-Literal', r: r => r.is_ip_address ? 'ja' : 'nein' },
        { t: 'Flags', r: r => esc(r.risk_flags) }, { t: 'Score', r: r => esc(r.risk_score) }],
        d.items, 'Keine auffälligen URLs') + '<div class="notice">' + esc(d.note) + '</div></div>');
  };

  VIEWS['email-senders'] = async function () {
    return emlRender('Sender Intelligence', 'Absender und Domains mit Nachrichtenzahl, Zeitfenster und lokalem Status.',
      [], ['/api/email/senders?limit=500'],
      d => '<div class="panel"><h2>Absender</h2>' + emlTable([
        { t: 'Schlüssel', r: r => esc(r.sender_key) }, { t: 'Absender', r: r => esc(r.sender) },
        { t: 'Domäne', r: r => esc(r.domain) }, { t: 'Nachrichten', r: r => esc(r.messages) },
        { t: 'Zuletzt', r: r => esc(short(r.last_seen)) }, { t: 'Max Risiko', r: r => esc(r.max_risk) },
        { t: 'Reputation', r: r => emlPill(r.reputation) }], d.items, 'Keine Absender') + '</div>');
  };

  VIEWS['email-recipients'] = async function () {
    return emlRender('Recipient Intelligence', 'Empfänger mit lokaler Benutzerzuordnung aus P3/P19.',
      [], ['/api/email/recipients?limit=500'],
      d => '<div class="panel"><h2>Empfänger</h2>' + emlTable([
        { t: 'Adresse', r: r => esc(r.recipient) }, { t: 'Nachrichten', r: r => esc(r.messages) },
        { t: 'Zuletzt', r: r => esc(short(r.last_seen)) }, { t: 'Benutzer', r: r => esc(r.username || 'unbekannt') },
        { t: 'Quelle', r: r => esc(r.matched_source || 'unbekannt') }], d.items, 'Keine Empfänger') + '</div>');
  };

  VIEWS['email-identities'] = async function () {
    return emlRender('Identity Correlation', 'Nachrichten mit Benutzern und P19-Risiko korrelieren; keine Kontoänderungen.',
      [], ['/api/email/identities?limit=500'],
      d => '<div class="panel"><h2>Identitätsverknüpfungen</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Benutzer', r: r => esc(r.username) }, { t: 'Rolle', r: r => esc(r.role) },
        { t: 'Adresse', r: r => esc(r.address) }, { t: 'Quelle', r: r => esc(r.match_source) },
        { t: 'Konfidenz', r: r => esc(r.confidence) }, { t: 'P19-Risiko', r: r => emlRisk(r.risk_level) },
        { t: 'Score', r: r => esc(r.risk_score == null ? 'unbekannt' : r.risk_score) }],
        d.items, 'Keine Verknüpfungen') + '</div>');
  };

  VIEWS['email-activity'] = async function () {
    return emlRender('User Activity', 'Lokale Anmelde-, Auth- und Eventdaten im Zeitfenster der Nachricht.',
      [], ['/api/email/activity?limit=500'],
      d => '<div class="panel"><h2>Korrelierte Aktivität</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Quelle', r: r => esc(r.source_table) }, { t: 'Benutzer', r: r => esc(r.username || r.user_id || 'unbekannt') },
        { t: 'Typ', r: r => esc(r.event_type) }, { t: 'Zeit', r: r => esc(short(r.ts)) },
        { t: 'Detail', r: r => esc(r.detail) }], d.items, 'Keine Aktivität') + '</div>');
  };

  VIEWS['email-iocs'] = async function () {
    return emlRender('IOC Correlation', 'Beobachtete Werte und echte Treffer aus der vorhandenen P7-IOC-Datenbank.',
      [], ['/api/email/iocs?limit=500'],
      d => '<div class="grid two"><section class="panel"><h2>Treffer</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Typ', r: r => esc(r.ioc_type) }, { t: 'Wert', r: r => esc(r.value) },
        { t: 'Quelle', r: r => esc(r.source) }, { t: 'Konfidenz', r: r => esc(r.confidence) }],
        d.items, 'Keine Treffer') + '</section><section class="panel"><h2>Beobachtete Werte</h2>' + emlTable([
        { t: 'Typ', r: r => esc(r.ioc_type) }, { t: 'Wert', r: r => esc(r.value) },
        { t: 'Konfidenz', r: r => esc(r.confidence) }, { t: 'Status', r: r => esc(r.status) }],
        d.observed, 'Keine beobachteten Werte') + '</section></div>');
  };

  VIEWS['email-threat-intel'] = async function () {
    return emlRender('Local Threat Intel', 'Nur lokal gespeicherte Feeds und IOCs; P20 führt keine externen Abfragen aus.',
      [], ['/api/email/threat-intel?limit=500'],
      d => '<div class="grid two"><section class="panel"><h2>Feeds</h2>' + emlTable([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'Status', r: r => esc(r.status) }, { t: 'Letzter Sync', r: r => esc(short(r.last_sync)) },
        { t: 'Einträge', r: r => esc(r.count) }, { t: 'Fehler', r: r => esc(r.error || '–') }],
        d.feeds, 'Keine Feeds') + '</section><section class="panel"><h2>IOCs</h2>' + emlTable([
        { t: 'Typ', r: r => esc(r.type) }, { t: 'Wert', r: r => esc(r.value) },
        { t: 'Schwere', r: r => esc(r.severity) }, { t: 'Konfidenz', r: r => esc(r.confidence) },
        { t: 'Quelle', r: r => esc(r.source) }], d.iocs, 'Keine IOCs') +
        '<div class="cmd-note">' + esc(d.note) + '</div></section></div>');
  };

  VIEWS['email-detection'] = async function () {
    return emlRender('Detection & SOAR', 'Die bestehende P4-Engine und SOAR aus P10 werden genutzt – keine zweite Erkennung.',
      [], ['/api/email/detection?limit=500'],
      d => '<div class="grid two"><section class="panel"><h2>Regel</h2>' + emlTable([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Aktiv', r: r => r.enabled ? '<span class="ok">ja</span>' : 'nein' },
        { t: 'Bedingungen', r: r => '<div class="json-view">' + esc(r.conditions) + '</div>' },
        { t: 'Treffer', r: r => esc(r.hit_count) }], d.rules, 'Keine Regel') +
        '</section><section class="panel"><h2>Ausführungen</h2>' + emlTable([
        { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Treffer', r: r => r.matched ? 'ja' : 'nein' },
        { t: 'Detail', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' }],
        d.executions, 'Keine Ausführungen') + '</section></div>' +
        '<div class="grid two"><section class="panel"><h2>Alerts</h2>' + emlTable([
        { t: 'UID', r: r => esc(r.alert_uid) }, { t: 'Zeit', r: r => esc(short(r.ts)) },
        { t: 'Schwere', r: r => emlRisk(r.severity) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Titel', r: r => esc(r.title) }], d.alerts, 'Keine Alerts') +
        '</section><section class="panel"><h2>SOAR</h2>' + emlTable([
        { t: 'ID', r: r => esc(r.id) }, { t: 'Aktion', r: r => esc(r.action) },
        { t: 'Ziel', r: r => esc(r.target) }, { t: 'Status', r: r => esc(r.status) },
        { t: 'Detail', r: r => esc(r.detail) }], d.soar, 'Keine SOAR-Ausführungen') + '</section></div>');
  };

  VIEWS['email-events'] = async function () {
    return emlRender('Linked Events', 'Aus P20 erzeugte Ereignisse mit Alert- und Incident-Korrelation.',
      [], ['/api/email/events?limit=500'],
      d => '<div class="panel"><h2>Verknüpfte Ereignisse</h2>' + emlTable([
        { t: 'Event', r: r => esc(r.event_uid) }, { t: 'Zeit', r: r => esc(short(r.ts)) },
        { t: 'Schwere', r: r => emlRisk(r.severity) }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Status', r: r => esc(r.status) }, { t: 'Benutzer', r: r => esc(r.user_name || '–') },
        { t: 'Host/Domäne', r: r => esc(r.host_name || '–') },
        { t: 'Nachricht', r: r => r.message_uid ? emlBtn(r.message_uid, r.message_uid.slice(-12)) : '–' }],
        d.items, 'Keine Ereignisse') + '</div>');
  };

  VIEWS['email-findings'] = async function () {
    return emlRender('Phishing Findings', 'Begründete Befunde mit Statusverwaltung; jede Entscheidung wird auditiert.',
      [], ['/api/email/findings?limit=500'],
      d => '<div class="panel"><h2>Findings</h2>' + emlTable([
        { t: 'UID', r: r => esc(r.finding_uid) },
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => emlRisk(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Beleg', r: r => esc(r.evidence) },
        { t: 'Status', r: r => emlPill(r.status) },
        { t: 'Aktion', r: r => can('email.analyze') && r.status !== 'closed' ?
          '<button class="btn small" type="button" data-eml="finding-status" data-id="' +
          esc(r.finding_uid) + '">Entscheiden</button>' : '–' }], d.items, 'Keine Findings') + '</div>');
  };

  VIEWS['email-campaigns'] = async function () {
    return emlRender('Campaign Clustering', 'Gruppierung nach Absenderdomäne und URL-Host bzw. normalisiertem Betreff.',
      [], ['/api/email/campaigns?limit=500'],
      d => '<div class="panel"><h2>Kampagnen</h2>' + emlTable([
        { t: 'UID', r: r => '<button class="btn ghost small" type="button" data-eml="campaign-detail" data-id="' +
          esc(r.campaign_uid) + '">' + esc(r.campaign_uid.slice(-12)) + '</button>' },
        { t: 'Name', r: r => esc(r.name) }, { t: 'Domäne', r: r => esc(r.sender_domain || 'unbekannt') },
        { t: 'URL-Host', r: r => esc(r.url_host || 'unbekannt') },
        { t: 'Nachrichten', r: r => esc(r.message_count) }, { t: 'Konfidenz', r: r => esc(r.confidence) },
        { t: 'Status', r: r => emlPill(r.status) },
        { t: 'Aktion', r: r => can('email.campaign.manage') && r.status !== 'closed' ?
          '<button class="btn small" type="button" data-eml="campaign-status" data-id="' +
          esc(r.campaign_uid) + '">Status</button>' : '–' }], d.items, 'Keine Kampagnen') + '</div>');
  };

  VIEWS['email-response'] = async function () {
    const actions = can('email.response.manage') ?
      ['<button class="btn primary small" type="button" data-eml="create-response">Dry-Run vorbereiten</button>'] : [];
    return emlRender('Response Actions', 'Lokale Empfehlungen und Freigaben; keine Postfach-, Firewall- oder DNS-Änderung.',
      actions, ['/api/email/response-actions?limit=500', '/api/email/messages?limit=500'],
      (actionsData, messages) => '<div class="panel"><h2>Response-Aktionen</h2>' + emlTable([
        { t: 'UID', r: r => esc(r.action_uid) },
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Typ', r: r => esc(r.kind) }, { t: 'Ziel', r: r => esc(r.target || '–') },
        { t: 'Dry-Run', r: r => r.dry_run ? '<span class="ok">ja</span>' : 'nein' },
        { t: 'Status', r: r => emlPill(r.status) }, { t: 'Begründung', r: r => esc(r.reason) },
        { t: ' Freigabe', r: r => can('email.response.manage') && r.status === 'dry_run' ?
          '<button class="btn small" type="button" data-eml="approve-response" data-id="' +
          esc(r.action_uid) + '">Freigeben</button>' : esc(r.approved_by || '–') }],
        actionsData.items, 'Keine Response-Aktionen') +
        '<div class="notice">' + esc(messages.items.length ?
          'Freigaben werden nur dokumentiert; die Umsetzung erfolgt manuell durch berechtigte Operatoren.' :
          'Für Response-Aktionen ist mindestens eine Nachricht erforderlich.') + '</div></div>');
  };

  VIEWS['email-reports'] = async function () {
    const actions = can('email.export') ?
      ['<button class="btn primary small" type="button" data-eml="report">Bericht erstellen</button>'] : [];
    return emlRender('Email Reports', 'JSON- und CSV-Exporte einzelner Nachrichten inklusive Findings und Korrelationen.',
      actions, ['/api/email/messages?limit=500'],
      d => '<div class="panel"><h2>Berichtsbasis</h2>' + emlTable([
        { t: 'Nachricht', r: r => emlBtn(r.message_uid, r.message_uid.slice(-12)) },
        { t: 'Betreff', r: r => esc(r.subject) }, { t: 'Absender', r: r => esc(r.sender) },
        { t: 'Risiko', r: r => emlRisk(r.risk_level) }, { t: 'Klasse', r: r => emlPill(r.classification) }],
        d.items, 'Keine Nachrichten für einen Bericht') + '</div>');
  };

  VIEWS['email-audit'] = async function () {
    return emlRender('Email Audit', 'Eigene Audit-Kette zusätzlich zum zentralen audit_log – ohne Geheimniswerte.',
      [], ['/api/email/audit?limit=500'],
      d => '<div class="panel"><h2>Email Audit</h2>' + emlTable([
        { t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.object_uid || 'system') },
        { t: 'Actor', r: r => esc(r.actor) },
        { t: 'Details', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' },
        { t: 'Zeit', r: r => esc(short(r.created_at)) }], d.items, 'Keine Email-Audits') + '</div>');
  };

  VIEWS['email-settings'] = async function () {
    const actions = can('email.settings.manage') ?
      ['<button class="btn primary small" type="button" data-eml="save-settings">Einstellungen speichern</button>'] : [];
    return emlRender('Email Settings', 'Grenzwerte der lokalen Analyse; URL-Fetch, externe Ingestion und Anhangsausführung bleiben deaktiviert.',
      actions, ['/api/email/settings'],
      d => emlKpis([['URL-Fetch', d.url_fetch_enabled ? 'aktiv' : 'deaktiviert'],
                    ['Externe Ingestion', d.external_ingest_enabled ? 'aktiv' : 'deaktiviert'],
                    ['Anhangsausführung', d.attachment_execution_enabled ? 'aktiv' : 'deaktiviert']]) +
        '<div class="panel"><h2>Grenzwerte</h2>' + emlTable([
          { t: 'Schlüssel', r: r => esc(r.key) },
          { t: 'Wert', r: r => can('email.settings.manage') &&
            /max_bytes|max_chars|email.urls.max|email.attachments.max|max_items|risk.high/.test(r.key) ?
            '<input type="number" data-eml-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' :
            esc(r.value) }], d.items, 'Keine Einstellungen') +
        '<div class="cmd-note">' + esc(d.note) + '</div></div>');
  };

  async function handleEmlClick(el) {
    const act = el.dataset.eml;
    const id = el.dataset.id;
    try {
      if (act === 'refresh' || act === 'refresh-analysis') {
        if (act === 'refresh-analysis' && !can('email.analyze')) return;
        emlForm(act === 'refresh' ? 'Ansicht aktualisieren' : 'E-Mail-Analyse ausführen', [emlReason()],
          async p => api('/api/email/refresh', { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'message-detail') {
        return await emlMessageDetail(id);
      } else if (act === 'campaign-detail') {
        return await emlCampaignDetail(id);
      } else if (act === 'ingest') {
        emlForm('E-Mail-Nachricht lokal aufnehmen', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz' },
          { id: 'subject', label: 'Betreff' },
          { id: 'sender', label: 'Absender' },
          { id: 'body_text', label: 'Textkörper', type: 'textarea' },
          { id: 'body_html', label: 'HTML (nur Textextraktion)', type: 'textarea' },
          { id: 'raw_eml', label: 'EML-Rohdaten (optional)', type: 'textarea' }, emlReason()
        ], async p => api('/api/email/messages', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'finding-status') {
        emlForm('Finding entscheiden', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['acknowledged', 'acknowledged'], ['in_progress', 'in_progress'],
                      ['closed', 'closed'], ['false_positive', 'false_positive']] }, emlReason()
        ], async p => api('/api/email/findings/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'campaign-status') {
        emlForm('Kampagnenstatus ändern', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['open', 'open'], ['in_progress', 'in_progress'], ['closed', 'closed'],
                      ['false_positive', 'false_positive']] }, emlReason()
        ], async p => api('/api/email/campaigns/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'create-response') {
        const messages = await api('/api/email/messages?limit=500');
        if (!messages.items.length) throw new Error('Für Response ist keine Nachricht vorhanden');
        emlForm('Response-Dry-Run vorbereiten', [
          { id: 'message_uid', label: 'Nachricht', type: 'select',
            options: emlMessageOptions(messages) },
          { id: 'kind', label: 'Typ', type: 'select',
            options: [['quarantine_request', 'quarantine_request'],
                      ['sender_block_request', 'sender_block_request'],
                      ['url_block_request', 'url_block_request'],
                      ['awareness_followup', 'awareness_followup']] },
          { id: 'target', label: 'Ziel (optional)' }, emlReason()
        ], async p => api('/api/email/response-actions', { method: 'POST',
          body: JSON.stringify({ message_uid: p.message_uid, kind: p.kind, target: p.target,
                                 dry_run: true, reason: p.reason }) }));
      } else if (act === 'approve-response') {
        emlForm('Response-Freigabe dokumentieren', [emlReason()], async p =>
          api('/api/email/response-actions/' + encodeURIComponent(id) + '/approve', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'report') {
        const messages = await api('/api/email/messages?limit=500');
        if (!messages.items.length) throw new Error('Keine Nachricht für einen Bericht vorhanden');
        emlForm('E-Mail-Bericht erstellen', [
          { id: 'message_uid', label: 'Nachricht', type: 'select', options: emlMessageOptions(messages) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] },
          emlReason()
        ], async p => emlDownload('/api/email/messages/' + encodeURIComponent(p.message_uid) + '/report',
          { format: p.format, reason: p.reason }, 'PHASE20-email.' + p.format));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-eml-setting]').forEach(input => { updates[input.dataset.emlSetting] = Number(input.value); });
        emlForm('Einstellungen speichern', [emlReason()], async p => api('/api/email/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'eml-form') return;
    e.preventDefault();
    const payload = {};
    $$('#eml-form [data-eml-field]').forEach(field => { payload[field.dataset.emlField] = field.value.trim(); });
    const fn = S.emlSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.emlSubmit = null;
      toast('E-Mail-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P21 – WEB SECURITY & APPLICATION PROTECTION ----------

  function webHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function webKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function webPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    return '<span class="pill ' + esc(key) + '">' + esc(key) + '</span>';
  }
  function webRisk(value) {
    const key = String(value || 'unbekannt');
    return '<span class="pill ' + (key === 'critical' || key === 'high' ? 'mismatch' :
      key === 'medium' ? 'missing' : 'good') + '">' + esc(key) + '</span>';
  }
  function webBtn(uid, title) {
    return '<button class="btn ghost small" type="button" data-web="endpoint-detail" data-id="' +
      esc(uid) + '">' + esc(title) + '</button>';
  }
  function webTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function webForm(title, fields, submitFn) {
    S.webSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-web-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-web-field="' + esc(f.id) + '" rows="6">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-web-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="web-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function webReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  function webRefresh() {
    return '<button class="btn ghost small" type="button" data-web="refresh">Aktualisieren</button>';
  }
  async function webRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#web-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#web-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = webHead(title, sub, [webRefresh()].concat(actions || [])) +
      '<div id="web-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function webEndpointDetail(uid) {
    try {
      const d = await api('/api/web/endpoints/' + encodeURIComponent(uid));
      const safe = {
        endpoint_uid: d.endpoint_uid, method: d.method, path: d.path,
        auth_required: d.auth_required, risk_score: d.risk_score, risk_level: d.risk_level,
        parameters: d.parameters, findings: d.findings, vulnerabilities: d.vulnerabilities,
        iocs: d.iocs, assets: d.assets, identities: d.identities, events: d.events,
        responses: d.responses,
        note: 'Geheimniswerte sind redigiert; keine Ausführung von Schemaausdrücken'
      };
      openModal('<div class="modal-heading"><div><h2>' + esc(d.method + ' ' + d.path) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><div class="json-view">' +
        esc(JSON.stringify(safe, null, 2).slice(0, 12000)) + '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  function webDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }
  function webEndpointOptions(items) {
    return (items.items || []).map(e => [e.endpoint_uid,
      (e.method + ' ' + e.path).slice(0, 90)]);
  }

  VIEWS['web-dashboard'] = async function () {
    const actions = can('web.spec.import') ?
      ['<button class="btn primary small" type="button" data-web="import-spec">OpenAPI importieren</button>'] : [];
    return webRender('Web Security Dashboard',
      'Lokale, nicht vertrauenswürdige OpenAPI-Dokumente mit Korrelation zu P4, P7, P8, P10 und P18 – kein Abruf, kein Scannen.',
      actions, ['/api/web/overview', '/api/web/endpoints?limit=10', '/api/web/findings?limit=10',
                '/api/web/detection'],
      (d, endpoints, findings, detectionData) => webKpis([
        ['Spezifikationen', d.specs], ['Endpunkte', d.endpoints], ['Hohes Risiko', d.high_risk],
        ['Parameter', d.parameters], ['Redigierte Geheimnisse', d.secrets], ['Auth-Schemes', d.auth_schemes],
        ['Header', d.headers], ['Cookies', d.cookies], ['CORS', d.cors],
        ['Schwachstellen-Links', d.vuln_links], ['IOC-Treffer', d.ioc_links], ['Asset-Links', d.asset_links],
        ['Detection-Events', d.events], ['Response-Aktionen', d.response_actions],
        ['Freigaben offen', d.awaiting_approval]]) +
        '<div class="grid two"><section class="panel"><h2>Risiko-Endpunkte</h2>' + webTable([
          { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.method + ' ' + r.path.slice(0, 40)) },
          { t: 'Methode', r: r => esc(r.method) }, { t: 'Pfad', r: r => esc(r.path) },
          { t: 'Auth', r: r => r.auth_required ? '<span class="ok">ja</span>' : 'nein' },
          { t: 'Risiko', r: r => webRisk(r.risk_level) }], endpoints.items, 'Keine Endpunkte') +
        '</section><section class="panel"><h2>Offene Findings</h2>' + webTable([
          { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => webRisk(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => webPill(r.status) }],
          findings.items, 'Keine Findings') + '</section></div>' +
        '<div class="grid two"><section class="panel"><h2>Detection &amp; SOAR</h2>' + webTable([
          { t: 'Regel', r: r => esc(r.name) }, { t: 'Schwere', r: r => webRisk(r.severity) },
          { t: 'Treffer', r: r => esc(r.hit_count) }], detectionData.rules, 'Keine P21-Regel') +
        '</section><section class="panel"><h2>Grenzen</h2><div class="notice">' +
        esc(d.note || 'Kein externer Spec-Abruf, kein aktives Scannen, keine produktive Response') +
        '</div><div class="cmd-note">Letzte Ansicht: ' + esc(short(d.generated_at)) + '</div></section></div>');
  };

  VIEWS['web-specs'] = async function () {
    const actions = can('web.spec.import') ?
      ['<button class="btn primary small" type="button" data-web="import-spec">OpenAPI importieren</button>'] : [];
    return webRender('OpenAPI Specs', 'Importierte Dokumente als nicht vertrauenswürdige Eingabe; das Original wird nicht gespeichert.',
      actions, ['/api/web/specs?limit=500'],
      d => '<div class="panel"><h2>Spezifikationen (' + esc(d.items.length) + ')</h2>' + webTable([
        { t: 'UID', r: r => esc(r.spec_uid) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Version', r: r => esc(r.version) }, { t: 'Quelle', r: r => esc(r.source) },
        { t: 'Referenz', r: r => esc(r.source_ref || 'unbekannt') },
        { t: 'Pfade', r: r => esc(r.paths_count) }, { t: 'Endpunkte', r: r => esc(r.endpoint_count) },
        { t: 'Importiert', r: r => esc(short(r.created_at)) }], d.items, 'Keine Spezifikationen') +
        '<div class="cmd-note">Externe $ref werden nicht aufgelöst; es findet kein Netzwerkzugriff statt.</div></div>');
  };

  VIEWS['web-endpoints'] = async function () {
    return webRender('Endpoint Inventory', 'Normalisierte Methoden/Pfade mit Risiko, Auth-Status und Korrelationen.',
      [], ['/api/web/endpoints?limit=500'],
      d => '<div class="panel"><h2>Endpunkte (' + esc(d.total) + ')</h2>' + webTable([
        { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
        { t: 'Methode', r: r => esc(r.method) }, { t: 'Pfad', r: r => esc(r.path) },
        { t: 'Operation', r: r => esc(r.operation_id || 'unbekannt') },
        { t: 'Auth', r: r => r.auth_required ? '<span class="ok">ja</span>' : 'nein' },
        { t: 'Score', r: r => esc(r.risk_score) }, { t: 'Risiko', r: r => webRisk(r.risk_level) }],
        d.items, 'Keine Endpunkte') + '</div>');
  };

  VIEWS['web-parameters'] = async function () {
    return webRender('Parameters', 'Parameter aus nicht vertrauenswürdigen Schemas; Beispielwerte sind redigiert.',
      [], ['/api/web/parameters?limit=500'],
      d => '<div class="panel"><h2>Parameter</h2>' + webTable([
        { t: 'UID', r: r => esc(r.param_uid) }, { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) },
        { t: 'Name', r: r => esc(r.name) }, { t: 'Ort', r: r => esc(r.location) },
        { t: 'Pflicht', r: r => r.required ? 'ja' : 'nein' },
        { t: 'Typ', r: r => esc(r.schema_type || 'unbekannt') },
        { t: 'Beispiel', r: r => esc(r.example_redacted || '–') },
        { t: 'Geheimnis', r: r => r.secret_like ? '<span class="pill mismatch">ja</span>' : 'nein' }],
        d.items, 'Keine Parameter') + '</div>');
  };

  VIEWS['web-secrets'] = async function () {
    return webRender('Redacted Secrets', 'Nur Fingerabdrücke und Erkennungsart – niemals Klartextwerte.',
      [], ['/api/web/secrets?limit=500'],
      d => '<div class="panel"><h2>Redigierte Geheimnisse</h2>' + webTable([
        { t: 'UID', r: r => esc(r.secret_uid) }, { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) },
        { t: 'Ort', r: r => esc(r.location) }, { t: 'Art', r: r => esc(r.kind) },
        { t: 'Wert', r: r => esc(r.redacted_value) }, { t: 'Fingerprint', r: r => '<span class="mono">' + esc(r.fingerprint) + '</span>' }],
        d.items, 'Keine Geheimnisse erkannt') + '</div>');
  };

  VIEWS['web-auth'] = async function () {
    return webRender('Auth Schemes', 'Dokumentierte Security Schemes; nicht verifiziert, sofern keine echte Prüfung vorliegt.',
      [], ['/api/web/auth?limit=500'],
      d => '<div class="panel"><h2>Authentifizierungsschemes</h2>' + webTable([
        { t: 'UID', r: r => esc(r.scheme_uid) }, { t: 'Name', r: r => esc(r.name) },
        { t: 'Typ', r: r => esc(r.scheme_type) }, { t: 'Scheme', r: r => esc(r.scheme_name) },
        { t: 'Ort', r: r => esc(r.location) }, { t: 'Status', r: r => webPill(r.status) }],
        d.items, 'Keine Schemes') + '</div>');
  };

  VIEWS['web-headers'] = async function () {
    return webRender('Header Exposure', 'Header mit geheimnisartigen Werten oder unzureichender Dokumentation.',
      [], ['/api/web/headers?limit=500'],
      d => '<div class="panel"><h2>Header</h2>' + webTable([
        { t: 'UID', r: r => esc(r.header_uid) }, { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) },
        { t: 'Name', r: r => esc(r.name) }, { t: 'Wert', r: r => esc(r.value_redacted) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Status', r: r => webPill(r.status) }],
        d.items, 'Keine auffälligen Header') + '</div>');
  };

  VIEWS['web-cookies'] = async function () {
    return webRender('Cookie Flags', 'HttpOnly, Secure und SameSite aus der Spezifikation – ohne echten Browseraufruf.',
      [], ['/api/web/cookies?limit=500'],
      d => '<div class="panel"><h2>Cookies</h2>' + webTable([
        { t: 'UID', r: r => esc(r.cookie_uid) }, { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) },
        { t: 'Name', r: r => esc(r.name) }, { t: 'Vorhanden', r: r => esc(JSON.parse(r.flags || '[]').join(', ') || '–') },
        { t: 'Fehlt', r: r => esc(JSON.parse(r.missing_flags || '[]').join(', ') || '–') },
        { t: 'Score', r: r => esc(r.risk_score) }], d.items, 'Keine Cookies dokumentiert') + '</div>');
  };

  VIEWS['web-cors'] = async function () {
    return webRender('CORS Policy', 'Nur explizit dokumentierte x-cors-Angaben; alles andere bleibt unbekannt.',
      [], ['/api/web/cors?limit=500'],
      d => '<div class="panel"><h2>CORS</h2>' + webTable([
        { t: 'UID', r: r => esc(r.cors_uid) }, { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) },
        { t: 'Origin', r: r => esc(r.origin) }, { t: 'Credentials', r: r => r.credentials ? 'ja' : 'nein' },
        { t: 'Methoden', r: r => esc(r.methods || 'unbekannt') }, { t: 'Score', r: r => esc(r.risk_score) }],
        d.items, 'Keine dokumentierten CORS-Regeln') + '</div>');
  };

  VIEWS['web-vulnerabilities'] = async function () {
    return webRender('Vulnerability Links', 'Konservative Verknüpfung mit vorhandenen P8-Schwachstellen und P11-Risiko.',
      [], ['/api/web/vulnerabilities?limit=500'],
      d => '<div class="panel"><h2>Schwachstellen-Verknüpfungen</h2>' + webTable([
        { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
        { t: 'CVE', r: r => esc(r.cve || 'unbekannt') }, { t: 'Titel', r: r => esc(r.title) },
        { t: 'Schwere', r: r => webRisk(r.severity) }, { t: 'Asset', r: r => esc(r.asset_id || 'unbekannt') },
        { t: 'P11-Risiko', r: r => webRisk(r.risk_level) }, { t: 'Quelle', r: r => esc(r.match_source) }],
        d.items, 'Keine Verknüpfungen') + '<div class="cmd-note">' + esc(d.note) + '</div></div>');
  };

  VIEWS['web-threat-intel'] = async function () {
    return webRender('Threat Intel Links', 'Nur lokal vorhandene IOC-Treffer und Feeds – keine externen Abfragen.',
      [], ['/api/web/threat-intel?limit=500'],
      d => '<div class="grid two"><section class="panel"><h2>IOC-Treffer</h2>' + webTable([
        { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) }, { t: 'Typ', r: r => esc(r.ioc_type) },
        { t: 'Wert', r: r => esc(r.value) }, { t: 'Quelle', r: r => esc(r.source || 'unbekannt') },
        { t: 'Konfidenz', r: r => esc(r.confidence) }], d.links, 'Keine IOC-Treffer') +
        '</section><section class="panel"><h2>Lokale Feeds</h2>' + webTable([
          { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
          { t: 'Status', r: r => esc(r.status) }], d.feeds, 'Keine Feeds') +
        '<div class="cmd-note">' + esc(d.note) + '</div></section></div>');
  };

  VIEWS['web-assets'] = async function () {
    return webRender('Asset Links', 'P18-CMDB-Treffer; unverifizierte Zuordnungen bleiben ausdrücklich markiert.',
      [], ['/api/web/assets?limit=500'],
      d => '<div class="panel"><h2>Asset-Verknüpfungen</h2>' + webTable([
        { t: 'Endpunkt', r: r => esc(r.endpoint_uid.slice(-12)) }, { t: 'CI', r: r => esc(r.ci_uid) },
        { t: 'Name', r: r => esc(r.ci_name) }, { t: 'Quelle', r: r => esc(r.match_source) },
        { t: 'Verifiziert', r: r => r.verified ? '<span class="ok">ja</span>' : 'nein' }],
        d.items, 'Keine Asset-Verknüpfungen') + '<div class="cmd-note">' + esc(d.note) + '</div></div>');
  };

  VIEWS['web-events'] = async function () {
    return webRender('Detection Events', 'Aus P21 erzeugte Ereignisse in der vorhandenen P4-Engine inklusive SOAR.',
      [], ['/api/web/events?limit=500'],
      d => '<div class="panel"><h2>Ereignisse</h2>' + webTable([
        { t: 'Event', r: r => esc(r.event_uid) },
        { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
        { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Schwere', r: r => webRisk(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => esc(r.status) }],
        d.items, 'Keine Ereignisse') + '</div>');
  };

  VIEWS['web-findings'] = async function () {
    return webRender('Web Findings', 'Begründete Befunde mit Statusverwaltung; jede Entscheidung wird auditiert.',
      [], ['/api/web/findings?limit=500'],
      d => '<div class="panel"><h2>Findings</h2>' + webTable([
        { t: 'UID', r: r => esc(r.finding_uid) },
        { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
        { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => webRisk(r.severity) },
        { t: 'Titel', r: r => esc(r.title) }, { t: 'Beleg', r: r => esc(r.evidence) },
        { t: 'Status', r: r => webPill(r.status) },
        { t: 'Aktion', r: r => can('web.analyze') && r.status !== 'closed' ?
          '<button class="btn small" type="button" data-web="finding-status" data-id="' +
          esc(r.finding_uid) + '">Entscheiden</button>' : '–' }], d.items, 'Keine Findings') + '</div>');
  };

  VIEWS['web-response'] = async function () {
    const actions = can('web.response.manage') ?
      ['<button class="btn primary small" type="button" data-web="create-response">Dry-Run vorbereiten</button>'] : [];
    return webRender('Response Approvals', 'Dry-Runs mit Vier-Augen-Prinzip; keine WAF-, Firewall- oder Anwendungsänderung.',
      actions, ['/api/web/response-actions?limit=500', '/api/web/endpoints?limit=500'],
      (responseData, endpoints) => '<div class="panel"><h2>Response-Aktionen</h2>' + webTable([
        { t: 'UID', r: r => esc(r.action_uid) },
        { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
        { t: 'Typ', r: r => esc(r.kind) }, { t: 'Ziel', r: r => esc(r.target || '–') },
        { t: 'Dry-Run', r: r => r.dry_run ? '<span class="ok">ja</span>' : 'nein' },
        { t: 'Freigaben', r: r => esc((r.approvals || []).length) + '/2' },
        { t: 'Status', r: r => webPill(r.status) }, { t: 'Begründung', r: r => esc(r.reason) },
        { t: 'Aktion', r: r => can('web.response.approve') && r.status === 'pending_approval' ?
          '<button class="btn small" type="button" data-web="approve-response" data-id="' +
          esc(r.action_uid) + '">Freigeben</button>' : esc(r.approved_by || '–') }],
        responseData.items, 'Keine Response-Aktionen') +
        '<div class="notice">' + esc(endpoints.items.length ?
          'Zwei unabhängige Freigaben erforderlich; Antragsteller darf nicht selbst freigeben.' :
          'Für Response-Aktionen ist mindestens ein Endpunkt erforderlich.') + '</div></div>');
  };

  VIEWS['web-audit'] = async function () {
    const actions = can('web.export') ?
      ['<button class="btn small" type="button" data-web="report">Bericht erstellen</button>'] : [];
    if (can('web.settings.manage')) actions.push('<button class="btn primary small" type="button" data-web="save-settings">Einstellungen speichern</button>');
    return webRender('Web Audit & Settings', 'Eigene Audit-Kette zusätzlich zum zentralen audit_log und Grenzwerte der lokalen Analyse.',
      actions, ['/api/web/audit?limit=500', '/api/web/settings', '/api/web/endpoints?limit=500'],
      (auditData, settingsData, endpoints) => webKpis([
        ['URL-Fetch', settingsData.url_fetch_enabled ? 'aktiv' : 'deaktiviert'],
        ['Aktives Scannen', settingsData.active_scan_enabled ? 'aktiv' : 'deaktiviert'],
        ['Produktive Response', settingsData.productive_response_enabled ? 'aktiv' : 'deaktiviert'],
        ['Freigaben erforderlich', settingsData.required_approvals]]) +
        '<div class="grid two"><section class="panel"><h2>Web Audit</h2>' + webTable([
          { t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.object_uid || 'system') },
          { t: 'Actor', r: r => esc(r.actor) },
          { t: 'Details', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], auditData.items, 'Keine Web-Audits') +
        '</section><section class="panel"><h2>Grenzwerte</h2>' + webTable([
          { t: 'Schlüssel', r: r => esc(r.key) },
          { t: 'Wert', r: r => can('web.settings.manage') &&
            /max_bytes|max_paths|endpoints.max|params.max|secrets.max|max_items|risk.high/.test(r.key) ?
            '<input type="number" data-web-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' :
            esc(r.value) }], settingsData.items, 'Keine Einstellungen') +
        '<div class="cmd-note">' + esc(settingsData.note) + '</div></section></div>' +
        '<div class="panel"><h2>Berichtsbasis</h2>' + webTable([
          { t: 'Endpunkt', r: r => webBtn(r.endpoint_uid, r.endpoint_uid.slice(-12)) },
          { t: 'Methode', r: r => esc(r.method) }, { t: 'Pfad', r: r => esc(r.path) },
          { t: 'Risiko', r: r => webRisk(r.risk_level) }], endpoints.items, 'Keine Endpunkte') + '</div>');
  };

  async function handleWebClick(el) {
    const act = el.dataset.web;
    const id = el.dataset.id;
    try {
      if (act === 'refresh') {
        webForm('Ansicht aktualisieren', [webReason()], async p =>
          api('/api/web/refresh', { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'endpoint-detail') {
        return await webEndpointDetail(id);
      } else if (act === 'import-spec') {
        webForm('OpenAPI-Dokument importieren', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz / Dateiname' },
          { id: 'document', label: 'OpenAPI JSON (nicht vertrauenswürdig)', type: 'textarea' },
          webReason()
        ], async p => {
          let document;
          try { document = JSON.parse(p.document); }
          catch (e) { throw new Error('Ungültiges JSON'); }
          return api('/api/web/specs', { method: 'POST', body: JSON.stringify({
            source: p.source, source_ref: p.source_ref, document: document, reason: p.reason }) });
        });
      } else if (act === 'finding-status') {
        webForm('Finding entscheiden', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['acknowledged', 'acknowledged'], ['in_progress', 'in_progress'],
                      ['closed', 'closed'], ['false_positive', 'false_positive']] }, webReason()
        ], async p => api('/api/web/findings/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'create-response') {
        const items = await api('/api/web/endpoints?limit=500');
        if (!items.items.length) throw new Error('Für Response ist kein Endpunkt vorhanden');
        webForm('Response-Dry-Run vorbereiten', [
          { id: 'endpoint_uid', label: 'Endpunkt', type: 'select', options: webEndpointOptions(items) },
          { id: 'kind', label: 'Typ', type: 'select',
            options: [['waf_rule_request', 'waf_rule_request'],
                      ['rate_limit_request', 'rate_limit_request'],
                      ['cookie_hardening_request', 'cookie_hardening_request'],
                      ['credential_rotation_request', 'credential_rotation_request'],
                      ['awareness_followup', 'awareness_followup']] },
          { id: 'target', label: 'Ziel (optional)' }, webReason()
        ], async p => api('/api/web/response-actions', { method: 'POST', body: JSON.stringify({
          endpoint_uid: p.endpoint_uid, kind: p.kind, target: p.target, dry_run: true,
          reason: p.reason }) }));
      } else if (act === 'approve-response') {
        webForm('Freigabe dokumentieren (Vier-Augen)', [webReason()], async p =>
          api('/api/web/response-actions/' + encodeURIComponent(id) + '/approve', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'report') {
        const items = await api('/api/web/endpoints?limit=500');
        if (!items.items.length) throw new Error('Kein Endpunkt für einen Bericht vorhanden');
        webForm('Web-Bericht erstellen', [
          { id: 'endpoint_uid', label: 'Endpunkt', type: 'select', options: webEndpointOptions(items) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] },
          webReason()
        ], async p => webDownload('/api/web/endpoints/' + encodeURIComponent(p.endpoint_uid) + '/report',
          { format: p.format, reason: p.reason }, 'PHASE21-web.' + p.format));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-web-setting]').forEach(input => { updates[input.dataset.webSetting] = Number(input.value); });
        webForm('Einstellungen speichern', [webReason()], async p => api('/api/web/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'web-form') return;
    e.preventDefault();
    const payload = {};
    $$('#web-form [data-web-field]').forEach(field => { payload[field.dataset.webField] = field.value.trim(); });
    const fn = S.webSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.webSubmit = null;
      toast('Web-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P22 – CLOUD SECURITY & CLOUD INFRASTRUCTURE PROTECTION ----------

  const CLOUD_VIEW_IDS = [
    'cloud-security-dashboard', 'cloud-provider-management', 'cloud-account-management',
    'cloud-asset-inventory', 'cloud-cspm', 'cloud-threat-detection',
    'cloud-identity-security', 'cloud-network-security', 'cloud-storage-security',
    'cloud-container-security', 'cloud-kubernetes-security', 'cloud-workload-protection',
    'cloud-vulnerability-management', 'cloud-compliance', 'cloud-threat-intelligence',
    'cloud-risk-center', 'cloud-incidents', 'cloud-investigations',
    'cloud-connectors-integrations', 'cloud-reports', 'cloud-settings'
  ];

  function cloudHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function cloudKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function cloudPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    return '<span class="pill ' + esc(key) + '">' + esc(key) + '</span>';
  }
  function cloudRisk(value) {
    const key = String(value || 'unbekannt');
    return '<span class="pill ' + (key === 'critical' || key === 'high' ? 'mismatch' :
      key === 'medium' ? 'missing' : 'good') + '">' + esc(key) + '</span>';
  }
  function cloudBool(value) {
    return value ? '<span class="pill good">ja</span>' : '<span class="pill mismatch">nein</span>';
  }
  function cloudBtn(uid, title) {
    return '<button class="btn ghost small" type="button" data-cloud="resource-detail" data-id="' +
      esc(uid) + '">' + esc(title) + '</button>';
  }
  function cloudTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function cloudPanel(title, body) {
    return '<section class="panel"><h2>' + esc(title) + '</h2>' + body + '</section>';
  }
  function cloudForm(title, fields, submitFn) {
    S.cloudSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-cloud-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-cloud-field="' + esc(f.id) + '" rows="6">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-cloud-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="cloud-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">Abbrechen</button>' +
      '<button class="btn primary small" type="submit">Speichern und auditieren</button></div></form>');
  }
  function cloudReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  function cloudRefresh() {
    return '<button class="btn ghost small" type="button" data-cloud="refresh">Aktualisieren</button>';
  }
  async function cloudRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#cloud-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#cloud-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = cloudHead(title, sub, [cloudRefresh()].concat(actions || [])) +
      '<div id="cloud-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  function cloudNote(data, key) {
    return data && data[key] ? '<div class="cmd-note">' + esc(data[key]) + '</div>' : '';
  }
  function cloudResourceOptions(data) {
    return (data.items || []).map(r => [r.resource_uid,
      String(r.provider + ' / ' + r.name).slice(0, 90)]);
  }
  function cloudFindingOptions(data) {
    return (data.items || []).map(f => [f.finding_uid,
      String(f.category + ' / ' + f.title).slice(0, 90)]);
  }
  async function cloudDetail(uid) {
    try {
      const d = await api('/api/cloud/resources/' + encodeURIComponent(uid));
      const safe = {
        resource_uid: d.resource_uid, provider: d.provider, name: d.name,
        resource_type: d.resource_type, region: d.region, account_ref: d.account_ref,
        risk_score: d.risk_score, risk_level: d.risk_level, verified: d.verified,
        attributes: d.attributes, services: d.services, networks: d.networks,
        storages: d.storages, encryption: d.encryption, secrets: d.secrets,
        configs: d.configs, cloud_identities: d.cloud_identities, p19_identities: d.p19_identities,
        permissions: d.permissions, findings: d.findings, vulnerabilities: d.vulnerabilities,
        iocs: d.iocs, assets: d.assets, risks: d.risks, compliance: d.compliance,
        events: d.events, incidents: d.incidents, response_actions: d.response_actions,
        note: 'Verbindungen und Ressourcen bleiben unverifiziert; Geheimnisse sind redigiert'
      };
      openModal('<div class="modal-heading"><div><h2>' + esc(d.provider + ' / ' + d.name) + '</h2></div>' +
        '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
        '<div class="qa-detail"><div class="json-view">' +
        esc(JSON.stringify(safe, null, 2).slice(0, 14000)) + '</div></div>');
    } catch (e) { toast(e.message, 'err'); }
  }
  function cloudDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }
  function cloudSimpleView(title, sub, paths, renderer, action) {
    return async function () {
      return cloudRender(title, sub, action ? [action] : [], paths, renderer);
    };
  }
  function cloudListPanel(title, columns, data, empty) {
    return cloudPanel(title, cloudTable(columns, data.items || [], empty || 'Keine Einträge') + cloudNote(data, 'note'));
  }
  function cloudImportAction() {
    return can('cloud.inventory.import') ?
      '<button class="btn primary small" type="button" data-cloud="import-inventory">Inventar importieren</button>' : '';
  }

  VIEWS['cloud-security-dashboard'] = async function () {
    return cloudRender('Cloud Security Dashboard',
      'Lokale, nicht vertrauenswürdige Cloud-Inventare; vorbereitete AWS/Azure/GCP-Connectoren bleiben unverifiziert.',
      [cloudImportAction()],
      ['/api/cloud/overview', '/api/cloud/resources?limit=10', '/api/cloud/findings?limit=10',
        '/api/cloud/cspm/results?limit=10', '/api/cloud/activity?limit=10'],
      (d, resources, findings, results, activity) => cloudKpis([
        ['Connectoren', d.connectors], ['Unverifiziert', d.unverified_connectors],
        ['Inventare', d.inventories], ['Ressourcen', d.resources], ['Hohes Risiko', d.high_risk],
        ['Identitäten', d.identities], ['Berechtigungen', d.permissions], ['Netzwerke', d.networks],
        ['Storage', d.storages], ['Geheimnisse', d.secrets], ['CSPM-Fehler', (results.items || []).filter(r => r.status === 'fail').length],
        ['Schwachstellen-Links', d.vuln_links], ['IOC-Treffer', d.ioc_links],
        ['Asset-Links', d.asset_links], ['Risiko-Links', d.risk_links],
        ['P12-Links', d.compliance_links], ['Events', d.events], ['Freigaben offen', d.awaiting_approval]]) +
        '<div class="grid two">' + cloudListPanel('Risiko-Ressourcen', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, String(r.name).slice(0, 35)) },
          { t: 'Provider', r: r => esc(r.provider) }, { t: 'Typ', r: r => esc(r.resource_type) },
          { t: 'Region', r: r => esc(r.region) }, { t: 'Risiko', r: r => cloudRisk(r.risk_level) }],
          resources, 'Keine Ressourcen') +
        cloudListPanel('Offene Findings', [
          { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Schwere', r: r => cloudRisk(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => cloudPill(r.status) }],
          findings, 'Keine Findings') + '</div>' +
        '<div class="grid two">' + cloudListPanel('Aktivität', [
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Principal', r: r => esc(r.principal) },
          { t: 'Aktion', r: r => esc(r.action) }, { t: 'Schwere', r: r => cloudRisk(r.severity) }],
          activity, 'Keine Aktivität') + cloudPanel('Grenzen',
          '<div class="notice">' + esc(d.note) + '</div><div class="cmd-note">Letzte Ansicht: ' +
          esc(short(d.generated_at)) + '</div>') + '</div>');
  };

  VIEWS['cloud-provider-management'] = async function () {
    return cloudRender('Cloud Provider Management',
      'Katalog und Vorbereitungsstatus für AWS, Azure und GCP; keine Authentifizierung und keine Verifikation.',
      [can('cloud.connector.prepare') ?
        '<button class="btn primary small" type="button" data-cloud="prepare-connector">Connector vorbereiten</button>' : ''],
      ['/api/cloud/providers', '/api/cloud/connectors?limit=500'],
      (providers, connectors) => cloudKpis([
        ['Provider', (providers.items || []).length],
        ['Vorbereitet', (providers.items || []).filter(p => p.status === 'prepared_unverified').length],
        ['Connectoren', (connectors.items || []).length],
        ['Verifiziert', (connectors.items || []).filter(c => c.verified).length]]) +
        '<div class="grid two">' + cloudListPanel('Provider-Katalog', [
          { t: 'Provider', r: r => esc(r.provider) }, { t: 'Name', r: r => esc(r.display_name) },
          { t: 'Status', r: r => cloudPill(r.status) }, { t: 'Konten', r: r => esc(r.accounts) },
          { t: 'Connectoren', r: r => esc(r.connectors) }], providers, 'Keine Provider') +
        cloudListPanel('Vorbereitete Connectoren', [
          { t: 'UID', r: r => esc(r.connector_uid) }, { t: 'Provider', r: r => esc(r.provider) },
          { t: 'Account', r: r => esc(r.account_ref) }, { t: 'Auth', r: r => esc(r.auth_mode) },
          { t: 'Verifiziert', r: r => cloudBool(r.verified) }, { t: 'Aktiv', r: r => cloudBool(r.enabled) }],
          connectors, 'Keine Connectoren') + '</div>' + cloudNote(providers, 'note'));
  };

  VIEWS['cloud-account-management'] = async function () {
    return cloudRender('Cloud Account Management',
      'Konten, Organization/Subscription/Project-Strukturen, Regionen und Beziehungen aus lokalen Inventaren.',
      [cloudImportAction()],
      ['/api/cloud/accounts?limit=500', '/api/cloud/account-structure?limit=500',
        '/api/cloud/topology?limit=200'],
      (accounts, structure, topology) => cloudKpis([
        ['Konten', accounts.total], ['Organisationen', (structure.organizations || []).length],
        ['Subscriptions', (structure.subscriptions || []).length],
        ['Projekte', (structure.projects || []).length], ['Regionen', (structure.regions || []).length],
        ['Topologie-Knoten', (topology.nodes || []).length], ['Beziehungen', (topology.edges || []).length]]) +
        '<div class="grid two">' + cloudListPanel('Konten', [
          { t: 'UID', r: r => esc(r.account_uid) }, { t: 'Provider', r: r => esc(r.provider) },
          { t: 'Name', r: r => esc(r.name) }, { t: 'Owner', r: r => esc(r.owner) },
          { t: 'Kritikalität', r: r => esc(r.criticality) }, { t: 'Verbindung', r: r => cloudPill(r.connection_status) },
          { t: 'Ressourcen', r: r => esc(r.resources) }, { t: 'Findings', r: r => esc(r.findings) }],
          accounts, 'Keine Konten') + cloudListPanel('Regionen', [
          { t: 'Provider', r: r => esc(r.provider) }, { t: 'Account', r: r => esc(r.account_ref) },
          { t: 'Region', r: r => esc(r.region) }], { items: structure.regions }, 'Keine Regionen') + '</div>' +
        cloudPanel('Struktur und Topologie',
          '<div class="json-view">' + esc(JSON.stringify({
            organizations: structure.organizations, subscriptions: structure.subscriptions,
            projects: structure.projects, nodes: (topology.nodes || []).slice(0, 30),
            edges: (topology.edges || []).slice(0, 50), note: structure.note
          }, null, 2).slice(0, 14000)) + '</div>'));
  };

  VIEWS['cloud-asset-inventory'] = async function () {
    return cloudRender('Cloud Asset Inventory',
      'Lokale Inventare, normalisierte Ressourcen und P18-CMDB-Verknüpfungen; Importe bleiben unverifiziert.',
      [cloudImportAction()],
      ['/api/cloud/inventories?limit=500', '/api/cloud/resources?limit=500', '/api/cloud/assets?limit=500'],
      (inventories, resources, assets) => cloudKpis([
        ['Inventare', inventories.items.length], ['Ressourcen', resources.total],
        ['Hohes Risiko', resources.items.filter(r => r.risk_level === 'high' || r.risk_level === 'critical').length],
        ['CMDB-Links', assets.items.length], ['Verifizierte Links', assets.items.filter(a => a.verified).length]]) +
        '<div class="grid two">' + cloudListPanel('Importe', [
          { t: 'UID', r: r => esc(r.inventory_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Quelle', r: r => esc(r.source) }, { t: 'Referenz', r: r => esc(r.source_ref || 'unbekannt') },
          { t: 'Ressourcen', r: r => esc(r.resources_count) }, { t: 'Bytes', r: r => esc(r.doc_bytes) }],
          inventories, 'Keine Inventare') + cloudListPanel('Ressourcen', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Provider', r: r => esc(r.provider) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Typ', r: r => esc(r.resource_type) }, { t: 'Region', r: r => esc(r.region) },
          { t: 'Risiko', r: r => cloudRisk(r.risk_level) }], resources, 'Keine Ressourcen') + '</div>' +
        cloudListPanel('P18-CMDB-Treffer', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'CI', r: r => esc(r.ci_uid) }, { t: 'Name', r: r => esc(r.ci_name) },
          { t: 'Quelle', r: r => esc(r.match_source) }, { t: 'Verifiziert', r: r => cloudBool(r.verified) }],
          assets, 'Keine Asset-Links'));
  };

  VIEWS['cloud-cspm'] = async function () {
    const actions = [];
    if (can('cloud.cspm.manage')) actions.push('<button class="btn small" type="button" data-cloud="cspm-exception">Ausnahme anlegen</button>');
    if (can('cloud.remediation.manage')) actions.push('<button class="btn primary small" type="button" data-cloud="create-remediation">Remediation zuweisen</button>');
    return cloudRender('CSPM',
      'Versionierte Regelbibliothek, Ausnahmen, Retests und Remediationen – ausschließlich gegen lokale Inventardaten.',
      actions,
      ['/api/cloud/cspm/rules?limit=500', '/api/cloud/cspm/results?limit=500',
        '/api/cloud/cspm/exceptions?limit=500', '/api/cloud/remediations?limit=500',
        '/api/cloud/findings?limit=500'],
      (rules, results, exceptions, remediations, findings) => cloudKpis([
        ['Regeln', rules.items.length], ['Aktiv', rules.items.filter(r => r.enabled).length],
        ['Ergebnisse', results.total], ['Fehlgeschlagen', results.items.filter(r => r.status === 'fail').length],
        ['Ausnahmen', exceptions.total], ['Remediationen', remediations.total]]) +
        '<div class="grid two">' + cloudListPanel('Regeln', [
          { t: 'Regel', r: r => esc(r.rule_id) }, { t: 'Version', r: r => esc(r.version) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }, { t: 'Framework', r: r => esc(r.framework || 'unbekannt') },
          { t: 'Aktiv', r: r => cloudBool(r.enabled) },
          { t: 'Aktion', r: r => can('cloud.cspm.manage') ?
            '<button class="btn small" type="button" data-cloud="toggle-rule" data-id="' + esc(r.rule_id) + '">' +
            (r.enabled ? 'Deaktivieren' : 'Aktivieren') + '</button> ' +
            '<button class="btn ghost small" type="button" data-cloud="test-rule" data-id="' + esc(r.rule_id) + '">Test</button>' : '–' }],
          rules, 'Keine Regeln') + cloudListPanel('Ergebnisse', [
          { t: 'Regel', r: r => esc(r.rule_id) }, { t: 'Ressource', r: r => esc(r.resource_uid) },
          { t: 'Status', r: r => cloudPill(r.status) }, { t: 'Beleg', r: r => esc(r.evidence || 'unbekannt') }],
          results, 'Keine Ergebnisse') + '</div>' +
        '<div class="grid two">' + cloudListPanel('Ausnahmen', [
          { t: 'UID', r: r => esc(r.exception_uid) }, { t: 'Regel', r: r => esc(r.rule_id) },
          { t: 'Ressource', r: r => esc(r.resource_uid) }, { t: 'Owner', r: r => esc(r.owner) },
          { t: 'Gültig bis', r: r => esc(r.expires_at || 'unbekannt') }, { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'Aktion', r: r => can('cloud.cspm.manage') && r.status === 'active' ?
            '<button class="btn small" type="button" data-cloud="resolve-exception" data-id="' + esc(r.exception_uid) + '">Beenden</button>' : '–' }],
          exceptions, 'Keine Ausnahmen') + cloudListPanel('Remediationen', [
          { t: 'UID', r: r => esc(r.remediation_uid) }, { t: 'Finding', r: r => esc(r.finding_uid) },
          { t: 'Owner', r: r => esc(r.owner) }, { t: 'Fällig', r: r => esc(r.due_at || 'unbekannt') },
          { t: 'Status', r: r => cloudPill(r.status) }, { t: 'Retest', r: r => esc(r.retest_result) },
          { t: 'Aktion', r: r => can('cloud.remediation.manage') ?
            '<button class="btn small" type="button" data-cloud="update-remediation" data-id="' + esc(r.remediation_uid) + '">Nachweis</button>' : '–' }],
          remediations, 'Keine Remediationen') + '</div>' +
        cloudPanel('Findings', cloudTable([
          { t: 'UID', r: r => esc(r.finding_uid) }, { t: 'Kategorie', r: r => esc(r.category) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'Aktion', r: r => can('cloud.analyze') && r.status !== 'closed' ?
            '<button class="btn small" type="button" data-cloud="finding-status" data-id="' + esc(r.finding_uid) + '">Entscheiden</button>' : '–' }],
          findings.items, 'Keine Findings') + cloudNote(rules, 'note')));
  };

  VIEWS['cloud-threat-detection'] = async function () {
    const actions = can('cloud.response.manage') ?
      ['<button class="btn primary small" type="button" data-cloud="create-response">Dry-Run vorbereiten</button>'] : [];
    return cloudRender('Cloud Threat Detection',
      'P4-Detection, P10-SOAR, lokale Aktivität und Dry-Run-Response; keine zweite Engine und keine produktive Änderung.',
      actions,
      ['/api/cloud/detection', '/api/cloud/events?limit=500', '/api/cloud/activity?limit=500',
        '/api/cloud/response-actions?limit=500'],
      (detection, events, activity, responses) => cloudKpis([
        ['Regeln', detection.rules.length], ['Alerts', detection.alerts.length],
        ['Events', events.items.length], ['Aktivität', activity.total],
        ['Response-Aktionen', responses.total], ['Freigaben offen', responses.items.filter(r => r.status === 'pending_approval').length]]) +
        '<div class="grid two">' + cloudListPanel('Detection & SOAR', [
          { t: 'Regel', r: r => esc(r.name || r.id) }, { t: 'Treffer', r: r => esc(r.hit_count == null ? 'unbekannt' : r.hit_count) },
          { t: 'Typ', r: r => esc(r.kind || 'unbekannt') }], detection, 'Keine P22-Regel') +
        cloudListPanel('Ereignisse', [
          { t: 'Event', r: r => esc(r.event_uid) }, { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Schwere', r: r => cloudRisk(r.severity) },
          { t: 'Titel', r: r => esc(r.title) }, { t: 'Status', r: r => esc(r.status) }], events, 'Keine Ereignisse') + '</div>' +
        cloudPanel('Response-Dry-Runs', cloudTable([
          { t: 'UID', r: r => esc(r.action_uid) }, { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Typ', r: r => esc(r.kind) }, { t: 'Ziel', r: r => esc(r.target || '–') },
          { t: 'Dry-Run', r: r => cloudBool(r.dry_run) }, { t: 'Freigaben', r: r => esc((r.approvals || []).length) + '/2' },
          { t: 'Status', r: r => cloudPill(r.status) }, { t: 'Begründung', r: r => esc(r.reason) },
          { t: 'Aktion', r: r => can('cloud.response.approve') && r.status === 'pending_approval' ?
            '<button class="btn small" type="button" data-cloud="approve-response" data-id="' + esc(r.action_uid) + '">Freigeben</button>' : esc(r.approved_by || '–') }],
          responses.items, 'Keine Response-Aktionen') +
          '<div class="notice">Zwei unabhängige Freigaben; der Antragsteller darf nicht selbst freigeben. productive_response_enabled bleibt 0.</div>'));
  };

  VIEWS['cloud-identity-security'] = async function () {
    return cloudRender('Cloud Identity Security',
      'Cloud-Principals, Rollen und Berechtigungen; P19-Zuordnungen nur bei echtem Treffer.',
      [],
      ['/api/cloud/identities?limit=500', '/api/cloud/permissions?limit=500'],
      (identities, permissions) => cloudKpis([
        ['Principals', identities.total], ['Berechtigungen', permissions.total],
        ['Admin-Zugriff', identities.items.filter(i => i.access_level === 'admin').length],
        ['P19-Treffer', identities.items.filter(i => (i.p19_links || []).length).length]]) +
        '<div class="grid two">' + cloudListPanel('Principals', [
          { t: 'UID', r: r => esc(r.identity_uid) }, { t: 'Provider', r: r => esc(r.provider) },
          { t: 'Principal', r: r => esc(r.principal_ref) }, { t: 'Typ', r: r => esc(r.principal_type) },
          { t: 'Zugriff', r: r => cloudRisk(r.access_level) }, { t: 'Verifiziert', r: r => cloudBool(r.verified) },
          { t: 'P19', r: r => (r.p19_links || []).length ? esc(r.p19_links[0].username || 'unbekannt') : 'kein Treffer' }],
          identities, 'Keine Identitäten') + cloudListPanel('Berechtigungen', [
          { t: 'UID', r: r => esc(r.permission_uid) }, { t: 'Berechtigung', r: r => esc(r.permission) },
          { t: 'Scope', r: r => esc(r.scope) }, { t: 'Effekt', r: r => cloudPill(r.effect) },
          { t: 'Score', r: r => esc(r.risk_score) }], permissions, 'Keine Berechtigungen') + '</div>');
  };

  VIEWS['cloud-network-security'] = async function () {
    return cloudRender('Cloud Network Security',
      'Netzwerkbereiche, Freigaben und Risikoscores aus lokalen Inventaren; kein aktives Scannen.',
      [], ['/api/cloud/networks?limit=500'],
      data => cloudKpis([
        ['Netzwerke', data.total], ['Öffentlich', data.items.filter(n => n.public_access).length],
        ['Hohes Risiko', data.items.filter(n => Number(n.risk_score) >= 70).length]]) +
        cloudListPanel('Netzwerke', [
          { t: 'UID', r: r => esc(r.network_uid) }, { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'CIDR', r: r => esc(r.cidr) }, { t: 'Öffentlich', r: r => cloudBool(r.public_access) },
          { t: 'Ports', r: r => esc(r.ports || 'unbekannt') }, { t: 'Protokoll', r: r => esc(r.protocol || 'unbekannt') },
          { t: 'Score', r: r => esc(r.risk_score) }], data, 'Keine Netzwerke'));
  };

  VIEWS['cloud-storage-security'] = async function () {
    return cloudRender('Cloud Storage Security',
      'Storage, Verschlüsselung, Geheimnis-Fingerabdrücke und Konfigurationen – ohne Dateninhalte oder Schlüsselmaterial.',
      [],
      ['/api/cloud/storages?limit=500', '/api/cloud/encryption?limit=500',
        '/api/cloud/secrets?limit=500', '/api/cloud/configs?limit=500'],
      (storages, encryption, secrets, configs) => cloudKpis([
        ['Storage', storages.total], ['Öffentlich', storages.items.filter(s => s.public_access).length],
        ['Verschlüsselungen', encryption.total], ['Geheimnisse', secrets.total],
        ['Konfigurationen', configs.total]]) +
        '<div class="grid two">' + cloudListPanel('Storage', [
          { t: 'UID', r: r => esc(r.storage_uid) }, { t: 'Bucket', r: r => esc(r.bucket_ref) },
          { t: 'Verschlüsselung', r: r => esc(r.encryption) }, { t: 'Öffentlich', r: r => cloudBool(r.public_access) },
          { t: 'Versionierung', r: r => cloudBool(r.versioning) }, { t: 'Score', r: r => esc(r.risk_score) }],
          storages, 'Keine Storage-Einträge') + cloudListPanel('Verschlüsselung', [
          { t: 'UID', r: r => esc(r.encryption_uid) }, { t: 'Art', r: r => esc(r.kind) },
          { t: 'Status', r: r => esc(r.status) }, { t: 'Key-Ref', r: r => esc(r.key_ref || 'unbekannt') },
          { t: 'Score', r: r => esc(r.risk_score) }], encryption, 'Keine Verschlüsselung') + '</div>' +
        '<div class="grid two">' + cloudListPanel('Geheimnisse', [
          { t: 'UID', r: r => esc(r.secret_uid) }, { t: 'Ort', r: r => esc(r.location) },
          { t: 'Art', r: r => esc(r.kind) }, { t: 'Wert', r: r => esc(r.redacted_value) },
          { t: 'Fingerprint', r: r => '<span class="mono">' + esc(r.fingerprint) + '</span>' }],
          secrets, 'Keine Geheimnisse') + cloudListPanel('Konfigurationen', [
          { t: 'UID', r: r => esc(r.config_uid) }, { t: 'Schlüssel', r: r => esc(r.key) },
          { t: 'Wert', r: r => esc(r.value_redacted) }, { t: 'Kategorie', r: r => esc(r.category) },
          { t: 'Score', r: r => esc(r.risk_score) }], configs, 'Keine Konfigurationen') + '</div>');
  };

  VIEWS['cloud-container-security'] = async function () {
    return cloudRender('Container Security',
      'Container, Images und Runtime-Ereignisse aus lokalen Inventaren; kein Image-Scan und keine Registry-Abfrage.',
      [], ['/api/cloud/containers?limit=500', '/api/cloud/images?limit=500',
        '/api/cloud/container-events?limit=500'],
      (containers, images, events) => cloudKpis([
        ['Container', containers.total], ['Images', images.total],
        ['Runtime-Ereignisse', events.total], ['CVE-Images', images.items.filter(i => (i.cves || []).length).length]]) +
        '<div class="grid two">' + cloudListPanel('Container', [
          { t: 'UID', r: r => esc(r.container_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Registry', r: r => esc(r.registry) }, { t: 'Privilegiert', r: r => cloudBool(r.privileged) },
          { t: 'User', r: r => esc(r.user || 'unbekannt') }], containers, 'Keine Container') +
        cloudListPanel('Images', [
          { t: 'UID', r: r => esc(r.image_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Tag', r: r => esc(r.tag) }, { t: 'Signatur', r: r => cloudPill(r.signature) },
          { t: 'CVEs', r: r => esc((r.cves || []).length) }], images, 'Keine Images') + '</div>' +
        cloudListPanel('Runtime-Ereignisse', [
          { t: 'UID', r: r => esc(r.event_uid) }, { t: 'Zeit', r: r => esc(short(r.ts)) },
          { t: 'Art', r: r => esc(r.kind) }, { t: 'Detail', r: r => esc(r.detail) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }], events, 'Keine Container-Ereignisse'));
  };

  VIEWS['cloud-kubernetes-security'] = async function () {
    return cloudRender('Kubernetes Security',
      'Cluster-, Pod- und Ereigniskonfiguration aus lokalen Inventaren; keine Cluster-API und kein Admission-Webhook.',
      [], ['/api/cloud/kubernetes/clusters?limit=500', '/api/cloud/kubernetes/resources?limit=500',
        '/api/cloud/kubernetes/events?limit=500'],
      (clusters, resources, events) => cloudKpis([
        ['Cluster', clusters.total], ['Kubernetes-Ressourcen', resources.total],
        ['Ereignisse', events.total], ['Öffentliche API', clusters.items.filter(c => c.api_exposure === 'public').length]]) +
        '<div class="grid two">' + cloudListPanel('Cluster', [
          { t: 'UID', r: r => esc(r.cluster_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Provider', r: r => esc(r.provider) }, { t: 'Region', r: r => esc(r.region) },
          { t: 'API-Exposition', r: r => cloudPill(r.api_exposure) }], clusters, 'Keine Cluster') +
        cloudListPanel('Ressourcen', [
          { t: 'UID', r: r => esc(r.resource_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Namespace', r: r => esc(r.namespace || 'unbekannt') }, { t: 'Typ', r: r => esc(r.kind || 'unbekannt') },
          { t: 'HostPath', r: r => cloudBool(r.host_path) }, { t: 'NetworkPolicy', r: r => cloudBool(r.network_policy) }],
          resources, 'Keine Kubernetes-Ressourcen') + '</div>' +
        cloudListPanel('Ereignisse', [
          { t: 'UID', r: r => esc(r.event_uid) }, { t: 'Zeit', r: r => esc(short(r.ts)) },
          { t: 'Art', r: r => esc(r.kind) }, { t: 'Detail', r: r => esc(r.detail) }], events, 'Keine Kubernetes-Ereignisse'));
  };

  VIEWS['cloud-workload-protection'] = async function () {
    return cloudRender('Cloud Workload Protection',
      'Workload- und Dienstmerkmale aus lokalen Inventaren; keine Echtzeit-Telemetrie und kein aktives Scannen.',
      [], ['/api/cloud/workloads?limit=500', '/api/cloud/services?limit=500'],
      (workloads, services) => cloudKpis([
        ['Workloads', workloads.total], ['Dienste', services.total],
        ['Projektionsauffällig', workloads.items.filter(w => w.process_anomaly).length],
        ['Öffentlich exponiert', services.items.filter(s => s.exposure === 'public').length]]) +
        '<div class="grid two">' + cloudListPanel('Workloads', [
          { t: 'UID', r: r => esc(r.workload_uid) }, { t: 'Name', r: r => esc(r.name) },
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Prozessauffälligkeit', r: r => cloudBool(r.process_anomaly) },
          { t: 'Score', r: r => esc(r.risk_score) }], workloads, 'Keine Workloads') +
        cloudListPanel('Dienste', [
          { t: 'UID', r: r => esc(r.service_uid) }, { t: 'Dienst', r: r => esc(r.service_name) },
          { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Exposition', r: r => esc(r.exposure) },
          { t: 'Verifiziert', r: r => cloudBool(r.verified) }], services, 'Keine Dienste') + '</div>');
  };

  VIEWS['cloud-vulnerability-management'] = async function () {
    return cloudRender('Cloud Vulnerability Management',
      'P8-Schwachstellen mit P11-Risikokontext; Zuordnungen nur bei vorhandenem Treffer.',
      [], ['/api/cloud/vulnerabilities?limit=500'],
      data => cloudKpis([
        ['Links', data.total], ['Kritisch', data.items.filter(v => v.severity === 'critical').length],
        ['Hohes P11-Risiko', data.items.filter(v => v.risk_level === 'high').length]]) +
        cloudListPanel('Schwachstellen', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'CVE', r: r => esc(r.cve || 'unbekannt') }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }, { t: 'Asset', r: r => esc(r.asset_id || 'unbekannt') },
          { t: 'P11-Risiko', r: r => cloudRisk(r.risk_level) }, { t: 'Quelle', r: r => esc(r.match_source) }],
          data, 'Keine Schwachstellen'));
  };

  VIEWS['cloud-compliance'] = async function () {
    return cloudRender('Cloud Compliance',
      'P12-Controlverknüpfungen nur bei vorhandenem Tag/Code; ungeprüfte Bereiche bleiben unbekannt.',
      [], ['/api/cloud/compliance?limit=500'],
      data => cloudKpis([
        ['Links', data.total], ['Bestanden', data.items.filter(c => (c.assessment || {}).status === 'passed').length],
        ['Offen', data.items.filter(c => (c.assessment || {}).status !== 'passed').length]]) +
        cloudListPanel('Controls', [
          { t: 'UID', r: r => esc(r.link_uid) }, { t: 'Control', r: r => esc(r.control_id) },
          { t: 'Code', r: r => esc(r.code) }, { t: 'Titel', r: r => esc(r.control_title) },
          { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'P12-Status', r: r => esc((r.assessment || {}).status || 'unbekannt') }],
          data, 'Keine Compliance-Links'));
  };

  VIEWS['cloud-threat-intelligence'] = async function () {
    const actions = can('cloud.ti.import') ?
      ['<button class="btn primary small" type="button" data-cloud="import-stix">STIX-Bundle importieren</button>'] : [];
    return cloudRender('Cloud Threat Intelligence',
      'Lokale IOC-Treffer, Feeds und STIX-2-Anreicherungen; kein TAXII-Abruf und keine externe Anfrage.',
      actions, ['/api/cloud/threat-intel?limit=500', '/api/cloud/ti-enrichments?limit=500'],
      (intel, enrichments) => cloudKpis([
        ['IOC-Treffer', intel.links.length], ['Lokale Feeds', intel.feeds.length],
        ['STIX-Indikatoren', enrichments.total], ['Mit Konfidenz', enrichments.items.filter(e => Number(e.confidence) > 0).length]]) +
        '<div class="grid two">' + cloudListPanel('IOC-Treffer', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Typ', r: r => esc(r.ioc_type) }, { t: 'Wert', r: r => esc(r.value) },
          { t: 'Quelle', r: r => esc(r.source || 'unbekannt') }, { t: 'Konfidenz', r: r => esc(r.confidence) }],
          { items: intel.links }, 'Keine IOC-Treffer') + cloudListPanel('Lokale Feeds', [
          { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
          { t: 'Status', r: r => esc(r.status) }], { items: intel.feeds }, 'Keine Feeds') + '</div>' +
        cloudListPanel('STIX-Anreicherungen', [
          { t: 'UID', r: r => esc(r.enrichment_uid) }, { t: 'Indikator', r: r => esc(r.indicator) },
          { t: 'Typ', r: r => esc(r.indicator_type) }, { t: 'Quelle', r: r => esc(r.source) },
          { t: 'Konfidenz', r: r => esc(r.confidence) }, { t: 'Zeit', r: r => esc(r.observed_at || 'unbekannt') },
          { t: 'MITRE', r: r => esc(r.mitre || 'unbekannt') }], enrichments, 'Keine Anreicherungen'));
  };

  VIEWS['cloud-risk-center'] = async function () {
    const actions = can('cloud.ai.analyze') ?
      ['<button class="btn primary small" type="button" data-cloud="ai-analysis">Lokale KI-Empfehlung</button>'] : [];
    return cloudRender('Cloud Risk Center',
      'P11-Risikokontext und lokale, deterministische P13-Empfehlungen; keine autonome oder produktive Änderung.',
      actions, ['/api/cloud/risk?limit=500', '/api/cloud/ai-analyses?limit=500', '/api/cloud/resources?limit=500'],
      (risk, analyses, resources) => cloudKpis([
        ['Risiko-Links', risk.total], ['Hohes Risiko', risk.items.filter(r => r.level === 'high' || r.level === 'critical').length],
        ['KI-Analysen', analyses.total], ['Ressourcen', resources.total]]) +
        '<div class="grid two">' + cloudListPanel('P11-Bewertungen', [
          { t: 'Ressource', r: r => cloudBtn(r.resource_uid, r.resource_uid.slice(-12)) },
          { t: 'Bewertung', r: r => esc(r.assessment_id) }, { t: 'Asset', r: r => esc(r.asset_id || 'unbekannt') },
          { t: 'Stufe', r: r => cloudRisk(r.level) }, { t: 'Score', r: r => esc(r.score) }], risk, 'Keine Risiken') +
        cloudListPanel('Lokale Analysen', [
          { t: 'UID', r: r => esc(r.analysis_uid) }, { t: 'Ressource', r: r => esc(r.resource_uid) },
          { t: 'Frage', r: r => esc(r.question) }, { t: 'Modus', r: r => cloudPill(r.mode) },
          { t: 'Provider', r: r => esc(r.provider_status) }, { t: 'Beleg', r: r => esc((r.citations || []).length) }],
          analyses, 'Keine Analysen') + '</div>');
  };

  VIEWS['cloud-incidents'] = async function () {
    return cloudRender('Cloud Incidents',
      'Echte P6-Incidents aus P22-Ereignissen; keine parallele Incident-Verwaltung.',
      [], ['/api/cloud/incidents?limit=500', '/api/cloud/events?limit=500'],
      (incidents, events) => cloudKpis([
        ['Incidents', incidents.items.length], ['Offen', incidents.items.filter(i => i.status === 'open').length],
        ['Ereignisse', events.items.length], ['Verknüpfte Incidents', events.incidents.length]]) +
        '<div class="grid two">' + cloudListPanel('Incidents', [
          { t: 'UID', r: r => esc(r.incident_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }, { t: 'Priorität', r: r => esc(r.priority_code || 'unbekannt') },
          { t: 'Status', r: r => cloudPill(r.status) }], incidents, 'Keine Incidents') +
        cloudListPanel('Verknüpfte Incidents', [
          { t: 'Incident', r: r => esc(r.incident_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Schwere', r: r => cloudRisk(r.severity) }, { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'Ressource', r: r => cloudBtn(r.source_id, r.source_id.slice(-12)) }],
          { items: events.incidents }, 'Keine verknüpften Incidents') + '</div>');
  };

  VIEWS['cloud-investigations'] = async function () {
    const actions = can('cloud.investigation.manage') ?
      ['<button class="btn primary small" type="button" data-cloud="create-investigation">Untersuchung anlegen</button>'] : [];
    return cloudRender('Investigations',
      'Cloud-Untersuchungen verweisen auf echte P6-Incidents und dokumentieren Belege und Entscheidungen.',
      actions, ['/api/cloud/investigations?limit=500'],
      data => cloudKpis([
        ['Untersuchungen', data.items.length], ['Offen', data.items.filter(i => i.status === 'open').length],
        ['In Bearbeitung', data.items.filter(i => i.status === 'in_progress').length],
        ['Abgeschlossen', data.items.filter(i => i.status === 'closed').length]]) +
        cloudPanel('Untersuchungen', cloudTable([
          { t: 'UID', r: r => esc(r.investigation_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Incident', r: r => esc(r.incident_uid || 'kein Treffer') },
          { t: 'Ressource', r: r => esc(r.resource_uid || 'kein Treffer') },
          { t: 'Status', r: r => cloudPill(r.status) }, { t: 'Owner', r: r => esc(r.owner) },
          { t: 'Belege', r: r => esc((r.evidence || []).length) },
          { t: 'Aktion', r: r => can('cloud.investigation.manage') && r.status !== 'closed' ?
            '<button class="btn small" type="button" data-cloud="update-investigation" data-id="' + esc(r.investigation_uid) + '">Aktualisieren</button>' : '–' }],
          data.items, 'Keine Untersuchungen') + cloudNote(data, 'note')));
  };

  VIEWS['cloud-connectors-integrations'] = async function () {
    const actions = can('cloud.connector.prepare') ?
      ['<button class="btn primary small" type="button" data-cloud="prepare-connector">Connector vorbereiten</button>'] : [];
    return cloudRender('Connectors & Integrations',
      'Vorbereitung, lokale Konfigurationsprüfung, dokumentierter Retry und Sync-Historie; keine Cloud-API und keine Verifikation.',
      actions,
      ['/api/cloud/connectors?limit=500', '/api/cloud/connector-health?limit=500',
        '/api/cloud/connector-syncs?limit=500', '/api/cloud/connector-tests?limit=500'],
      (connectors, health, syncs, tests) => cloudKpis([
        ['Connectoren', connectors.items.length], ['Verifiziert', connectors.items.filter(c => c.verified).length],
        ['Aktiv', connectors.items.filter(c => c.enabled).length], ['Health-Einträge', health.total],
        ['Syncs', syncs.total], ['Fehlgeschlagen', syncs.items.filter(s => s.status === 'failed').length],
        ['Tests', tests.total]]) +
        '<div class="grid two">' + cloudListPanel('Connectoren', [
          { t: 'UID', r: r => esc(r.connector_uid) }, { t: 'Provider', r: r => esc(r.provider) },
          { t: 'Account', r: r => esc(r.account_ref) }, { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'Verifiziert', r: r => cloudBool(r.verified) }, { t: 'Aktiv', r: r => cloudBool(r.enabled) },
          { t: 'Aktion', r: r => can('cloud.connector.manage') ?
            '<button class="btn small" type="button" data-cloud="test-connector" data-id="' + esc(r.connector_uid) + '">Test</button> ' +
            '<button class="btn ghost small" type="button" data-cloud="retry-connector" data-id="' + esc(r.connector_uid) + '">Retry</button>' : '–' }],
          connectors, 'Keine Connectoren') + cloudListPanel('Health', [
          { t: 'Connector', r: r => esc(r.connector_uid) }, { t: 'Provider', r: r => esc(r.provider || 'unbekannt') },
          { t: 'Ergebnis', r: r => cloudPill(r.status) }, { t: 'Detail', r: r => esc(r.detail) },
          { t: 'Zeit', r: r => esc(short(r.ts)) }], health, 'Keine Health-Daten') + '</div>' +
        '<div class="grid two">' + cloudListPanel('Sync-Historie', [
          { t: 'UID', r: r => esc(r.sync_uid) }, { t: 'Connector', r: r => esc(r.connector_uid) },
          { t: 'Modus', r: r => esc(r.mode) }, { t: 'Status', r: r => cloudPill(r.status) },
          { t: 'Einträge', r: r => esc(r.items) }, { t: 'Fehler', r: r => esc(r.error_count) },
          { t: 'Retry', r: r => esc(r.retry_count) }],
          syncs, 'Keine Syncs') + cloudListPanel('Verbindungstests', [
          { t: 'UID', r: r => esc(r.test_uid) }, { t: 'Connector', r: r => esc(r.connector_uid) },
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Ergebnis', r: r => cloudPill(r.result) },
          { t: 'Detail', r: r => esc(r.detail) }], tests, 'Keine Tests') + '</div>' + cloudNote(health, 'note'));
  };

  const CLOUD_REPORT_TYPES = [
    'cloud_security_overview', 'cloud_asset_inventory', 'cloud_security_posture_assessment',
    'cspm_findings', 'cloud_threat_detection', 'iam_risk_assessment', 'cloud_network_security',
    'storage_security', 'container_security', 'kubernetes_security', 'cloud_vulnerability_report',
    'cloud_compliance_assessment', 'cloud_risk_report', 'cloud_incident_report',
    'executive_cloud_security_report'
  ];

  VIEWS['cloud-reports'] = async function () {
    const actions = can('cloud.report.generate') ?
      ['<button class="btn primary small" type="button" data-cloud="generate-report">Bericht erstellen</button>'] : [];
    return cloudRender('Reports',
      '15 benannte Cloud-Berichte als JSON, CSV oder PDF mit Quellen, Zeitraum, Erstellungszeitpunkt und Methode.',
      actions, ['/api/cloud/reports/catalog', '/api/cloud/reports?limit=500'],
      (catalog, reports) => cloudKpis([
        ['Berichtstypen', catalog.items.length], ['Erstellt', reports.total],
        ['PDF', reports.items.filter(r => r.format === 'pdf').length],
        ['CSV', reports.items.filter(r => r.format === 'csv').length]]) +
        '<div class="grid two">' + cloudListPanel('Katalog', [
          { t: 'Typ', r: r => esc(r.type) }, { t: 'Beschreibung', r: r => esc(r.description) },
          { t: 'Formate', r: r => esc((r.formats || []).join(', ')) }], catalog, 'Keine Berichtstypen') +
        cloudListPanel('Erstellte Berichte', [
          { t: 'UID', r: r => esc(r.report_uid) }, { t: 'Typ', r: r => esc(r.report_type) },
          { t: 'Format', r: r => cloudPill(r.format) }, { t: 'Zeitraum', r: r => esc(r.period_from + ' – ' + r.period_to) },
          { t: 'Zeilen', r: r => esc(r.rows) }, { t: 'Bytes', r: r => esc(r.bytes) },
          { t: 'Erstellt', r: r => esc(short(r.created_at)) }], reports, 'Keine Berichte') + '</div>' + cloudNote(catalog, 'note'));
  };

  VIEWS['cloud-settings'] = async function () {
    const actions = [];
    if (can('cloud.export')) actions.push('<button class="btn small" type="button" data-cloud="legacy-report">Ressourcenbericht erstellen</button>');
    if (can('cloud.settings.manage')) actions.push('<button class="btn primary small" type="button" data-cloud="save-settings">Einstellungen speichern</button>');
    return cloudRender('Settings',
      'Eigene Audit-Kette zusätzlich zum zentralen audit_log und grenzwerte der lokalen Analyse.',
      actions, ['/api/cloud/audit?limit=500', '/api/cloud/settings', '/api/cloud/resources?limit=10'],
      (auditData, settingsData, resources) => cloudKpis([
        ['Cloud-API', settingsData.api_fetch_enabled ? 'aktiv' : 'deaktiviert'],
        ['Aktives Scannen', settingsData.active_scan_enabled ? 'aktiv' : 'deaktiviert'],
        ['Produktive Response', settingsData.productive_response_enabled ? 'aktiv' : 'deaktiviert'],
        ['Freigaben erforderlich', settingsData.required_approvals]]) +
        '<div class="grid two">' + cloudListPanel('Cloud Audit', [
          { t: 'Aktion', r: r => esc(r.action) }, { t: 'Objekt', r: r => esc(r.object_uid || 'system') },
          { t: 'Akteur', r: r => esc(r.actor) }, { t: 'Details', r: r => '<div class="json-view">' + esc(r.detail) + '</div>' },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], auditData, 'Keine Cloud-Audits') +
        cloudPanel('Grenzwerte', cloudTable([
          { t: 'Schlüssel', r: r => esc(r.key) },
          { t: 'Wert', r: r => can('cloud.settings.manage') &&
            /max_bytes|resources.max|identities.max|permissions.max|secrets.max|containers.max|kubernetes.max|activity.max|report.max_rows|ti.max_indicators|max_items|risk.high/.test(r.key) ?
            '<input type="number" data-cloud-setting="' + esc(r.key) + '" value="' + esc(r.value) + '">' :
            esc(r.value) }], settingsData.items, 'Keine Einstellungen') + cloudNote(settingsData, 'note')) + '</div>');
  };

  async function handleCloudClick(el) {
    const act = el.dataset.cloud;
    const id = el.dataset.id;
    try {
      if (act === 'refresh') {
        cloudForm('Ansicht aktualisieren', [cloudReason()], async p =>
          api('/api/cloud/refresh', { method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'resource-detail') {
        return await cloudDetail(id);
      } else if (act === 'prepare-connector') {
        cloudForm('Cloud-Connector vorbereiten', [
          { id: 'provider', label: 'Provider', type: 'select',
            options: [['aws', 'AWS'], ['azure', 'Azure'], ['gcp', 'GCP']] },
          { id: 'account_ref', label: 'Account/Subscription/Projekt', required: true },
          { id: 'auth_mode', label: 'Auth-Modus', value: 'unbekannt' },
          { id: 'credential_ref', label: 'Credential-Referenz (wird redigiert)' },
          { id: 'endpoint_hint', label: 'Endpunkt-Hinweis (optional)' }, cloudReason()
        ], async p => api('/api/cloud/connectors', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'import-inventory') {
        cloudForm('Cloud-Inventar importieren', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz / Dateiname' },
          { id: 'document', label: 'Cloud-Inventar JSON (nicht vertrauenswürdig)', type: 'textarea' },
          cloudReason()
        ], async p => {
          let invDoc;
          try { invDoc = JSON.parse(p.document); }
          catch (e) { throw new Error('Ungültiges JSON'); }
          return api('/api/cloud/inventories', { method: 'POST', body: JSON.stringify({
            source: p.source, source_ref: p.source_ref, document: invDoc, reason: p.reason }) });
        });
      } else if (act === 'finding-status') {
        cloudForm('Finding entscheiden', [
          { id: 'status', label: 'Status', type: 'select',
            options: [['acknowledged', 'acknowledged'], ['in_progress', 'in_progress'],
                      ['closed', 'closed'], ['false_positive', 'false_positive']] }, cloudReason()
        ], async p => api('/api/cloud/findings/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'toggle-rule') {
        const rules = await api('/api/cloud/cspm/rules?limit=500');
        const rule = (rules.items || []).find(r => r.rule_id === id);
        if (!rule) throw new Error('CSPM-Regel nicht gefunden');
        cloudForm('CSPM-Regel ändern', [
          { id: 'enabled', label: 'Aktiv', type: 'select',
            options: [['1', 'ja'], ['0', 'nein']], value: rule.enabled ? '1' : '0' }, cloudReason()
        ], async p => api('/api/cloud/cspm/rules/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ updates: { enabled: Number(p.enabled) }, reason: p.reason }) }));
      } else if (act === 'test-rule') {
        cloudForm('CSPM-Regel testen', [
          { id: 'sample', label: 'Beispiel-Objekt (JSON)', type: 'textarea', value: '{"resource":[{"public":1}]}' },
          { id: 'expected', label: 'Erwartung', type: 'select',
            options: [['fail', 'fail'], ['pass', 'pass']] }, cloudReason()
        ], async p => {
          let sample;
          try { sample = JSON.parse(p.sample); }
          catch (e) { throw new Error('Ungültiges JSON'); }
          return api('/api/cloud/cspm/rules/' + encodeURIComponent(id) + '/test', {
            method: 'POST', body: JSON.stringify({ sample: sample, expected: p.expected, reason: p.reason }) });
        });
      } else if (act === 'cspm-exception') {
        const resources = await api('/api/cloud/resources?limit=500');
        const rules = await api('/api/cloud/cspm/rules?limit=500');
        if (!resources.items.length || !rules.items.length) throw new Error('Regel und Ressource erforderlich');
        cloudForm('CSPM-Ausnahme anlegen', [
          { id: 'rule_id', label: 'Regel', type: 'select', options: rules.items.map(r => [r.rule_id, r.rule_id]) },
          { id: 'resource_uid', label: 'Ressource', type: 'select', options: cloudResourceOptions(resources) },
          { id: 'owner', label: 'Owner', value: 'unbekannt' },
          { id: 'expires_at', label: 'Gültig bis (ISO)' }, cloudReason()
        ], async p => api('/api/cloud/cspm/exceptions', { method: 'POST',
          body: JSON.stringify(p) }));
      } else if (act === 'resolve-exception') {
        cloudForm('Ausnahme beenden', [
          { id: 'status', label: 'Status', type: 'select', options: [['revoked', 'revoked'], ['expired', 'expired']] },
          cloudReason()
        ], async p => api('/api/cloud/cspm/exceptions/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify({ status: p.status, reason: p.reason }) }));
      } else if (act === 'create-remediation') {
        const findings = await api('/api/cloud/findings?limit=500');
        if (!findings.items.length) throw new Error('Kein Finding für eine Remediation vorhanden');
        cloudForm('Remediation zuweisen', [
          { id: 'finding_uid', label: 'Finding', type: 'select', options: cloudFindingOptions(findings) },
          { id: 'owner', label: 'Owner', value: 'unbekannt' },
          { id: 'due_at', label: 'Fällig (ISO)' }, cloudReason()
        ], async p => api('/api/cloud/remediations', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'update-remediation') {
        cloudForm('Remediation-Nachweis erfassen', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['assigned', 'assigned'], ['in_progress', 'in_progress'], ['awaiting_verification', 'awaiting_verification'],
            ['verified', 'verified'], ['closed', 'closed'], ['reopened', 'reopened']] },
          { id: 'evidence', label: 'Nachweis', type: 'textarea' },
          { id: 'retest_result', label: 'Retest-Ergebnis', value: 'unbekannt' }, cloudReason()
        ], async p => api('/api/cloud/remediations/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify(p) }));
      } else if (act === 'create-response') {
        const items = await api('/api/cloud/resources?limit=500');
        if (!items.items.length) throw new Error('Für Response ist keine Ressource vorhanden');
        cloudForm('Response-Dry-Run vorbereiten', [
          { id: 'resource_uid', label: 'Ressource', type: 'select', options: cloudResourceOptions(items) },
          { id: 'kind', label: 'Typ', type: 'select',
            options: [['network_policy_request', 'network_policy_request'],
                      ['storage_acl_request', 'storage_acl_request'],
                      ['credential_rotation_request', 'credential_rotation_request'],
                      ['permission_review_request', 'permission_review_request'],
                      ['incident_followup', 'incident_followup']] },
          { id: 'target', label: 'Ziel (optional)' }, cloudReason()
        ], async p => api('/api/cloud/response-actions', { method: 'POST', body: JSON.stringify({
          resource_uid: p.resource_uid, kind: p.kind, target: p.target, dry_run: true,
          reason: p.reason }) }));
      } else if (act === 'approve-response') {
        cloudForm('Freigabe dokumentieren (Vier-Augen)', [cloudReason()], async p =>
          api('/api/cloud/response-actions/' + encodeURIComponent(id) + '/approve', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'create-investigation') {
        cloudForm('Cloud-Untersuchung anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'incident_uid', label: 'P6-Incident UID (optional)' },
          { id: 'resource_uid', label: 'Ressourcen UID (optional)' },
          { id: 'finding_uid', label: 'Finding UID (optional)' }, cloudReason()
        ], async p => api('/api/cloud/investigations', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'update-investigation') {
        cloudForm('Untersuchung aktualisieren', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['in_progress', 'in_progress'], ['closed', 'closed']] },
          { id: 'summary', label: 'Zusammenfassung', type: 'textarea' },
          { id: 'note', label: 'Notiz', type: 'textarea' }, cloudReason()
        ], async p => api('/api/cloud/investigations/' + encodeURIComponent(id), { method: 'PATCH',
          body: JSON.stringify(p) }));
      } else if (act === 'test-connector') {
        cloudForm('Lokalen Verbindungstest ausführen', [cloudReason()], async p =>
          api('/api/cloud/connectors/' + encodeURIComponent(id) + '/test', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'retry-connector') {
        cloudForm('Retry dokumentieren', [cloudReason()], async p =>
          api('/api/cloud/connectors/' + encodeURIComponent(id) + '/retry', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
      } else if (act === 'import-stix') {
        cloudForm('Lokales STIX-2-Bundle importieren', [
          { id: 'source', label: 'Quelle', value: 'lokales STIX-Bundle' },
          { id: 'bundle', label: 'STIX-Bundle JSON', type: 'textarea' }, cloudReason()
        ], async p => {
          let bundle;
          try { bundle = JSON.parse(p.bundle); }
          catch (e) { throw new Error('Ungültiges JSON'); }
          return api('/api/cloud/ti-enrichments/stix', { method: 'POST', body: JSON.stringify({
            bundle: bundle, source: p.source, reason: p.reason }) });
        });
      } else if (act === 'ai-analysis') {
        const resources = await api('/api/cloud/resources?limit=500');
        if (!resources.items.length) throw new Error('Keine Ressource für eine Analyse vorhanden');
        cloudForm('Lokale Cloud-KI-Empfehlung', [
          { id: 'resource_uid', label: 'Ressource', type: 'select', options: cloudResourceOptions(resources) },
          { id: 'question', label: 'Frage', type: 'textarea', value: 'Welche Risiken sind priorisiert?' }, cloudReason()
        ], async p => api('/api/cloud/ai-analyses', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'generate-report') {
        cloudForm('Cloud-Bericht erstellen', [
          { id: 'report_type', label: 'Typ', type: 'select', options: CLOUD_REPORT_TYPES.map(x => [x, x]) },
          { id: 'format', label: 'Format', type: 'select', options: [['pdf', 'PDF'], ['csv', 'CSV'], ['json', 'JSON']] },
          { id: 'period_from', label: 'Zeitraum von' }, { id: 'period_to', label: 'Zeitraum bis' }, cloudReason()
        ], async p => cloudDownload('/api/cloud/reports/generate', p, 'PHASE22-' + p.report_type + '.' + p.format));
      } else if (act === 'legacy-report') {
        const items = await api('/api/cloud/resources?limit=500');
        if (!items.items.length) throw new Error('Keine Ressource für einen Bericht vorhanden');
        cloudForm('Ressourcenbericht erstellen', [
          { id: 'resource_uid', label: 'Ressource', type: 'select', options: cloudResourceOptions(items) },
          { id: 'format', label: 'Format', type: 'select', options: [['json', 'json'], ['csv', 'csv']] }, cloudReason()
        ], async p => cloudDownload('/api/cloud/resources/' + encodeURIComponent(p.resource_uid) + '/report',
          { format: p.format, reason: p.reason }, 'PHASE22-cloud.' + p.format));
      } else if (act === 'save-settings') {
        const updates = {};
        $$('[data-cloud-setting]').forEach(input => { updates[input.dataset.cloudSetting] = Number(input.value); });
        cloudForm('Einstellungen speichern', [cloudReason()], async p => api('/api/cloud/settings',
          { method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'cloud-form') return;
    e.preventDefault();
    const payload = {};
    $$('#cloud-form [data-cloud-field]').forEach(field => { payload[field.dataset.cloudField] = field.value.trim(); });
    const fn = S.cloudSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.cloudSubmit = null;
      toast('Cloud-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });


  // ---------- P24 – DATA SECURITY, DLP & INFORMATION PROTECTION ----------

  const DATA_VIEW_IDS = [
    'data-security-dashboard', 'data-inventory', 'data-discovery', 'data-classification',
    'dlp-monitoring', 'dlp-policy-management', 'data-exfiltration-detection',
    'insider-threat-detection', 'sensitive-data-access', 'email-data-protection',
    'web-data-protection', 'cloud-data-protection', 'database-activity-monitoring',
    'endpoint-data-protection', 'data-risk-center', 'data-security-incidents',
    'investigations-evidence', 'connectors-integrations', 'data-reports', 'data-settings'
  ];

  const DATA_REPORT_TYPES = [
    'data_security_overview', 'data_inventory', 'data_classification_report',
    'dlp_monitoring_report', 'data_exfiltration_report', 'insider_risk_report',
    'sensitive_access_report', 'email_data_protection_report', 'web_data_protection_report',
    'cloud_data_protection_report', 'database_activity_report', 'data_incident_report'
  ];

  function dataHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function dataKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function dataPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    return '<span class="pill ' + esc(key) + '">' + esc(key) + '</span>';
  }
  function dataRisk(value) {
    const key = String(value || 'unbekannt');
    return '<span class="pill ' + (key === 'critical' || key === 'high' ? 'mismatch' :
      key === 'medium' ? 'missing' : 'good') + '">' + esc(key) + '</span>';
  }
  function dataBool(value) {
    return value ? '<span class="pill good">ja</span>' : '<span class="pill mismatch">nein</span>';
  }
  function dataTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function dataPanel(title, body) {
    return '<section class="panel"><h2>' + esc(title) + '</h2>' + body + '</section>';
  }
  function dataListPanel(title, columns, data, empty) {
    return dataPanel(title, dataTable(columns, data.items || [], empty || 'Keine Einträge') +
      dataNote(data, 'note'));
  }
  function dataNote(data, key) {
    return data && data[key] ? '<div class="cmd-note">' + esc(data[key]) + '</div>' : '';
  }
  function dataRefresh() {
    return '<button class="btn ghost small" type="button" data-data="refresh">Aktualisieren</button>';
  }
  function dataBtn(act, id, title) {
    return '<button class="btn ghost small" type="button" data-data="' + esc(act) + '" data-id="' +
      esc(id) + '">' + esc(title) + '</button>';
  }
  function dataForm(title, fields, submitFn) {
    S.dataSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-data-field="' + esc(f.id) + '">' + (f.options || []).map(o =>
          '<option value="' + esc(o[0]) + '"' + (value === String(o[0]) ? ' selected' : '') + '>' +
          esc(o[1]) + '</option>').join('') + '</select>';
      } else if (f.type === 'textarea') {
        input = '<textarea data-data-field="' + esc(f.id) + '" rows="6">' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type || 'text') + '" data-data-field="' + esc(f.id) +
          '" value="' + esc(value) + '">';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' +
        input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2></div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="data-security-form" class="qa-form">' + body +
      '<div class="row-actions"><button class="btn ghost small" type="button" data-act="close-modal">' +
      'Abbrechen</button><button class="btn primary small" type="submit">Speichern und auditieren</button>' +
      '</div></form>');
  }
  function dataReason() { return { id: 'reason', label: 'Begründung', type: 'textarea', required: true }; }
  async function dataRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => api(p)));
        const node = $('#data-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#data-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = dataHead(title, sub, [dataRefresh()].concat(actions || [])) +
      '<div id="data-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  function dataDownload(path, body, filename) {
    fetch(path, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' },
      S.token ? { Authorization: 'Bearer ' + S.token } : {}), body: JSON.stringify(body) })
      .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(b => { const a = document.createElement('a'); a.href = URL.createObjectURL(b);
        a.download = filename; a.click(); URL.revokeObjectURL(a.href); })
      .catch(e => toast(e.message, 'err'));
  }
  function dataAssetOptions(data) {
    return (data.items || []).map(r => [r.asset_uid, String(r.name).slice(0, 90)]);
  }
  function dataReviewOptions(data) {
    return (data.items || []).map(r => [r.review_uid,
      String(r.asset_uid + ' / ' + r.decision).slice(0, 90)]);
  }
  function dataPolicyOptions(data) {
    return (data.items || []).map(r => [r.policy_id, String(r.title).slice(0, 90)]);
  }
  function dataImportAction() {
    return can('data.inventory.import') ?
      '<button class="btn primary small" type="button" data-data="import-inventory">' +
      'Inventar importieren</button>' : '';
  }

  VIEWS['data-security-dashboard'] = async function () {
    return dataRender('Data Security Dashboard',
      'Lokale, nicht vertrauenswürdige Inventare; keine Inhaltsüberwachung, kein Fetch und keine produktive Blockierung.',
      [dataImportAction()],
      ['/api/data-security/overview', '/api/data-security/assets?limit=10',
        '/api/data-security/dlp/events?limit=10', '/api/data-security/insider/indicators?limit=10'],
      (d, assets, dlp, insider) => dataKpis([
        ['Assets', d.assets], ['Sensible Assets', d.sensitive_assets],
        ['Offene Findings', d.open_findings], ['DLP-Ereignisse', d.dlp_events],
        ['Kritische DLP-Ereignisse', d.critical_dlp_events], ['Exfiltration', d.exfiltration_findings],
        ['Insider-Hinweise', d.insider_indicators], ['Ungeprüft', d.unreviewed_insider],
        ['Hohes Risiko', d.risk_high], ['Offene Freigaben', d.pending_approvals],
        ['Reviews', d.high_risk_reviews], ['Verifizierte Connectoren', d.connectors_verified]]) +
        '<div class="grid two">' + dataListPanel('Risiko-Assets', [
          { t: 'Name', r: r => dataBtn('asset-detail', r.asset_uid, String(r.name).slice(0, 35)) },
          { t: 'Klassifizierung', r: r => dataPill(r.classification) },
          { t: 'Risiko', r: r => dataRisk(r.risk_level) },
          { t: 'Owner', r: r => esc(r.owner) }], assets, 'Keine Assets') +
        dataListPanel('DLP-Ereignisse', [
          { t: 'Policy', r: r => esc(r.policy_id) },
          { t: 'Kanal', r: r => dataPill(r.channel) },
          { t: 'Klassifizierung', r: r => dataPill(r.classification) },
          { t: 'Schwere', r: r => dataRisk(r.severity) }], dlp, 'Keine Ereignisse') + '</div>' +
        '<div class="grid two">' + dataListPanel('Insider-Hinweise', [
          { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Art', r: r => esc(r.kind) },
          { t: 'Score', r: r => esc(r.score) },
          { t: 'Prüfung', r: r => dataPill(r.review_status) }], insider, 'Keine Hinweise') +
        dataPanel('Hinweis', '<div class="notice">' + esc(d.note) + '</div>') + '</div>');
  };

  VIEWS['data-inventory'] = async function () {
    return dataRender('Data Inventory', 'Inventarisierte Datenbestände mit Klassifizierung und Risiko, ohne Dateiinhalte.',
      [dataImportAction()], ['/api/data-security/assets?limit=500', '/api/data-security/sources?limit=200'],
      (assets, sources) => dataKpis([['Assets', assets.total], ['Quellen', (sources.items || []).length],
        ['Verifiziert', (assets.items || []).filter(a => a.verified).length]]) +
        dataListPanel('Daten-Assets', [
          { t: 'UID', r: r => dataBtn('asset-detail', r.asset_uid, String(r.asset_uid).slice(0, 30)) },
          { t: 'Name', r: r => esc(r.name) },
          { t: 'Klassifizierung', r: r => dataPill(r.classification) },
          { t: 'Zweck', r: r => esc(r.purpose) },
          { t: 'Verschlüsselung', r: r => esc(r.encryption) },
          { t: 'Risiko', r: r => dataRisk(r.risk_level) }], assets, 'Keine Assets') +
        dataListPanel('Lokale Quellen', [
          { t: 'Name', r: r => esc(r.name) }, { t: 'Ort', r: r => esc(r.location) },
          { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Verifiziert', r: r => dataBool(r.verified) }], sources, 'Keine Quellen'));
  };

  VIEWS['data-discovery'] = async function () {
    return dataRender('Data Discovery',
      'Kontrollierte Auswertung bereits vorhandener lokaler Metadaten; kein aktives Scannen und kein Dateizugriff.',
      [dataImportAction()], ['/api/data-security/discovery-events?limit=500',
        '/api/data-security/sources?limit=200', '/api/data-security/findings?limit=20'],
      (events, sources, findings) => dataKpis([['Discovery-Ereignisse', (events.items || []).length],
        ['Quellen', (sources.items || []).length], ['Findings', (findings.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Discovery-Ereignisse', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) }, { t: 'Art', r: r => esc(r.kind) },
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Status', r: r => dataPill(r.status) }],
          events, 'Keine Discovery-Ereignisse') +
        dataListPanel('Neue Findings', [
          { t: 'Kategorie', r: r => esc(r.category) }, { t: 'Regel', r: r => esc(r.rule_id) },
          { t: 'Konfidenz', r: r => esc(r.confidence) }, { t: 'Status', r: r => dataPill(r.status) }],
          findings, 'Keine Findings') + '</div>');
  };

  VIEWS['data-classification'] = async function () {
    const reviewAction = can('data.classification.manage') ?
      '<button class="btn primary small" type="button" data-data="create-review">Review anlegen</button>' : '';
    return dataRender('Data Classification',
      'Regelbasierte Klassifizierung mit menschlicher Korrektur; Treffer sind Hinweise.',
      [reviewAction], ['/api/data-security/classifications?limit=100',
        '/api/data-security/classification-rules?limit=200', '/api/data-security/findings?limit=200',
        '/api/data-security/reviews?limit=200'],
      (classes, rules, findings, reviews) => dataKpis([
        ['Klassen', (classes.items || []).length], ['Regeln', (rules.items || []).length],
        ['Findings', (findings.items || []).length], ['Reviews', (reviews.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Klassifizierungen', [
          { t: 'Code', r: r => esc(r.code) }, { t: 'Label', r: r => esc(r.label) },
          { t: 'Rang', r: r => esc(r.rank) }], classes, 'Keine Klassifizierungen') +
        dataListPanel('Regeln', [
          { t: 'ID', r: r => esc(r.rule_id) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Klasse', r: r => dataPill(r.classification) }, { t: 'Version', r: r => esc(r.version) },
          { t: 'Ändern', r: r => can('data.classification.manage') ?
            dataBtn('rule-update', r.rule_uid, 'Regel') : '–' }], rules, 'Keine Regeln') + '</div>' +
        '<div class="grid two">' + dataListPanel('Findings', [
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Kategorie', r: r => esc(r.category) },
          { t: 'Klasse', r: r => dataPill(r.classification) },
          { t: 'Entscheid', r: r => can('data.classification.manage') ?
            dataBtn('finding-status', r.finding_uid, 'Entscheiden') : '–' }], findings, 'Keine Findings') +
        dataListPanel('Reviews', [
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Entscheidung', r: r => dataPill(r.decision) },
          { t: 'Korrektur', r: r => esc(r.corrected_classification || '–') },
          { t: 'Entscheiden', r: r => can('data.classification.manage') ?
            dataBtn('review-decide', r.review_uid, 'Entscheiden') : '–' }], reviews, 'Keine Reviews') + '</div>');
  };

  VIEWS['dlp-monitoring'] = async function () {
    return dataRender('DLP Monitoring',
      'DLP-Ereignisse aus Policies im Testmodus; keine Inhaltsüberwachung und keine produktive Blockierung.',
      [], ['/api/data-security/dlp/events?limit=500', '/api/data-security/transfer-events?limit=200',
        '/api/data-security/access-events?limit=200'],
      (dlp, transfers, access) => dataKpis([
        ['Ereignisse', (dlp.items || []).length],
        ['Kritisch', (dlp.items || []).filter(r => r.severity === 'critical').length],
        ['Transfers', (transfers.items || []).length], ['Zugriffe', (access.items || []).length]]) +
        dataListPanel('DLP-Ereignisse', [
          { t: 'UID', r: r => esc(r.event_uid) }, { t: 'Policy', r: r => esc(r.policy_id) },
          { t: 'Kanal', r: r => dataPill(r.channel) }, { t: 'Ziel', r: r => esc(r.destination) },
          { t: 'Schwere', r: r => dataRisk(r.severity) }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Bearbeiten', r: r => can('data.event.manage') ?
            dataBtn('dlp-status', r.event_uid, 'Status') : '–' }], dlp, 'Keine DLP-Ereignisse') +
        '<div class="grid two">' + dataListPanel('Transfers', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Kanal', r: r => esc(r.channel) },
          { t: 'Ziel', r: r => esc(r.destination) }, { t: 'Bytes', r: r => esc(r.bytes) }],
          transfers, 'Keine Transfers') + dataListPanel('Zugriffe', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Methode', r: r => esc(r.method) },
          { t: 'Ergebnis', r: r => esc(r.result) }, { t: 'Status', r: r => dataPill(r.permission_status) }],
          access, 'Keine Zugriffe') + '</div>');
  };

  VIEWS['dlp-policy-management'] = async function () {
    const actions = [];
    if (can('data.dlp.manage')) {
      actions.push('<button class="btn primary small" type="button" data-data="policy-create">Policy anlegen</button>');
      actions.push('<button class="btn small" type="button" data-data="exception-create">Ausnahme anlegen</button>');
    }
    return dataRender('DLP Policy Management',
      'Deklarative Policies im Testmodus; Versionen und Ausnahmen sind auditiert.',
      actions, ['/api/data-security/dlp/policies?limit=200', '/api/data-security/dlp/exceptions?limit=200',
        '/api/data-security/dlp/policy-versions?limit=100', '/api/data-security/dlp/policy-history?limit=100'],
      (policies, exceptions, versions, history) => dataKpis([
        ['Policies', (policies.items || []).length], ['Ausnahmen', (exceptions.items || []).length],
        ['Versionen', (versions.items || []).length], ['Änderungen', (history.items || []).length]]) +
        dataListPanel('Policies', [
          { t: 'ID', r: r => esc(r.policy_id) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Klasse', r: r => dataPill(r.classification) },
          { t: 'Aktion', r: r => dataPill(r.action) }, { t: 'Modus', r: r => dataPill(r.mode) },
          { t: 'Version', r: r => esc(r.version) }, { t: 'Ändern', r: r => can('data.dlp.manage') ?
            dataBtn('policy-update', r.policy_id, 'Ändern') : '–' }], policies, 'Keine Policies') +
        '<div class="grid two">' + dataListPanel('Ausnahmen', [
          { t: 'Policy', r: r => esc(r.policy_id) }, { t: 'Asset', r: r => esc(r.asset_uid) },
          { t: 'Status', r: r => dataPill(r.status) }, { t: 'Ablauf', r: r => esc(r.expires_at || '–') },
          { t: 'Beenden', r: r => can('data.dlp.manage') ?
            dataBtn('exception-decide', r.exception_uid, 'Beenden') : '–' }], exceptions, 'Keine Ausnahmen') +
        dataListPanel('Policy-Historie', [
          { t: 'Policy', r: r => esc(r.policy_id) }, { t: 'Aktion', r: r => esc(r.action) },
          { t: 'Benutzer', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)) }],
          history, 'Keine Historie') + '</div>');
  };

  VIEWS['data-exfiltration-detection'] = async function () {
    return dataRender('Data Exfiltration Detection',
      'Transfermuster gegen lokale Baseline; Erkenntnisse sind technische Hinweise.',
      [], ['/api/data-security/exfiltration/findings?limit=500',
        '/api/data-security/transfer-events?limit=500', '/api/data-security/baselines?limit=500'],
      (findings, transfers, baselines) => dataKpis([
        ['Findings', (findings.items || []).length],
        ['Hoch', (findings.items || []).filter(r => r.level === 'high').length],
        ['Transfers', (transfers.items || []).length], ['Baselines', (baselines.items || []).length]]) +
        dataListPanel('Exfiltrationshinweise', [
          { t: 'UID', r: r => esc(r.finding_uid) }, { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Art', r: r => esc(r.kind) }, { t: 'Score', r: r => esc(r.score) },
          { t: 'Level', r: r => dataRisk(r.level) }, { t: 'Prüfung', r: r => dataPill(r.review_status) },
          { t: 'Prüfen', r: r => can('data.event.manage') ?
            dataBtn('exfil-review', r.finding_uid, 'Prüfen') : '–' }], findings, 'Keine Hinweise') +
        '<div class="grid two">' + dataListPanel('Transfers', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Kanal', r: r => esc(r.channel) },
          { t: 'Ziel', r: r => esc(r.destination) }, { t: 'Bytes', r: r => esc(r.bytes) }],
          transfers, 'Keine Transfers') + dataListPanel('Verhaltensbaselines', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Kanal', r: r => esc(r.channel) },
          { t: 'Ø Bytes', r: r => esc(Math.round(r.avg_bytes)) }, { t: 'Stichprobe', r: r => esc(r.sample_size) }],
          baselines, 'Keine Baselines') + '</div>');
  };

  VIEWS['insider-threat-detection'] = async function () {
    return dataRender('Insider Threat Detection',
      'Technische Hinweise ausschließlich für menschliche Kontextprüfung; keine Beschuldigung und keine Automatisierung.',
      [], ['/api/data-security/insider/indicators?limit=500',
        '/api/data-security/access-events?limit=200', '/api/data-security/file-events?limit=200'],
      (indicators, access, files) => dataKpis([
        ['Hinweise', (indicators.items || []).length],
        ['Ungeprüft', (indicators.items || []).filter(r => r.review_status === 'unreviewed').length],
        ['Zugriffe', (access.items || []).length], ['Dateiaktionen', (files.items || []).length]]) +
        dataListPanel('Insider-Hinweise', [
          { t: 'UID', r: r => esc(r.indicator_uid) }, { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Art', r: r => esc(r.kind) }, { t: 'Score', r: r => esc(r.score) },
          { t: 'Level', r: r => dataRisk(r.level) }, { t: 'Prüfung', r: r => dataPill(r.review_status) },
          { t: 'Begründung', r: r => esc(String(r.rationale).slice(0, 100)) },
          { t: 'Prüfen', r: r => can('data.event.manage') ?
            dataBtn('insider-review', r.indicator_uid, 'Prüfen') : '–' }], indicators, 'Keine Hinweise') +
        dataNote(indicators, 'note') + dataListPanel('Zugriffsereignisse', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Methode', r: r => esc(r.method) },
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Bytes', r: r => esc(r.bytes) }],
          access, 'Keine Zugriffe'));
  };

  VIEWS['sensitive-data-access'] = async function () {
    return dataRender('Sensitive Data Access',
      'Zugriffs- und Dateimetadaten auf klassifizierten Daten; keine Inhalte.',
      [], ['/api/data-security/access-events?limit=500', '/api/data-security/file-events?limit=500',
        '/api/data-security/findings?limit=100'],
      (access, files, findings) => dataKpis([
        ['Zugriffe', (access.items || []).length], ['Dateiaktionen', (files.items || []).length],
        ['Findings', (findings.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Zugriffe', [
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Methode', r: r => esc(r.method) }, { t: 'Ergebnis', r: r => esc(r.result) },
          { t: 'Berechtigung', r: r => dataPill(r.permission_status) },
          { t: 'Klasse', r: r => dataPill(r.classification) }], access, 'Keine Zugriffe') +
        dataListPanel('Dateiaktionen', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Aktion', r: r => esc(r.action) },
          { t: 'Pfad (redigiert)', r: r => esc(r.path_redacted) }, { t: 'Gerät', r: r => esc(r.device_ref) }],
          files, 'Keine Dateiaktionen') + '</div>');
  };

  VIEWS["email-data-protection"] = async function () {
    return dataRender('Email Data Protection',
      'DLP-Hinweise auf dem E-Mail-Kanal; kein Postfachabruf und keine Nachrichteninhalte.',
      [], ['/api/data-security/dlp/events?channel=email&limit=500',
        '/api/data-security/correlations?limit=100'],
      (dlp, links) => dataKpis([['E-Mail-Ereignisse', (dlp.items || []).length],
        ['Kritisch', (dlp.items || []).filter(r => r.severity === 'critical').length],
        ['Verknüpfte Events', (links.events || []).length]]) +
        dataListPanel('E-Mail-DLP', [
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Policy', r: r => esc(r.policy_id) },
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Ziel', r: r => esc(r.destination) },
          { t: 'Klasse', r: r => dataPill(r.classification) }, { t: 'Schwere', r: r => dataRisk(r.severity) }],
          dlp, 'Keine E-Mail-DLP-Ereignisse') + dataPanel('Grenzen',
          '<div class="notice">' + esc(links.note) + '</div>'));
  };

  VIEWS["web-data-protection"] = async function () {
    return dataRender('Web Data Protection',
      'DLP-Hinweise auf dem Web-Kanal; kein aktives Scannen und keine Inhaltsüberwachung.',
      [], ['/api/data-security/dlp/events?channel=web&limit=500',
        '/api/data-security/assets?limit=200'],
      (dlp, assets) => dataKpis([['Web-Ereignisse', (dlp.items || []).length],
        ['Assets', assets.total]]) + dataListPanel('Web-DLP', [
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Policy', r: r => esc(r.policy_id) },
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Ziel', r: r => esc(r.destination) },
          { t: 'Klasse', r: r => dataPill(r.classification) }, { t: 'Schwere', r: r => dataRisk(r.severity) }],
          dlp, 'Keine Web-DLP-Ereignisse'));
  };

  VIEWS["cloud-data-protection"] = async function () {
    return dataRender('Cloud Data Protection',
      'Lokale Cloud-Datenmetadaten; Connectoren bleiben vorbereitet und unverifiziert.',
      [], ['/api/data-security/dlp/events?channel=cloud_storage&limit=500',
        '/api/data-security/connectors?limit=200'],
      (dlp, connectors) => dataKpis([
        ['Cloud-DLP', (dlp.items || []).length], ['Connectoren', (connectors.items || []).length],
        ['Verifiziert', (connectors.items || []).filter(c => c.verified).length]]) +
        dataListPanel('Cloud-DLP', [
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Policy', r: r => esc(r.policy_id) },
          { t: 'Ziel', r: r => esc(r.destination) }, { t: 'Klasse', r: r => dataPill(r.classification) },
          { t: 'Schwere', r: r => dataRisk(r.severity) }], dlp, 'Keine Cloud-DLP-Ereignisse') +
        dataNote(connectors, 'note'));
  };

  VIEWS['database-activity-monitoring'] = async function () {
    return dataRender('Database Activity Monitoring',
      'Metadaten lokaler Datenbankaktivitäten; keine Abfrageinhalte und keine Datenbank-Verbindung.',
      [], ['/api/data-security/db-servers?limit=200', '/api/data-security/db-activities?limit=500'],
      (servers, activities) => dataKpis([
        ['Server', (servers.items || []).length], ['Aktivitäten', (activities.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Datenbankserver', [
          { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.db_type) },
          { t: 'Umgebung', r: r => esc(r.environment) }, { t: 'Verschlüsselung', r: r => esc(r.encryption) },
          { t: 'Verifiziert', r: r => dataBool(r.verified) }], servers, 'Keine Server') +
        dataListPanel('Aktivitäten', [
          { t: 'Zeit', r: r => esc(short(r.ts)) }, { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Aktion', r: r => esc(r.action) }, { t: 'Zeilen', r: r => esc(r.rows) },
          { t: 'Ergebnis', r: r => esc(r.result) }], activities, 'Keine Aktivitäten') + '</div>');
  };

  VIEWS['endpoint-data-protection'] = async function () {
    return dataRender('Endpoint Data Protection',
      'Datei- und Endpoint-Metadaten aus lokalen Importen; keine Geräteinteraktion.',
      [], ['/api/data-security/file-events?limit=500', '/api/data-security/dlp/events?channel=endpoint&limit=500'],
      (files, dlp) => dataKpis([['Dateiaktionen', (files.items || []).length],
        ['Endpoint-DLP', (dlp.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Dateiaktionen', [
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Aktion', r: r => esc(r.action) },
          { t: 'Pfad (redigiert)', r: r => esc(r.path_redacted) }, { t: 'Bytes', r: r => esc(r.bytes) },
          { t: 'Klasse', r: r => dataPill(r.classification) }], files, 'Keine Dateiaktionen') +
        dataListPanel('Endpoint-DLP', [
          { t: 'Policy', r: r => esc(r.policy_id) }, { t: 'Benutzer', r: r => esc(r.user_ref) },
          { t: 'Schwere', r: r => dataRisk(r.severity) }, { t: 'Status', r: r => dataPill(r.status) }],
          dlp, 'Keine Endpoint-DLP-Ereignisse') + '</div>');
  };

  VIEWS['data-risk-center'] = async function () {
    const actions = [];
    if (can('data.response.manage')) actions.push('<button class="btn primary small" type="button" data-data="response-create">Dry-Run vorbereiten</button>');
    if (can('data.ai.analyze')) actions.push('<button class="btn small" type="button" data-data="ai-analysis">Lokale Empfehlung</button>');
    return dataRender('Data Risk Center',
      'Risikobewertung und dry-run Response-Aktionen mit Vier-Augen-Freigabe; keine produktive Blockierung.',
      actions, ['/api/data-security/risk?limit=500', '/api/data-security/assets?limit=500',
        '/api/data-security/correlations?limit=200', '/api/data-security/response-actions?limit=200',
        '/api/data-security/approvals?limit=200', '/api/data-security/ai-analyses?limit=100'],
      (risks, assets, links, responses, approvals, ai) => dataKpis([
        ['Risiken', (risks.items || []).length], ['Hohes Risiko', (assets.items || []).filter(a => a.risk_level === 'high' || a.risk_level === 'critical').length],
        ['P11-Treffer', (links.incidents || []).filter(i => i.source === 'p24_event').length && (risks.items || []).filter(r => r.p11_link !== 'kein Treffer').length],
        ['P12-Links', (links.controls || []).length], ['P19-Links', (links.identities || []).length],
        ['Freigaben offen', (responses.items || []).filter(r => r.status === 'pending_approval').length],
        ['KI-Empfehlungen', (ai.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Risiken', [
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Score', r: r => esc(r.score) },
          { t: 'Level', r: r => dataRisk(r.level) }, { t: 'P11', r: r => esc(r.p11_link) }],
          risks, 'Keine Risiken') + dataListPanel('Dry-Run Response', [
          { t: 'Aktion', r: r => esc(r.action_uid) }, { t: 'Art', r: r => esc(r.kind) },
          { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Freigeben', r: r => can('data.response.approve') && r.status === 'pending_approval' ?
            dataBtn('response-approve', r.action_uid, 'Freigeben') : '–' }], responses, 'Keine Aktionen') + '</div>' +
        '<div class="grid two">' + dataListPanel('Freigaben', [
          { t: 'Aktion', r: r => esc(r.action_uid) }, { t: 'Benutzer', r: r => esc(r.approver) },
          { t: 'Entscheidung', r: r => dataPill(r.decision) }], approvals, 'Keine Freigaben') +
        dataListPanel('Lokale KI-Empfehlungen', [
          { t: 'Asset', r: r => esc(r.asset_uid) }, { t: 'Modus', r: r => dataPill(r.mode) },
          { t: 'Anfrage', r: r => esc(String(r.question).slice(0, 80)) }], ai, 'Keine Empfehlungen') + '</div>');
  };

  VIEWS['data-security-incidents'] = async function () {
    return dataRender('Data Security Incidents',
      'Verknüpfte P6-Incidents aus echten P24-Ereignissen; keine zweite Incident-Engine.',
      [], ['/api/data-security/incidents?limit=500', '/api/data-security/dlp/events?severity=critical&limit=200'],
      (incidents, dlp) => dataKpis([['Incidents', (incidents.items || []).length],
        ['Kritische DLP-Ereignisse', (dlp.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Incidents', [
          { t: 'UID', r: r => esc(r.incident_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Schwere', r: r => dataRisk(r.severity) }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Erstellt', r: r => esc(short(r.created_at)) }], incidents, 'Keine Incidents') +
        dataListPanel('Kritische Ereignisse', [
          { t: 'Policy', r: r => esc(r.policy_id) }, { t: 'Kanal', r: r => esc(r.channel) },
          { t: 'Benutzer', r: r => esc(r.user_ref) }, { t: 'Ziel', r: r => esc(r.destination) }],
          dlp, 'Keine kritischen Ereignisse') + '</div>');
  };

  VIEWS['investigations-evidence'] = async function () {
    const actions = [];
    if (can('data.investigation.manage')) actions.push('<button class="btn primary small" type="button" data-data="investigation-create">Untersuchung anlegen</button>');
    if (can('data.evidence.manage')) actions.push('<button class="btn small" type="button" data-data="evidence-acquire">Beweis sichern</button>');
    return dataRender('Investigations & Evidence',
      'Lokale Untersuchungen und Metadaten-Beweise mit Hash; keine Dateiinhalte und keine automatische Beschuldigung.',
      actions, ['/api/data-security/investigations?limit=500', '/api/data-security/evidence?limit=500',
        '/api/data-security/investigation-steps?limit=500'],
      (investigations, evidence, steps) => dataKpis([
        ['Untersuchungen', (investigations.items || []).length],
        ['Beweise', (evidence.items || []).length], ['Schritte', (steps.items || []).length]]) +
        '<div class="grid two">' + dataListPanel('Untersuchungen', [
          { t: 'UID', r: r => esc(r.investigation_uid) }, { t: 'Titel', r: r => esc(r.title) },
          { t: 'Incident', r: r => esc(r.incident_id || '–') }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Aktualisieren', r: r => can('data.investigation.manage') ?
            dataBtn('investigation-update', r.investigation_uid, 'Aktualisieren') : '–' }],
          investigations, 'Keine Untersuchungen') +
        dataListPanel('Beweise', [
          { t: 'UID', r: r => esc(r.evidence_uid) }, { t: 'Art', r: r => esc(r.kind) },
          { t: 'Hash', r: r => esc(String(r.hash_sha256).slice(0, 18)) },
          { t: 'P17', r: r => esc(r.p17_evidence_uid || '–') },
          { t: 'Integrität', r: r => dataPill(r.integrity) }], evidence, 'Keine Beweise') + '</div>' +
        dataListPanel('Untersuchungsschritte', [
          { t: 'Untersuchung', r: r => esc(r.investigation_uid) }, { t: 'Schritt', r: r => esc(r.step) },
          { t: 'Benutzer', r: r => esc(r.actor) }, { t: 'Zeit', r: r => esc(short(r.created_at)) }],
          steps, 'Keine Schritte'));
  };

  VIEWS['connectors-integrations'] = async function () {
    const actions = can('data.source.manage') ?
      ['<button class="btn primary small" type="button" data-data="connector-prepare">Connector vorbereiten</button>'] : [];
    return dataRender('Connectors & Integrations',
      'Connectoren werden nur vorbereitet. Quoten, Ratenlimits und Berechtigungen bleiben nicht abgefragt.',
      actions, ['/api/data-security/connectors?limit=200', '/api/data-security/connector-tests?limit=200',
        '/api/data-security/connector-syncs?limit=200', '/api/data-security/sources?limit=200'],
      (connectors, tests, syncs, sources) => dataKpis([
        ['Connectoren', (connectors.items || []).length],
        ['Verifiziert', (connectors.items || []).filter(c => c.verified).length],
        ['Tests', (tests.items || []).length], ['Syncs', (syncs.items || []).length],
        ['Quellen', (sources.items || []).length]]) +
        dataListPanel('Connectoren', [
          { t: 'UID', r: r => esc(r.connector_uid) }, { t: 'Art', r: r => esc(r.kind) },
          { t: 'Anbieter', r: r => esc(r.provider) }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Verifiziert', r: r => dataBool(r.verified) }, { t: 'Aktiv', r: r => dataBool(r.enabled) },
          { t: 'Test', r: r => can('data.source.manage') ?
            dataBtn('connector-test', r.connector_uid, 'Test') + ' ' +
            dataBtn('connector-retry', r.connector_uid, 'Retry') : '–' }], connectors, 'Keine Connectoren') +
        '<div class="grid two">' + dataListPanel('Tests', [
          { t: 'Connector', r: r => esc(r.connector_uid) }, { t: 'Ergebnis', r: r => dataPill(r.result) },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], tests, 'Keine Tests') +
        dataListPanel('Syncs', [
          { t: 'Connector', r: r => esc(r.connector_uid) }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Elemente', r: r => esc(r.items) }, { t: 'Fehler', r: r => esc(r.errors) }],
          syncs, 'Keine Syncs') + '</div>' + dataNote(connectors, 'note'));
  };

  VIEWS['data-reports'] = async function () {
    const action = can('data.export') ?
      '<button class="btn primary small" type="button" data-data="report-generate">Bericht erstellen</button>' : '';
    return dataRender('Reports',
      'Zwölf benannte Berichte als JSON, CSV oder PDF mit Quellen, Zeitraum, Erstellungszeit und Methode.',
      [action], ['/api/data-security/reports/catalog', '/api/data-security/reports?limit=200'],
      (catalog, reports) => dataKpis([['Berichtstypen', (catalog.items || []).length],
        ['Erstellt', (reports.items || []).length]]) +
        dataListPanel('Katalog', [
          { t: 'Typ', r: r => esc(r.type) }, { t: 'Beschreibung', r: r => esc(r.description) },
          { t: 'Formate', r: r => esc((r.formats || []).join(', ')) }], catalog, 'Keine Berichte') +
        dataListPanel('Verlauf', [
          { t: 'Typ', r: r => esc(r.report_type) }, { t: 'Format', r: r => esc(r.format) },
          { t: 'Zeilen', r: r => esc(r.rows) }, { t: 'Bytes', r: r => esc(r.bytes) },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], reports, 'Kein Verlauf') +
        dataNote(catalog, 'note'));
  };

  VIEWS['data-settings'] = async function () {
    const actions = [];
    if (can('data.settings.manage')) {
      actions.push('<button class="btn primary small" type="button" data-data="settings-save">Einstellungen speichern</button>');
      actions.push('<button class="btn small" type="button" data-data="retention-create">Retention anlegen</button>');
    }
    return dataRender('Settings',
      'Lokale Grenzwerte, Aufbewahrung und Audit; produktive Response und externe KI bleiben hart deaktiviert.',
      actions, ['/api/data-security/settings?limit=200', '/api/data-security/retention/policies?limit=200',
        '/api/data-security/retention/runs?limit=200', '/api/data-security/audit?limit=200'],
      (settings, policies, runs, audit) => dataKpis([
        ['Einstellungen', (settings.items || []).length], ['Retention', (policies.items || []).length],
        ['Läufe', (runs.items || []).length], ['Audit-Ereignisse', (audit.items || []).length],
        ['Fetch', dataBool(settings.fetch_enabled)], ['Scannen', dataBool(settings.scan_enabled)],
        ['Produktive Response', dataBool(settings.productive_response_enabled)],
        ['Externe KI', dataBool(settings.external_ai_enabled)]]) +
        dataPanel('Einstellungen', '<div class="grid two">' + (settings.items || []).map(r =>
          '<label class="field"><span>' + esc(r.key) + '</span><input type="number" ' +
          'data-data-setting="' + esc(r.key) + '" value="' + esc(r.value) + '"' +
          (r.key.indexOf('data.discovery.fetch_enabled') === 0 ||
           r.key.indexOf('data.discovery.scan_enabled') === 0 ||
           r.key.indexOf('data.response.production_enabled') === 0 ||
           r.key.indexOf('data.ai.external_enabled') === 0 ? ' disabled' : '') +
          '></label>').join('') +
          '</div><div class="notice">' + esc(settings.note) + '</div>') +
        '<div class="grid two">' + dataListPanel('Retention-Richtlinien', [
          { t: 'Name', r: r => esc(r.name) }, { t: 'Tabelle', r: r => esc(r.table_name) },
          { t: 'Tage', r: r => esc(r.retention_days) }, { t: 'Status', r: r => dataPill(r.status) },
          { t: 'Dokumentieren', r: r => can('data.settings.manage') ?
            dataBtn('retention-run', r.policy_uid, 'Lauf') : '–' }], policies, 'Keine Richtlinien') +
        dataListPanel('Retention-Läufe', [
          { t: 'Policy', r: r => esc(r.policy_uid) }, { t: 'Kandidaten', r: r => esc(r.candidates) },
          { t: 'Gelöscht', r: r => esc(r.deleted) }, { t: 'Status', r: r => dataPill(r.status) }],
          runs, 'Keine Läufe') + '</div>' +
        dataListPanel('Audit', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) }, { t: 'Aktion', r: r => esc(r.action) },
          { t: 'Benutzer', r: r => esc(r.actor) }, { t: 'Objekt', r: r => esc(r.object_uid) }],
          audit, 'Keine Audit-Ereignisse'));
  };

  async function handleDataClick(target) {
    const act = target.dataset.data;
    const id = target.dataset.id || '';
    try {
      if (act === 'refresh') {
        if (S.viewRefresh) await S.viewRefresh();
      } else if (act === 'asset-detail') {
        const d = await api('/api/data-security/assets/' + encodeURIComponent(id));
        const safe = { asset: d.asset, description: d.description, location: d.location,
          system_ref: d.system_ref, findings: d.findings.slice(0, 20),
          risk: d.risk.slice(0, 10), dlp_events: d.dlp_events.slice(0, 20),
          iocs: d.iocs.slice(0, 20), controls: d.controls.slice(0, 20),
          identities: d.identities.slice(0, 20), incidents: d.incidents.slice(0, 20) };
        openModal('<div class="modal-heading"><div><h2>' + esc(d.asset.name) +
          '</h2></div><button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
          '<div class="qa-detail"><div class="json-view">' +
          esc(JSON.stringify(safe, null, 2).slice(0, 14000)) + '</div></div>');
      } else if (act === 'import-inventory') {
        dataForm('Lokales Dateninventar importieren', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz', value: '/local/inventory.json' },
          { id: 'document', label: 'JSON-Dokument', type: 'textarea',
            value: '{"assets":[{"name":"beispiel.csv","classification":"confidential","owner":"Team"}]}' },
          dataReason()
        ], async p => {
          let document;
          try { document = JSON.parse(p.document); }
          catch (e) { throw new Error('Ungültiges JSON'); }
          return api('/api/data-security/inventories', { method: 'POST', body: JSON.stringify({
            source: p.source, source_ref: p.source_ref, document: document, reason: p.reason }) });
        });
      } else if (act === 'create-review') {
        const assets = await api('/api/data-security/assets?limit=500');
        if (!assets.items.length) throw new Error('Kein Asset für ein Review vorhanden');
        dataForm('Klassifizierungsreview anlegen', [
          { id: 'asset_uid', label: 'Asset', type: 'select', options: dataAssetOptions(assets) },
          { id: 'finding_uid', label: 'Finding UID (optional)' }, dataReason()
        ], async p => api('/api/data-security/reviews', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'review-decide') {
        dataForm('Review-Entscheidung', [
          { id: 'decision', label: 'Entscheidung', type: 'select', options: [
            ['confirmed', 'confirmed'], ['corrected', 'corrected'], ['rejected', 'rejected']] },
          { id: 'corrected_classification', label: 'Korrigierte Klasse', type: 'select', options: [
            ['', 'keine'], ['public', 'public'], ['internal', 'internal'],
            ['confidential', 'confidential'], ['restricted', 'restricted'], ['personal', 'personal']] },
          { id: 'false_positive', label: 'False Positive', type: 'select', options: [
            ['false', 'nein'], ['true', 'ja']] }, dataReason()
        ], async p => api('/api/data-security/reviews/' + encodeURIComponent(id) + '/decide', {
          method: 'POST', body: JSON.stringify({ decision: p.decision,
            corrected_classification: p.corrected_classification,
            false_positive: p.false_positive === 'true', reason: p.reason }) }));
      } else if (act === 'rule-update') {
        const rules = await api('/api/data-security/classification-rules?limit=500');
        const rule = (rules.items || []).find(r => r.rule_uid === id) || {};
        dataForm('Klassifizierungsregel ändern', [
          { id: 'title', label: 'Titel', value: rule.title || '' },
          { id: 'classification', label: 'Klasse', type: 'select',
            value: rule.classification || 'confidential', options: [
              ['public', 'public'], ['internal', 'internal'], ['confidential', 'confidential'],
              ['restricted', 'restricted'], ['personal', 'personal']] },
          { id: 'confidence', label: 'Konfidenz', type: 'number', value: rule.confidence || 60 },
          { id: 'enabled', label: 'Aktiv', type: 'select', options: [
            ['true', 'ja'], ['false', 'nein']] }, dataReason()
        ], async p => api('/api/data-security/classification-rules/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify({ updates: { title: p.title,
            classification: p.classification, confidence: Number(p.confidence),
            enabled: p.enabled === 'true' }, reason: p.reason }) }));
      } else if (act === 'finding-status') {
        dataForm('Finding entscheiden', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['reviewed', 'reviewed'], ['false_positive', 'false_positive'],
            ['accepted', 'accepted']] }, dataReason()
        ], async p => api('/api/data-security/findings/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p) }));
      } else if (act === 'dlp-status') {
        dataForm('DLP-Ereignis bearbeiten', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['new', 'new'], ['in_review', 'in_review'], ['closed', 'closed'],
            ['false_positive', 'false_positive'], ['escalated', 'escalated']] }, dataReason()
        ], async p => api('/api/data-security/dlp/events/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p) }));
      } else if (act === 'exfil-review') {
        dataForm('Exfiltrationshinweis prüfen', [
          { id: 'status', label: 'Prüfstatus', type: 'select', options: [
            ['unreviewed', 'unreviewed'], ['reviewed', 'reviewed'], ['false_positive', 'false_positive']] },
          dataReason()
        ], async p => api('/api/data-security/exfiltration/findings/' + encodeURIComponent(id) + '/review', {
          method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'insider-review') {
        dataForm('Insider-Hinweis menschlich prüfen', [
          { id: 'review_status', label: 'Prüfstatus', type: 'select', options: [
            ['unreviewed', 'unreviewed'], ['in_review', 'in_review'], ['reviewed', 'reviewed'],
            ['false_positive', 'false_positive']] },
          { id: 'review_note', label: 'Kontextnotiz', type: 'textarea' }, dataReason()
        ], async p => api('/api/data-security/insider/indicators/' + encodeURIComponent(id) + '/review', {
          method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'policy-create') {
        dataForm('DLP-Policy anlegen', [
          { id: 'policy_id', label: 'Policy-ID', value: 'P24-DLP-100' },
          { id: 'title', label: 'Titel' },
          { id: 'classification', label: 'Klasse', type: 'select', options: [
            ['internal', 'internal'], ['confidential', 'confidential'],
            ['restricted', 'restricted'], ['personal', 'personal']] },
          { id: 'channels', label: 'Kanäle (kommagetrennt)', value: 'email,web' },
          { id: 'destination_categories', label: 'Zielkategorien (kommagetrennt)', value: 'external,unknown' },
          { id: 'condition', label: 'Bedingung JSON', type: 'textarea', value: '{"min_classification_rank":2}' },
          { id: 'action', label: 'Aktion', type: 'select', options: [
            ['alert', 'alert'], ['review', 'review'], ['log', 'log']] },
          { id: 'severity', label: 'Schwere', type: 'select', options: [
            ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          dataReason()
        ], async p => api('/api/data-security/dlp/policies', { method: 'POST', body: JSON.stringify({
          policy_id: p.policy_id, title: p.title, classification: p.classification,
          channels: p.channels.split(',').map(x => x.trim()).filter(Boolean),
          destination_categories: p.destination_categories.split(',').map(x => x.trim()).filter(Boolean),
          condition: JSON.parse(p.condition), action: p.action, severity: p.severity, reason: p.reason }) }));
      } else if (act === 'policy-update') {
        dataForm('DLP-Policy ändern', [
          { id: 'severity', label: 'Schwere', type: 'select', options: [
            ['low', 'low'], ['medium', 'medium'], ['high', 'high'], ['critical', 'critical']] },
          { id: 'priority', label: 'Priorität', type: 'number', value: 100 },
          { id: 'enabled', label: 'Aktiv', type: 'select', options: [['true', 'ja'], ['false', 'nein']] },
          dataReason()
        ], async p => api('/api/data-security/dlp/policies/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify({ updates: { severity: p.severity,
            priority: Number(p.priority), enabled: p.enabled === 'true' }, reason: p.reason }) }));
      } else if (act === 'exception-create') {
        const policies = await api('/api/data-security/dlp/policies?limit=500');
        const assets = await api('/api/data-security/assets?limit=500');
        dataForm('Policy-Ausnahme anlegen', [
          { id: 'policy_id', label: 'Policy', type: 'select', options: dataPolicyOptions(policies) },
          { id: 'asset_uid', label: 'Asset', type: 'select', options: dataAssetOptions(assets) },
          { id: 'user_ref', label: 'Benutzer (optional)' }, { id: 'expires_at', label: 'Ablauf (optional)' },
          dataReason()
        ], async p => api('/api/data-security/dlp/exceptions', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'exception-decide') {
        dataForm('Ausnahme beenden', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['active', 'active'], ['expired', 'expired'], ['revoked', 'revoked']] }, dataReason()
        ], async p => api('/api/data-security/dlp/exceptions/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p) }));
      } else if (act === 'connector-prepare') {
        dataForm('Connector unverifiziert vorbereiten', [
          { id: 'kind', label: 'Art', type: 'select', options: [
            ['endpoint', 'endpoint'], ['filesystem', 'filesystem'], ['email', 'email'],
            ['cloud_storage', 'cloud_storage'], ['database', 'database'], ['web', 'web'],
            ['network', 'network']] },
          { id: 'provider', label: 'Anbieter' }, { id: 'account_ref', label: 'Referenz' },
          { id: 'auth_mode', label: 'Auth-Modus', value: 'unbekannt' },
          { id: 'credential_ref', label: 'Credential-Referenz (wird nur fingerprinted)', type: 'password' },
          { id: 'endpoint_hint', label: 'Endpunkt-Hinweis (optional)' }, dataReason()
        ], async p => api('/api/data-security/connectors', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'connector-test' || act === 'connector-retry') {
        const suffix = act === 'connector-test' ? '/test' : '/retry';
        dataForm(act === 'connector-test' ? 'Lokalen Test dokumentieren' : 'Retry dokumentieren', [
          dataReason()
        ], async p => api('/api/data-security/connectors/' + encodeURIComponent(id) + suffix, {
          method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'investigation-create') {
        dataForm('Untersuchung anlegen', [
          { id: 'title', label: 'Titel' }, { id: 'asset_uid', label: 'Asset UID (optional)' },
          { id: 'dlp_event_uid', label: 'DLP-Ereignis UID (optional)' },
          { id: 'user_ref', label: 'Benutzer (optional)' }, dataReason()
        ], async p => api('/api/data-security/investigations', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'investigation-update') {
        dataForm('Untersuchung aktualisieren', [
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['in_progress', 'in_progress'], ['closed', 'closed']] },
          { id: 'summary', label: 'Zusammenfassung', type: 'textarea' },
          { id: 'note', label: 'Notiz', type: 'textarea' }, dataReason()
        ], async p => api('/api/data-security/investigations/' + encodeURIComponent(id), {
          method: 'PATCH', body: JSON.stringify(p) }));
      } else if (act === 'evidence-acquire') {
        const investigations = await api('/api/data-security/investigations?limit=500');
        const dlp = await api('/api/data-security/dlp/events?limit=500');
        if (!investigations.items.length) throw new Error('Keine Untersuchung vorhanden');
        dataForm('Metadaten-Beweis sichern', [
          { id: 'investigation_uid', label: 'Untersuchung', type: 'select',
            options: (investigations.items || []).map(r => [r.investigation_uid, String(r.title).slice(0, 90)]) },
          { id: 'dlp_event_uid', label: 'DLP-Ereignis', type: 'select',
            options: [['', 'keines']].concat((dlp.items || []).map(r => [r.event_uid,
              String(r.policy_id + ' / ' + r.channel).slice(0, 90)])) },
          { id: 'kind', label: 'Beweisart', type: 'select', options: [
            ['metadata', 'metadata'], ['indicator', 'indicator'], ['risk', 'risk'],
            ['decision', 'decision'], ['link', 'link']] },
          { id: 'p17_case_uid', label: 'P17-Fall UID (optional)' }, dataReason()
        ], async p => api('/api/data-security/evidence', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'response-create') {
        const assets = await api('/api/data-security/assets?limit=500');
        const dlp = await api('/api/data-security/dlp/events?limit=500');
        dataForm('Dry-Run Response vorbereiten', [
          { id: 'asset_uid', label: 'Asset', type: 'select', options: [['', 'optional']].concat(dataAssetOptions(assets)) },
          { id: 'dlp_event_uid', label: 'DLP-Ereignis', type: 'select', options: [['', 'optional']].concat(
            (dlp.items || []).map(r => [r.event_uid, String(r.policy_id + ' / ' + r.channel).slice(0, 90)])) },
          { id: 'kind', label: 'Aktion', type: 'select', options: [
            ['quarantine_recommendation', 'quarantine_recommendation'], ['access_review', 'access_review'],
            ['owner_notification', 'owner_notification'], ['dlp_policy_tuning', 'dlp_policy_tuning'],
            ['manual_hold_recommendation', 'manual_hold_recommendation']] },
          { id: 'target', label: 'Ziel (redigiert)' }, dataReason()
        ], async p => api('/api/data-security/response-actions', { method: 'POST', body: JSON.stringify({
          asset_uid: p.asset_uid, dlp_event_uid: p.dlp_event_uid, kind: p.kind, target: p.target,
          dry_run: true, reason: p.reason }) }));
      } else if (act === 'response-approve') {
        dataForm('Freigabe dokumentieren', [dataReason()], async p =>
          api('/api/data-security/response-actions/' + encodeURIComponent(id) + '/approve', {
            method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'ai-analysis') {
        const assets = await api('/api/data-security/assets?limit=500');
        if (!assets.items.length) throw new Error('Kein Asset für eine Analyse vorhanden');
        dataForm('Lokale Data-Security-Empfehlung', [
          { id: 'asset_uid', label: 'Asset', type: 'select', options: dataAssetOptions(assets) },
          { id: 'question', label: 'Frage', type: 'textarea', value: 'Welche Risiken sind priorisiert?' },
          dataReason()
        ], async p => api('/api/data-security/ai-analyses', { method: 'POST', body: JSON.stringify(p) }));
      } else if (act === 'report-generate') {
        dataForm('Bericht erstellen', [
          { id: 'report_type', label: 'Typ', type: 'select', options: DATA_REPORT_TYPES.map(x => [x, x]) },
          { id: 'format', label: 'Format', type: 'select', options: [
            ['pdf', 'PDF'], ['csv', 'CSV'], ['json', 'JSON']] },
          { id: 'period_from', label: 'Zeitraum von' }, { id: 'period_to', label: 'Zeitraum bis' },
          dataReason()
        ], async p => dataDownload('/api/data-security/reports/generate', p,
          'PHASE24-' + p.report_type + '.' + p.format));
      } else if (act === 'settings-save') {
        const updates = {};
        $$('[data-data-setting]').forEach(input => {
          if (!input.disabled) updates[input.dataset.dataSetting] = Number(input.value);
        });
        dataForm('Einstellungen speichern', [dataReason()], async p => api('/api/data-security/settings', {
          method: 'POST', body: JSON.stringify({ updates: updates, reason: p.reason }) }));
      } else if (act === 'retention-create') {
        dataForm('Aufbewahrungsrichtlinie anlegen', [
          { id: 'name', label: 'Name', value: 'DLP-Ereignisse' },
          { id: 'table_name', label: 'Tabelle', type: 'select', options: [
            ['p24_dlp_events', 'p24_dlp_events'], ['p24_findings', 'p24_findings'],
            ['p24_access_events', 'p24_access_events'], ['p24_transfer_events', 'p24_transfer_events'],
            ['p24_insider_indicators', 'p24_insider_indicators']] },
          { id: 'retention_days', label: 'Tage', type: 'number', value: 365 }, dataReason()
        ], async p => api('/api/data-security/retention/policies', { method: 'POST', body: JSON.stringify({
          name: p.name, table_name: p.table_name, retention_days: Number(p.retention_days),
          reason: p.reason }) }));
      } else if (act === 'retention-run') {
        dataForm('Aufbewahrung dokumentieren', [dataReason()], async p =>
          api('/api/data-security/retention/runs/' + encodeURIComponent(id) + '/run', {
            method: 'POST', body: JSON.stringify(p) }));
      }
    } catch (e) { toast(e.message, 'err'); }
  }

  document.addEventListener('click', async e => {
    const target = e.target.closest('[data-data]');
    if (!target) return;
    e.preventDefault();
    await handleDataClick(target);
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'data-security-form') return;
    e.preventDefault();
    const payload = {};
    $$('#data-security-form [data-data-field]').forEach(field => {
      payload[field.dataset.dataField] = field.value.trim();
    });
    const fn = S.dataSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.dataSubmit = null;
      toast('Data-Security-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'idn-form') return;
    e.preventDefault();
    const payload = {};
    $$('#idn-form [data-idn-field]').forEach(field => { payload[field.dataset.idnField] = field.value.trim(); });
    const fn = S.idnSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.idnSubmit = null;
      toast('Identity-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { toast(err.message, 'err'); }
  });

  // ---------- P25 – BUSINESS CONTINUITY, DR & CRISIS MANAGEMENT ----------

  const BC_API = '/api/business-continuity';
  const BC_VIEW_IDS = [
    'bc-command-center', 'bc-business-impact-analysis', 'bc-processes', 'bc-rto-rpo',
    'bc-dr-plans', 'bc-backup-monitoring', 'bc-ransomware-recovery', 'bc-crisis-management',
    'bc-crisis-teams', 'bc-emergency-tasks', 'bc-crisis-communication',
    'bc-critical-infrastructure', 'bc-recovery-operations', 'bc-recovery-testing',
    'bc-supplier-continuity', 'bc-crisis-timeline', 'bc-decision-log',
    'bc-ai-crisis-assistant', 'bc-reports', 'bc-settings'
  ];
  const BC_REPORT_TYPES = [
    'business_continuity_status', 'disaster_recovery_readiness', 'backup_health',
    'rto_rpo_compliance', 'ransomware_recovery', 'crisis_management',
    'business_impact_analysis', 'critical_infrastructure', 'recovery_test',
    'supplier_continuity', 'lessons_learned'
  ];
  const BC_CRITICALITIES = ['critical', 'high', 'medium', 'low'];
  const BC_TASK_STATUSES = ['open', 'assigned', 'in_progress', 'pending_approval',
    'blocked', 'done', 'cancelled'];
  const BC_RESPONSE_KINDS = ['restore', 'failover', 'isolate_system', 'reconnect',
    'backup_change', 'infrastructure_change', 'recommission'];

  // Einheitlicher API-Zugriff: api() übernimmt Auth-Header und JSON-Parsing,
  // bcApi() ergänzt die P25-spezifische Fehlerausgabe.
  async function bcApi(path, options) {
    const value = String(path || '');
    const full = value.indexOf('/api/') === 0 ? value :
      BC_API + (value.charAt(0) === '/' ? value : '/' + value);
    try {
      return await api(full, options);
    } catch (e) {
      e.bcReported = true;
      toast('BC: ' + (e.message || 'API-Fehler'), 'err');
      throw e;
    }
  }

  // EntityModel/UpdateModel der P25-Router erwarten data/updates getrennt von der Begründung.
  async function bcEntityApi(path, payload) {
    const data = Object.assign({}, payload || {});
    const reason = data.reason;
    delete data.reason;
    return bcApi(path, { method: 'POST', body: JSON.stringify({ data: data, reason: reason }) });
  }
  async function bcUpdateApi(path, payload) {
    const updates = Object.assign({}, payload || {});
    const reason = updates.reason;
    delete updates.reason;
    return bcApi(path, { method: 'PATCH', body: JSON.stringify({ updates: updates, reason: reason }) });
  }

  async function bcDownload(path, body, filename) {
    try {
      const res = await fetch(path, {
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json' },
          S.token ? { Authorization: 'Bearer ' + S.token } : {}),
        body: JSON.stringify(body)
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = href;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 2000);
    } catch (e) { toast('BC-Bericht: ' + e.message, 'err'); }
  }

  function bcObject(data) { return data && typeof data === 'object' ? data : {}; }
  function bcItems(data) {
    if (Array.isArray(data)) return data;
    const d = bcObject(data);
    return Array.isArray(d.items) ? d.items : [];
  }
  function bcText(value) {
    if (value == null || value === '') return '–';
    if (Array.isArray(value)) return value.length ? value.map(bcText).join(', ') : '–';
    if (typeof value === 'object') return JSON.stringify(value).slice(0, 180);
    return String(value);
  }
  function bcInt(value, fallback) {
    const n = Number(value);
    return isFinite(n) ? n : (fallback || 0);
  }
  function bcList(value) {
    return String(value || '').split(/[\n,;]+/).map(x => x.trim()).filter(Boolean).slice(0, 60);
  }
  function bcOptions(data, uid, fields, emptyLabel) {
    const options = emptyLabel ? [['', emptyLabel]] : [];
    return options.concat(bcItems(data).map(r => {
      const label = (fields || []).map(f => r[f]).filter(v => v != null && v !== '')
        .map(bcText).join(' / ').slice(0, 90);
      return [r[uid], label || r[uid]];
    }));
  }
  function bcHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function bcKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function bcPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    let cls = 'pill';
    if (BC_CRITICALITIES.indexOf(key) >= 0 || key === 'critical' || key === 'high') cls += ' bc-' + key;
    else if (['violation', 'failed', 'compromised', 'critical'].indexOf(key) >= 0) cls += ' bad';
    else if (['pending', 'pending_approval', 'planned', 'open', 'prepared', 'unbekannt',
      'prepared_unverified', 'monitoring', 'in_progress', 'warning', 'blocked',
      'nicht abgefragt'].indexOf(key) >= 0) cls += ' warn';
    else if (['done', 'closed', 'ok', 'verified', 'approved_manual', 'acknowledged',
      'active', 'verified_local', 'completed'].indexOf(key) >= 0) cls += ' good';
    return '<span class="' + cls + '">' + esc(key) + '</span>';
  }
  function bcBool(value) {
    return value ? '<span class="pill good">ja</span>' : '<span class="pill warn">nein</span>';
  }
  function bcBar(value, max, label) {
    const target = bcInt(max, 0);
    const actual = bcInt(value, -1);
    const pct = target > 0 && actual >= 0 ? Math.max(0, Math.min(100,
      Math.round(actual / target * 100))) : 0;
    return '<div class="bc-progress" title="' + esc(label || 'Soll-Ist') + '">' +
      '<span style="width:' + pct + '%"></span></div>';
  }
  function bcTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function bcPanel(title, body) {
    return '<section class="panel"><h2>' + esc(title) + '</h2>' + body + '</section>';
  }
  function bcListPanel(title, columns, data, empty) {
    return bcPanel(title, bcTable(columns, bcItems(data), empty || 'Keine Einträge') +
      bcNote(data, 'note'));
  }
  function bcNote(data, key) {
    return data && data[key] ? '<div class="cmd-note">' + esc(data[key]) + '</div>' : '';
  }
  function bcBoundary(text) {
    return '<div class="notice critical">' + esc(text) + '</div>';
  }
  function bcBtn(act, id, title) {
    return '<button class="btn ghost small" type="button" data-bc="' + esc(act) + '"' +
      (id ? ' data-id="' + esc(id) + '"' : '') + '>' + esc(title) + '</button>';
  }
  function bcRefresh() {
    return '<button class="btn ghost small" type="button" data-bc="refresh">Aktualisieren</button>';
  }
  function bcReason() {
    return { id: 'reason', label: 'Begründung', type: 'textarea', required: true };
  }
  function bcForm(title, fields, submitFn, sub) {
    S.bcSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-bc-field="' + esc(f.id) + '"' + (f.required ? ' required' : '') + '>' +
          (f.options || []).map(o => '<option value="' + esc(o[0]) + '"' +
            (value === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') +
          '</select>';
      } else if (f.type === 'textarea' || f.type === 'json') {
        input = '<textarea data-bc-field="' + esc(f.id) + '" rows="' + (f.rows || 4) + '"' +
          (f.required ? ' required' : '') + '>' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type === 'number' ? 'number' : 'text') +
          '" data-bc-field="' + esc(f.id) + '" value="' + esc(value) + '"' +
          (f.required ? ' required' : '') + '>';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' +
        input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2>' +
      (sub ? '<p class="muted">' + esc(sub) + '</p>' : '') + '</div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="bc-form" class="qa-form">' + body +
      '<div class="notice">Alle Änderungen werden begründet und auditiert.</div>' +
      '<div class="row-actions"><button class="btn ghost small" type="button" ' +
      'data-act="close-modal">Abbrechen</button><button class="btn primary small" ' +
      'type="submit">Speichern und auditieren</button></div></form>');
  }
  async function bcRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => bcApi(p)));
        const node = $('#bc-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#bc-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = bcHead(title, sub, [bcRefresh()].concat(actions || [])) +
      '<div id="bc-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }

  VIEWS['bc-command-center'] = async function () {
    const actions = [];
    if (can('bc.crisis.manage')) actions.push(bcBtn('crisis-create', '', 'Krise eröffnen'));
    if (can('bc.restore.approve')) actions.push(bcBtn('recovery-operation-approve', '', 'Freigaben prüfen'));
    return bcRender('BC Command Center',
      'Lokale Lage aus Geschäftskontinuität, Wiederherstellung und Krisen – keine erfundenen Live-Daten, keine produktive Wiederherstellung.',
      actions, [BC_API + '/overview', BC_API + '/crises?limit=100', BC_API + '/tasks?limit=100',
        BC_API + '/recovery-operations?limit=100', BC_API + '/backup-risk', BC_API + '/audit?limit=50'],
      (overview, crises, tasks, operations, backup, audit) => {
        const o = bcObject(overview);
        return bcKpis([
          ['Kritische Prozesse', o.critical_processes], ['Registrierte Pläne', o.registered_plans],
          ['Aktive Krisen', o.active_crises], ['Krisenstufe', o.current_crisis_level],
          ['Offene Aufgaben', o.open_tasks], ['Überfällige Aufgaben', o.overdue_tasks],
          ['Backup-Risiken', o.backup_risks], ['RTO-Verletzungen', o.rto_violations],
          ['RPO-Verletzungen', o.rpo_violations], ['Offene Recovery-Schritte', o.open_recovery_actions],
          ['Kritische Systeme', o.critical_systems], ['Überfällige Prüfungen', o.overdue_tests]]) +
          '<div class="grid two">' + bcListPanel('Aktive Krisen', [
            { t: 'Titel', r: r => bcBtn('crisis-detail', r.crisis_uid, bcText(r.title).slice(0, 36)) },
            { t: 'Stufe', r: r => bcPill(r.level) },
            { t: 'Status', r: r => bcPill(r.status) },
            { t: 'Leitung', r: r => esc(bcText(r.lead)) }], crises, 'Keine Krisen') +
          bcListPanel('Recovery-Operationen', [
            { t: 'Aktion', r: r => esc(bcText(r.kind)) },
            { t: 'Ziel', r: r => esc(bcText(r.scope).slice(0, 40)) },
            { t: 'Status', r: r => bcPill(r.status) },
            { t: 'Dry-Run', r: r => bcBool(r.dry_run) }], operations, 'Keine Operationen') + '</div>' +
          '<div class="grid two">' + bcListPanel('Notfallaufgaben', [
            { t: 'Aufgabe', r: r => esc(bcText(r.title).slice(0, 45)) },
            { t: 'Priorität', r: r => bcPill(r.priority) },
            { t: 'Status', r: r => bcPill(r.status) },
            { t: 'Fällig', r: r => esc(short(r.due_at)) }], tasks, 'Keine Aufgaben') +
          bcListPanel('Backup-Risiken', [
            { t: 'System', r: r => esc(bcText(r.name)) },
            { t: 'Grund', r: r => esc(bcText(r.reasons)) },
            { t: 'Schwere', r: r => bcPill(r.severity) }], backup, 'Keine Backup-Risiken') + '</div>' +
          bcListPanel('Audit', [
            { t: 'Zeit', r: r => esc(short(r.created_at)) },
            { t: 'Aktion', r: r => esc(bcText(r.action)) },
            { t: 'Actor', r: r => esc(bcText(r.actor)) },
            { t: 'Objekt', r: r => esc(bcText(r.object_uid)) }], audit, 'Keine Audit-Ereignisse') +
          bcBoundary('Keine produktive Wiederherstellung; Notfallmaßnahmen werden nur als Dry-Run mit Freigabe dokumentiert.') +
          bcNote(overview, 'note');
      });
  };

  VIEWS['bc-business-impact-analysis'] = async function () {
    const actions = [];
    if (can('bc.process.manage')) actions.push(bcBtn('process-create', '', 'Prozess anlegen'));
    if (can('bc.impact.manage')) actions.push(bcBtn('impact-create', '', 'Impact bewerten'));
    if (can('bc.dependency.manage')) actions.push(bcBtn('dependency-create', '', 'Abhängigkeit erfassen'));
    return bcRender('Business Impact Analyse',
      'Kritikalität, Auswirkungen und dokumentierte Abhängigkeiten aus lokalen Daten; Bewertungen sind erklärbar und nicht automatisch.',
      actions, [BC_API + '/business-processes?limit=300', BC_API + '/impact-assessments?limit=300',
        BC_API + '/risks?limit=300', BC_API + '/dependencies?limit=300',
        BC_API + '/correlations?limit=100', BC_API + '/incidents?limit=100'],
      (processes, impacts, risks, dependencies, correlations, incidents) => {
        const pr = bcItems(processes);
        const riskRows = bcItems(risks);
        return bcKpis([
          ['Prozesse', pr.length], ['Kritisch', pr.filter(p => p.criticality === 'critical').length],
          ['Impact-Bewertungen', bcItems(impacts).length],
          ['Hohes Risiko', riskRows.filter(r => r.risk_level === 'high' || r.risk_level === 'critical').length],
          ['Abhängigkeiten', bcItems(dependencies).length],
          ['Verknüpfte Incidents', bcItems(incidents).length]]) +
          '<div class="grid two">' + bcListPanel('Geschäftsprozesse', [
            { t: 'Name', r: r => bcBtn('process-detail', r.process_uid, bcText(r.name).slice(0, 36)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Owner', r: r => esc(bcText(r.owner)) },
            { t: 'Status', r: r => bcPill(r.status) }], processes, 'Keine Prozesse') +
          bcListPanel('Auswirkungsbewertungen', [
            { t: 'Prozess', r: r => esc(bcText(r.process_uid).slice(0, 30)) },
            { t: 'Finanziell', r: r => esc(bcText(r.financial_impact)) },
            { t: 'Operativ', r: r => esc(bcText(r.operational_impact)) },
            { t: 'Rechtlich', r: r => esc(bcText(r.legal_impact)) },
            { t: 'Score', r: r => esc(bcText(r.impact_score)) }], impacts, 'Keine Bewertungen') + '</div>' +
          '<div class="grid two">' + bcListPanel('Risikobewertung', [
            { t: 'Prozess', r: r => esc(bcText(r.name)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Impact', r: r => esc(bcText(r.impact_score)) },
            { t: 'RTO-Verletzungen', r: r => esc(bcText(r.rto_violations)) },
            { t: 'Risiko', r: r => bcPill(r.risk_level) }], risks, 'Keine Risiken') +
          bcListPanel('Abhängigkeiten', [
            { t: 'Prozess', r: r => esc(bcText(r.process_uid).slice(0, 28)) },
            { t: 'Name', r: r => esc(bcText(r.name)) },
            { t: 'Art', r: r => esc(bcText(r.dependency_type)) },
            { t: 'Status', r: r => bcPill(r.status) }], dependencies, 'Keine Abhängigkeiten') + '</div>' +
          bcPanel('Optionale SOC-Korrelationen', '<div class="grid three">' +
            ['iocs', 'risks', 'controls', 'cmdb', 'cloud', 'data'].map(k =>
              '<div class="check"><b>' + esc(k) + '</b><span>' +
              esc(bcItems(bcObject(correlations)[k]).length) + ' Treffer</span></div>').join('') + '</div>' +
            bcNote(correlations, 'note')) +
          bcListPanel('Verknüpfte Incidents', [
            { t: 'ID', r: r => esc(bcText(r.id)) },
            { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 48)) },
            { t: 'Schwere', r: r => bcPill(r.severity) },
            { t: 'Status', r: r => bcPill(r.status) }], incidents, 'Keine verknüpften Incidents') +
          bcNote(risks, 'note');
      });
  };

  VIEWS['bc-processes'] = async function () {
    const actions = [];
    if (can('bc.process.manage')) {
      actions.push(bcBtn('process-create', '', 'Prozess anlegen'));
      actions.push(bcBtn('process-update', '', 'Prozess bearbeiten'));
    }
    if (can('bc.impact.manage')) actions.push(bcBtn('impact-create', '', 'Bewertung anlegen'));
    return bcRender('Geschäftsprozesse',
      'Lokales Prozessinventar mit Kritikalität, Verantwortlichen und Kontakten; Kontaktdaten bleiben maskiert.',
      actions, [BC_API + '/business-processes?limit=500', BC_API + '/impact-assessments?limit=500',
        BC_API + '/dependencies?limit=500', BC_API + '/entities/p25_contacts?limit=200'],
      (processes, impacts, dependencies, contacts) => bcKpis([
        ['Prozesse', bcItems(processes).length],
        ['Kritisch', bcItems(processes).filter(p => p.criticality === 'critical').length],
        ['Bewertungen', bcItems(impacts).length],
        ['Abhängigkeiten', bcItems(dependencies).length],
        ['Kontakte', bcItems(contacts).length]]) +
        bcListPanel('Prozessinventar', [
          { t: 'UID', r: r => bcBtn('process-detail', r.process_uid, bcText(r.process_uid).slice(0, 28)) },
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Abteilung', r: r => esc(bcText(r.department)) },
          { t: 'Kritikalität', r: r => bcPill(r.criticality) },
          { t: 'Owner', r: r => esc(bcText(r.owner)) },
          { t: 'Status', r: r => bcPill(r.status) }], processes, 'Keine Prozesse') +
        '<div class="grid two">' + bcListPanel('Impact-Bewertungen', [
          { t: 'Prozess', r: r => esc(bcText(r.process_uid).slice(0, 28)) },
          { t: 'Score', r: r => esc(bcText(r.impact_score)) },
          { t: 'Notizen', r: r => esc(bcText(r.notes).slice(0, 60)) }], impacts, 'Keine Bewertungen') +
        bcListPanel('Kontakte (redigiert)', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Rolle', r: r => esc(bcText(r.role)) },
          { t: 'E-Mail', r: r => esc(bcText(r.email_ref)) },
          { t: 'Telefon', r: r => esc(bcText(r.phone_ref)) }], contacts, 'Keine Kontakte') + '</div>' +
        bcListPanel('Abhängigkeiten', [
          { t: 'Prozess', r: r => esc(bcText(r.process_uid).slice(0, 28)) },
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Typ', r: r => esc(bcText(r.dependency_type)) },
          { t: 'Referenz', r: r => esc(bcText(r.ref_uid).slice(0, 34)) },
          { t: 'Kritikalität', r: r => bcPill(r.criticality) }], dependencies, 'Keine Abhängigkeiten'));
  };

  VIEWS['bc-rto-rpo'] = async function () {
    const actions = [];
    if (can('bc.objective.manage')) {
      actions.push(bcBtn('objective-create', '', 'Ziel anlegen'));
      actions.push(bcBtn('objective-update', '', 'Ziel aktualisieren'));
    }
    return bcRender('RTO/RPO-Ziele',
      'Soll-Ist-Vergleich aus lokal gemessenen Werten; Verletzungen sind Hinweise für Menschen und lösen keine Produktivaktion aus.',
      actions, [BC_API + '/objectives?limit=500', BC_API + '/objective-history?limit=500',
        BC_API + '/business-processes?limit=300', BC_API + '/risks?limit=300'],
      (objectives, history, processes, risks) => {
        const rows = bcItems(objectives);
        return bcKpis([
          ['Ziele', rows.length], ['Gemessen', rows.filter(r => bcInt(r.actual_rto_minutes, -1) >= 0 ||
            bcInt(r.actual_rpo_minutes, -1) >= 0).length],
          ['Verletzungen', rows.filter(r => Number(r.violation) === 1).length],
          ['RPO-Verletzungen', bcItems(history).filter(r => bcInt(r.delta_rpo, 0) > 0).length],
          ['Prozesse', bcItems(processes).length],
          ['Hohes Prozessrisiko', bcItems(risks).filter(r => r.risk_level === 'high' ||
            r.risk_level === 'critical').length]]) +
          bcListPanel('Wiederherstellungsziele', [
            { t: 'Scope', r: r => esc(bcText(r.scope_uid).slice(0, 30)) },
            { t: 'RTO Soll/Ist', r: r => esc(bcText(r.rto_minutes) + ' / ' + bcText(r.actual_rto_minutes)) +
              bcBar(r.actual_rto_minutes, r.rto_minutes, 'RTO') },
            { t: 'RPO Soll/Ist', r: r => esc(bcText(r.rpo_minutes) + ' / ' + bcText(r.actual_rpo_minutes)) +
              bcBar(r.actual_rpo_minutes, r.rpo_minutes, 'RPO') },
            { t: 'Status', r: r => bcPill(r.status) },
            { t: 'Verletzung', r: r => bcBool(Number(r.violation) === 1) }], objectives, 'Keine Ziele') +
          '<div class="grid two">' + bcListPanel('Messhistorie', [
            { t: 'Zeit', r: r => esc(short(r.measured_at)) },
            { t: 'RTO Delta', r: r => esc(bcText(r.delta_rto)) },
            { t: 'RPO Delta', r: r => esc(bcText(r.delta_rpo)) },
            { t: 'Ergebnis', r: r => bcPill(r.result) }], history, 'Keine Messwerte') +
          bcListPanel('Prozessrisiken', [
            { t: 'Prozess', r: r => esc(bcText(r.name)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Risiko-Score', r: r => esc(bcText(r.risk_score)) },
            { t: 'Risiko', r: r => bcPill(r.risk_level) }], risks, 'Keine Risiken') + '</div>' +
          bcBoundary('Keine automatische Änderung von Zielen und keine produktive Wiederherstellung bei Verletzungen.');
      });
  };

  VIEWS['bc-dr-plans'] = async function () {
    const actions = [];
    if (can('bc.plan.manage')) {
      actions.push(bcBtn('plan-create', '', 'DR-Plan anlegen'));
      actions.push(bcBtn('plan-update', '', 'Plan bearbeiten'));
      actions.push(bcBtn('step-create', '', 'Schritt hinzufügen'));
      actions.push(bcBtn('step-update', '', 'Schritt aktualisieren'));
    }
    return bcRender('DR-Pläne',
      'Wiederherstellungspläne, Versionen und einzelne Schritte; Schritte werden nicht automatisch ausgeführt.',
      actions, [BC_API + '/plans?limit=300', BC_API + '/plan-steps?limit=500',
        BC_API + '/entities/p25_plan_versions?limit=300', BC_API + '/overview'],
      (plans, steps, versions, overview) => bcKpis([
        ['Pläne', bcItems(plans).length], ['Schritte', bcItems(steps).length],
        ['Offene Schritte', bcItems(steps).filter(s => s.status !== 'done' && s.status !== 'closed').length],
        ['Versionen', bcItems(versions).length],
        ['Überfällige Prüfungen', bcObject(overview).overdue_tests]]) +
        bcListPanel('Wiederherstellungspläne', [
          { t: 'Plan', r: r => bcBtn('plan-detail', r.plan_uid, bcText(r.title || r.plan_id).slice(0, 34)) },
          { t: 'ID', r: r => esc(bcText(r.plan_id)) },
          { t: 'Scope', r: r => esc(bcText(r.scope).slice(0, 40)) },
          { t: 'RTO/RPO', r: r => esc(bcText(r.rto_minutes) + ' / ' + bcText(r.rpo_minutes)) },
          { t: 'Version', r: r => esc(bcText(r.version)) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) },
          { t: 'Status', r: r => bcPill(r.status) }], plans, 'Keine DR-Pläne') +
        '<div class="grid two">' + bcListPanel('Recovery-Schritte', [
          { t: 'Plan', r: r => esc(bcText(r.plan_uid).slice(0, 28)) },
          { t: 'Nr.', r: r => esc(bcText(r.sequence)) },
          { t: 'Schritt', r: r => esc(bcText(r.title).slice(0, 45)) },
          { t: 'Phase', r: r => esc(bcText(r.phase)) },
          { t: 'Status', r: r => bcPill(r.status) }], steps, 'Keine Schritte') +
        bcListPanel('Planversionen', [
          { t: 'Plan', r: r => esc(bcText(r.plan_uid).slice(0, 28)) },
          { t: 'Version', r: r => esc(bcText(r.version)) },
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Grund', r: r => esc(bcText(r.reason).slice(0, 50)) }], versions, 'Keine Versionen') + '</div>' +
        bcBoundary('DR-Pläne sind Dokumentation; eine produktive Umschaltung erfolgt ausschließlich außerhalb von P25.'));
  };

  VIEWS['bc-backup-monitoring'] = async function () {
    const actions = [];
    if (can('bc.backup.manage')) {
      actions.push(bcBtn('backup-system-create', '', 'Backup-System erfassen'));
      actions.push(bcBtn('backup-job-create', '', 'Backup-Job erfassen'));
      actions.push(bcBtn('snapshot-create', '', 'Snapshot erfassen'));
      actions.push(bcBtn('restore-point-create', '', 'Wiederherstellungspunkt erfassen'));
    }
    return bcRender('Backup-Monitoring',
      'Status von Backup-Systemen, Jobs, Snapshots und Wiederherstellungspunkten – Nur-Monitoring ohne Backup-Mutation.',
      actions, [BC_API + '/backup-systems?limit=300', BC_API + '/backup-jobs?limit=300',
        BC_API + '/snapshots?limit=300', BC_API + '/restore-points?limit=300',
        BC_API + '/backup-risk', BC_API + '/entities/p25_restore_tests?limit=200'],
      (systems, jobs, snapshots, points, risks, tests) => bcKpis([
        ['Backup-Systeme', bcItems(systems).length], ['Jobs', bcItems(jobs).length],
        ['Snapshots', bcItems(snapshots).length], ['Restore-Punkte', bcItems(points).length],
        ['Risiken', bcObject(risks).total || 0],
        ['Geplante Restore-Tests', bcItems(tests).length]]) +
        '<div class="grid two">' + bcListPanel('Backup-Systeme', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Integrität', r: r => bcPill(r.integrity) },
          { t: 'Verschlüsselung', r: r => esc(bcText(r.encryption)) },
          { t: 'Unveränderlich', r: r => bcBool(r.immutable) },
          { t: 'Fehler', r: r => esc(bcText(r.failures)) },
          { t: 'Status', r: r => bcPill(r.status) }], systems, 'Keine Backup-Systeme') +
        bcListPanel('Backup-Jobs', [
          { t: 'System', r: r => esc(bcText(r.system_uid).slice(0, 28)) },
          { t: 'Job', r: r => esc(bcText(r.name)) },
          { t: 'Zeitplan', r: r => esc(bcText(r.schedule)) },
          { t: 'Fehler', r: r => esc(bcText(r.failures)) },
          { t: 'Status', r: r => bcPill(r.status) }], jobs, 'Keine Backup-Jobs') + '</div>' +
        '<div class="grid two">' + bcListPanel('Snapshots', [
          { t: 'System', r: r => esc(bcText(r.system_uid).slice(0, 28)) },
          { t: 'Zeit', r: r => esc(short(r.captured_at)) },
          { t: 'Integrität', r: r => bcPill(r.integrity) },
          { t: 'Größe', r: r => esc(bcText(r.size_bytes)) }], snapshots, 'Keine Snapshots') +
        bcListPanel('Wiederherstellungspunkte', [
          { t: 'Label', r: r => esc(bcText(r.label)) },
          { t: 'System', r: r => esc(bcText(r.system_uid).slice(0, 28)) },
          { t: 'Zeit', r: r => esc(short(r.captured_at)) },
          { t: 'Integrität', r: r => bcPill(r.integrity) },
          { t: 'Status', r: r => bcPill(r.status) }], points, 'Keine Wiederherstellungspunkte') + '</div>' +
        bcListPanel('Backup-Risiken', [
          { t: 'System', r: r => esc(bcText(r.name)) },
          { t: 'Gründe', r: r => esc(bcText(r.reasons)) },
          { t: 'Schwere', r: r => bcPill(r.severity) }], risks, 'Keine Backup-Risiken') +
        bcBoundary('Keine Backup-Mutation, keine automatische Löschung und keine produktive Wiederherstellung.') +
        bcNote(risks, 'note'));
  };

  VIEWS['bc-ransomware-recovery'] = async function () {
    const actions = [];
    if (can('bc.restore.manage')) actions.push(bcBtn('ransomware-case-create', '', 'Recovery-Fall anlegen'));
    if (can('bc.restore.manage')) actions.push(bcBtn('recovery-operation-create', '', 'Dry-Run vorbereiten'));
    if (can('bc.restore.approve')) actions.push(bcBtn('recovery-operation-approve', '', 'Freigabe dokumentieren'));
    return bcRender('Ransomware-Recovery',
      'Dokumentierte Schutz- und Wiederherstellungsschritte für Ransomware-Fälle, ohne Ausführung von Isolierung oder Restore.',
      actions, [BC_API + '/ransomware-cases?limit=200', BC_API + '/entities/p25_ransomware_steps?limit=500',
        BC_API + '/backup-risk', BC_API + '/recovery-operations?limit=200', BC_API + '/crises?limit=200'],
      (cases, steps, backup, operations, crises) => bcKpis([
        ['Fälle', bcItems(cases).length],
        ['Schritte', bcItems(steps).length],
        ['Offene Schritte', bcItems(steps).filter(s => s.status === 'open').length],
        ['Backup-Risiken', bcObject(backup).total || 0],
        ['Recovery-Operationen', bcItems(operations).length],
        ['Krisen', bcItems(crises).length]]) +
        '<div class="grid two">' + bcListPanel('Ransomware-Fälle', [
          { t: 'Fall', r: r => esc(bcText(r.title).slice(0, 40)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Backup', r: r => bcPill(r.backup_impact) },
          { t: 'Isolierung', r: r => bcPill(r.isolation_status) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) },
          { t: 'Status', r: r => bcPill(r.status) }], cases, 'Keine Fälle') +
        bcListPanel('Schutzschritte', [
          { t: 'Fall', r: r => esc(bcText(r.case_uid).slice(0, 26)) },
          { t: 'Nr.', r: r => esc(bcText(r.sequence)) },
          { t: 'Schritt', r: r => esc(bcText(r.title).slice(0, 48)) },
          { t: 'Status', r: r => bcPill(r.status) }], steps, 'Keine Schutzschritte') + '</div>' +
        bcListPanel('Zugehörige Recovery-Operationen', [
          { t: 'Aktion', r: r => esc(bcText(r.kind)) },
          { t: 'Ziel', r: r => esc(bcText(r.scope).slice(0, 42)) },
          { t: 'Dry-Run', r: r => bcBool(r.dry_run) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Freigabe', r: r => bcBtn('recovery-operation-approve', r.operation_uid, 'Freigeben') }], operations,
        'Keine Recovery-Operationen') +
        bcBoundary('Keine produktive Wiederherstellung, keine automatische Isolierung; alle Schritte sind manuell zu prüfen.') +
        bcNote(backup, 'note'));
  };

  VIEWS['bc-crisis-management'] = async function () {
    const actions = [];
    if (can('bc.crisis.manage')) {
      actions.push(bcBtn('crisis-create', '', 'Krise eröffnen'));
      actions.push(bcBtn('crisis-activate', '', 'Krisenstab aktivieren'));
      actions.push(bcBtn('crisis-escalate', '', 'Eskalieren'));
      actions.push(bcBtn('crisis-close', '', 'Krise schließen'));
    }
    return bcRender('Krisenmanagement',
      'Krisen, Stufen, Eskalationsregeln und Abschlussberichte; Aktivierung und Eskalation werden dokumentiert und auditiert.',
      actions, [BC_API + '/crises?limit=200', BC_API + '/entities/p25_crisis_levels?limit=50',
        BC_API + '/entities/p25_escalation_rules?limit=100', BC_API + '/timeline?limit=200',
        BC_API + '/decisions?limit=200', BC_API + '/overview'],
      (crises, levels, rules, timeline, decisions, overview) => bcKpis([
        ['Krisen', bcItems(crises).length],
        ['Aktiv', bcItems(crises).filter(c => c.status === 'active' || c.status === 'in_progress').length],
        ['Krisenstufe', bcObject(overview).current_crisis_level],
        ['Kritische Krisen', bcObject(overview).critical_crises],
        ['Timeline-Ereignisse', bcItems(timeline).length],
        ['Entscheidungen', bcItems(decisions).length]]) +
        bcListPanel('Krisen', [
          { t: 'Titel', r: r => bcBtn('crisis-detail', r.crisis_uid, bcText(r.title).slice(0, 36)) },
          { t: 'Stufe', r: r => bcPill(r.level) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Leitung', r: r => esc(bcText(r.lead)) },
          { t: 'Aktivieren', r: r => can('bc.crisis.activate') ?
            bcBtn('crisis-activate', r.crisis_uid, 'Aktivieren') : '–' },
          { t: 'Eskalieren', r: r => can('bc.crisis.escalate') ?
            bcBtn('crisis-escalate', r.crisis_uid, 'Eskalation') : '–' },
          { t: 'Schließen', r: r => can('bc.crisis.manage') ?
            bcBtn('crisis-close', r.crisis_uid, 'Abschluss') : '–' }], crises, 'Keine Krisen') +
        '<div class="grid two">' + bcListPanel('Krisenstufen', [
          { t: 'Stufe', r: r => esc(bcText(r.level)) },
          { t: 'Bezeichnung', r: r => esc(bcText(r.name || r.label || r.title)) },
          { t: 'Verzögerung', r: r => esc(bcText(r.delay_minutes)) },
          { t: 'Aktiv', r: r => bcBool(r.active) }], levels, 'Keine Krisenstufen') +
        bcListPanel('Eskalationsregeln', [
          { t: 'Stufe', r: r => esc(bcText(r.level)) },
          { t: 'Zielstufe', r: r => esc(bcText(r.target_level)) },
          { t: 'Trigger', r: r => esc(bcText(r.trigger)) },
          { t: 'Rollen', r: r => esc(bcText(r.roles)) },
          { t: 'Aktiv', r: r => bcBool(r.active) }], rules, 'Keine Eskalationsregeln') + '</div>' +
        '<div class="grid two">' + bcListPanel('Timeline', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Art', r: r => esc(bcText(r.event_type)) },
          { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 44)) }], timeline, 'Keine Timeline-Ereignisse') +
        bcListPanel('Entscheidungen', [
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Entscheidung', r: r => esc(bcText(r.decision).slice(0, 44)) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) }], decisions, 'Keine Entscheidungen') + '</div>' +
        bcBoundary('Keine automatische Eskalation in produktive Systeme; jede Stufenänderung benötigt eine Begründung.'));
  };

  VIEWS['bc-crisis-teams'] = async function () {
    const actions = [];
    if (can('bc.task.manage')) actions.push(bcBtn('task-create', '', 'Notfallaufgabe anlegen'));
    if (can('bc.communication.manage')) actions.push(bcBtn('communication-create', '', 'Meldung vorbereiten'));
    return bcRender('Krisenstäbe',
      'Zusammensetzung, Erreichbarkeit und Zuständigkeiten der Krisenstäbe; Kontakte sind redigiert und nicht direkt kontaktiert.',
      actions, [BC_API + '/entities/p25_crisis_teams?limit=200',
        BC_API + '/entities/p25_team_members?limit=500', BC_API + '/entities/p25_contacts?limit=200',
        BC_API + '/crises?limit=200', BC_API + '/tasks?limit=200'],
      (teams, members, contacts, crises, tasks) => bcKpis([
        ['Teams', bcItems(teams).length], ['Mitglieder', bcItems(members).length],
        ['Kontakte', bcItems(contacts).length], ['Krisen', bcItems(crises).length],
        ['Aufgaben', bcItems(tasks).length]]) +
        '<div class="grid two">' + bcListPanel('Krisenstäbe', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 26)) },
          { t: 'Leitung', r: r => esc(bcText(r.lead)) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Aufgabe', r: r => can('bc.task.manage') ?
            bcBtn('task-create', r.crisis_uid, 'Aufgabe') : '–' }], teams, 'Keine Krisenstäbe') +
        bcListPanel('Mitglieder', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Rolle', r: r => esc(bcText(r.role)) },
          { t: 'Team', r: r => esc(bcText(r.team_uid).slice(0, 26)) },
          { t: 'Vertretung für', r: r => esc(bcText(r.deputy_for)) },
          { t: 'Erreichbarkeit', r: r => esc(bcText(r.reachability)) }], members, 'Keine Mitglieder') + '</div>' +
        bcListPanel('Kontakte (redigiert)', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Rolle', r: r => esc(bcText(r.role)) },
          { t: 'E-Mail', r: r => esc(bcText(r.email_ref)) },
          { t: 'Telefon', r: r => esc(bcText(r.phone_ref)) },
          { t: 'Verfügbarkeit', r: r => esc(bcText(r.availability)) }], contacts, 'Keine Kontakte') +
        bcBoundary('Keine externe Kommunikation; Teamdaten werden nur lokal und redigiert angezeigt.'));
  };

  VIEWS['bc-emergency-tasks'] = async function () {
    const actions = [];
    if (can('bc.task.manage')) actions.push(bcBtn('task-create', '', 'Notfallaufgabe anlegen'));
    return bcRender('Notfallaufgaben',
      'Aufgaben des Krisenstabs mit Statushistorie, Abhängigkeiten und Fälligkeiten; Statuswechsel benötigen eine Begründung.',
      actions, [BC_API + '/tasks?limit=500', BC_API + '/crises?limit=200',
        BC_API + '/entities/p25_task_history?limit=300', BC_API + '/entities/p25_crisis_teams?limit=200'],
      (tasks, crises, history, teams) => bcKpis([
        ['Aufgaben', bcItems(tasks).length],
        ['Offen', bcItems(tasks).filter(t => t.status !== 'done' && t.status !== 'cancelled').length],
        ['Kritisch', bcItems(tasks).filter(t => t.priority === 'critical').length],
        ['Krisen', bcItems(crises).length], ['Teams', bcItems(teams).length],
        ['Statuswechsel', bcItems(history).length]]) +
        bcListPanel('Notfallaufgaben', [
          { t: 'Aufgabe', r: r => esc(bcText(r.title).slice(0, 46)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Owner', r: r => esc(bcText(r.owner)) },
          { t: 'Priorität', r: r => bcPill(r.priority) },
          { t: 'Fällig', r: r => esc(short(r.due_at)) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Ändern', r: r => can('bc.task.manage') ?
            bcBtn('task-status', r.task_uid, 'Status') : '–' }], tasks, 'Keine Aufgaben') +
        '<div class="grid two">' + bcListPanel('Statushistorie', [
          { t: 'Aufgabe', r: r => esc(bcText(r.task_uid).slice(0, 26)) },
          { t: 'Von', r: r => bcPill(r.old_status) },
          { t: 'Nach', r: r => bcPill(r.new_status) },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], history, 'Keine Statushistorie') +
        bcListPanel('Krisenkontext', [
          { t: 'Krise', r: r => esc(bcText(r.title).slice(0, 40)) },
          { t: 'Stufe', r: r => bcPill(r.level) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Aufgabe', r: r => can('bc.task.manage') ?
            bcBtn('task-create', r.crisis_uid, 'Aufgabe') : '–' }], crises, 'Keine Krisen') + '</div>');
  };

  VIEWS['bc-crisis-communication'] = async function () {
    const actions = [];
    if (can('bc.communication.manage')) actions.push(bcBtn('communication-create', '', 'Meldung vorbereiten'));
    return bcRender('Krisenkommunikation',
      'Vorbereitete interne Krisenmeldungen, Vorlagen und Empfängerlisten; Nachrichten werden nicht versendet.',
      actions, [BC_API + '/communications?limit=300', BC_API + '/entities/p25_templates?limit=100',
        BC_API + '/entities/p25_distribution_groups?limit=100',
        BC_API + '/entities/p25_notifications?limit=300', BC_API + '/crises?limit=200'],
      (communications, templates, groups, notifications, crises) => bcKpis([
        ['Meldungen', bcItems(communications).length],
        ['Vorbereitet', bcItems(communications).filter(c => c.status === 'prepared').length],
        ['Vorlagen', bcItems(templates).length], ['Verteilerlisten', bcItems(groups).length],
        ['Empfänger (vorbereitet)', bcItems(notifications).length],
        ['Krisen', bcItems(crises).length]]) +
        bcListPanel('Krisenkommunikation', [
          { t: 'Betreff', r: r => esc(bcText(r.subject).slice(0, 46)) },
          { t: 'Kanal', r: r => esc(bcText(r.channel)) },
          { t: 'Zielgruppe', r: r => esc(bcText(r.audience)) },
          { t: 'Extern', r: r => bcBool(r.external) },
          { t: 'Versand', r: r => esc(bcText(r.delivery_status)) },
          { t: 'Bestätigung', r: r => esc(bcText(r.acknowledgement)) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Quittieren', r: r => can('bc.communication.manage') ?
            bcBtn('communication-ack', r.communication_uid, 'Quittieren') : '–' }], communications,
        'Keine Krisenmeldungen') +
        '<div class="grid two">' + bcListPanel('Vorlagen', [
          { t: 'ID', r: r => esc(bcText(r.template_id)) },
          { t: 'Titel', r: r => esc(bcText(r.title)) },
          { t: 'Kanal', r: r => esc(bcText(r.channel)) },
          { t: 'Extern erlaubt', r: r => bcBool(r.external_allowed) },
          { t: 'Aktiv', r: r => bcBool(r.active) }], templates, 'Keine Vorlagen') +
        bcListPanel('Verteilerlisten', [
          { t: 'Name', r: r => esc(bcText(r.name)) },
          { t: 'Mitglieder', r: r => esc(bcText(r.members)) },
          { t: 'Kanal', r: r => esc(bcText(r.channel)) },
          { t: 'Owner', r: r => esc(bcText(r.owner)) }], groups, 'Keine Verteilerlisten') + '</div>' +
        bcListPanel('Vorbereitete Benachrichtigungen', [
          { t: 'Empfänger', r: r => esc(bcText(r.recipient)) },
          { t: 'Kanal', r: r => esc(bcText(r.channel)) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Zeit', r: r => esc(short(r.created_at)) }], notifications, 'Keine Benachrichtigungen') +
        bcBoundary('Keine externe Kommunikation: alle Meldungen bleiben intern, vorbereitet und nicht versendet.'));
  };

  VIEWS['bc-critical-infrastructure'] = async function () {
    const actions = [];
    if (can('bc.infrastructure.manage')) actions.push(bcBtn('infrastructure-create', '', 'Infrastruktur erfassen'));
    if (can('bc.dependency.manage')) actions.push(bcBtn('infra-dependency-create', '', 'Abhängigkeit erfassen'));
    return bcRender('Kritische Infrastruktur',
      'Kritische Systeme, Standorte und Abhängigkeiten einschließlich optionaler CMDB-, Cloud- und Daten-Korrelationen.',
      actions, [BC_API + '/infrastructure?limit=400', BC_API + '/infra-dependencies?limit=500',
        BC_API + '/correlations?limit=200', BC_API + '/entities/p25_asset_links?limit=200'],
      (infrastructure, dependencies, correlations, assetLinks) => {
        const infra = bcItems(infrastructure);
        const corr = bcObject(correlations);
        return bcKpis([
          ['Systeme', infra.length], ['Kritisch', infra.filter(a => a.criticality === 'critical').length],
          ['Abhängigkeiten', bcItems(dependencies).length],
          ['CMDB-Treffer', bcItems(corr.cmdb).length], ['Cloud-Treffer', bcItems(corr.cloud).length],
          ['Daten-Treffer', bcItems(corr.data).length], ['Asset-Links', bcItems(assetLinks).length]]) +
          bcListPanel('Kritische Infrastruktur', [
            { t: 'Name', r: r => esc(bcText(r.name)) },
            { t: 'Typ', r: r => esc(bcText(r.asset_type)) },
            { t: 'Standort', r: r => esc(bcText(r.location)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'RTO/RPO', r: r => esc(bcText(r.rto_minutes) + ' / ' + bcText(r.rpo_minutes)) },
            { t: 'Wiederherstellung', r: r => bcPill(r.recovery_status) },
            { t: 'Status', r: r => bcPill(r.status) }], infrastructure, 'Keine Infrastruktur') +
          '<div class="grid two">' + bcListPanel('Infrastruktur-Abhängigkeiten', [
            { t: 'System', r: r => esc(bcText(r.asset_uid).slice(0, 28)) },
            { t: 'Abhängig von', r: r => esc(bcText(r.depends_on).slice(0, 34)) },
            { t: 'Art', r: r => esc(bcText(r.dependency_type)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Status', r: r => bcPill(r.status) }], dependencies, 'Keine Abhängigkeiten') +
          bcListPanel('Optionale Korrelationen', [
            { t: 'Quelle', r: r => esc(bcText(r[0])) },
            { t: 'Treffer', r: r => esc(bcText(r[1])) }],
            ['iocs', 'risks', 'controls', 'cmdb', 'cloud', 'data'].map(k => [k, bcItems(corr[k]).length]),
            'Keine Korrelationen') + '</div>' +
          bcListPanel('Asset-Verknüpfungen', [
            { t: 'UID', r: r => esc(bcText(r.asset_uid).slice(0, 28)) },
            { t: 'Referenz', r: r => esc(bcText(r.ref_uid || r.source_ref).slice(0, 40)) },
            { t: 'Quelle', r: r => esc(bcText(r.source_system || r.source_module)) },
            { t: 'Status', r: r => bcPill(r.status) }], assetLinks, 'Keine Asset-Verknüpfungen') +
          bcNote(correlations, 'note') +
          bcBoundary('Infrastrukturänderungen sind Dry-Runs mit Freigabe; P25 führt keine produktive Umschaltung aus.');
      });
  };

  VIEWS['bc-recovery-operations'] = async function () {
    const actions = [];
    if (can('bc.restore.manage')) actions.push(bcBtn('recovery-operation-create', '', 'Dry-Run vorbereiten'));
    if (can('bc.restore.approve')) actions.push(bcBtn('recovery-operation-approve', '', 'Freigabe dokumentieren'));
    return bcRender('Recovery-Operationen',
      'Vorbereitete Wiederherstellungsaktionen mit Vier-Augen-Freigabe; P25 führt keine produktive Wiederherstellung aus.',
      actions, [BC_API + '/recovery-operations?limit=300', BC_API + '/plans?limit=200',
        BC_API + '/crises?limit=200', BC_API + '/approvals?limit=300', BC_API + '/evidence?limit=200'],
      (operations, plans, crises, approvals, evidence) => bcKpis([
        ['Operationen', bcItems(operations).length],
        ['Freigabepflichtig', bcItems(operations).filter(o => o.status === 'pending_approval').length],
        ['Freigegeben', bcItems(operations).filter(o => o.status === 'approved_manual').length],
        ['Freigaben', bcItems(approvals).length], ['Pläne', bcItems(plans).length],
        ['Beweise', bcItems(evidence).length]]) +
        bcListPanel('Wiederherstellungsoperationen', [
          { t: 'Aktion', r: r => esc(bcText(r.kind)) },
          { t: 'Ziel', r: r => esc(bcText(r.scope).slice(0, 42)) },
          { t: 'Plan', r: r => esc(bcText(r.plan_uid).slice(0, 24)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Dry-Run', r: r => bcBool(r.dry_run) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Freigabe', r: r => can('bc.restore.approve') && r.status === 'pending_approval' ?
            bcBtn('recovery-operation-approve', r.operation_uid, 'Freigeben') : bcPill(r.approval_status) }],
        operations, 'Keine Recovery-Operationen') +
        '<div class="grid two">' + bcListPanel('Freigaben', [
          { t: 'Aktion', r: r => esc(bcText(r.action_uid).slice(0, 30)) },
          { t: 'Entscheidung', r: r => bcPill(r.decision) },
          { t: 'Actor', r: r => esc(bcText(r.actor)) },
          { t: 'Begründung', r: r => esc(bcText(r.reason).slice(0, 54)) }], approvals, 'Keine Freigaben') +
        bcListPanel('Beweise', [
          { t: 'Titel', r: r => esc(bcText(r.title || r.source_ref).slice(0, 42)) },
          { t: 'Quelle', r: r => esc(bcText(r.source_type)) },
          { t: 'Hash', r: r => esc(bcText(r.hash_sha256).slice(0, 20)) },
          { t: 'Integrität', r: r => bcPill(r.integrity) }], evidence, 'Keine Beweise') + '</div>' +
        bcBoundary('Start produktiver Wiederherstellung und produktive Umschaltungen sind in P25 nicht möglich.'));
  };

  VIEWS['bc-recovery-testing'] = async function () {
    const actions = [];
    if (can('bc.exercise.manage')) {
      actions.push(bcBtn('exercise-create', '', 'Übung anlegen'));
      actions.push(bcBtn('exercise-result-create', '', 'Ergebnis dokumentieren'));
    }
    if (can('bc.restore.manage')) actions.push(bcBtn('restore-test-create', '', 'Restore-Test planen'));
    if (can('bc.restore.approve')) actions.push(bcBtn('restore-test-approve', '', 'Test freigeben'));
    if (can('bc.restore.manage')) actions.push(bcBtn('restore-test-complete', '', 'Test abschließen'));
    return bcRender('Recovery-Tests',
      'Übungen, Ergebnisse und Restore-Tests mit Soll-Ist-Vergleich; Abschluss setzt dokumentierte Freigabe voraus.',
      actions, [BC_API + '/exercises?limit=300', BC_API + '/exercise-results?limit=300',
        BC_API + '/restore-tests?limit=300', BC_API + '/plans?limit=200'],
      (exercises, results, tests, plans) => bcKpis([
        ['Übungen', bcItems(exercises).length],
        ['Ergebnisse', bcItems(results).length],
        ['Restore-Tests', bcItems(tests).length],
        ['Freigegeben', bcItems(tests).filter(t => t.approval_status === 'approved_manual').length],
        ['DR-Pläne', bcItems(plans).length]]) +
        '<div class="grid two">' + bcListPanel('Wiederherstellungsübungen', [
          { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 42)) },
          { t: 'Art', r: r => esc(bcText(r.exercise_type)) },
          { t: 'Geplant', r: r => esc(short(r.planned_at)) },
          { t: 'Durchgeführt', r: r => esc(short(r.performed_at)) },
          { t: 'Status', r: r => bcPill(r.status) }], exercises, 'Keine Übungen') +
        bcListPanel('Übungsergebnisse', [
          { t: 'Übung', r: r => esc(bcText(r.exercise_uid).slice(0, 26)) },
          { t: 'RTO Soll/Ist', r: r => esc(bcText(r.rto_target) + ' / ' + bcText(r.rto_actual)) },
          { t: 'RPO Soll/Ist', r: r => esc(bcText(r.rpo_target) + ' / ' + bcText(r.rpo_actual)) },
          { t: 'Bewertung', r: r => bcPill(r.rating) }], results, 'Keine Ergebnisse') + '</div>' +
        bcListPanel('Restore-Tests', [
          { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 40)) },
          { t: 'System', r: r => esc(bcText(r.system_uid).slice(0, 24)) },
          { t: 'Erwartetes RTO', r: r => esc(bcText(r.expected_rto)) },
          { t: 'Gemessen', r: r => esc(bcText(r.actual_rto)) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) },
          { t: 'Status', r: r => bcPill(r.status) },
          { t: 'Freigeben', r: r => can('bc.restore.approve') && r.approval_status !== 'approved_manual' ?
            bcBtn('restore-test-approve', r.test_uid, 'Freigeben') : '–' },
          { t: 'Abschließen', r: r => can('bc.restore.manage') ?
            bcBtn('restore-test-complete', r.test_uid, 'Abschluss') : '–' }], tests, 'Keine Restore-Tests') +
        bcBoundary('Keine produktive Wiederherstellung; Restore-Tests sind geplante, freigabepflichtige Dry-Runs.'));
  };

  VIEWS['bc-supplier-continuity'] = async function () {
    const actions = [];
    if (can('bc.supplier.manage')) actions.push(bcBtn('supplier-create', '', 'Lieferant erfassen'));
    return bcRender('Lieferantenkontinuität',
      'Kritikalität, SLA und Single Points of Failure von Lieferanten; Notfallkontakte bleiben maskiert.',
      actions, [BC_API + '/suppliers?limit=300', BC_API + '/dependencies?limit=300',
        BC_API + '/risks?limit=300', BC_API + '/correlations?limit=100'],
      (suppliers, dependencies, risks, correlations) => {
        const rows = bcItems(suppliers);
        return bcKpis([
          ['Lieferanten', rows.length],
          ['Kritisch', rows.filter(s => s.criticality === 'critical').length],
          ['Single Point of Failure', rows.filter(s => Number(s.single_point_of_failure) === 1).length],
          ['Abhängigkeiten', bcItems(dependencies).length],
          ['Prozessrisiken', bcItems(risks).length],
          ['Korrelations-Treffer', bcItems(bcObject(correlations).risks).length]]) +
          bcListPanel('Lieferanten', [
            { t: 'Name', r: r => esc(bcText(r.name)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Leistungen', r: r => esc(bcText(r.services)) },
            { t: 'SLA', r: r => esc(bcText(r.sla)) },
            { t: 'Notfallkontakt', r: r => esc(bcText(r.emergency_contact)) },
            { t: 'Redundanz', r: r => esc(bcText(r.redundancy)) },
            { t: 'SPoF', r: r => bcBool(r.single_point_of_failure) },
            { t: 'Status', r: r => bcPill(r.status) }], suppliers, 'Keine Lieferanten') +
          '<div class="grid two">' + bcListPanel('Prozessabhängigkeiten', [
            { t: 'Prozess', r: r => esc(bcText(r.process_uid).slice(0, 26)) },
            { t: 'Name', r: r => esc(bcText(r.name)) },
            { t: 'Typ', r: r => esc(bcText(r.dependency_type)) },
            { t: 'Status', r: r => bcPill(r.status) }], dependencies, 'Keine Abhängigkeiten') +
          bcListPanel('Prozessrisiken', [
            { t: 'Prozess', r: r => esc(bcText(r.name)) },
            { t: 'Kritikalität', r: r => bcPill(r.criticality) },
            { t: 'Score', r: r => esc(bcText(r.risk_score)) },
            { t: 'Risiko', r: r => bcPill(r.risk_level) }], risks, 'Keine Risiken') + '</div>' +
          bcNote(correlations, 'note') +
          bcBoundary('Keine externe Kommunikation; Lieferantenkontakte werden nur als referenzierte, redigierte Werte gespeichert.');
      });
  };

  VIEWS['bc-crisis-timeline'] = async function () {
    const actions = [];
    if (can('bc.decision.manage')) actions.push(bcBtn('timeline-create', '', 'Ereignis erfassen'));
    if (can('bc.decision.manage') || can('bc.approve')) {
      actions.push(bcBtn('evidence-create', '', 'Beweis dokumentieren'));
    }
    return bcRender('Krisen-Timeline',
      'Chronologie von Krisen, Entscheidungen und Beweisen; Einträge sind nachvollziehbar und nicht automatisch bewertet.',
      actions, [BC_API + '/timeline?limit=500', BC_API + '/crises?limit=200',
        BC_API + '/decisions?limit=300', BC_API + '/evidence?limit=300'],
      (timeline, crises, decisions, evidence) => bcKpis([
        ['Timeline-Ereignisse', bcItems(timeline).length],
        ['Krisen', bcItems(crises).length], ['Entscheidungen', bcItems(decisions).length],
        ['Beweise', bcItems(evidence).length]]) +
        bcListPanel('Krisen-Timeline', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Art', r: r => esc(bcText(r.event_type)) },
          { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 46)) },
          { t: 'Objekt', r: r => esc(bcText(r.object_uid).slice(0, 24)) }], timeline, 'Keine Timeline-Ereignisse') +
        '<div class="grid two">' + bcListPanel('Entscheidungen', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Entscheidung', r: r => esc(bcText(r.decision).slice(0, 44)) },
          { t: 'Begründung', r: r => esc(bcText(r.rationale).slice(0, 50)) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) }], decisions, 'Keine Entscheidungen') +
        bcListPanel('Beweise', [
          { t: 'Quelle', r: r => esc(bcText(r.source_type)) },
          { t: 'Referenz', r: r => esc(bcText(r.source_ref).slice(0, 38)) },
          { t: 'Hash', r: r => esc(bcText(r.hash_sha256).slice(0, 20)) },
          { t: 'Integrität', r: r => bcPill(r.integrity) }], evidence, 'Keine Beweise') + '</div>' +
        bcBoundary('Timeline und Beweise sind Dokumentation; es findet keine automatische Bewertung oder Freigabe statt.'));
  };

  VIEWS['bc-decision-log'] = async function () {
    const actions = [];
    if (can('bc.decision.manage')) actions.push(bcBtn('decision-create', '', 'Entscheidung dokumentieren'));
    if (can('bc.restore.approve')) actions.push(bcBtn('recovery-operation-approve', '', 'Freigabe dokumentieren'));
    return bcRender('Entscheidungsprotokoll',
      'Menschliche Entscheidungen mit Begründung, Impact und Freigabestatus; das Protokoll ersetzt keine Autorisierung.',
      actions, [BC_API + '/decisions?limit=300', BC_API + '/timeline?limit=300',
        BC_API + '/crises?limit=200', BC_API + '/approvals?limit=300'],
      (decisions, timeline, crises, approvals) => bcKpis([
        ['Entscheidungen', bcItems(decisions).length],
        ['Freigegeben', bcItems(decisions).filter(d => d.approval_status === 'approved_manual').length],
        ['Timeline-Einträge', bcItems(timeline).length],
        ['Krisen', bcItems(crises).length], ['Freigaben', bcItems(approvals).length]]) +
        bcListPanel('Decision Log', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
          { t: 'Entscheidung', r: r => esc(bcText(r.decision).slice(0, 44)) },
          { t: 'Begründung', r: r => esc(bcText(r.rationale).slice(0, 50)) },
          { t: 'Owner', r: r => esc(bcText(r.owner)) },
          { t: 'Impact', r: r => esc(bcText(r.impact).slice(0, 40)) },
          { t: 'Freigabe', r: r => bcPill(r.approval_status) }], decisions, 'Keine Entscheidungen') +
        '<div class="grid two">' + bcListPanel('Entscheidungs-Timeline', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Art', r: r => esc(bcText(r.event_type)) },
          { t: 'Titel', r: r => esc(bcText(r.title).slice(0, 44)) }],
          bcItems(timeline).filter(e => e.event_type === 'entscheidung' ||
            String(e.title || '').indexOf('Entscheidung') >= 0), 'Keine Entscheidungs-Timeline') +
        bcListPanel('Freigaben', [
          { t: 'Aktion', r: r => esc(bcText(r.action_uid).slice(0, 28)) },
          { t: 'Actor', r: r => esc(bcText(r.actor)) },
          { t: 'Entscheidung', r: r => bcPill(r.decision) },
          { t: 'Begründung', r: r => esc(bcText(r.reason).slice(0, 50)) }], approvals, 'Keine Freigaben') + '</div>' +
        bcBoundary('Entscheidungen sind Empfehlungen und Dokumentation; kritische Aktionen benötigen zwei getrennte Freigaben.'));
  };

  VIEWS['bc-ai-crisis-assistant'] = async function () {
    const actions = [];
    if (can('bc.ai.analyze')) actions.push(bcBtn('ai-analyze', '', 'Lokale Analyse anfragen'));
    return bcRender('KI-Krisenassistent',
      'Lokale, deterministische Krisenanalyse mit Quellenangaben und Unsicherheiten – keine externen Provider und keine eigenständige Entscheidung.',
      actions, [BC_API + '/ai-analyses?limit=200', BC_API + '/crises?limit=200', BC_API + '/overview'],
      (analyses, crises, overview) => {
        const rows = bcItems(analyses);
        return bcKpis([
          ['Analysen', rows.length], ['Krisen', bcItems(crises).length],
          ['Krisenstufe', bcObject(overview).current_crisis_level],
          ['Injection-Flags', rows.filter(a => bcItems(bcObject(a).injection_flags).length).length]]) +
          bcListPanel('Lokale KI-Analysen', [
            { t: 'Zeit', r: r => esc(short(r.created_at)) },
            { t: 'Krise', r: r => esc(bcText(r.crisis_uid).slice(0, 24)) },
            { t: 'Frage', r: r => esc(bcText(r.question).slice(0, 42)) },
            { t: 'Antwort', r: r => esc(bcText(r.answer).slice(0, 56)) },
            { t: 'Quellen', r: r => esc(bcItems(bcObject(r).citations).length) },
            { t: 'Unsicher', r: r => esc(bcItems(bcObject(r).uncertainties).length) },
            { t: 'Modus', r: r => bcPill(r.mode) }], analyses, 'Keine KI-Analysen') +
          bcPanel('Grenzen der lokalen KI', '<div class="cmd-note">' +
            'Lokale KI liefert nur empfehlende Hinweise aus dokumentierten P25-Daten. ' +
            'Externe Provider, Netzwerkzugriffe und automatische Freigaben sind deaktiviert. ' +
            'Prompt-Injection wird erkannt, abgelehnt und auditiert.</div>') +
          bcBoundary('Keine externe KI: Antworten sind nachvollziehbare Empfehlungen, keine kritische Aktion.');
      });
  };

  VIEWS['bc-reports'] = async function () {
    const actions = [];
    if (can('bc.export')) actions.push(bcBtn('report-generate', '', 'Bericht erstellen'));
    return bcRender('BC-Berichte',
      'Berichtskatalog und bereits erzeugte Berichte mit Quellen, Zeitraum und Maskierung vertraulicher Werte.',
      actions, [BC_API + '/reports/catalog', BC_API + '/reports?limit=200', BC_API + '/overview'],
      (catalog, reports, overview) => bcKpis([
        ['Berichtstypen', bcItems(catalog).length], ['Berichte', bcItems(reports).length],
        ['Datenstand', short(bcObject(overview).generated_at)],
        ['Risiken', bcObject(overview).backup_risks]]) +
        bcListPanel('Berichtskatalog', [
          { t: 'Typ', r: r => esc(bcText(r.type)) },
          { t: 'Beschreibung', r: r => esc(bcText(r.description)) },
          { t: 'Formate', r: r => esc(bcText(r.formats)) }], catalog, 'Kein Berichtskatalog') +
        bcListPanel('Erzeugte Berichte', [
          { t: 'Zeit', r: r => esc(short(r.created_at)) },
          { t: 'Typ', r: r => esc(bcText(r.report_type)) },
          { t: 'Format', r: r => esc(bcText(r.format)) },
          { t: 'Zeitraum', r: r => esc(bcText(r.period_from) + ' – ' + bcText(r.period_to)) },
          { t: 'Quellen', r: r => esc(bcText(r.sources)) },
          { t: 'Status', r: r => bcPill(r.status) }], reports, 'Keine Berichte') +
        bcBoundary('Berichte enthalten nur maskierte Werte; keine externen Empfänger und keine automatische Verteilung.') +
        bcNote(catalog, 'note'));
  };

  VIEWS['bc-settings'] = async function () {
    const actions = [];
    if (can('bc.settings.manage')) {
      actions.push(bcBtn('settings-save', '', 'Einstellungen speichern'));
      actions.push(bcBtn('connector-create', '', 'Connector vorbereiten'));
    }
    if (can('bc.process.manage')) actions.push(bcBtn('source-import', '', 'Lokales Inventar importieren'));
    return bcRender('BC-Einstellungen',
      'Lokale Grenzwerte, nicht vertrauenswürdige Inventare und vorbereitete Connectoren; produktive und externe Flags bleiben gesperrt.',
      actions, [BC_API + '/settings?limit=200', BC_API + '/sources?limit=200',
        BC_API + '/connectors?limit=200', BC_API + '/connector-tests?limit=200',
        BC_API + '/audit?limit=200'],
      (settings, sources, connectors, tests, audit) => {
        const locked = ['bc.discovery.fetch_enabled', 'bc.restore.production_enabled',
          'bc.backup.mutation_enabled', 'bc.communication.external_enabled',
          'bc.ai.external_enabled'];
        return bcKpis([
          ['Einstellungen', bcItems(settings).length], ['Quellen', bcItems(sources).length],
          ['Connectoren', bcItems(connectors).length], ['Connector-Tests', bcItems(tests).length],
          ['Audit-Ereignisse', bcItems(audit).length],
          ['Fetch', bcObject(settings).fetch_enabled ? 'ja' : 'nein'],
          ['Produktiv-Restore', bcObject(settings).productive_restore_enabled ? 'ja' : 'nein'],
          ['Externe KI', bcObject(settings).external_ai_enabled ? 'ja' : 'nein']]) +
          bcPanel('Lokale Grenzwerte', '<div class="grid two">' + bcItems(settings).map(r =>
            '<label class="field"><span>' + esc(bcText(r.key)) + '</span><input type="number" ' +
            'data-bc-setting="' + esc(r.key) + '" value="' + esc(bcText(r.value)) + '"' +
            (locked.indexOf(String(r.key)) >= 0 ? ' disabled' : '') + '></label>').join('') +
            '</div>' + bcNote(settings, 'note')) +
          '<div class="grid two">' + bcListPanel('Lokale Quellen', [
            { t: 'Referenz', r: r => esc(bcText(r.source_ref).slice(0, 40)) },
            { t: 'Quelle', r: r => esc(bcText(r.source)) },
            { t: 'Hash', r: r => esc(bcText(r.document_hash).slice(0, 20)) },
            { t: 'Zeit', r: r => esc(short(r.created_at)) }], sources, 'Keine Quellen') +
          bcListPanel('Connectoren', [
            { t: 'Art', r: r => esc(bcText(r.kind)) },
            { t: 'Provider', r: r => esc(bcText(r.provider)) },
            { t: 'Referenz', r: r => esc(bcText(r.account_ref).slice(0, 32)) },
            { t: 'Status', r: r => bcPill(r.status) },
            { t: 'Test', r: r => can('bc.settings.manage') ?
              bcBtn('connector-test', r.connector_uid, 'Test') : '–' },
            { t: 'Retry', r: r => can('bc.settings.manage') ?
              bcBtn('connector-retry', r.connector_uid, 'Retry') : '–' }], connectors,
          'Keine Connectoren') + '</div>' +
          '<div class="grid two">' + bcListPanel('Connector-Tests', [
            { t: 'Connector', r: r => esc(bcText(r.connector_uid).slice(0, 26)) },
            { t: 'Ergebnis', r: r => bcPill(r.result) },
            { t: 'Detail', r: r => esc(bcText(r.detail).slice(0, 54)) }], tests, 'Keine Connector-Tests') +
          bcListPanel('Audit', [
            { t: 'Zeit', r: r => esc(short(r.created_at)) },
            { t: 'Aktion', r: r => esc(bcText(r.action)) },
            { t: 'Actor', r: r => esc(bcText(r.actor)) },
            { t: 'Begründung', r: r => esc(bcText(r.reason).slice(0, 50)) }], audit, 'Keine Audit-Ereignisse') + '</div>' +
          bcNote(connectors, 'note') +
          bcBoundary('Connectoren sind prepared_unverified, nicht verbunden und nicht verifiziert; keine externe Kommunikation, kein Fetch und keine Backup-Mutation.');
      });
  };

  async function bcSelect(path, uid, fields, emptyLabel) {
    return bcOptions(await bcApi(path), uid, fields, emptyLabel);
  }

  const BC_ACTION_PERMS = {
    'process-create': 'bc.process.manage', 'process-update': 'bc.process.manage',
    'impact-create': 'bc.impact.manage', 'dependency-create': 'bc.dependency.manage',
    'objective-create': 'bc.objective.manage', 'objective-update': 'bc.objective.manage',
    'plan-create': 'bc.plan.manage', 'plan-update': 'bc.plan.manage',
    'step-create': 'bc.plan.manage', 'step-update': 'bc.plan.manage',
    'backup-system-create': 'bc.backup.manage', 'backup-job-create': 'bc.backup.manage',
    'snapshot-create': 'bc.backup.manage', 'restore-point-create': 'bc.backup.manage',
    'ransomware-case-create': 'bc.restore.manage', 'crisis-create': 'bc.crisis.manage',
    'crisis-activate': 'bc.crisis.activate', 'crisis-escalate': 'bc.crisis.escalate',
    'crisis-close': 'bc.crisis.manage', 'task-create': 'bc.task.manage',
    'task-status': 'bc.task.manage', 'communication-create': 'bc.communication.manage',
    'communication-ack': 'bc.communication.manage',
    'infrastructure-create': 'bc.infrastructure.manage',
    'infra-dependency-create': 'bc.dependency.manage',
    'recovery-operation-create': 'bc.restore.manage',
    'recovery-operation-approve': 'bc.restore.approve',
    'restore-test-create': 'bc.restore.manage', 'restore-test-complete': 'bc.restore.manage',
    'restore-test-approve': 'bc.restore.approve',
    'exercise-create': 'bc.exercise.manage', 'exercise-result-create': 'bc.exercise.manage',
    'supplier-create': 'bc.supplier.manage', 'timeline-create': 'bc.decision.manage',
    'evidence-create': 'bc.decision.manage', 'decision-create': 'bc.decision.manage',
    'ai-analyze': 'bc.ai.analyze', 'report-generate': 'bc.export',
    'settings-save': 'bc.settings.manage', 'source-import': 'bc.process.manage',
    'connector-create': 'bc.settings.manage', 'connector-test': 'bc.settings.manage',
    'connector-retry': 'bc.settings.manage'
  };

  async function handleBcClick(target) {
    const act = target.dataset.bc || '';
    const id = target.dataset.id || '';
    if (BC_ACTION_PERMS[act] && !can(BC_ACTION_PERMS[act])) {
      toast('Keine Berechtigung für diese Aktion', 'err');
      return;
    }
    try {
      if (act === 'refresh') {
        if (S.viewRefresh) await S.viewRefresh();
        return;
      }
      if (act === 'process-detail' || act === 'plan-detail' || act === 'crisis-detail') {
        const prefix = act === 'process-detail' ? '/business-processes/' :
          act === 'plan-detail' ? '/plans/' : '/crises/';
        const d = bcObject(await bcApi(BC_API + prefix + encodeURIComponent(id)));
        openModal(modalHead(bcText((bcObject(d.process).name || bcObject(d.plan).title ||
          bcObject(d.crisis).title || id)), 'Lokale Detailansicht') +
          '<div class="qa-detail"><div class="json-view">' +
          esc(JSON.stringify(d, null, 2).slice(0, 14000)) + '</div></div>');
        return;
      }
      if (act === 'process-create') {
        bcForm('Geschäftsprozess anlegen', [
          { id: 'name', label: 'Name', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'owner', label: 'Owner' }, { id: 'department', label: 'Abteilung' },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]), value: 'medium' },
          { id: 'priority', label: 'Priorität', type: 'number', value: 3 }, bcReason()
        ], async p => bcEntityApi(BC_API + '/business-processes', {
          name: p.name, description: p.description, owner: p.owner, department: p.department,
          criticality: p.criticality, priority: bcInt(p.priority, 3), reason: p.reason }));
        return;
      }
      if (act === 'process-update') {
        const options = await bcSelect(BC_API + '/business-processes?limit=500', 'process_uid',
          ['name', 'process_uid'], '');
        if (!options.length) throw new Error('Kein Geschäftsprozess vorhanden');
        bcForm('Geschäftsprozess bearbeiten', [
          { id: 'uid', label: 'Prozess', type: 'select', options: options },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]) },
          { id: 'status', label: 'Status', type: 'select',
            options: [['active', 'active'], ['inactive', 'inactive']] },
          { id: 'owner', label: 'Owner' }, { id: 'description', label: 'Beschreibung', type: 'textarea' },
          bcReason()
        ], async p => bcUpdateApi(BC_API + '/business-processes/' + encodeURIComponent(p.uid), { criticality: p.criticality, status: p.status,
            owner: p.owner, description: p.description, reason: p.reason }));
        return;
      }
      if (act === 'impact-create') {
        const options = await bcSelect(BC_API + '/business-processes?limit=500', 'process_uid',
          ['name', 'process_uid'], '');
        if (!options.length) throw new Error('Kein Geschäftsprozess für eine Bewertung vorhanden');
        bcForm('Business-Impact bewerten', [{ id: 'process_uid', label: 'Prozess', type: 'select',
          options: options },
          { id: 'financial_impact', label: 'Finanziell (0–100)', type: 'number', value: 0 },
          { id: 'operational_impact', label: 'Operativ (0–100)', type: 'number', value: 0 },
          { id: 'legal_impact', label: 'Rechtlich (0–100)', type: 'number', value: 0 },
          { id: 'reputational_impact', label: 'Reputation (0–100)', type: 'number', value: 0 },
          { id: 'notes', label: 'Notizen', type: 'textarea' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/impact-assessments', {
          process_uid: p.process_uid, financial_impact: bcInt(p.financial_impact, 0),
          operational_impact: bcInt(p.operational_impact, 0), legal_impact: bcInt(p.legal_impact, 0),
          reputational_impact: bcInt(p.reputational_impact, 0), notes: p.notes, reason: p.reason }));
        return;
      }
      if (act === 'dependency-create') {
        const options = await bcSelect(BC_API + '/business-processes?limit=500', 'process_uid',
          ['name', 'process_uid'], '');
        if (!options.length) throw new Error('Kein Geschäftsprozess vorhanden');
        bcForm('Abhängigkeit erfassen', [
          { id: 'process_uid', label: 'Prozess', type: 'select', options: options },
          { id: 'name', label: 'Abhängigkeit', required: true },
          { id: 'dependency_type', label: 'Art', type: 'select', options: [
            ['system', 'system'], ['application', 'application'], ['supplier', 'supplier'],
            ['network', 'network'], ['facility', 'facility'], ['data', 'data']] },
          { id: 'ref_uid', label: 'Referenz' }, { id: 'owner', label: 'Owner' },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]), value: 'medium' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/dependencies', {
          process_uid: p.process_uid, name: p.name, dependency_type: p.dependency_type,
          ref_uid: p.ref_uid, owner: p.owner, criticality: p.criticality, reason: p.reason }));
        return;
      }
      if (act === 'objective-create') {
        bcForm('Wiederherstellungsziel anlegen', [
          { id: 'scope_type', label: 'Scope-Typ', type: 'select', options: [
            ['process', 'process'], ['system', 'system'], ['supplier', 'supplier']] },
          { id: 'scope_uid', label: 'Scope-UID', required: true },
          { id: 'rto_minutes', label: 'RTO Ziel (Minuten)', type: 'number', value: 240 },
          { id: 'rpo_minutes', label: 'RPO Ziel (Minuten)', type: 'number', value: 60 },
          { id: 'actual_rto_minutes', label: 'RTO Ist (Minuten, -1 unbekannt)', type: 'number', value: -1 },
          { id: 'actual_rpo_minutes', label: 'RPO Ist (Minuten, -1 unbekannt)', type: 'number', value: -1 },
          { id: 'last_measured_at', label: 'Gemessen am' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/objectives', {
          scope_type: p.scope_type, scope_uid: p.scope_uid, rto_minutes: bcInt(p.rto_minutes, 0),
          rpo_minutes: bcInt(p.rpo_minutes, 0), actual_rto_minutes: bcInt(p.actual_rto_minutes, -1),
          actual_rpo_minutes: bcInt(p.actual_rpo_minutes, -1),
          last_measured_at: p.last_measured_at, reason: p.reason }));
        return;
      }
      if (act === 'objective-update') {
        const options = await bcSelect(BC_API + '/objectives?limit=500', 'objective_uid',
          ['scope_uid', 'objective_uid'], '');
        if (!options.length) throw new Error('Kein Wiederherstellungsziel vorhanden');
        bcForm('Wiederherstellungsziel aktualisieren', [
          { id: 'uid', label: 'Ziel', type: 'select', options: options },
          { id: 'rto_minutes', label: 'RTO Ziel (Minuten)', type: 'number' },
          { id: 'rpo_minutes', label: 'RPO Ziel (Minuten)', type: 'number' },
          { id: 'actual_rto_minutes', label: 'RTO Ist (Minuten)', type: 'number' },
          { id: 'actual_rpo_minutes', label: 'RPO Ist (Minuten)', type: 'number' },
          { id: 'last_measured_at', label: 'Gemessen am' }, bcReason()
        ], async p => bcUpdateApi(BC_API + '/objectives/' + encodeURIComponent(p.uid), { rto_minutes: bcInt(p.rto_minutes, 0),
            rpo_minutes: bcInt(p.rpo_minutes, 0), actual_rto_minutes: bcInt(p.actual_rto_minutes, -1),
            actual_rpo_minutes: bcInt(p.actual_rpo_minutes, -1),
            last_measured_at: p.last_measured_at, reason: p.reason }));
        return;
      }
      if (act === 'plan-create') {
        bcForm('DR-Plan anlegen', [
          { id: 'plan_id', label: 'Plan-ID', required: true },
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'scope', label: 'Scope' }, { id: 'owner', label: 'Owner' },
          { id: 'priority', label: 'Priorität', type: 'number', value: 3 },
          { id: 'rto_minutes', label: 'RTO (Minuten)', type: 'number', value: 240 },
          { id: 'rpo_minutes', label: 'RPO (Minuten)', type: 'number', value: 60 },
          { id: 'next_review_at', label: 'Nächste Prüfung' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/plans', {
          plan_id: p.plan_id, title: p.title, description: p.description, scope: p.scope,
          owner: p.owner, priority: bcInt(p.priority, 3), rto_minutes: bcInt(p.rto_minutes, 0),
          rpo_minutes: bcInt(p.rpo_minutes, 0), next_review_at: p.next_review_at,
          reason: p.reason }));
        return;
      }
      if (act === 'plan-update') {
        const options = await bcSelect(BC_API + '/plans?limit=500', 'plan_uid',
          ['title', 'plan_uid'], '');
        if (!options.length) throw new Error('Kein DR-Plan vorhanden');
        bcForm('DR-Plan bearbeiten', [
          { id: 'uid', label: 'Plan', type: 'select', options: options },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['approved', 'approved'], ['active', 'active'], ['retired', 'retired']] },
          { id: 'approval_status', label: 'Freigabe', type: 'select', options: [
            ['pending', 'pending'], ['approved_manual', 'approved_manual']] },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'next_review_at', label: 'Nächste Prüfung' }, bcReason()
        ], async p => bcUpdateApi(BC_API + '/plans/' + encodeURIComponent(p.uid), { status: p.status,
            approval_status: p.approval_status, description: p.description,
            next_review_at: p.next_review_at, reason: p.reason }));
        return;
      }
      if (act === 'step-create') {
        const options = await bcSelect(BC_API + '/plans?limit=500', 'plan_uid',
          ['title', 'plan_uid'], '');
        if (!options.length) throw new Error('Kein DR-Plan für einen Schritt vorhanden');
        bcForm('Recovery-Schritt hinzufügen', [
          { id: 'plan_uid', label: 'Plan', type: 'select', options: options },
          { id: 'sequence', label: 'Reihenfolge', type: 'number', value: 1 },
          { id: 'title', label: 'Schritt', required: true },
          { id: 'phase', label: 'Phase' }, { id: 'owner', label: 'Owner' },
          { id: 'description', label: 'Beschreibung', type: 'textarea' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/plan-steps', {
          plan_uid: p.plan_uid, sequence: bcInt(p.sequence, 1), title: p.title, phase: p.phase,
          owner: p.owner, description: p.description, reason: p.reason }));
        return;
      }
      if (act === 'step-update') {
        const options = await bcSelect(BC_API + '/plan-steps?limit=500', 'step_uid',
          ['title', 'step_uid'], '');
        if (!options.length) throw new Error('Kein Recovery-Schritt vorhanden');
        bcForm('Recovery-Schritt aktualisieren', [
          { id: 'uid', label: 'Schritt', type: 'select', options: options },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['in_progress', 'in_progress'], ['done', 'done'],
            ['blocked', 'blocked']] },
          { id: 'evidence_ref', label: 'Beweisreferenz' }, bcReason()
        ], async p => bcUpdateApi(BC_API + '/plan-steps/' + encodeURIComponent(p.uid), { status: p.status,
            evidence_ref: p.evidence_ref, reason: p.reason }));
        return;
      }
      if (act === 'backup-system-create') {
        bcForm('Backup-System erfassen', [
          { id: 'name', label: 'Name', required: true }, { id: 'provider', label: 'Provider' },
          { id: 'location', label: 'Standort' },
          { id: 'encryption', label: 'Verschlüsselung', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['none', 'none'], ['aes256', 'aes256']] },
          { id: 'immutable', label: 'Unveränderlich', type: 'select', options: [
            ['0', 'nein'], ['1', 'ja']] },
          { id: 'offline', label: 'Offline-Kopie', type: 'select', options: [
            ['0', 'nein'], ['1', 'ja']] },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['active', 'active'], ['degraded', 'degraded']] },
          { id: 'integrity', label: 'Integrität', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['ok', 'ok'], ['compromised', 'compromised']] },
          { id: 'retention_days', label: 'Aufbewahrung (Tage)', type: 'number', value: 30 },
          { id: 'owner', label: 'Owner' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/backup-systems', {
          name: p.name, provider: p.provider, location: p.location, encryption: p.encryption,
          immutable: bcInt(p.immutable, 0), offline: bcInt(p.offline, 0), status: p.status,
          integrity: p.integrity, retention_days: bcInt(p.retention_days, 0), owner: p.owner,
          reason: p.reason }));
        return;
      }
      if (act === 'backup-job-create') {
        const options = await bcSelect(BC_API + '/backup-systems?limit=500', 'system_uid',
          ['name', 'system_uid'], '');
        if (!options.length) throw new Error('Kein Backup-System vorhanden');
        bcForm('Backup-Job erfassen', [
          { id: 'system_uid', label: 'Backup-System', type: 'select', options: options },
          { id: 'name', label: 'Job-Name', required: true }, { id: 'schedule', label: 'Zeitplan' },
          bcReason()
        ], async p => bcEntityApi(BC_API + '/backup-jobs', {
          system_uid: p.system_uid, name: p.name, schedule: p.schedule, reason: p.reason }));
        return;
      }
      if (act === 'snapshot-create') {
        const systems = await bcSelect(BC_API + '/backup-systems?limit=500', 'system_uid',
          ['name', 'system_uid'], '');
        const jobs = await bcSelect(BC_API + '/backup-jobs?limit=500', 'job_uid',
          ['name', 'job_uid'], '');
        if (!systems.length) throw new Error('Kein Backup-System vorhanden');
        bcForm('Snapshot dokumentieren', [
          { id: 'system_uid', label: 'Backup-System', type: 'select', options: systems },
          { id: 'job_uid', label: 'Job', type: 'select', options: [['', 'optional']].concat(jobs) },
          { id: 'captured_at', label: 'Aufgenommen am' },
          { id: 'integrity', label: 'Integrität', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['ok', 'ok'], ['compromised', 'compromised']] },
          bcReason()
        ], async p => bcEntityApi(BC_API + '/snapshots', {
          system_uid: p.system_uid, job_uid: p.job_uid, captured_at: p.captured_at,
          integrity: p.integrity, reason: p.reason }));
        return;
      }
      if (act === 'restore-point-create') {
        const systems = await bcSelect(BC_API + '/backup-systems?limit=500', 'system_uid',
          ['name', 'system_uid'], '');
        const snapshots = await bcSelect(BC_API + '/snapshots?limit=500', 'snapshot_uid',
          ['captured_at', 'snapshot_uid'], '');
        if (!systems.length) throw new Error('Kein Backup-System vorhanden');
        bcForm('Wiederherstellungspunkt dokumentieren', [
          { id: 'system_uid', label: 'Backup-System', type: 'select', options: systems },
          { id: 'snapshot_uid', label: 'Snapshot', type: 'select', options: [['', 'optional']].concat(snapshots) },
          { id: 'label', label: 'Bezeichnung', required: true },
          { id: 'captured_at', label: 'Aufgenommen am' },
          { id: 'integrity', label: 'Integrität', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['ok', 'ok'], ['compromised', 'compromised']] }, bcReason()
        ], async p => bcEntityApi(BC_API + '/restore-points', {
          system_uid: p.system_uid, snapshot_uid: p.snapshot_uid, label: p.label,
          captured_at: p.captured_at, integrity: p.integrity, reason: p.reason }));
        return;
      }
      if (act === 'ransomware-case-create') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Ransomware-Recovery-Fall anlegen', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options },
          { id: 'title', label: 'Titel', required: true },
          { id: 'encryption_activity', label: 'Verschlüsselungsaktivität', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['confirmed', 'confirmed'], ['suspected', 'suspected']] },
          { id: 'backup_impact', label: 'Backup-Betroffenheit', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['none', 'none'], ['compromised', 'compromised']] },
          { id: 'isolation_status', label: 'Isolierung', type: 'select', options: [
            ['unbekannt', 'unbekannt'], ['prepared', 'prepared'], ['pending_approval', 'pending_approval']] },
          { id: 'priority', label: 'Priorität', type: 'number', value: 1 },
          { id: 'owner', label: 'Owner' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/ransomware-cases', {
          crisis_uid: p.crisis_uid, title: p.title, encryption_activity: p.encryption_activity,
          backup_impact: p.backup_impact, isolation_status: p.isolation_status,
          priority: bcInt(p.priority, 1), owner: p.owner, reason: p.reason }));
        return;
      }
      if (act === 'recovery-operation-create') {
        const plans = await bcSelect(BC_API + '/plans?limit=300', 'plan_uid',
          ['title', 'plan_uid'], 'kein Plan');
        const crises = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Recovery-Dry-Run vorbereiten', [
          { id: 'plan_uid', label: 'DR-Plan', type: 'select', options: plans },
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: crises },
          { id: 'kind', label: 'Aktion', type: 'select', options: BC_RESPONSE_KINDS.map(x => [x, x]) },
          { id: 'scope', label: 'Ziel / Scope', required: true }, bcReason()
        ], async p => bcApi(BC_API + '/recovery-operations', { method: 'POST', body: JSON.stringify({
          plan_uid: p.plan_uid, crisis_uid: p.crisis_uid, kind: p.kind, scope: p.scope,
          dry_run: true, reason: p.reason }) }), 'Keine produktive Wiederherstellung – nur Dry-Run mit Freigabe.');
        return;
      }
      if (act === 'recovery-operation-approve') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const ops = bcItems(await bcApi(BC_API + '/recovery-operations?limit=500'))
            .filter(o => o.status === 'pending_approval' || o.approval_status === 'pending');
          if (!ops.length) throw new Error('Keine freigabepflichtige Recovery-Operation vorhanden');
          fields.push({ id: 'uid', label: 'Operation', type: 'select',
            options: bcOptions(ops, 'operation_uid', ['kind', 'scope'], '') });
        }
        bcForm('Freigabe dokumentieren', fields.concat([bcReason()]), async p =>
          bcApi(BC_API + '/recovery-operations/' + encodeURIComponent(uid || p.uid) + '/approve', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Vier-Augen-Prinzip: der Antragsteller kann nicht selbst freigeben.');
        return;
      }
      if (act === 'crisis-create') {
        bcForm('Krise eröffnen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'crisis_type', label: 'Art', type: 'select', options: [
            ['cyber', 'cyber'], ['outage', 'outage'], ['supplier', 'supplier'],
            ['physical', 'physical'], ['other', 'other']] },
          { id: 'level', label: 'Krisenstufe (1–5)', type: 'number', value: 2 },
          { id: 'lead', label: 'Krisenleitung' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/crises', {
          title: p.title, description: p.description, crisis_type: p.crisis_type,
          level: bcInt(p.level, 1), lead: p.lead, reason: p.reason }));
        return;
      }
      if (act === 'crisis-activate' || act === 'crisis-escalate' || act === 'crisis-close') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
            ['title', 'crisis_uid'], '');
          if (!options.length) throw new Error('Keine Krise vorhanden');
          fields.push({ id: 'uid', label: 'Krise', type: 'select', options: options });
        }
        if (act === 'crisis-escalate') fields.push({ id: 'target_level', label: 'Zielstufe (1–5)',
          type: 'number', value: 3 });
        if (act === 'crisis-close') fields.push({ id: 'closure_report', label: 'Abschlussbericht',
          type: 'textarea', required: true });
        const suffix = act === 'crisis-activate' ? '/activate' :
          act === 'crisis-escalate' ? '/escalate' : '/close';
        const title = act === 'crisis-activate' ? 'Krisenstab aktivieren' :
          act === 'crisis-escalate' ? 'Krise eskalieren' : 'Krise schließen';
        bcForm(title, fields.concat([bcReason()]), async p => bcApi(BC_API + '/crises/' + encodeURIComponent(uid || p.uid) + suffix, {
              method: 'POST', body: JSON.stringify({
              reason: p.reason,
              target_level: act === 'crisis-escalate' ? bcInt(p.target_level, 1) : undefined,
              closure_report: act === 'crisis-close' ? p.closure_report : undefined }) }),
        'Aktivierung und Eskalation werden dokumentiert und auditiert, nicht produktiv ausgeführt.');
        return;
      }
      if (act === 'task-create') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Notfallaufgabe anlegen', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options, value: id },
          { id: 'title', label: 'Aufgabe', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'priority', label: 'Priorität', type: 'select', options: [
            ['critical', 'critical'], ['high', 'high'], ['medium', 'medium'], ['low', 'low']],
            value: 'medium' },
          { id: 'owner', label: 'Owner' }, { id: 'due_at', label: 'Fällig (ISO)' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/tasks', {
          crisis_uid: p.crisis_uid, title: p.title, description: p.description,
          priority: p.priority, owner: p.owner, due_at: p.due_at, reason: p.reason }));
        return;
      }
      if (act === 'task-status') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await bcSelect(BC_API + '/tasks?limit=500', 'task_uid',
            ['title', 'task_uid'], '');
          if (!options.length) throw new Error('Keine Notfallaufgabe vorhanden');
          fields.push({ id: 'uid', label: 'Aufgabe', type: 'select', options: options });
        }
        fields.push({ id: 'status', label: 'Status', type: 'select',
          options: BC_TASK_STATUSES.map(x => [x, x]) });
        fields.push({ id: 'note', label: 'Notiz', type: 'textarea' });
        bcForm('Aufgabenstatus ändern', fields.concat([bcReason()]), async p =>
          bcApi(BC_API + '/tasks/' + encodeURIComponent(uid || p.uid) + '/status', {
            method: 'POST', body: JSON.stringify({ status: p.status, note: p.note,
              reason: p.reason }) }));
        return;
      }
      if (act === 'communication-create') {
        const crises = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        const templates = await bcSelect(BC_API + '/entities/p25_templates?limit=100', 'template_id',
          ['title', 'template_id'], 'keine Vorlage');
        bcForm('Interne Krisenmeldung vorbereiten', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: crises },
          { id: 'template_id', label: 'Vorlage', type: 'select', options: templates },
          { id: 'subject', label: 'Betreff' }, { id: 'body', label: 'Text', type: 'textarea' },
          { id: 'recipients', label: 'Empfänger (kommagetrennt)' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/communications', {
          crisis_uid: p.crisis_uid, template_id: p.template_id, subject: p.subject, body: p.body,
          recipients: bcList(p.recipients), reason: p.reason }),
        'Keine externe Kommunikation: Nachrichten werden nur vorbereitet und nicht versendet.');
        return;
      }
      if (act === 'communication-ack') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await bcSelect(BC_API + '/communications?limit=500', 'communication_uid',
            ['subject', 'communication_uid'], '');
          if (!options.length) throw new Error('Keine Krisenmeldung vorhanden');
          fields.push({ id: 'uid', label: 'Meldung', type: 'select', options: options });
        }
        bcForm('Meldung quittieren', fields.concat([bcReason()]), async p =>
          bcApi(BC_API + '/communications/' + encodeURIComponent(uid || p.uid) + '/acknowledge', {
            method: 'POST', body: JSON.stringify({ reason: p.reason }) }));
        return;
      }
      if (act === 'infrastructure-create') {
        bcForm('Kritische Infrastruktur erfassen', [
          { id: 'name', label: 'Name', required: true },
          { id: 'asset_type', label: 'Typ', type: 'select', options: [
            ['server', 'server'], ['application', 'application'], ['database', 'database'],
            ['network', 'network'], ['storage', 'storage'], ['identity', 'identity'],
            ['facility', 'facility'], ['cloud', 'cloud']] },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]), value: 'medium' },
          { id: 'location', label: 'Standort' }, { id: 'owner', label: 'Owner' },
          { id: 'rto_minutes', label: 'RTO (Minuten)', type: 'number', value: 0 },
          { id: 'rpo_minutes', label: 'RPO (Minuten)', type: 'number', value: 0 }, bcReason()
        ], async p => bcEntityApi(BC_API + '/infrastructure', {
          name: p.name, asset_type: p.asset_type, criticality: p.criticality, location: p.location,
          owner: p.owner, rto_minutes: bcInt(p.rto_minutes, 0), rpo_minutes: bcInt(p.rpo_minutes, 0),
          reason: p.reason }));
        return;
      }
      if (act === 'infra-dependency-create') {
        const options = await bcSelect(BC_API + '/infrastructure?limit=500', 'asset_uid',
          ['name', 'asset_uid'], '');
        if (!options.length) throw new Error('Keine Infrastruktur vorhanden');
        bcForm('Infrastruktur-Abhängigkeit erfassen', [
          { id: 'asset_uid', label: 'System', type: 'select', options: options },
          { id: 'depends_on', label: 'Abhängig von', required: true },
          { id: 'dependency_type', label: 'Art', type: 'select', options: [
            ['system', 'system'], ['application', 'application'], ['network', 'network'],
            ['supplier', 'supplier'], ['identity', 'identity']] },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]), value: 'medium' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/infra-dependencies', {
          asset_uid: p.asset_uid, depends_on: p.depends_on,
          dependency_type: p.dependency_type, criticality: p.criticality, reason: p.reason }));
        return;
      }
      if (act === 'exercise-create') {
        bcForm('Wiederherstellungsübung anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'exercise_type', label: 'Art', type: 'select', options: [
            ['tabletop', 'tabletop'], ['technical', 'technical'], ['full', 'full'],
            ['communication', 'communication']] },
          { id: 'scenario', label: 'Szenario', type: 'textarea' },
          { id: 'planned_at', label: 'Geplant am' }, { id: 'owner', label: 'Owner' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/exercises', {
          title: p.title, exercise_type: p.exercise_type, scenario: p.scenario,
          planned_at: p.planned_at, owner: p.owner, reason: p.reason }));
        return;
      }
      if (act === 'exercise-result-create') {
        const options = await bcSelect(BC_API + '/exercises?limit=500', 'exercise_uid',
          ['title', 'exercise_uid'], '');
        if (!options.length) throw new Error('Keine Übung vorhanden');
        bcForm('Übungsergebnis dokumentieren', [
          { id: 'exercise_uid', label: 'Übung', type: 'select', options: options },
          { id: 'expected', label: 'Erwartung', type: 'textarea' },
          { id: 'actual', label: 'Tatsächliches Ergebnis', type: 'textarea' },
          { id: 'rto_target', label: 'RTO Ziel', type: 'number', value: 0 },
          { id: 'rto_actual', label: 'RTO Ist', type: 'number', value: -1 },
          { id: 'rpo_target', label: 'RPO Ziel', type: 'number', value: 0 },
          { id: 'rpo_actual', label: 'RPO Ist', type: 'number', value: -1 },
          { id: 'issues', label: 'Abweichungen', type: 'textarea' },
          { id: 'improvements', label: 'Verbesserungen', type: 'textarea' },
          { id: 'rating', label: 'Bewertung', type: 'select', options: [
            ['offen', 'offen'], ['ok', 'ok'], ['warning', 'warning'], ['violation', 'violation']] },
          bcReason()
        ], async p => bcEntityApi(BC_API + '/exercise-results', {
          exercise_uid: p.exercise_uid, expected: p.expected, actual: p.actual,
          rto_target: bcInt(p.rto_target, 0), rto_actual: bcInt(p.rto_actual, -1),
          rpo_target: bcInt(p.rpo_target, 0), rpo_actual: bcInt(p.rpo_actual, -1),
          issues: bcList(p.issues), improvements: bcList(p.improvements), rating: p.rating,
          reason: p.reason }));
        return;
      }
      if (act === 'restore-test-create') {
        const systems = await bcSelect(BC_API + '/backup-systems?limit=500', 'system_uid',
          ['name', 'system_uid'], '');
        const points = await bcSelect(BC_API + '/restore-points?limit=500', 'point_uid',
          ['label', 'point_uid'], '');
        if (!systems.length) throw new Error('Kein Backup-System vorhanden');
        bcForm('Restore-Test planen', [
          { id: 'system_uid', label: 'Backup-System', type: 'select', options: systems },
          { id: 'point_uid', label: 'Wiederherstellungspunkt', type: 'select',
            options: [['', 'optional']].concat(points) },
          { id: 'title', label: 'Titel', required: true },
          { id: 'planned_at', label: 'Geplant am' },
          { id: 'expected_rto', label: 'Erwartetes RTO (Minuten)', type: 'number', value: 240 }, bcReason()
        ], async p => bcEntityApi(BC_API + '/restore-tests', {
          system_uid: p.system_uid, point_uid: p.point_uid, title: p.title,
          planned_at: p.planned_at, expected_rto: bcInt(p.expected_rto, 0), reason: p.reason }),
        'Keine produktive Wiederherstellung – der Test bleibt ein dokumentierter Dry-Run.');
        return;
      }
      if (act === 'restore-test-approve' || act === 'restore-test-complete') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await bcSelect(BC_API + '/restore-tests?limit=500', 'test_uid',
            ['title', 'test_uid'], '');
          if (!options.length) throw new Error('Kein Restore-Test vorhanden');
          fields.push({ id: 'uid', label: 'Restore-Test', type: 'select', options: options });
        }
        if (act === 'restore-test-complete') {
          fields.push({ id: 'actual_rto', label: 'Gemessenes RTO (Minuten)', type: 'number', value: 0 });
          fields.push({ id: 'result', label: 'Ergebnis', required: true });
          fields.push({ id: 'issues', label: 'Abweichungen', type: 'textarea' });
        }
        const suffix = act === 'restore-test-approve' ? '/approve' : '/complete';
        bcForm(act === 'restore-test-approve' ? 'Restore-Test freigeben' : 'Restore-Test abschließen',
          fields.concat([bcReason()]), async p => bcApi(BC_API + '/restore-tests/' + encodeURIComponent(uid || p.uid) + suffix, {
                method: 'POST', body: JSON.stringify({
                actual_rto: act === 'restore-test-complete' ? bcInt(p.actual_rto, 0) : undefined,
                result: act === 'restore-test-complete' ? p.result : undefined,
                issues: act === 'restore-test-complete' ? bcList(p.issues) : undefined,
                reason: p.reason }) }),
        'Freigabe und Abschluss dokumentieren einen Test; es findet keine produktive Wiederherstellung statt.');
        return;
      }
      if (act === 'supplier-create') {
        bcForm('Lieferantenkontinuität erfassen', [
          { id: 'name', label: 'Lieferant', required: true },
          { id: 'criticality', label: 'Kritikalität', type: 'select',
            options: BC_CRITICALITIES.map(x => [x, x]), value: 'medium' },
          { id: 'services', label: 'Leistungen (kommagetrennt)' },
          { id: 'processes', label: 'Prozesse (kommagetrennt)' },
          { id: 'sla', label: 'SLA' },
          { id: 'emergency_contact', label: 'Notfallkontakt (Referenz)' },
          { id: 'recovery_commitment', label: 'Wiederherstellungszusage' },
          { id: 'redundancy', label: 'Redundanz' },
          { id: 'single_point_of_failure', label: 'Single Point of Failure', type: 'select', options: [
            ['0', 'nein'], ['1', 'ja']] },
          { id: 'owner', label: 'Owner' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/suppliers', {
          name: p.name, criticality: p.criticality, services: bcList(p.services),
          processes: bcList(p.processes), sla: p.sla, emergency_contact: p.emergency_contact,
          recovery_commitment: p.recovery_commitment, redundancy: p.redundancy,
          single_point_of_failure: bcInt(p.single_point_of_failure, 0), owner: p.owner,
          reason: p.reason }));
        return;
      }
      if (act === 'timeline-create') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Timeline-Ereignis erfassen', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options },
          { id: 'event_type', label: 'Art', required: true },
          { id: 'title', label: 'Titel', required: true },
          { id: 'detail', label: 'Details (JSON)', type: 'json', value: '{}', rows: 3 },
          { id: 'object_uid', label: 'Objekt-UID' }, bcReason()
        ], async p => {
          let detail;
          try { detail = JSON.parse(p.detail || '{}'); }
          catch (e) { detail = { text: p.detail }; }
          return bcEntityApi(BC_API + '/timeline', {
            crisis_uid: p.crisis_uid, event_type: p.event_type, title: p.title,
            detail: detail, object_uid: p.object_uid, reason: p.reason });
        });
        return;
      }
      if (act === 'evidence-create') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Beweis dokumentieren', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options },
          { id: 'title', label: 'Titel', required: true },
          { id: 'source_type', label: 'Quellart', required: true },
          { id: 'source_ref', label: 'Quellreferenz', required: true },
          { id: 'p17_case_uid', label: 'P17-Fall (optional)' }, bcReason()
        ], async p => bcEntityApi(BC_API + '/evidence', {
          crisis_uid: p.crisis_uid, title: p.title, source_type: p.source_type,
          source_ref: p.source_ref, p17_case_uid: p.p17_case_uid, reason: p.reason }),
        'Beweise werden als lokale Metadaten mit SHA-256 dokumentiert; keine Dateiinhalte und kein Fetch.');
        return;
      }
      if (act === 'decision-create') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], 'keine Krise');
        bcForm('Entscheidung dokumentieren', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options },
          { id: 'decision', label: 'Entscheidung', type: 'textarea', required: true },
          { id: 'rationale', label: 'Begründung der Entscheidung', type: 'textarea' },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'affected_systems', label: 'Betroffene Systeme (kommagetrennt)' },
          { id: 'impact', label: 'Auswirkung' },
          { id: 'approval_status', label: 'Freigabe', type: 'select', options: [
            ['pending', 'pending'], ['approved_manual', 'approved_manual']] }, bcReason()
        ], async p => bcEntityApi(BC_API + '/decisions', {
          crisis_uid: p.crisis_uid, decision: p.decision, rationale: p.rationale, owner: p.owner,
          affected_systems: bcList(p.affected_systems), impact: p.impact,
          approval_status: p.approval_status, reason: p.reason }));
        return;
      }
      if (act === 'ai-analyze') {
        const options = await bcSelect(BC_API + '/crises?limit=300', 'crisis_uid',
          ['title', 'crisis_uid'], '');
        if (!options.length) throw new Error('Keine Krise für eine lokale Analyse vorhanden');
        bcForm('Lokale Krisenanalyse anfragen', [
          { id: 'crisis_uid', label: 'Krise', type: 'select', options: options },
          { id: 'question', label: 'Frage', type: 'textarea', required: true,
            value: 'Welche offenen Aufgaben und Risiken sind priorisiert?' }, bcReason()
        ], async p => bcApi(BC_API + '/ai-analyses', { method: 'POST', body: JSON.stringify({
          crisis_uid: p.crisis_uid, question: p.question, reason: p.reason }) }),
        'Lokale KI: keine externen Provider, keine automatische Freigabe und keine produktive Wiederherstellung.');
        return;
      }
      if (act === 'report-generate') {
        bcForm('BC-Bericht erstellen', [
          { id: 'report_type', label: 'Typ', type: 'select',
            options: BC_REPORT_TYPES.map(x => [x, x]) },
          { id: 'format', label: 'Format', type: 'select', options: [
            ['json', 'JSON'], ['csv', 'CSV'], ['pdf', 'PDF']] },
          { id: 'period_from', label: 'Zeitraum von' }, { id: 'period_to', label: 'Zeitraum bis' },
          bcReason()
        ], async p => {
          await bcDownload(BC_API + '/reports/generate', {
            report_type: p.report_type, format: p.format, period_from: p.period_from,
            period_to: p.period_to, reason: p.reason
          }, 'PHASE25-' + p.report_type + '.' + p.format);
        }, 'Berichte enthalten nur lokale, maskierte Werte.');
        return;
      }
      if (act === 'settings-save') {
        const updates = {};
        $$('[data-bc-setting]').forEach(input => {
          if (!input.disabled) updates[input.dataset.bcSetting] = bcInt(input.value, 0);
        });
        if (!Object.keys(updates).length) throw new Error('Keine änderbaren Einstellungen vorhanden');
        bcForm('Einstellungen speichern', [bcReason()], async p =>
          bcApi(BC_API + '/settings', { method: 'POST', body: JSON.stringify({
            updates: updates, reason: p.reason }) }),
        'Gesperrte Flags für Fetch, Produktiv-Restore, Backup-Mutation, externe Kommunikation und externe KI bleiben deaktiviert.');
        return;
      }
      if (act === 'source-import') {
        bcForm('Lokales Inventar importieren', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz', value: '/local/bc-inventory.json' },
          { id: 'document', label: 'JSON-Dokument', type: 'json', rows: 7,
            value: '{"processes":[{"name":"Beispielprozess","criticality":"high"}],"backup_systems":[]}' },
          bcReason()
        ], async p => {
          let document;
          try { document = JSON.parse(p.document); }
          catch (e) { throw new Error('Ungültiges JSON-Dokument'); }
          return bcApi(BC_API + '/sources/import', { method: 'POST', body: JSON.stringify({
            source: p.source, source_ref: p.source_ref, document: document, reason: p.reason }) });
        }, 'Nur lokale, nicht vertrauenswürdige Metadaten; kein Fetch und kein aktives Scannen.');
        return;
      }
      if (act === 'connector-create') {
        bcForm('Connector vorbereiten', [
          { id: 'kind', label: 'Art', type: 'select', options: [
            ['backup', 'backup'], ['email', 'email'], ['sms', 'sms'], ['teams', 'teams'],
            ['slack', 'slack'], ['webhook', 'webhook']] },
          { id: 'provider', label: 'Provider', value: 'unbekannt' },
          { id: 'account_ref', label: 'Verantwortliche Referenz', required: true },
          { id: 'auth_mode', label: 'Auth-Modus', value: 'unbekannt' },
          { id: 'credential_ref', label: 'Credential-Referenz (wird maskiert)' },
          { id: 'endpoint_hint', label: 'Endpoint-Hinweis (wird maskiert)' }, bcReason()
        ], async p => bcApi(BC_API + '/connectors', { method: 'POST', body: JSON.stringify({
          kind: p.kind, provider: p.provider, account_ref: p.account_ref, auth_mode: p.auth_mode,
          credential_ref: p.credential_ref, endpoint_hint: p.endpoint_hint, reason: p.reason }) }),
        'Connectoren bleiben prepared_unverified; kein Verbindungsversuch und keine externe Kommunikation.');
        return;
      }
      if (act === 'connector-test' || act === 'connector-retry') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await bcSelect(BC_API + '/connectors?limit=300', 'connector_uid',
            ['kind', 'provider'], '');
          if (!options.length) throw new Error('Kein Connector vorhanden');
          fields.push({ id: 'uid', label: 'Connector', type: 'select', options: options });
        }
        const suffix = act === 'connector-test' ? '/test' : '/retry';
        bcForm(act === 'connector-test' ? 'Connectortest dokumentieren' : 'Connector-Status zurücksetzen',
          fields.concat([bcReason()]), async p => bcApi(
            BC_API + '/connectors/' + encodeURIComponent(uid || p.uid) + suffix, {
              method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Es wird kein Verbindungsversuch unternommen; nur der Vorbereitungsstatus wird dokumentiert.');
        return;
      }
    } catch (e) {
      if (!e.bcReported) toast(e.message || 'BC-Aktion fehlgeschlagen', 'err');
    }
  }

  document.addEventListener('click', async e => {
    const target = e.target.closest('[data-bc]');
    if (!target) return;
    e.preventDefault();
    await handleBcClick(target);
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'bc-form') return;
    e.preventDefault();
    const payload = {};
    $$('#bc-form [data-bc-field]').forEach(field => {
      payload[field.dataset.bcField] = field.value.trim();
    });
    const fn = S.bcSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.bcSubmit = null;
      toast('BC-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { if (!err.bcReported) toast(err.message || 'Speichern fehlgeschlagen', 'err'); }
  });

  // ---------- P26 – SECURITY AWARENESS & HUMAN RISK ----------

  const AW_API = '/api/awareness';
  const AW_VIEW_IDS = [
    'awareness-command-center', 'awareness-employee', 'awareness-training-center',
    'awareness-learning-platform', 'awareness-course-management',
    'awareness-quiz-assessment', 'awareness-phishing-simulation',
    'awareness-phishing-reporting', 'awareness-social-engineering',
    'awareness-campaign-management', 'awareness-human-risk',
    'awareness-learning-paths', 'awareness-certificates', 'awareness-content-library',
    'awareness-calendar', 'awareness-department-analytics', 'awareness-ai-assistant',
    'awareness-compliance-governance', 'awareness-notifications', 'awareness-reports',
    'awareness-settings'
  ];
  const AW_REPORT_TYPES = [
    'awareness_status', 'training_compliance', 'phishing_simulation',
    'phishing_reporting', 'human_risk', 'department_analytics', 'learning_progress',
    'certification_status', 'campaign_effectiveness', 'governance_compliance',
    'lessons_learned'
  ];
  const AW_RISK_LEVELS = ['low', 'medium', 'high', 'critical'];
  const AW_REVIEW_DECISIONS = ['accepted', 'confirmed', 'rejected', 'needs_followup'];
  const AW_TRIAGE_STATUSES = ['new', 'in_review', 'closed_informational', 'escalated'];
  const AW_CONNECTOR_KINDS = ['hr', 'lms', 'mail', 'phishing', 'identity', 'ai'];

  // awApi() ergänzt api() um die P26-spezifische Fehlerausgabe. Strikte
  // Pydantic-Modelle erlauben keine unbekannten Felder: Entity-Anlagen nutzen
  // {data, reason}, Settings {updates, reason}, Spezialfunktionen ihre eigenen Modelle.
  async function awApi(path, options) {
    const value = String(path || '');
    const full = value.indexOf('/api/') === 0 ? value :
      AW_API + (value.charAt(0) === '/' ? value : '/' + value);
    try {
      return await api(full, options);
    } catch (e) {
      e.awReported = true;
      toast('Awareness: ' + (e.message || 'API-Fehler'), 'err');
      throw e;
    }
  }
  async function awEntityApi(path, payload) {
    const data = Object.assign({}, payload || {});
    const reason = data.reason;
    delete data.reason;
    return awApi(path, { method: 'POST', body: JSON.stringify({ data: data, reason: reason }) });
  }
  async function awUpdateApi(path, payload) {
    const updates = Object.assign({}, payload || {});
    const reason = updates.reason;
    delete updates.reason;
    return awApi(path, { method: 'POST', body: JSON.stringify({ updates: updates, reason: reason }) });
  }
  async function awDownload(path, body, filename) {
    try {
      const res = await fetch(path, {
        method: 'POST',
        headers: Object.assign({ 'Content-Type': 'application/json' },
          S.token ? { Authorization: 'Bearer ' + S.token } : {}),
        body: JSON.stringify(body)
      });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = href;
      a.download = filename || 'awareness-report.' + (body.format || 'json');
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 2000);
    } catch (e) { toast('Awareness-Bericht: ' + e.message, 'err'); }
  }

  function awObject(data) { return data && typeof data === 'object' ? data : {}; }
  function awItems(data) {
    if (Array.isArray(data)) return data;
    const d = awObject(data);
    return Array.isArray(d.items) ? d.items : [];
  }
  function awText(value) {
    if (value == null || value === '') return '–';
    if (Array.isArray(value)) return value.length ? value.map(awText).join(', ') : '–';
    if (typeof value === 'object') return JSON.stringify(value).slice(0, 180);
    return String(value);
  }
  function awInt(value, fallback) {
    const n = Number(value);
    return isFinite(n) ? n : (fallback || 0);
  }
  function awList(value) {
    return String(value || '').split(/[\n,;]+/).map(x => x.trim()).filter(Boolean).slice(0, 60);
  }
  function awOptions(data, uid, fields, emptyLabel) {
    const options = emptyLabel ? [['', emptyLabel]] : [];
    return options.concat(awItems(data).map(r => {
      const label = (fields || []).map(f => r[f]).filter(v => v != null && v !== '')
        .map(awText).join(' / ').slice(0, 90);
      return [r[uid], label || awText(r[uid])];
    })).filter(o => o[0] != null && o[0] !== '');
  }
  function awHead(title, sub, actions) {
    return '<div class="view-head"><div><h1>' + esc(title) + '</h1><div class="sub">' + esc(sub) +
      '</div></div><div class="spacer"></div><div class="row-actions">' +
      (actions || []).join('') + '</div></div>';
  }
  function awKpis(items) {
    return '<div class="grid kpi">' + items.map(k => card(k[0], k[1] == null ? 'unbekannt' : k[1],
      k[2] || '', k[3] || '')).join('') + '</div>';
  }
  function awOverviewCards(data) {
    const o = awObject(data);
    const entries = Object.keys(o).filter(k => k !== 'note' && o[k] != null &&
      typeof o[k] !== 'object').slice(0, 12);
    return awKpis(entries.map(k => [k.replace(/_/g, ' '), awText(o[k]).slice(0, 60), '', '']));
  }
  function awPill(value) {
    const key = String(value == null || value === '' ? 'unbekannt' : value);
    let cls = 'pill';
    if (key === 'low' || key === 'aw-low') cls += ' aw-low';
    else if (key === 'medium' || key === 'aw-medium') cls += ' aw-medium';
    else if (key === 'high' || key === 'critical' || key === 'aw-high' || key === 'aw-critical') cls += ' aw-high';
    else if (['pending', 'pending_approval', 'planned', 'open', 'prepared', 'unbekannt',
      'prepared_unverified', 'in_progress', 'warning', 'blocked', 'in_review',
      'nicht versendet', 'nicht abgefragt', 'new'].indexOf(key) >= 0) cls += ' warn';
    else if (['done', 'closed', 'ok', 'verified', 'approved_manual', 'acknowledged',
      'active', 'verified_local', 'completed', 'approved', 'accepted', 'granted',
      'mitigated', 'confirmed'].indexOf(key) >= 0) cls += ' good';
    return '<span class="' + cls + '">' + esc(key) + '</span>';
  }
  function awBool(value) {
    return value ? '<span class="pill good">ja</span>' : '<span class="pill warn">nein</span>';
  }
  function awTable(columns, items, emptyText) {
    return table(columns, items || [], { empty: emptyText || 'Keine Einträge' });
  }
  function awPanel(title, body) {
    return '<section class="panel"><h2>' + esc(title) + '</h2>' + body + '</section>';
  }
  function awNote(data, key) {
    const value = awObject(data)[key];
    return value ? '<div class="cmd-note">' + esc(value) + '</div>' : '';
  }
  function awBoundary(text) {
    return '<div class="notice critical aw-boundary">' + esc(text) + '</div>';
  }
  function awBtn(act, id, title, extra) {
    return '<button class="btn ghost small" type="button" data-aw="' + esc(act) + '"' +
      (id ? ' data-id="' + esc(id) + '"' : '') + (extra || '') + '>' + esc(title) + '</button>';
  }
  function awDetailBtn(uid, table) {
    return awBtn('detail', uid, awText(uid).slice(0, 26),
      (table ? ' data-table="' + esc(table) + '"' : ''));
  }
  function awRefresh() {
    return awBtn('refresh', '', 'Aktualisieren');
  }
  function awReason() {
    return { id: 'reason', label: 'Begründung', type: 'textarea', required: true };
  }
  function awColumns(data, preferred, table) {
    const rows = awItems(data);
    const keys = [];
    (preferred || []).forEach(k => {
      if (rows.some(r => Object.prototype.hasOwnProperty.call(r || {}, k))) keys.push(k);
    });
    rows.slice(0, 8).forEach(r => Object.keys(r || {}).forEach(k => {
      if (keys.length < 7 && keys.indexOf(k) < 0 &&
          ['created_at', 'updated_at', 'created_by'].indexOf(k) < 0) keys.push(k);
    }));
    if (!keys.length) keys.push('uid');
    return keys.map((k, idx) => ({
      t: k.replace(/_/g, ' '),
      r: r => idx === 0 && table && awText(r[k]) !== '–' ?
        awDetailBtn(awText(r[k]), table) : esc(awText(r[k]).slice(0, 80))
    }));
  }
  function awListPanel(title, data, preferred, emptyText, table) {
    return awPanel(title, awTable(awColumns(data, preferred, table), awItems(data),
      emptyText || 'Keine Einträge') + awNote(data, 'note'));
  }
  function awForm(title, fields, submitFn, sub) {
    S.awSubmit = submitFn;
    const body = fields.map(f => {
      const value = f.value == null ? '' : String(f.value);
      let input;
      if (f.type === 'select') {
        input = '<select data-aw-field="' + esc(f.id) + '"' + (f.required ? ' required' : '') + '>' +
          (f.options || []).map(o => '<option value="' + esc(o[0]) + '"' +
            (value === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') +
          '</select>';
      } else if (f.type === 'textarea' || f.type === 'json') {
        input = '<textarea data-aw-field="' + esc(f.id) + '" rows="' + (f.rows || 4) + '"' +
          (f.required ? ' required' : '') + '>' + esc(value) + '</textarea>';
      } else {
        input = '<input type="' + esc(f.type === 'number' ? 'number' : 'text') +
          '" data-aw-field="' + esc(f.id) + '" value="' + esc(value) + '"' +
          (f.required ? ' required' : '') + '>';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' +
        input + '</label>';
    }).join('');
    openModal('<div class="modal-heading"><div><h2>' + esc(title) + '</h2>' +
      (sub ? '<p class="muted">' + esc(sub) + '</p>' : '') + '</div>' +
      '<button class="btn ghost small" type="button" data-act="close-modal">Schließen</button></div>' +
      '<form id="aw-form" class="qa-form">' + body +
      '<div class="notice">Alle Änderungen werden begründet und auditiert; Menschen entscheiden, keine Automatik.</div>' +
      '<div class="row-actions"><button class="btn ghost small" type="button" ' +
      'data-act="close-modal">Abbrechen</button><button class="btn primary small" ' +
      'type="submit">Speichern und auditieren</button></div></form>');
  }
  async function awRender(title, sub, actions, paths, renderer) {
    const load = async () => {
      try {
        const values = await Promise.all(paths.map(p => awApi(p)));
        const node = $('#aw-content');
        if (node) node.innerHTML = renderer.apply(null, values);
      } catch (e) {
        const node = $('#aw-content');
        if (node) node.innerHTML = errorState(e.message);
      }
    };
    $('#main').innerHTML = awHead(title, sub, [awRefresh()].concat(actions || [])) +
      '<div id="aw-content">' + loading() + '</div>';
    S.viewRefresh = load;
    await load();
  }
  async function awSelect(path, uid, fields, emptyLabel) {
    return awOptions(await awApi(path), uid, fields, emptyLabel);
  }

  VIEWS['awareness-command-center'] = async function () {
    const actions = [];
    if (can('awareness.employee.manage')) actions.push(awBtn('source-import', '', 'Lokales Dokument importieren'));
    return awRender('Awareness Command Center',
      'Lokaler Überblick über Awareness, Lernfortschritt, Phishing-Dry-Runs und Human Risk – keine verdeckte Mitarbeiterüberwachung.',
      actions, [AW_API + '/overview', AW_API + '/audit?limit=100', AW_API + '/sources?limit=100',
        AW_API + '/correlations?limit=100', AW_API + '/approvals?limit=100'],
      (overview, audit, sources, correlations, approvals) =>
        awOverviewCards(overview) +
        '<div class="grid two">' +
        awListPanel('Audit', audit, ['action', 'actor', 'object_uid', 'reason'], 'Keine Audit-Ereignisse') +
        awListPanel('Freigaben', approvals, ['kind', 'status', 'requested_by', 'created_at'], 'Keine Freigaben') + '</div>' +
        '<div class="grid two">' +
        awListPanel('Lokale Quellen', sources, ['source', 'source_ref', 'status'], 'Keine Quellen') +
        awPanel('Optionale SOC-Korrelationen', '<div class="grid three">' +
          ['events', 'incidents', 'risks', 'controls', 'assets', 'identity'].map(k =>
            '<div class="check"><b>' + esc(k) + '</b><span>' +
            esc(awItems(awObject(correlations)[k]).length) + ' Treffer</span></div>').join('') + '</div>' +
          awNote(correlations, 'note')) + '</div>' +
        awBoundary('Pseudonyme employee_ref und Datenminimierung; keine echten Zugangsdaten, keine Nachrichten und keine automatische Bestrafung.') +
        awNote(overview, 'note'));
  };

  VIEWS['awareness-employee'] = async function () {
    const actions = [];
    if (can('awareness.employee.manage')) {
      actions.push(awBtn('employee-create', '', 'Mitarbeiterreferenz anlegen'));
      actions.push(awBtn('department-create', '', 'Abteilung anlegen'));
      actions.push(awBtn('source-import', '', 'Lokales Dokument importieren'));
    }
    return awRender('Mitarbeiterübersicht',
      'Pseudonyme Mitarbeiterreferenzen aus lokalen Daten; keine Klarnamen, Kontaktdaten oder verdeckte Überwachung.',
      actions, [AW_API + '/employees?limit=300', AW_API + '/departments?limit=300',
        AW_API + '/consents?limit=300', AW_API + '/sources?limit=100'],
      (employees, departments, consents, sources) =>
        awKpis([['Mitarbeiterreferenzen', awItems(employees).length],
          ['Abteilungen', awItems(departments).length],
          ['Einwilligungen', awItems(consents).length],
          ['Lokale Quellen', awItems(sources).length]]) +
        awListPanel('Mitarbeiterreferenzen (pseudonym)', employees,
          ['employee_ref', 'department', 'role', 'status'], 'Keine Mitarbeiterreferenzen', 'p26_employees') +
        '<div class="grid two">' +
        awListPanel('Abteilungen', departments, ['name', 'department', 'owner', 'status'],
          'Keine Abteilungen', 'p26_departments') +
        awListPanel('Einwilligungen', consents, ['employee_ref', 'purpose', 'status', 'granted_at'],
          'Keine Einwilligungen', 'p26_consents') + '</div>' +
        awBoundary('Nur pseudonyme employee_ref und minimierte Daten; kein HR-Feed, keine Standort- oder Kommunikationsüberwachung.'));
  };

  VIEWS['awareness-training-center'] = async function () {
    const actions = [];
    if (can('awareness.training.manage')) {
      actions.push(awBtn('training-create', '', 'Training anlegen'));
      actions.push(awBtn('enrollment-create', '', 'Teilnahme dokumentieren'));
      actions.push(awBtn('progress-create', '', 'Fortschritt erfassen'));
    }
    return awRender('Trainingszentrum',
      'Lokale Trainings, Teilnahmen und Fortschritt; Einschreibung erfolgt ausschließlich manuell und begründet.',
      actions, [AW_API + '/trainings?limit=300', AW_API + '/enrollments?limit=300',
        AW_API + '/progress?limit=300', AW_API + '/overview'],
      (trainings, enrollments, progress, overview) =>
        awOverviewCards(overview) +
        '<div class="grid two">' +
        awListPanel('Trainings', trainings, ['title', 'category', 'status', 'owner'],
          'Keine Trainings', 'p26_trainings') +
        awListPanel('Teilnahmen', enrollments, ['employee_ref', 'training_uid', 'status', 'enrolled_at'],
          'Keine Teilnahmen', 'p26_enrollments') + '</div>' +
        awListPanel('Fortschritt', progress, ['employee_ref', 'course_uid', 'progress_percent', 'status'],
          'Kein Fortschritt', 'p26_progress') +
        awBoundary('Keine automatische Einschreibung: AWARENESS_AUTO_ENROLL_ENABLED ist deaktiviert. Fortschritt ist lokale Dokumentation, keine Mitarbeiterbewertung.'));
  };

  VIEWS['awareness-learning-platform'] = async function () {
    const actions = [];
    if (can('awareness.course.manage')) {
      actions.push(awBtn('course-create', '', 'Kurs anlegen'));
      actions.push(awBtn('module-create', '', 'Modul anlegen'));
    }
    return awRender('Lernplattform',
      'Kurse, Module und Trainings aus der lokalen SOC-Datenbank; keine externen Lernanbieter.',
      actions, [AW_API + '/courses?limit=300', AW_API + '/modules?limit=300',
        AW_API + '/trainings?limit=300', AW_API + '/progress?limit=300'],
      (courses, modules, trainings, progress) =>
        awKpis([['Kurse', awItems(courses).length], ['Module', awItems(modules).length],
          ['Trainings', awItems(trainings).length], ['Fortschritteinträge', awItems(progress).length]]) +
        '<div class="grid two">' +
        awListPanel('Kurse', courses, ['title', 'category', 'status', 'owner'],
          'Keine Kurse', 'p26_courses') +
        awListPanel('Module', modules, ['course_uid', 'title', 'sequence', 'status'],
          'Keine Module', 'p26_modules') + '</div>' +
        awListPanel('Verknüpfte Trainings', trainings, ['title', 'category', 'status'],
          'Keine Trainings', 'p26_trainings') +
        awBoundary('Lerninhalte sind lokal und klar dokumentiert; keine externen Provider und kein automatisches Enrollment.'));
  };

  VIEWS['awareness-course-management'] = async function () {
    const actions = [];
    if (can('awareness.course.manage')) {
      actions.push(awBtn('course-create', '', 'Kurs anlegen'));
      actions.push(awBtn('module-create', '', 'Modul hinzufügen'));
    }
    return awRender('Kursverwaltung',
      'Kurs- und Modulverwaltung mit lokalen Inhalten und manuell erfasstem Fortschritt.',
      actions, [AW_API + '/courses?limit=300', AW_API + '/modules?limit=300',
        AW_API + '/progress?limit=300'],
      (courses, modules, progress) =>
        awKpis([['Kurse', awItems(courses).length], ['Module', awItems(modules).length],
          ['Fortschritteinträge', awItems(progress).length]]) +
        awListPanel('Kurskatalog', courses, ['title', 'course_id', 'category', 'status'],
          'Keine Kurse', 'p26_courses') +
        awListPanel('Module', modules, ['course_uid', 'title', 'duration_minutes', 'status'],
          'Keine Module', 'p26_modules') +
        awListPanel('Fortschritt', progress, ['employee_ref', 'module_uid', 'progress_percent', 'status'],
          'Kein Fortschritt', 'p26_progress') +
        awBoundary('Kursdaten sind pseudonym verknüpft; keine Bewertung einzelner Personen und keine automatischen Maßnahmen.'));
  };

  VIEWS['awareness-quiz-assessment'] = async function () {
    const actions = [];
    if (can('awareness.quiz.manage')) {
      actions.push(awBtn('quiz-create', '', 'Quiz anlegen'));
      actions.push(awBtn('question-create', '', 'Frage anlegen'));
      actions.push(awBtn('attempt-create', '', 'Versuch dokumentieren'));
      actions.push(awBtn('answer-create', '', 'Antwort erfassen'));
    }
    return awRender('Quiz & Wissensprüfung',
      'Wissensprüfungen mit lokal dokumentierten Fragen, Versuchen und Antworten – ohne echte Zugangsdaten.',
      actions, [AW_API + '/quizzes?limit=300', AW_API + '/questions?limit=300',
        AW_API + '/quiz-attempts?limit=300', AW_API + '/answers?limit=300'],
      (quizzes, questions, attempts, answers) =>
        awKpis([['Quizze', awItems(quizzes).length], ['Fragen', awItems(questions).length],
          ['Versuche', awItems(attempts).length], ['Antworten', awItems(answers).length]]) +
        '<div class="grid two">' +
        awListPanel('Quizze', quizzes, ['title', 'course_uid', 'pass_score', 'status'],
          'Keine Quizze', 'p26_quizzes') +
        awListPanel('Fragen', questions, ['quiz_uid', 'question', 'question_type', 'points'],
          'Keine Fragen', 'p26_questions') + '</div>' +
        '<div class="grid two">' +
        awListPanel('Versuche', attempts, ['employee_ref', 'quiz_uid', 'score', 'status'],
          'Keine Versuche', 'p26_quiz_attempts') +
        awListPanel('Antworten', answers, ['attempt_uid', 'question_uid', 'correct', 'answered_at'],
          'Keine Antworten', 'p26_answers') + '</div>' +
        awBoundary('Es werden keine echten Zugangsdaten erhoben und keine Antworten an externe Systeme übermittelt.'));
  };

  VIEWS['awareness-phishing-simulation'] = async function () {
    const actions = [];
    if (can('awareness.phishing.manage')) {
      actions.push(awBtn('template-create', '', 'Harmlose Vorlage anlegen'));
      actions.push(awBtn('simulation-create', '', 'Dry-Run vorbereiten'));
      actions.push(awBtn('recipient-create', '', 'Genehmigten Empfänger erfassen'));
      actions.push(awBtn('event-create', '', 'Simulationsereignis dokumentieren'));
    }
    if (can('awareness.phishing.approve')) actions.push(awBtn('simulation-approve', '', 'Simulation freigeben'));
    return awRender('Phishing-Simulationszentrum',
      'Vorbereitete, freigabepflichtige Dry-Runs mit ausschließlich genehmigten Empfängern; es wird nichts versendet.',
      actions, [AW_API + '/phishing-simulations?limit=300', AW_API + '/phishing-templates?limit=300',
        AW_API + '/phishing-recipients?limit=300', AW_API + '/phishing-events?limit=300',
        AW_API + '/approvals?limit=100'],
      (simulations, templates, recipients, events, approvals) =>
        awKpis([['Simulationen', awItems(simulations).length], ['Vorlagen', awItems(templates).length],
          ['Empfänger', awItems(recipients).length], ['Ereignisse', awItems(events).length]]) +
        awListPanel('Simulationen (Dry-Run)', simulations,
          ['title', 'template_uid', 'dry_run', 'status', 'approval_status'],
          'Keine Simulationen', 'p26_phishing_simulations') +
        '<div class="grid two">' +
        awListPanel('Harmlose Vorlagen', templates, ['title', 'subject', 'category', 'status'],
          'Keine Vorlagen', 'p26_phishing_templates') +
        awListPanel('Genehmigte Empfänger', recipients,
          ['simulation_uid', 'employee_ref', 'status', 'address_ref'],
          'Keine Empfänger', 'p26_phishing_recipients') + '</div>' +
        awListPanel('Lokale Simulationsereignisse', events,
          ['simulation_uid', 'recipient_uid', 'event_type', 'occurred_at'],
          'Keine Ereignisse', 'p26_phishing_events') +
        awListPanel('Freigaben', approvals, ['kind', 'status', 'requested_by', 'created_at'], 'Keine Freigaben') +
        awBoundary('Nur genehmigte Empfänger; keine echten Login-Links, keine echte Credential-Erfassung, keine Nachrichten und keine externen Dienste. Zwei unabhängige Freigaber, der Antragsteller ist ausgeschlossen.'));
  };

  VIEWS['awareness-phishing-reporting'] = async function () {
    const actions = [];
    if (can('awareness.phishing.manage')) {
      actions.push(awBtn('phishing-report-create', '', 'Meldung erfassen'));
      actions.push(awBtn('phishing-report-triage', '', 'Meldung triagieren'));
    }
    return awRender('Phishing-Meldungen',
      'Lokale Phishing-Meldungen und triagierte Befunde; daraus werden keine Maßnahmen gegen Personen abgeleitet.',
      actions, [AW_API + '/phishing-reports?limit=300', AW_API + '/phishing-events?limit=300',
        AW_API + '/correlations?limit=100'],
      (reports, events, correlations) =>
        awKpis([['Meldungen', awItems(reports).length], ['Ereignisse', awItems(events).length],
          ['Korrelationen', awItems(correlations).length]]) +
        awListPanel('Meldungen', reports,
          ['subject', 'employee_ref', 'category', 'status', 'received_at'],
          'Keine Meldungen', 'p26_phishing_reports') +
        '<div class="grid two">' +
        awListPanel('Simulationsereignisse', events,
          ['simulation_uid', 'event_type', 'occurred_at'], 'Keine Ereignisse', 'p26_phishing_events') +
        awPanel('Optionale SOC-Korrelationen', '<div class="grid three">' +
          ['events', 'alerts', 'incidents', 'iocs'].map(k =>
            '<div class="check"><b>' + esc(k) + '</b><span>' +
            esc(awItems(awObject(correlations)[k]).length) + ' Treffer</span></div>').join('') + '</div>' +
          awNote(correlations, 'note')) + '</div>' +
        awBoundary('Triage ist dokumentierte Einordnung durch Menschen; keine automatische Bestrafung und keine Übermittlung an externe Stellen.'));
  };

  VIEWS['awareness-social-engineering'] = async function () {
    const actions = [];
    if (can('awareness.phishing.manage')) actions.push(awBtn('scenario-create', '', 'Szenario anlegen'));
    return awRender('Social-Engineering-Awareness',
      'Lokale Szenarien und Meldungen zu Social Engineering; transparent und ohne verdeckte Tests an echten Personen.',
      actions, [AW_API + '/social-engineering-scenarios?limit=300',
        AW_API + '/phishing-reports?limit=300', AW_API + '/phishing-simulations?limit=300'],
      (scenarios, reports, simulations) =>
        awKpis([['Szenarien', awItems(scenarios).length], ['Meldungen', awItems(reports).length],
          ['Simulationen', awItems(simulations).length]]) +
        awListPanel('Szenarien', scenarios, ['title', 'scenario_type', 'status', 'owner'],
          'Keine Szenarien', 'p26_social_engineering_scenarios') +
        '<div class="grid two">' +
        awListPanel('Meldungen', reports, ['subject', 'category', 'status'],
          'Keine Meldungen', 'p26_phishing_reports') +
        awListPanel('Zugehörige Dry-Runs', simulations, ['title', 'status', 'approval_status'],
          'Keine Simulationen', 'p26_phishing_simulations') + '</div>' +
        awBoundary('Keine verdeckte Überwachung, keine echten Zugangsdaten und keine Nachrichten an reale Empfänger.'));
  };

  VIEWS['awareness-campaign-management'] = async function () {
    const actions = [];
    if (can('awareness.campaign.manage')) {
      actions.push(awBtn('campaign-create', '', 'Kampagne anlegen'));
      actions.push(awBtn('audience-create', '', 'Zielgruppe erfassen'));
    }
    if (can('awareness.approve')) actions.push(awBtn('campaign-approve', '', 'Kampagne freigeben'));
    return awRender('Kampagnenverwaltung',
      'Kampagnen und Zielgruppen als lokale Planung mit Vier-Augen-Freigabe – ohne Versand und ohne produktive Wirkung.',
      actions, [AW_API + '/campaigns?limit=300', AW_API + '/campaign-audiences?limit=300',
        AW_API + '/approvals?limit=100', AW_API + '/phishing-simulations?limit=300'],
      (campaigns, audiences, approvals, simulations) =>
        awKpis([['Kampagnen', awItems(campaigns).length], ['Zielgruppen', awItems(audiences).length],
          ['Freigaben', awItems(approvals).length], ['Simulationen', awItems(simulations).length]]) +
        awListPanel('Kampagnen', campaigns,
          ['title', 'campaign_id', 'status', 'approval_status', 'start_at'],
          'Keine Kampagnen', 'p26_campaigns') +
        '<div class="grid two">' +
        awListPanel('Zielgruppen', audiences, ['campaign_uid', 'employee_ref', 'department', 'status'],
          'Keine Zielgruppen', 'p26_campaign_audiences') +
        awListPanel('Freigaben', approvals, ['kind', 'status', 'requested_by', 'created_at'],
          'Keine Freigaben') + '</div>' +
        awBoundary('Freigabe durch zwei verschiedene Personen; Antragsteller ausgeschlossen. Keine externen Nachrichten, keine echten Empfänger und keine automatische Einschreibung.'));
  };

  VIEWS['awareness-human-risk'] = async function () {
    const actions = [];
    if (can('awareness.risk.manage')) {
      actions.push(awBtn('risk-create', '', 'Human-Risk-Risiko erfassen'));
      actions.push(awBtn('factor-create', '', 'Erklärbaren Faktor erfassen'));
      actions.push(awBtn('intervention-create', '', 'Maßnahme vorschlagen'));
    }
    if (can('awareness.approve')) actions.push(awBtn('risk-review', '', 'Risikobewertung freigeben'));
    return awRender('Human Risk Management',
      'Erklärbare Human-Risk-Scores mit Faktoren, Quellen und menschlicher Freigabe – keine automatische Bestrafung.',
      actions, [AW_API + '/human-risks?limit=300', AW_API + '/risk-factors?limit=300',
        AW_API + '/risk-interventions?limit=300', AW_API + '/overview'],
      (risks, factors, interventions, overview) =>
        awOverviewCards(overview) +
        awListPanel('Human-Risk-Scores', risks,
          ['employee_ref', 'category', 'score', 'level', 'status', 'explainable_factors'],
          'Keine Risiken', 'p26_human_risks') +
        '<div class="grid two">' +
        awListPanel('Erklärbare Faktoren', factors, ['risk_uid', 'factor', 'weight', 'rationale', 'source'],
          'Keine Faktoren', 'p26_risk_factors') +
        awListPanel('Vorgeschlagene Maßnahmen', interventions,
          ['risk_uid', 'action', 'owner', 'status', 'due_at'],
          'Keine Maßnahmen', 'p26_risk_interventions') + '</div>' +
        awBoundary('Jeder Score muss durch explainable_factors und Quelle nachvollziehbar sein. Scores sind Hinweise für Menschen, nie Grundlage für automatische Sanktionen oder verdeckte Bewertung.'));
  };

  VIEWS['awareness-learning-paths'] = async function () {
    const actions = [];
    if (can('awareness.path.manage')) {
      actions.push(awBtn('path-create', '', 'Lernpfad anlegen'));
      actions.push(awBtn('step-create', '', 'Schritt hinzufügen'));
    }
    return awRender('Personalisierte Lernpfade',
      'Lernpfade und Schritte werden manuell aus lokalen Modulen zusammengestellt; keine automatische Einschreibung.',
      actions, [AW_API + '/learning-paths?limit=300', AW_API + '/path-steps?limit=300',
        AW_API + '/modules?limit=300', AW_API + '/progress?limit=300'],
      (paths, steps, modules, progress) =>
        awKpis([['Lernpfade', awItems(paths).length], ['Schritte', awItems(steps).length],
          ['Module', awItems(modules).length], ['Fortschritt', awItems(progress).length]]) +
        awListPanel('Lernpfade', paths, ['title', 'audience', 'owner', 'status'],
          'Keine Lernpfade', 'p26_learning_paths') +
        '<div class="grid two">' +
        awListPanel('Schritte', steps, ['path_uid', 'module_uid', 'sequence', 'required'],
          'Keine Schritte', 'p26_path_steps') +
        awListPanel('Fortschritt', progress, ['employee_ref', 'path_uid', 'progress_percent', 'status'],
          'Kein Fortschritt', 'p26_progress') + '</div>' +
        awBoundary('Personalisierung bedeutet lokal dokumentierte empfohlene Inhalte; kein automatisches Enrollment und keine Bewertung von Personen.'));
  };

  VIEWS['awareness-certificates'] = async function () {
    const actions = [];
    if (can('awareness.certificate.manage')) {
      actions.push(awBtn('certificate-create', '', 'Zertifikat erfassen'));
      actions.push(awBtn('qualification-create', '', 'Qualifikation erfassen'));
    }
    return awRender('Zertifikate & Qualifikationen',
      'Manuell erfasste Nachweise aus lokalen Kursen; keine automatische Verleihung und keine externen Prüfstellen.',
      actions, [AW_API + '/certificates?limit=300', AW_API + '/qualifications?limit=300',
        AW_API + '/courses?limit=300'],
      (certificates, qualifications, courses) =>
        awKpis([['Zertifikate', awItems(certificates).length],
          ['Qualifikationen', awItems(qualifications).length],
          ['Kurse', awItems(courses).length]]) +
        '<div class="grid two">' +
        awListPanel('Zertifikate', certificates,
          ['certificate_id', 'employee_ref', 'course_uid', 'issued_at', 'expires_at', 'status'],
          'Keine Zertifikate', 'p26_certificates') +
        awListPanel('Qualifikationen', qualifications,
          ['employee_ref', 'name', 'issuer', 'issued_at', 'expires_at', 'status'],
          'Keine Qualifikationen', 'p26_qualifications') + '</div>' +
        awBoundary('Nur pseudonyme Referenzen und lokal dokumentierte Nachweise; keine automatische Weitergabe an Dritte.'));
  };

  VIEWS['awareness-content-library'] = async function () {
    const actions = [];
    if (can('awareness.content.manage')) {
      actions.push(awBtn('content-create', '', 'Content-Item anlegen'));
      actions.push(awBtn('revision-create', '', 'Revision erfassen'));
    }
    if (can('awareness.employee.manage')) actions.push(awBtn('source-import', '', 'Lokales Dokument importieren'));
    return awRender('Content Library',
      'Lokale Lerninhalte und Revisionen; Imports sind nicht vertrauenswürdige lokale JSON-Dokumente ohne Fetch.',
      actions, [AW_API + '/content-items?limit=300', AW_API + '/content-revisions?limit=300',
        AW_API + '/sources?limit=100'],
      (items, revisions, sources) =>
        awKpis([['Inhalte', awItems(items).length], ['Revisionen', awItems(revisions).length],
          ['Quellen', awItems(sources).length]]) +
        awListPanel('Content Items', items, ['title', 'category', 'content_type', 'status', 'owner'],
          'Keine Inhalte', 'p26_content_items') +
        '<div class="grid two">' +
        awListPanel('Revisionen', revisions, ['content_uid', 'version', 'title', 'status'],
          'Keine Revisionen', 'p26_content_revisions') +
        awListPanel('Lokale Quellen', sources, ['source', 'source_ref', 'status'],
          'Keine Quellen') + '</div>' +
        awBoundary('Keine externen Inhalte, kein Fetch und keine personenbezogenen Inhalte; Importe bleiben lokal und werden redigiert.'));
  };

  VIEWS['awareness-calendar'] = async function () {
    const actions = [];
    if (can('awareness.calendar.manage')) {
      actions.push(awBtn('calendar-create', '', 'Kalender anlegen'));
      actions.push(awBtn('entry-create', '', 'Termin anlegen'));
    }
    return awRender('Awareness-Kalender',
      'Lokale Awareness-Termine und Kalender ohne externe Einladungen oder Benachrichtigungsversand.',
      actions, [AW_API + '/calendar?limit=300', AW_API + '/calendar-entries?limit=300',
        AW_API + '/notifications?limit=300'],
      (calendars, entries, notifications) =>
        awKpis([['Kalender', awItems(calendars).length], ['Termine', awItems(entries).length],
          ['Benachrichtigungsentwürfe', awItems(notifications).length]]) +
        awListPanel('Kalender', calendars, ['name', 'year', 'owner', 'status'],
          'Keine Kalender', 'p26_calendar') +
        awListPanel('Termine', entries, ['calendar_uid', 'title', 'date', 'category', 'status'],
          'Keine Termine', 'p26_calendar_entries') +
        awBoundary('Kalendereinträge sind Planung; es werden keine Einladungen verschickt und keine externen Systeme kontaktiert.'));
  };

  VIEWS['awareness-department-analytics'] = async function () {
    const actions = [];
    if (can('awareness.employee.manage')) actions.push(awBtn('department-create', '', 'Abteilung anlegen'));
    return awRender('Abteilungsanalyse',
      'Aggregierte lokale Kennzahlen pro Abteilung; keine Profile oder Überwachung einzelner Personen.',
      actions, [AW_API + '/departments?limit=300', AW_API + '/employees?limit=300',
        AW_API + '/human-risks?limit=300', AW_API + '/progress?limit=300',
        AW_API + '/correlations?limit=100'],
      (departments, employees, risks, progress, correlations) =>
        awKpis([['Abteilungen', awItems(departments).length],
          ['Mitarbeiterreferenzen', awItems(employees).length],
          ['Human-Risk-Einträge', awItems(risks).length],
          ['Fortschritteinträge', awItems(progress).length]]) +
        awListPanel('Abteilungen', departments, ['name', 'owner', 'status'],
          'Keine Abteilungen', 'p26_departments') +
        '<div class="grid two">' +
        awListPanel('Risiken nach Referenz', risks, ['employee_ref', 'category', 'score', 'level'],
          'Keine Risiken', 'p26_human_risks') +
        awListPanel('Lernfortschritt', progress, ['employee_ref', 'course_uid', 'progress_percent', 'status'],
          'Kein Fortschritt', 'p26_progress') + '</div>' +
        awBoundary('Aggregation auf Abteilungsebene; keine verdeckte Mitarbeiterüberwachung, kein Ranking und keine automatische Bestrafung.') +
        awNote(correlations, 'note'));
  };

  VIEWS['awareness-ai-assistant'] = async function () {
    const actions = [];
    if (can('awareness.ai.analyze')) actions.push(awBtn('ai-ask', '', 'Lokale Analyse anfragen'));
    return awRender('KI-Awareness-Assistent',
      'Lokal-deterministische Hinweise aus dokumentierten P26-Daten; keine externen KI-Provider und keine automatischen Entscheidungen.',
      actions, [AW_API + '/ai-analyses?limit=200', AW_API + '/overview',
        AW_API + '/correlations?limit=100', AW_API + '/human-risks?limit=200'],
      (analyses, overview, correlations, risks) =>
        awOverviewCards(overview) +
        awListPanel('Lokale Analysen', analyses,
          ['question', 'answer', 'sources', 'uncertainty', 'created_at'],
          'Keine lokalen Analysen', 'p26_ai_analyses') +
        '<div class="grid two">' +
        awListPanel('Human-Risk-Kontext', risks, ['employee_ref', 'category', 'score', 'level'],
          'Keine Risiken', 'p26_human_risks') +
        awPanel('Optionale SOC-Korrelationen', '<div class="grid three">' +
          ['events', 'incidents', 'risks', 'controls'].map(k =>
            '<div class="check"><b>' + esc(k) + '</b><span>' +
            esc(awItems(awObject(correlations)[k]).length) + ' Treffer</span></div>').join('') + '</div>' +
          awNote(correlations, 'note')) + '</div>' +
        awBoundary('Nur lokale deterministische KI über P13: keine externen Provider, keine echten Zugangsdaten im Prompt, keine automatische Freigabe. Prompt-Injection wird protokolliert.'));
  };

  VIEWS['awareness-compliance-governance'] = async function () {
    const actions = [];
    if (can('awareness.governance.manage')) {
      actions.push(awBtn('governance-create', '', 'Governance-Nachweis erfassen'));
      actions.push(awBtn('consent-create', '', 'Einwilligung dokumentieren'));
    }
    return awRender('Compliance & Governance',
      'Lokale Nachweise, Einwilligungen und Freigaben mit dokumentierter Begründung und Audit.',
      actions, [AW_API + '/governance-records?limit=300', AW_API + '/consents?limit=300',
        AW_API + '/approvals?limit=200', AW_API + '/audit?limit=100'],
      (records, consents, approvals, audit) =>
        awKpis([['Nachweise', awItems(records).length], ['Einwilligungen', awItems(consents).length],
          ['Freigaben', awItems(approvals).length], ['Audit-Ereignisse', awItems(audit).length]]) +
        '<div class="grid two">' +
        awListPanel('Governance-Nachweise', records,
          ['title', 'control_id', 'category', 'status', 'owner'],
          'Keine Nachweise', 'p26_governance_records') +
        awListPanel('Einwilligungen', consents,
          ['employee_ref', 'purpose', 'status', 'granted_at', 'withdrawn_at'],
          'Keine Einwilligungen', 'p26_consents') + '</div>' +
        awListPanel('Freigaben', approvals, ['kind', 'status', 'requested_by', 'created_at'], 'Keine Freigaben') +
        awListPanel('Audit', audit, ['action', 'actor', 'object_uid', 'reason'], 'Keine Audit-Ereignisse') +
        awBoundary('Einwilligungen und Nachweise sind freiwillig und lokal dokumentiert; keine automatische Bestrafung bei Ablehnung.'));
  };

  VIEWS['awareness-notifications'] = async function () {
    const actions = [];
    if (can('awareness.notification.manage')) {
      actions.push(awBtn('notification-create', '', 'Benachrichtigungsentwurf anlegen'));
      actions.push(awBtn('notification-template-create', '', 'Vorlage anlegen'));
      actions.push(awBtn('notification-acknowledge', '', 'Kenntnahme dokumentieren'));
    }
    return awRender('Benachrichtigungen & Erinnerungen',
      'Benachrichtigungen bleiben Entwürfe mit Status „nicht versendet“; Kenntnahme wird nur lokal dokumentiert.',
      actions, [AW_API + '/notifications?limit=300', AW_API + '/notification-templates?limit=300',
        AW_API + '/calendar-entries?limit=300'],
      (notifications, templates, entries) =>
        awKpis([['Entwürfe', awItems(notifications).length], ['Vorlagen', awItems(templates).length],
          ['Kalendertermine', awItems(entries).length]]) +
        awListPanel('Benachrichtigungsentwürfe', notifications,
          ['employee_ref', 'template_uid', 'channel', 'status', 'delivery_status'],
          'Keine Benachrichtigungen', 'p26_notifications') +
        '<div class="grid two">' +
        awListPanel('Vorlagen', templates, ['title', 'template_id', 'channel', 'audience', 'active'],
          'Keine Vorlagen', 'p26_notification_templates') +
        awListPanel('Kalendertermine', entries, ['title', 'date', 'category', 'status'],
          'Keine Termine', 'p26_calendar_entries') + '</div>' +
        awBoundary('Es werden keine Nachrichten versendet; delivery_status bleibt „nicht versendet“. Keine externen Kanäle, keine Kontaktdaten im Klartext.'));
  };

  VIEWS['awareness-reports'] = async function () {
    const actions = [];
    if (can('awareness.export')) actions.push(awBtn('report-generate', '', 'Bericht erstellen'));
    return awRender('Berichte & Analyse',
      'Elf lokale Berichtstypen in JSON, CSV oder PDF; Ausgaben enthalten keine Klartext-Kontaktdaten.',
      actions, [AW_API + '/reports/catalog', AW_API + '/reports?limit=200', AW_API + '/overview'],
      (catalog, reports, overview) =>
        awOverviewCards(overview) +
        awPanel('Verfügbare Berichtstypen', '<div class="grid three">' +
          AW_REPORT_TYPES.map(t => '<div class="check"><b>' + esc(t) + '</b><span>' +
            esc(awItems(awObject(catalog)[t] || []).length || 'lokal verfügbar') + '</span></div>').join('') +
          '</div>' + awNote(catalog, 'note')) +
        awListPanel('Erstellte Berichte', reports,
          ['report_type', 'format', 'period_from', 'period_to', 'created_at'],
          'Keine Berichte', 'p26_reports') +
        awBoundary('Berichte spiegeln den lokalen Datenstand; keine versteckten Personenprofile, keine Klartext-Kontaktdaten und kein Export an externe Empfänger.'));
  };

  VIEWS['awareness-settings'] = async function () {
    const actions = [];
    if (can('awareness.settings.manage')) {
      actions.push(awBtn('settings-save', '', 'Einstellungen speichern'));
      actions.push(awBtn('connector-create', '', 'Connector vorbereiten'));
    }
    if (can('awareness.employee.manage')) actions.push(awBtn('source-import', '', 'Lokales Dokument importieren'));
    return awRender('Einstellungen',
      'Hart deaktivierte Grenzen, lokale Importquellen und Connectoren, die ausschließlich vorbereitet werden.',
      actions, [AW_API + '/settings', AW_API + '/connectors?limit=300',
        AW_API + '/connector-tests?limit=200', AW_API + '/sources?limit=100',
        AW_API + '/audit?limit=100'],
      (settings, connectors, tests, sources, audit) => {
        const cfg = awObject(settings);
        const rows = Object.keys(cfg).filter(k => cfg[k] != null && typeof cfg[k] !== 'object')
          .map(k => '<tr><td>' + esc(k) + '</td><td>' + awPill(awText(cfg[k])) + '</td>' +
            '<td>' + (can('awareness.settings.manage') && typeof cfg[k] === 'number' ?
              '<input type="number" data-aw-setting="' + esc(k) + '" value="' + esc(cfg[k]) + '">' :
              '<span class="muted">schreibgeschützt</span>') + '</td></tr>').join('');
        const connectorActions = can('awareness.settings.manage') && awItems(connectors).length ?
          '<div class="row-actions">' + awItems(connectors).map(c => {
            const uid = awText(c.connector_uid || c.uid);
            return '<span class="check"><b>' + esc(uid) + '</b>' +
              awBtn('connector-test', uid, 'Test dokumentieren') +
              awBtn('connector-retry', uid, 'Status erneut prüfen') + '</span>';
          }).join('') + '</div>' : '';
        return awPanel('Lokale Konfiguration', rows ?
          '<div class="table-wrap"><table><thead><tr><th>Schlüssel</th><th>Wert</th><th>Änderung</th></tr></thead>' +
          '<tbody>' + rows + '</tbody></table></div>' : empty('Keine Einstellungen verfügbar')) +
          awNote(settings, 'note') +
          '<div class="grid two">' +
          awListPanel('Connectoren (vorbereitet)', connectors,
            ['kind', 'provider', 'account_ref', 'status', 'verified'],
            'Keine Connectoren', 'p26_connectors') + connectorActions +
          awListPanel('Connector-Tests', tests, ['connector_uid', 'result', 'detail', 'created_at'],
            'Keine Connector-Tests', 'p26_connector_tests') + '</div>' +
          '<div class="grid two">' +
          awListPanel('Lokale Quellen', sources, ['source', 'source_ref', 'status'], 'Keine Quellen') +
          awListPanel('Audit', audit, ['action', 'actor', 'object_uid', 'reason'], 'Keine Audit-Ereignisse') + '</div>' +
          awBoundary('Externe Kommunikation, Phishing-Versand, echte Credential-Erfassung, externe KI, HR-Feed und Auto-Enrollment sind hart deaktiviert. Connectoren bleiben prepared_unverified: Test und Retry dokumentieren nur den Status, ohne Verbindungsversuch.');
      });
  };

  const AW_ACTION_PERMS = {
    'refresh': 'awareness.view', 'detail': 'awareness.view',
    'source-import': 'awareness.employee.manage',
    'employee-create': 'awareness.employee.manage',
    'department-create': 'awareness.employee.manage',
    'consent-create': 'awareness.governance.manage',
    'training-create': 'awareness.training.manage',
    'enrollment-create': 'awareness.training.manage',
    'progress-create': 'awareness.training.manage',
    'course-create': 'awareness.course.manage',
    'module-create': 'awareness.course.manage',
    'quiz-create': 'awareness.quiz.manage',
    'question-create': 'awareness.quiz.manage',
    'attempt-create': 'awareness.quiz.manage',
    'answer-create': 'awareness.quiz.manage',
    'template-create': 'awareness.phishing.manage',
    'simulation-create': 'awareness.phishing.manage',
    'simulation-approve': 'awareness.phishing.approve',
    'recipient-create': 'awareness.phishing.manage',
    'event-create': 'awareness.phishing.manage',
    'phishing-report-create': 'awareness.phishing.manage',
    'phishing-report-triage': 'awareness.phishing.manage',
    'scenario-create': 'awareness.phishing.manage',
    'campaign-create': 'awareness.campaign.manage',
    'audience-create': 'awareness.campaign.manage',
    'campaign-approve': 'awareness.approve',
    'risk-create': 'awareness.risk.manage',
    'factor-create': 'awareness.risk.manage',
    'intervention-create': 'awareness.risk.manage',
    'risk-review': 'awareness.approve',
    'path-create': 'awareness.path.manage',
    'step-create': 'awareness.path.manage',
    'certificate-create': 'awareness.certificate.manage',
    'qualification-create': 'awareness.certificate.manage',
    'content-create': 'awareness.content.manage',
    'revision-create': 'awareness.content.manage',
    'calendar-create': 'awareness.calendar.manage',
    'entry-create': 'awareness.calendar.manage',
    'ai-ask': 'awareness.ai.analyze',
    'governance-create': 'awareness.governance.manage',
    'notification-create': 'awareness.notification.manage',
    'notification-template-create': 'awareness.notification.manage',
    'notification-acknowledge': 'awareness.notification.manage',
    'report-generate': 'awareness.export',
    'settings-save': 'awareness.settings.manage',
    'connector-create': 'awareness.settings.manage',
    'connector-test': 'awareness.settings.manage',
    'connector-retry': 'awareness.settings.manage'
  };

  async function handleAwClick(target) {
    const act = target.dataset.aw || '';
    const id = target.dataset.id || '';
    const required = AW_ACTION_PERMS[act];
    if (required && !can(required)) {
      toast('Keine Berechtigung für diese Aktion', 'err');
      return;
    }
    try {
      if (act === 'refresh') {
        if (S.viewRefresh) await S.viewRefresh();
        return;
      }
      if (act === 'detail') {
        const table = target.dataset.table || '';
        if (!table) throw new Error('Keine Entitätsart für die Detailansicht');
        const data = awObject(await awApi(AW_API + '/entities/' + encodeURIComponent(table) +
          '?q=' + encodeURIComponent(id) + '&limit=5'));
        const row = awItems(data)[0] || {};
        openModal(modalHead(awText(id), 'Lokale Detailansicht (redigiert)') +
          '<div class="qa-detail"><div class="json-view">' +
          esc(JSON.stringify(row, null, 2).slice(0, 14000)) + '</div></div>');
        return;
      }
      if (act === 'source-import') {
        awForm('Lokales Dokument importieren', [
          { id: 'source', label: 'Quelle', value: 'manual' },
          { id: 'source_ref', label: 'Quellreferenz', value: '/local/awareness.json' },
          { id: 'document', label: 'JSON-Dokument (nicht vertrauenswürdig)', type: 'json', rows: 7,
            value: '{"employees":[{"employee_ref":"EMP-0001","role":"analyst"}],"departments":[]}' },
          awReason()
        ], async p => {
          let document;
          try { document = JSON.parse(p.document); }
          catch (e) { throw new Error('Ungültiges JSON-Dokument'); }
          return awApi(AW_API + '/sources/import', { method: 'POST', body: JSON.stringify({
            source: p.source, source_ref: p.source_ref, document: document, reason: p.reason }) });
        }, 'Nur lokale Metadaten; kein Fetch, kein HR-Feed und keine echten Kontaktdaten.');
        return;
      }
      if (act === 'employee-create') {
        const departments = await awSelect(AW_API + '/departments?limit=300', 'department_uid',
          ['name', 'department_uid'], 'keine Abteilung');
        awForm('Pseudonyme Mitarbeiterreferenz anlegen', [
          { id: 'employee_ref', label: 'Pseudonyme Referenz', required: true, value: 'EMP-0001' },
          { id: 'department_uid', label: 'Abteilung', type: 'select', options: departments },
          { id: 'role', label: 'Rolle' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['active', 'active'], ['inactive', 'inactive']] },
          { id: 'risk_profile', label: 'Risikoprofil', type: 'select', options: [
            ['normal', 'normal'], ['increased', 'increased']] },
          { id: 'contact_ref', label: 'Kontaktreferenz (wird maskiert)' },
          awReason()
        ], async p => awEntityApi(AW_API + '/employees', {
          employee_ref: p.employee_ref, department_uid: p.department_uid, role: p.role,
          status: p.status, risk_profile: p.risk_profile, contact_ref: p.contact_ref,
          reason: p.reason }), 'Keine Klarnamen, E-Mail-Adressen oder Telefonnummern erfassen.');
        return;
      }
      if (act === 'department-create') {
        awForm('Abteilung anlegen', [
          { id: 'name', label: 'Name', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['active', 'active'], ['inactive', 'inactive']] },
          { id: 'risk_profile', label: 'Risikoprofil', type: 'select', options: [
            ['normal', 'normal'], ['increased', 'increased']] }, awReason()
        ], async p => awEntityApi(AW_API + '/departments', {
          name: p.name, description: p.description, owner: p.owner, status: p.status,
          risk_profile: p.risk_profile, reason: p.reason }));
        return;
      }
      if (act === 'consent-create') {
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Einwilligung dokumentieren', [
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'employee_ref', label: 'Pseudonyme Referenz' },
          { id: 'consent_type', label: 'Art', value: 'awareness' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['pending', 'pending'], ['granted', 'granted'], ['revoked', 'revoked']] },
          { id: 'granted_at', label: 'Erteilt am (ISO)' },
          { id: 'rationale', label: 'Hinweis', type: 'textarea' }, awReason()
        ], async p => awEntityApi(AW_API + '/consents', {
          employee_uid: p.employee_uid, employee_ref: p.employee_ref,
          consent_type: p.consent_type, status: p.status, granted_at: p.granted_at,
          rationale: p.rationale, reason: p.reason }), 'Freiwillig und lokal; keine automatische Bestrafung bei Ablehnung.');
        return;
      }
      if (act === 'training-create') {
        awForm('Training anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'category', label: 'Kategorie', value: 'general' },
          { id: 'audience', label: 'Zielgruppe', value: 'alle' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active'], ['archived', 'archived']] },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'mandatory', label: 'Pflicht (0/1)', type: 'number', value: 0 },
          { id: 'due_days', label: 'Frist in Tagen', type: 'number', value: 0 }, awReason()
        ], async p => awEntityApi(AW_API + '/trainings', {
          title: p.title, description: p.description, category: p.category, audience: p.audience,
          status: p.status, owner: p.owner, mandatory: awInt(p.mandatory, 0),
          due_days: awInt(p.due_days, 0), reason: p.reason }));
        return;
      }
      if (act === 'enrollment-create') {
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        const trainings = await awSelect(AW_API + '/trainings?limit=300', 'training_uid',
          ['title', 'training_uid'], 'kein Training');
        const courses = await awSelect(AW_API + '/courses?limit=300', 'course_uid',
          ['title', 'course_uid'], 'kein Kurs');
        awForm('Teilnahme manuell dokumentieren', [
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'training_uid', label: 'Training', type: 'select', options: trainings },
          { id: 'course_uid', label: 'Kurs', type: 'select', options: courses },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['enrolled', 'enrolled'], ['completed', 'completed'], ['cancelled', 'cancelled']] },
          { id: 'enrolled_at', label: 'Eingeschrieben am (ISO)' },
          { id: 'due_at', label: 'Fällig am (ISO)' }, awReason()
        ], async p => awEntityApi(AW_API + '/enrollments', {
          employee_uid: p.employee_uid, training_uid: p.training_uid, course_uid: p.course_uid,
          status: p.status, enrolled_at: p.enrolled_at, due_at: p.due_at, reason: p.reason }),
        'Keine automatische Einschreibung; nur dokumentierte, begründete Teilnahmen.');
        return;
      }
      if (act === 'progress-create') {
        const enrollments = await awSelect(AW_API + '/enrollments?limit=300', 'enrollment_uid',
          ['employee_uid', 'enrollment_uid'], 'keine Teilnahme');
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        const modules = await awSelect(AW_API + '/modules?limit=300', 'module_uid',
          ['title', 'module_uid'], 'kein Modul');
        awForm('Lernfortschritt erfassen', [
          { id: 'enrollment_uid', label: 'Teilnahme', type: 'select', options: enrollments },
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'module_uid', label: 'Modul', type: 'select', options: modules },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['not_started', 'not_started'], ['in_progress', 'in_progress'],
            ['completed', 'completed']] },
          { id: 'progress_percent', label: 'Fortschritt (%)', type: 'number', value: 0 },
          { id: 'score', label: 'Punkte', type: 'number', value: 0 },
          { id: 'last_activity_at', label: 'Letzte Aktivität (ISO)' }, awReason()
        ], async p => awEntityApi(AW_API + '/progress', {
          enrollment_uid: p.enrollment_uid, employee_uid: p.employee_uid, module_uid: p.module_uid,
          status: p.status, progress_percent: awInt(p.progress_percent, 0),
          score: awInt(p.score, 0), last_activity_at: p.last_activity_at, reason: p.reason }));
        return;
      }
      if (act === 'course-create') {
        const trainings = await awSelect(AW_API + '/trainings?limit=300', 'training_uid',
          ['title', 'training_uid'], 'kein Training');
        awForm('Kurs anlegen', [
          { id: 'training_uid', label: 'Training', type: 'select', options: trainings },
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active'], ['archived', 'archived']] },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'estimated_minutes', label: 'Dauer (Minuten)', type: 'number', value: 0 }, awReason()
        ], async p => awEntityApi(AW_API + '/courses', {
          training_uid: p.training_uid, title: p.title, description: p.description,
          status: p.status, owner: p.owner, estimated_minutes: awInt(p.estimated_minutes, 0),
          reason: p.reason }));
        return;
      }
      if (act === 'module-create') {
        const courses = await awSelect(AW_API + '/courses?limit=300', 'course_uid',
          ['title', 'course_uid'], 'kein Kurs');
        awForm('Modul anlegen', [
          { id: 'course_uid', label: 'Kurs', type: 'select', options: courses },
          { id: 'title', label: 'Titel', required: true },
          { id: 'content', label: 'Harmloser Inhalt', type: 'textarea' },
          { id: 'sequence', label: 'Reihenfolge', type: 'number', value: 1 },
          { id: 'duration_minutes', label: 'Dauer (Minuten)', type: 'number', value: 0 },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active']] }, awReason()
        ], async p => awEntityApi(AW_API + '/modules', {
          course_uid: p.course_uid, title: p.title, content: p.content,
          sequence: awInt(p.sequence, 1), duration_minutes: awInt(p.duration_minutes, 0),
          status: p.status, reason: p.reason }));
        return;
      }
      if (act === 'quiz-create') {
        const courses = await awSelect(AW_API + '/courses?limit=300', 'course_uid',
          ['title', 'course_uid'], 'kein Kurs');
        awForm('Quiz anlegen', [
          { id: 'course_uid', label: 'Kurs', type: 'select', options: courses },
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'passing_score', label: 'Bestehensgrenze (%)', type: 'number', value: 70 },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active']] }, awReason()
        ], async p => awEntityApi(AW_API + '/quizzes', {
          course_uid: p.course_uid, title: p.title, description: p.description,
          passing_score: awInt(p.passing_score, 70), status: p.status, reason: p.reason }));
        return;
      }
      if (act === 'question-create') {
        const quizzes = await awSelect(AW_API + '/quizzes?limit=300', 'quiz_uid',
          ['title', 'quiz_uid'], 'kein Quiz');
        awForm('Frage anlegen', [
          { id: 'quiz_uid', label: 'Quiz', type: 'select', options: quizzes },
          { id: 'question', label: 'Frage', type: 'textarea', required: true },
          { id: 'options', label: 'Antwortoptionen (JSON-Liste)', type: 'json', value: '["A","B"]' },
          { id: 'correct_answer', label: 'Richtige Antwort' },
          { id: 'explanation', label: 'Erklärung', type: 'textarea' },
          { id: 'points', label: 'Punkte', type: 'number', value: 1 }, awReason()
        ], async p => {
          let options;
          try { options = JSON.parse(p.options || '[]'); }
          catch (e) { throw new Error('Ungültige Antwortoptionen'); }
          return awEntityApi(AW_API + '/questions', {
            quiz_uid: p.quiz_uid, question: p.question, options: options,
            correct_answer: p.correct_answer, explanation: p.explanation,
            points: awInt(p.points, 1), reason: p.reason });
        });
        return;
      }
      if (act === 'attempt-create') {
        const quizzes = await awSelect(AW_API + '/quizzes?limit=300', 'quiz_uid',
          ['title', 'quiz_uid'], 'kein Quiz');
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Quizversuch dokumentieren', [
          { id: 'quiz_uid', label: 'Quiz', type: 'select', options: quizzes },
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['started', 'started'], ['completed', 'completed'], ['cancelled', 'cancelled']] },
          { id: 'score', label: 'Punkte', type: 'number', value: 0 },
          { id: 'passed', label: 'Bestanden (0/1)', type: 'number', value: 0 },
          { id: 'started_at', label: 'Begonnen am (ISO)' },
          { id: 'completed_at', label: 'Beendet am (ISO)' }, awReason()
        ], async p => awEntityApi(AW_API + '/quiz-attempts', {
          quiz_uid: p.quiz_uid, employee_uid: p.employee_uid, status: p.status,
          score: awInt(p.score, 0), passed: awInt(p.passed, 0),
          started_at: p.started_at, completed_at: p.completed_at, reason: p.reason }));
        return;
      }
      if (act === 'answer-create') {
        const attempts = await awSelect(AW_API + '/quiz-attempts?limit=300', 'attempt_uid',
          ['quiz_uid', 'attempt_uid'], 'kein Versuch');
        const questions = await awSelect(AW_API + '/questions?limit=300', 'question_uid',
          ['question', 'question_uid'], 'keine Frage');
        awForm('Antwort erfassen', [
          { id: 'attempt_uid', label: 'Versuch', type: 'select', options: attempts },
          { id: 'question_uid', label: 'Frage', type: 'select', options: questions },
          { id: 'answer', label: 'Antwort', required: true },
          { id: 'correct', label: 'Richtig (0/1)', type: 'number', value: 0 },
          { id: 'points', label: 'Punkte', type: 'number', value: 0 }, awReason()
        ], async p => awEntityApi(AW_API + '/answers', {
          attempt_uid: p.attempt_uid, question_uid: p.question_uid, answer: p.answer,
          correct: awInt(p.correct, 0), points: awInt(p.points, 0), reason: p.reason }));
        return;
      }
      if (act === 'template-create') {
        awForm('Harmlose Phishing-Vorlage anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'category', label: 'Kategorie', value: 'phishing' },
          { id: 'difficulty', label: 'Schwierigkeit', type: 'select', options: [
            ['easy', 'easy'], ['medium', 'medium'], ['hard', 'hard']] },
          { id: 'subject', label: 'Harmloser Betreff' },
          { id: 'body', label: 'Harmloser Text', type: 'textarea' },
          { id: 'indicators', label: 'Hinweise (JSON-Liste)', type: 'json', value: '[]' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['approved', 'approved']] }, awReason()
        ], async p => {
          let indicators;
          try { indicators = JSON.parse(p.indicators || '[]'); }
          catch (e) { throw new Error('Ungültige Hinweisliste'); }
          return awEntityApi(AW_API + '/phishing-templates', {
            title: p.title, category: p.category, difficulty: p.difficulty, subject: p.subject,
            body: p.body, indicators: indicators, status: p.status, reason: p.reason });
        }, 'Keine echten Login-Links, keine Zugangsdaten und keine Nachrichtenversand-Konfiguration.');
        return;
      }
      if (act === 'simulation-create') {
        const campaigns = await awSelect(AW_API + '/campaigns?limit=300', 'campaign_uid',
          ['title', 'campaign_uid'], 'keine Kampagne');
        const templates = await awSelect(AW_API + '/phishing-templates?limit=300', 'template_uid',
          ['title', 'template_uid'], 'keine Vorlage');
        awForm('Phishing-Dry-Run vorbereiten', [
          { id: 'campaign_uid', label: 'Kampagne', type: 'select', options: campaigns },
          { id: 'template_uid', label: 'Harmlose Vorlage', type: 'select', options: templates },
          { id: 'title', label: 'Titel', required: true },
          { id: 'status', label: 'Status', type: 'select', options: [['prepared', 'prepared']] },
          { id: 'scheduled_at', label: 'Geplant am (ISO)' },
          { id: 'owner', label: 'Verantwortlich' }, awReason()
        ], async p => awApi(AW_API + '/phishing-simulations', { method: 'POST',
          body: JSON.stringify({ data: {
            campaign_uid: p.campaign_uid, template_uid: p.template_uid, title: p.title,
            status: 'prepared', dry_run: 1, external: 0, approval_status: 'pending',
            scheduled_at: p.scheduled_at, owner: p.owner }, reason: p.reason }) }),
        'Die Simulation bleibt dry_run=1 und external=0; Empfänger benötigen status=approved und zwei unabhängige Freigaben.');
        return;
      }
      if (act === 'simulation-approve') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/phishing-simulations?limit=300', 'simulation_uid',
            ['title', 'simulation_uid'], '');
          if (!options.length) throw new Error('Keine Simulation für eine Freigabe vorhanden');
          fields.push({ id: 'uid', label: 'Simulation', type: 'select', options: options });
        }
        awForm('Simulationsfreigabe dokumentieren', fields.concat([awReason()]), async p =>
          awApi(AW_API + '/phishing-simulations/' + encodeURIComponent(uid || p.uid) + '/approve',
            { method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Vier-Augen-Prinzip: zwei verschiedene Freigaber, Antragsteller ausgeschlossen. Es wird weiterhin nichts versendet.');
        return;
      }
      if (act === 'recipient-create') {
        const simulations = await awSelect(AW_API + '/phishing-simulations?limit=300', 'simulation_uid',
          ['title', 'simulation_uid'], 'keine Simulation');
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Genehmigten Empfänger dokumentieren', [
          { id: 'simulation_uid', label: 'Simulation', type: 'select', options: simulations },
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'employee_ref', label: 'Pseudonyme Referenz' },
          { id: 'contact_ref', label: 'Kontaktreferenz (wird maskiert)' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['approved', 'approved'], ['draft', 'draft']], value: 'approved' },
          { id: 'approved', label: 'Genehmigt (0/1)', type: 'number', value: 1 }, awReason()
        ], async p => awEntityApi(AW_API + '/phishing-recipients', {
          simulation_uid: p.simulation_uid, employee_uid: p.employee_uid,
          employee_ref: p.employee_ref, contact_ref: p.contact_ref, status: p.status,
          approved: awInt(p.approved, 0), reason: p.reason }),
        'Nur genehmigte Empfänger; keine echten Adressen und kein Versand.');
        return;
      }
      if (act === 'event-create') {
        const simulations = await awSelect(AW_API + '/phishing-simulations?limit=300', 'simulation_uid',
          ['title', 'simulation_uid'], 'keine Simulation');
        const recipients = await awSelect(AW_API + '/phishing-recipients?limit=300', 'recipient_uid',
          ['employee_ref', 'recipient_uid'], 'kein Empfänger');
        awForm('Simulationsereignis dokumentieren', [
          { id: 'simulation_uid', label: 'Simulation', type: 'select', options: simulations },
          { id: 'recipient_uid', label: 'Empfänger', type: 'select', options: recipients },
          { id: 'event_type', label: 'Ereignisart', required: true, value: 'prepared' },
          { id: 'detail', label: 'Details (JSON)', type: 'json', value: '{}' },
          { id: 'occurred_at', label: 'Aufgetreten am (ISO)' }, awReason()
        ], async p => {
          let detail;
          try { detail = JSON.parse(p.detail || '{}'); }
          catch (e) { throw new Error('Ungültige Details'); }
          return awEntityApi(AW_API + '/phishing-events', {
            simulation_uid: p.simulation_uid, recipient_uid: p.recipient_uid,
            event_type: p.event_type, detail: detail, occurred_at: p.occurred_at,
            reason: p.reason });
        }, 'Lokale Dokumentation eines Dry-Runs; kein Versand und keine Überwachung echter Personen.');
        return;
      }
      if (act === 'phishing-report-create') {
        const simulations = await awSelect(AW_API + '/phishing-simulations?limit=300', 'simulation_uid',
          ['title', 'simulation_uid'], 'keine Simulation');
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Phishing-Meldung erfassen', [
          { id: 'simulation_uid', label: 'Simulation (optional)', type: 'select', options: simulations },
          { id: 'employee_uid', label: 'Meldende Referenz (optional)', type: 'select', options: employees },
          { id: 'employee_ref', label: 'Pseudonyme Referenz' },
          { id: 'report_type', label: 'Art', value: 'phishing' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['in_review', 'in_review'], ['closed', 'closed']] },
          { id: 'summary', label: 'Zusammenfassung', type: 'textarea' },
          { id: 'rationale', label: 'Begründung der Einordnung', type: 'textarea' }, awReason()
        ], async p => awEntityApi(AW_API + '/phishing-reports', {
          simulation_uid: p.simulation_uid, employee_uid: p.employee_uid,
          employee_ref: p.employee_ref, report_type: p.report_type, status: p.status,
          summary: p.summary, rationale: p.rationale, reason: p.reason }));
        return;
      }
      if (act === 'phishing-report-triage') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/phishing-reports?limit=300', 'report_uid',
            ['summary', 'report_uid'], '');
          if (!options.length) throw new Error('Keine Phishing-Meldung vorhanden');
          fields.push({ id: 'uid', label: 'Meldung', type: 'select', options: options });
        }
        awForm('Meldung triagieren', fields.concat([
          { id: 'status', label: 'Status', type: 'select',
            options: AW_TRIAGE_STATUSES.map(x => [x, x]) },
          { id: 'rationale', label: 'Begründung der Triage', type: 'textarea', required: true },
          awReason()
        ]), async p => awApi(AW_API + '/phishing-reports/' + encodeURIComponent(uid || p.uid) +
          '/triage', { method: 'POST', body: JSON.stringify({
            status: p.status, rationale: p.rationale, reason: p.reason }) }),
        'Triage ordnet lokale Meldungen ein; sie führt nie zu automatischen Maßnahmen gegen Personen.');
        return;
      }
      if (act === 'scenario-create') {
        awForm('Social-Engineering-Szenario anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'scenario_type', label: 'Art', value: 'phishing' },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'indicators', label: 'Erkennungsmerkmale (JSON-Liste)', type: 'json', value: '[]' },
          { id: 'mitigation', label: 'Empfohlene Reaktion', type: 'textarea' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active']] }, awReason()
        ], async p => {
          let indicators;
          try { indicators = JSON.parse(p.indicators || '[]'); }
          catch (e) { throw new Error('Ungültige Merkmalsliste'); }
          return awEntityApi(AW_API + '/social-engineering-scenarios', {
            title: p.title, scenario_type: p.scenario_type, description: p.description,
            indicators: indicators, mitigation: p.mitigation, status: p.status,
            reason: p.reason });
        }, 'Szenarien sind transparent dokumentierte Lehrmittel ohne verdeckte Tests an echten Personen.');
        return;
      }
      if (act === 'campaign-create') {
        awForm('Kampagne anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'campaign_type', label: 'Art', value: 'awareness' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['planned', 'planned'], ['active', 'active']] },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'start_at', label: 'Beginn (ISO)' }, { id: 'end_at', label: 'Ende (ISO)' },
          awReason()
        ], async p => awEntityApi(AW_API + '/campaigns', {
          title: p.title, description: p.description, campaign_type: p.campaign_type,
          status: p.status, owner: p.owner, start_at: p.start_at, end_at: p.end_at,
          approval_status: 'pending', reason: p.reason }),
        'Kampagnen sind lokale Planung; Freigabe und keine externen Nachrichten.');
        return;
      }
      if (act === 'audience-create') {
        const campaigns = await awSelect(AW_API + '/campaigns?limit=300', 'campaign_uid',
          ['title', 'campaign_uid'], 'keine Kampagne');
        const departments = await awSelect(AW_API + '/departments?limit=300', 'department_uid',
          ['name', 'department_uid'], 'keine Abteilung');
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Zielgruppe erfassen', [
          { id: 'campaign_uid', label: 'Kampagne', type: 'select', options: campaigns },
          { id: 'department_uid', label: 'Abteilung', type: 'select', options: departments },
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'employee_ref', label: 'Pseudonyme Referenz' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['selected', 'selected'], ['approved', 'approved'], ['excluded', 'excluded']] },
          awReason()
        ], async p => awEntityApi(AW_API + '/campaign-audiences', {
          campaign_uid: p.campaign_uid, department_uid: p.department_uid,
          employee_uid: p.employee_uid, employee_ref: p.employee_ref,
          status: p.status, reason: p.reason }),
        'Nur pseudonyme, ausdrücklich freigegebene Zielgruppen; kein Versand.');
        return;
      }
      if (act === 'campaign-approve') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/campaigns?limit=300', 'campaign_uid',
            ['title', 'campaign_uid'], '');
          if (!options.length) throw new Error('Keine Kampagne für eine Freigabe vorhanden');
          fields.push({ id: 'uid', label: 'Kampagne', type: 'select', options: options });
        }
        awForm('Kampagnenfreigabe dokumentieren', fields.concat([awReason()]), async p =>
          awApi(AW_API + '/campaigns/' + encodeURIComponent(uid || p.uid) + '/approve',
            { method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Vier-Augen-Prinzip: zwei verschiedene Freigaber, Antragsteller ausgeschlossen.');
        return;
      }
      if (act === 'risk-create') {
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        const departments = await awSelect(AW_API + '/departments?limit=300', 'department_uid',
          ['name', 'department_uid'], 'keine Abteilung');
        awForm('Human-Risk-Eintrag erfassen', [
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'employee_ref', label: 'Pseudonyme Referenz' },
          { id: 'department_uid', label: 'Abteilung', type: 'select', options: departments },
          { id: 'score', label: 'Score (erklärbar)', type: 'number', value: 0 },
          { id: 'risk_level', label: 'Stufe', type: 'select',
            options: AW_RISK_LEVELS.map(x => [x, x]) },
          { id: 'factors', label: 'Faktoren (JSON-Liste)', type: 'json', value: '[]' },
          { id: 'explanation', label: 'Nachvollziehbare Erklärung', type: 'textarea', required: true },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['open', 'open'], ['in_review', 'in_review'], ['closed', 'closed']] }, awReason()
        ], async p => {
          let factors;
          try { factors = JSON.parse(p.factors || '[]'); }
          catch (e) { throw new Error('Ungültige Faktorenliste'); }
          return awEntityApi(AW_API + '/human-risks', {
            employee_uid: p.employee_uid, employee_ref: p.employee_ref,
            department_uid: p.department_uid, score: awInt(p.score, 0),
            risk_level: p.risk_level, factors: factors, explanation: p.explanation,
            status: p.status, review_status: 'pending', reason: p.reason });
        }, 'Scores sind erklärbar und dienen ausschließlich menschlicher Entscheidung; keine automatische Bestrafung.');
        return;
      }
      if (act === 'factor-create') {
        const risks = await awSelect(AW_API + '/human-risks?limit=300', 'risk_uid',
          ['employee_ref', 'risk_uid'], 'kein Risiko');
        awForm('Erklärbaren Faktor erfassen', [
          { id: 'risk_uid', label: 'Human Risk', type: 'select', options: risks },
          { id: 'factor_type', label: 'Faktorart', required: true },
          { id: 'weight', label: 'Gewicht', type: 'number', value: 0 },
          { id: 'detail', label: 'Detail (JSON)', type: 'json', value: '{}' },
          { id: 'evidence_ref', label: 'Quellreferenz' }, awReason()
        ], async p => {
          let detail;
          try { detail = JSON.parse(p.detail || '{}'); }
          catch (e) { throw new Error('Ungültiges Faktor-Detail'); }
          return awEntityApi(AW_API + '/risk-factors', {
            risk_uid: p.risk_uid, factor_type: p.factor_type, weight: awInt(p.weight, 0),
            detail: detail, evidence_ref: p.evidence_ref, reason: p.reason });
        });
        return;
      }
      if (act === 'intervention-create') {
        const risks = await awSelect(AW_API + '/human-risks?limit=300', 'risk_uid',
          ['employee_ref', 'risk_uid'], 'kein Risiko');
        awForm('Maßnahme vorschlagen', [
          { id: 'risk_uid', label: 'Human Risk', type: 'select', options: risks },
          { id: 'action', label: 'Vorschlag', required: true },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['planned', 'planned'], ['in_progress', 'in_progress'], ['done', 'done']] },
          { id: 'owner', label: 'Verantwortlich' }, { id: 'due_at', label: 'Fällig am (ISO)' },
          { id: 'rationale', label: 'Begründung', type: 'textarea' }, awReason()
        ], async p => awEntityApi(AW_API + '/risk-interventions', {
          risk_uid: p.risk_uid, action: p.action, status: p.status, owner: p.owner,
          due_at: p.due_at, rationale: p.rationale, reason: p.reason }),
        'Maßnahmen sind Vorschläge für Menschen und werden nie automatisch umgesetzt.');
        return;
      }
      if (act === 'risk-review') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/human-risks?limit=300', 'risk_uid',
            ['employee_ref', 'risk_uid'], '');
          if (!options.length) throw new Error('Keine Risikobewertung vorhanden');
          fields.push({ id: 'uid', label: 'Human Risk', type: 'select', options: options });
        }
        awForm('Human-Risk-Bewertung freigeben', fields.concat([
          { id: 'decision', label: 'Entscheidung', type: 'select',
            options: AW_REVIEW_DECISIONS.map(x => [x, x]) },
          { id: 'rationale', label: 'Begründung der Entscheidung', type: 'textarea', required: true },
          awReason()
        ]), async p => awApi(AW_API + '/human-risks/' + encodeURIComponent(uid || p.uid) +
          '/review', { method: 'POST', body: JSON.stringify({
            decision: p.decision, rationale: p.rationale, reason: p.reason }) }),
        'Freigabe durch berechtigte Menschen; kein automatischer Score-Eingriff und keine Sanktion.');
        return;
      }
      if (act === 'path-create') {
        awForm('Lernpfad anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'audience', label: 'Zielgruppe', value: 'alle' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active']] },
          { id: 'owner', label: 'Verantwortlich' }, awReason()
        ], async p => awEntityApi(AW_API + '/learning-paths', {
          title: p.title, description: p.description, audience: p.audience,
          status: p.status, owner: p.owner, reason: p.reason }));
        return;
      }
      if (act === 'step-create') {
        const paths = await awSelect(AW_API + '/learning-paths?limit=300', 'path_uid',
          ['title', 'path_uid'], 'kein Lernpfad');
        awForm('Lernpfad-Schritt hinzufügen', [
          { id: 'path_uid', label: 'Lernpfad', type: 'select', options: paths },
          { id: 'sequence', label: 'Reihenfolge', type: 'number', value: 1 },
          { id: 'step_type', label: 'Art', type: 'select', options: [
            ['course', 'course'], ['module', 'module'], ['quiz', 'quiz']] },
          { id: 'ref_uid', label: 'Referenz-UID' },
          { id: 'title', label: 'Titel' },
          { id: 'required', label: 'Erforderlich (0/1)', type: 'number', value: 1 }, awReason()
        ], async p => awEntityApi(AW_API + '/path-steps', {
          path_uid: p.path_uid, sequence: awInt(p.sequence, 1), step_type: p.step_type,
          ref_uid: p.ref_uid, title: p.title, required: awInt(p.required, 0), reason: p.reason }));
        return;
      }
      if (act === 'certificate-create') {
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        const trainings = await awSelect(AW_API + '/trainings?limit=300', 'training_uid',
          ['title', 'training_uid'], 'kein Training');
        const courses = await awSelect(AW_API + '/courses?limit=300', 'course_uid',
          ['title', 'course_uid'], 'kein Kurs');
        awForm('Zertifikat dokumentieren', [
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'training_uid', label: 'Training', type: 'select', options: trainings },
          { id: 'course_uid', label: 'Kurs', type: 'select', options: courses },
          { id: 'title', label: 'Titel', required: true },
          { id: 'issued_at', label: 'Ausgestellt am (ISO)' },
          { id: 'expires_at', label: 'Gültig bis (ISO)' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['issued', 'issued'], ['expired', 'expired'], ['revoked', 'revoked']] },
          { id: 'evidence_ref', label: 'Lokale Nachweisreferenz' }, awReason()
        ], async p => awEntityApi(AW_API + '/certificates', {
          employee_uid: p.employee_uid, training_uid: p.training_uid, course_uid: p.course_uid,
          title: p.title, issued_at: p.issued_at, expires_at: p.expires_at,
          status: p.status, evidence_ref: p.evidence_ref, reason: p.reason }));
        return;
      }
      if (act === 'qualification-create') {
        const employees = await awSelect(AW_API + '/employees?limit=300', 'employee_uid',
          ['employee_ref', 'role'], 'keine Referenz');
        awForm('Qualifikation dokumentieren', [
          { id: 'employee_uid', label: 'Mitarbeiterreferenz', type: 'select', options: employees },
          { id: 'title', label: 'Bezeichnung', required: true },
          { id: 'level', label: 'Niveau', type: 'select', options: [
            ['basic', 'basic'], ['advanced', 'advanced'], ['expert', 'expert']] },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['active', 'active'], ['expired', 'expired']] },
          { id: 'valid_until', label: 'Gültig bis (ISO)' }, awReason()
        ], async p => awEntityApi(AW_API + '/qualifications', {
          employee_uid: p.employee_uid, title: p.title, level: p.level, status: p.status,
          valid_until: p.valid_until, reason: p.reason }));
        return;
      }
      if (act === 'content-create') {
        awForm('Content-Item anlegen', [
          { id: 'title', label: 'Titel', required: true },
          { id: 'content_type', label: 'Art', type: 'select', options: [
            ['article', 'article'], ['video', 'video'], ['checklist', 'checklist']] },
          { id: 'body', label: 'Inhalt', type: 'textarea' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active']] },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'tags', label: 'Tags (JSON-Liste)', type: 'json', value: '[]' }, awReason()
        ], async p => {
          let tags;
          try { tags = JSON.parse(p.tags || '[]'); }
          catch (e) { throw new Error('Ungültige Tag-Liste'); }
          return awEntityApi(AW_API + '/content-items', {
            title: p.title, content_type: p.content_type, body: p.body, status: p.status,
            owner: p.owner, tags: tags, reason: p.reason });
        });
        return;
      }
      if (act === 'revision-create') {
        const contents = await awSelect(AW_API + '/content-items?limit=300', 'content_uid',
          ['title', 'content_uid'], 'kein Inhalt');
        awForm('Content-Revision erfassen', [
          { id: 'content_uid', label: 'Content-Item', type: 'select', options: contents },
          { id: 'version', label: 'Version', type: 'number', value: 1 },
          { id: 'body', label: 'Revisionsinhalt', type: 'textarea' },
          { id: 'summary', label: 'Zusammenfassung', type: 'textarea' }, awReason()
        ], async p => awEntityApi(AW_API + '/content-revisions', {
          content_uid: p.content_uid, version: awInt(p.version, 1), body: p.body,
          summary: p.summary, reason: p.reason }));
        return;
      }
      if (act === 'calendar-create') {
        awForm('Kalender anlegen', [
          { id: 'name', label: 'Name', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['active', 'active'], ['archived', 'archived']] },
          { id: 'owner', label: 'Verantwortlich' }, awReason()
        ], async p => awEntityApi(AW_API + '/calendar', {
          name: p.name, description: p.description, status: p.status, owner: p.owner,
          reason: p.reason }));
        return;
      }
      if (act === 'entry-create') {
        const calendars = await awSelect(AW_API + '/calendar?limit=300', 'calendar_uid',
          ['name', 'calendar_uid'], 'kein Kalender');
        awForm('Kalendereintrag anlegen', [
          { id: 'calendar_uid', label: 'Kalender', type: 'select', options: calendars },
          { id: 'title', label: 'Titel', required: true },
          { id: 'entry_type', label: 'Art', type: 'select', options: [
            ['training', 'training'], ['campaign', 'campaign'], ['review', 'review']] },
          { id: 'start_at', label: 'Beginn (ISO)' }, { id: 'end_at', label: 'Ende (ISO)' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['planned', 'planned'], ['done', 'done'], ['cancelled', 'cancelled']] },
          { id: 'ref_uid', label: 'Referenz-UID' }, { id: 'owner', label: 'Verantwortlich' }, awReason()
        ], async p => awEntityApi(AW_API + '/calendar-entries', {
          calendar_uid: p.calendar_uid, title: p.title, entry_type: p.entry_type,
          start_at: p.start_at, end_at: p.end_at, status: p.status, ref_uid: p.ref_uid,
          owner: p.owner, reason: p.reason }), 'Keine externen Einladungen und kein Nachrichtenversand.');
        return;
      }
      if (act === 'governance-create') {
        awForm('Governance-Nachweis erfassen', [
          { id: 'record_type', label: 'Art', type: 'select', options: [
            ['policy', 'policy'], ['control', 'control'], ['evidence', 'evidence']] },
          { id: 'title', label: 'Titel', required: true },
          { id: 'description', label: 'Beschreibung', type: 'textarea' },
          { id: 'status', label: 'Status', type: 'select', options: [
            ['draft', 'draft'], ['active', 'active'], ['archived', 'archived']] },
          { id: 'owner', label: 'Verantwortlich' },
          { id: 'evidence_ref', label: 'Lokale Nachweisreferenz' }, awReason()
        ], async p => awEntityApi(AW_API + '/governance-records', {
          record_type: p.record_type, title: p.title, description: p.description,
          status: p.status, owner: p.owner, evidence_ref: p.evidence_ref, reason: p.reason }));
        return;
      }
      if (act === 'notification-create') {
        awForm('Benachrichtigungsentwurf anlegen', [
          { id: 'template_id', label: 'Vorlagen-ID' },
          { id: 'channel', label: 'Kanal', value: 'internal' },
          { id: 'subject', label: 'Betreff' },
          { id: 'body', label: 'Entwurfstext', type: 'textarea' },
          { id: 'audience', label: 'Zielgruppe', value: 'internal' },
          { id: 'recipients', label: 'Pseudonyme Referenzen (JSON-Liste)', type: 'json', value: '[]' },
          { id: 'status', label: 'Status', type: 'select', options: [['prepared', 'prepared']] },
          awReason()
        ], async p => {
          let recipients;
          try { recipients = JSON.parse(p.recipients || '[]'); }
          catch (e) { throw new Error('Ungültige Empfängerliste'); }
          return awEntityApi(AW_API + '/notifications', {
            template_id: p.template_id, channel: p.channel, subject: p.subject, body: p.body,
            audience: p.audience, recipients: recipients, status: 'prepared',
            delivery_status: 'nicht versendet', acknowledgement: 'nicht bestätigt',
            external: 0, reason: p.reason });
        }, 'Es wird nichts versendet; Kontaktdaten bleiben maskiert.');
        return;
      }
      if (act === 'notification-template-create') {
        awForm('Benachrichtigungsvorlage anlegen', [
          { id: 'template_id', label: 'Vorlagen-ID', required: true },
          { id: 'title', label: 'Titel', required: true },
          { id: 'channel', label: 'Kanal', value: 'internal' },
          { id: 'subject', label: 'Betreff' }, { id: 'body', label: 'Text', type: 'textarea' },
          { id: 'audience', label: 'Zielgruppe', value: 'internal' },
          { id: 'external_allowed', label: 'Extern erlaubt (0/1)', type: 'number', value: 0 },
          { id: 'active', label: 'Aktiv (0/1)', type: 'number', value: 1 }, awReason()
        ], async p => awEntityApi(AW_API + '/notification-templates', {
          template_id: p.template_id, title: p.title, channel: p.channel, subject: p.subject,
          body: p.body, audience: p.audience, external_allowed: awInt(p.external_allowed, 0),
          active: awInt(p.active, 0), reason: p.reason }),
        'Externe Kanäle bleiben deaktiviert; Vorlagen sind ausschließlich Entwürfe.');
        return;
      }
      if (act === 'notification-acknowledge') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/notifications?limit=300', 'notification_uid',
            ['subject', 'notification_uid'], '');
          if (!options.length) throw new Error('Keine Benachrichtigung vorhanden');
          fields.push({ id: 'uid', label: 'Benachrichtigung', type: 'select', options: options });
        }
        awForm('Lokale Kenntnahme dokumentieren', fields.concat([awReason()]), async p =>
          awApi(AW_API + '/notifications/' + encodeURIComponent(uid || p.uid) + '/acknowledge',
            { method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Kenntnahme wird nur lokal dokumentiert; es wird keine Nachricht versendet.');
        return;
      }
      if (act === 'ai-ask') {
        awForm('Lokale Awareness-Analyse anfragen', [
          { id: 'question', label: 'Frage', type: 'textarea', required: true,
            value: 'Welche erklärbaren Human-Risk-Faktoren sind am häufigsten dokumentiert?' },
          awReason()
        ], async p => awApi(AW_API + '/ai-analyses', { method: 'POST',
          body: JSON.stringify({ question: p.question, reason: p.reason }) }),
        'Lokal-deterministische KI ohne externe Provider, ohne echte Zugangsdaten und ohne automatische Entscheidung.');
        return;
      }
      if (act === 'report-generate') {
        awForm('Awareness-Bericht erstellen', [
          { id: 'report_type', label: 'Typ', type: 'select',
            options: AW_REPORT_TYPES.map(x => [x, x]) },
          { id: 'format', label: 'Format', type: 'select', options: [
            ['json', 'JSON'], ['csv', 'CSV'], ['pdf', 'PDF']] },
          { id: 'period_from', label: 'Zeitraum von' },
          { id: 'period_to', label: 'Zeitraum bis' }, awReason()
        ], async p => {
          await awDownload(AW_API + '/reports/generate', {
            report_type: p.report_type, format: p.format, period_from: p.period_from,
            period_to: p.period_to, reason: p.reason
          }, 'PHASE26-' + p.report_type + '.' + p.format);
        }, 'Berichte enthalten nur lokale, maskierte Werte und keine versteckten Personenprofile.');
        return;
      }
      if (act === 'settings-save') {
        const updates = {};
        $$('[data-aw-setting]').forEach(input => {
          if (!input.disabled) updates[input.dataset.awSetting] = awInt(input.value, 0);
        });
        if (!Object.keys(updates).length) throw new Error('Keine änderbaren Einstellungen vorhanden');
        awForm('Einstellungen speichern', [awReason()], async p =>
          awUpdateApi(AW_API + '/settings', Object.assign({ reason: p.reason }, updates)),
        'Externe Kommunikation, Versand, Credential-Erfassung, externe KI, HR-Feed und Auto-Enrollment bleiben hart deaktiviert.');
        return;
      }
      if (act === 'connector-create') {
        awForm('Connector vorbereiten', [
          { id: 'kind', label: 'Art', type: 'select',
            options: AW_CONNECTOR_KINDS.map(x => [x, x]) },
          { id: 'provider', label: 'Provider', value: 'lokal' },
          { id: 'account_ref', label: 'Verantwortliche Referenz', required: true },
          { id: 'auth_mode', label: 'Auth-Modus', value: 'none' },
          { id: 'credential_ref', label: 'Credential-Referenz (wird maskiert)' },
          { id: 'endpoint_hint', label: 'Endpoint-Hinweis (wird maskiert)' }, awReason()
        ], async p => awApi(AW_API + '/connectors', { method: 'POST',
          body: JSON.stringify({
            kind: p.kind, provider: p.provider, account_ref: p.account_ref,
            auth_mode: p.auth_mode, credential_ref: p.credential_ref,
            endpoint_hint: p.endpoint_hint, reason: p.reason }) }),
        'Connector bleibt prepared_unverified; kein Verbindungsversuch und keine externe Kommunikation.');
        return;
      }
      if (act === 'connector-test' || act === 'connector-retry') {
        let uid = id;
        const fields = [];
        if (!uid) {
          const options = await awSelect(AW_API + '/connectors?limit=300', 'connector_uid',
            ['kind', 'provider'], '');
          if (!options.length) throw new Error('Kein Connector vorhanden');
          fields.push({ id: 'uid', label: 'Connector', type: 'select', options: options });
        }
        const suffix = act === 'connector-test' ? '/test' : '/retry';
        awForm(act === 'connector-test' ? 'Connectortest dokumentieren' :
          'Connector-Status erneut prüfen', fields.concat([awReason()]), async p =>
          awApi(AW_API + '/connectors/' + encodeURIComponent(uid || p.uid) + suffix,
            { method: 'POST', body: JSON.stringify({ reason: p.reason }) }),
        'Es wird kein Verbindungsversuch unternommen; nur der Vorbereitungsstatus prepared_unverified wird dokumentiert.');
        return;
      }
    } catch (e) {
      if (!e.awReported) toast(e.message || 'Awareness-Aktion fehlgeschlagen', 'err');
    }
  }

  document.addEventListener('click', async e => {
    const target = e.target.closest('[data-aw]');
    if (!target) return;
    e.preventDefault();
    await handleAwClick(target);
  });

  document.addEventListener('submit', async e => {
    if (e.target.id !== 'aw-form') return;
    e.preventDefault();
    const payload = {};
    $$('#aw-form [data-aw-field]').forEach(field => {
      payload[field.dataset.awField] = field.value.trim();
    });
    const fn = S.awSubmit;
    if (typeof fn !== 'function') return;
    try {
      await fn(payload);
      closeModal();
      S.awSubmit = null;
      toast('Awareness-Änderung gespeichert und auditiert', 'ok');
      await route();
    } catch (err) { if (!err.awReported) toast(err.message || 'Speichern fehlgeschlagen', 'err'); }
  });

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { closeModal(); closeModalAndPanels(); }
  });

  window.addEventListener('hashchange', route);

  $('#login-form').addEventListener('submit', e => { e.preventDefault(); login(e.target); });
  $('#login-reset-btn').addEventListener('click', requestPasswordReset);
  $('#login-emergency-btn').addEventListener('click', emergencyLogin);
  $('#logout-btn').addEventListener('click', logout);
  $('#menu-toggle').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
  $('#collapse-btn').addEventListener('click', () => {
    document.body.classList.toggle('sidebar-collapsed');
    localStorage.setItem('soc-collapsed', document.body.classList.contains('sidebar-collapsed') ? '1' : '0');
  });
  $('#settings-btn').addEventListener('click', () => showSettings());
  $('#profile-btn').addEventListener('click', () => navigate('profile'));
  $('#quick-critical').addEventListener('click', () => navigate('incidents', { inc_sev: 'critical' }));
  $('#notif-btn').addEventListener('click', async () => {
    const panel = $('#notif-panel');
    const opening = panel.classList.contains('hidden');
    closeModalAndPanels();
    if (opening) {
      panel.classList.remove('hidden');
      $('#notif-btn').setAttribute('aria-expanded', 'true');
      await loadNotifications(S.notifMode);
    }
  });
  $('#global-search').addEventListener('focus', () => {
    if ($('#global-search').value.trim().length >= 2) runSearch($('#global-search').value);
  });

  if (localStorage.getItem('soc-collapsed') === '1') document.body.classList.add('sidebar-collapsed');
  if (S.compact) document.body.classList.add('compact');

  if (S.token) {
    api('/api/auth/me', { skipAuthRedirect: true }).then(u => {
      S.user = u;
      S.perms = u.permissions || [];
      S.pendingAuth = null;
      if (u.must_change_password) {
        S.scope = 'password_reset';
        openForcedPasswordModal();
        return;
      }
      if (u.mfa_required && !u.mfa_enabled) {
        S.scope = 'mfa_enrollment';
        openMfaSetupModal('enrollment');
        return;
      }
      showShell();
      route();
      connectWS();
      refreshChrome();
    }).catch(() => logout());
  }
})();
