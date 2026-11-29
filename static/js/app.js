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
    searchTimer: null, compact: localStorage.getItem('soc-compact') === '1'
  };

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
    src_ip: 'ip', stream_sort: '', stream_period: '', stream_demo: 'demo'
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
    correlation: 'rules.view', queue: 'system.view'
  };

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
        if (S.view === 'live') renderLiveFeed();
        if (S.view === 'dashboard') renderStream();
      } else if (msg.kind === 'hello') {
        const recent = (msg.recent || []).map(x => Object.assign({ kind: 'event' }, x));
        if (!S.feed.length && recent.length) S.feed = recent;
      }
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
    if (!el) return;
    el.classList.toggle('off', !connected);
    el.title = connected ? 'WebSocket verbunden' : 'WebSocket getrennt';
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
    config: 'Systemkonfiguration'
  };
  const GROUPS = {
    dashboard: 'COMMAND CENTER', live: 'COMMAND CENTER', alarms: 'COMMAND CENTER',
    incidents: 'SECURITY OPERATIONS', siem: 'SECURITY OPERATIONS', correlation: 'SECURITY OPERATIONS',
    queue: 'SECURITY OPERATIONS', intel: 'SECURITY OPERATIONS',
    network: 'SECURITY OPERATIONS', endpoints: 'SECURITY OPERATIONS', vulnerabilities: 'SECURITY OPERATIONS',
    soar: 'AUTOMATION', rules: 'AUTOMATION', playbooks: 'AUTOMATION',
    explorer: 'ANALYSE', analytics: 'ANALYSE', reports: 'ANALYSE', audit: 'ANALYSE',
    users: 'ADMINISTRATION', roles: 'ADMINISTRATION', permissions: 'ADMINISTRATION',
    policies: 'ADMINISTRATION', sessions: 'ADMINISTRATION', login_history: 'ADMINISTRATION',
    security_log: 'ADMINISTRATION', sources: 'ADMINISTRATION',
    integrations: 'ADMINISTRATION', config: 'ADMINISTRATION', profile: 'ACCOUNT'
  };

  function navigate(view, filters) {
    if (filters) S.filters = Object.assign({}, filters);
    if (location.hash === '#' + view) route();
    else location.hash = view;
  }

  async function route() {
    if (!S.user) return;
    const parts = (location.hash || '#dashboard').slice(1).split('/');
    const view = TITLES[parts[0]] ? parts[0] : 'dashboard';
    S.view = view;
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
      $('#main').innerHTML = errorState(e.message);
    }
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

  // ---------- ADMINISTRATION ----------

  VIEWS.sources = async function () {
    const d = await api('/api/admin/sources');
    $('#main').innerHTML = '<div class="view-head"><div><h1>Datenquellen</h1>' +
      '<div class="sub">Nicht konfigurierte Quellen werden klar gekennzeichnet – keine vorgetäuschten Verbindungen.</div></div></div>' +
      panel('Quellen', table([
        { t: 'Name', r: r => esc(r.name) }, { t: 'Typ', r: r => esc(r.type) },
        { t: 'Status', r: r => statusBadge(r.status) }, { t: 'Ereignisse', r: r => num(r.event_count) },
        { t: 'Letzte Übertragung', ts: true, r: r => short(r.last_success) },
        { t: 'Fehler', r: r => esc(r.last_error || '–') }, { t: 'Aktiv', r: r => r.enabled ? 'ja' : 'nein' },
        { t: 'Aktion', r: r => can('admin.sources') ?
          '<div class="row-actions"><button class="btn small" data-source-toggle="' + esc(r.id) + '" data-enabled="' + r.enabled + '">' +
          (r.enabled ? 'Deaktivieren' : 'Aktivieren') + '</button><button class="btn small" data-source-test="' + esc(r.id) + '">Test</button></div>' : '–' }
      ], d.items, { empty: 'Keine Datenquellen konfiguriert' }) +
        '<div class="notice info" style="margin-top:10px">Ingestion über <span class="mono">POST /api/ingest/token</span> mit ' +
        '<span class="mono">X-Ingest-Token</span>. Syslog-Listener über <span class="mono">SOC_SYSLOG_ENABLED=1</span> aktivierbar.</div>');
  };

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
    const btn = e.target.closest('[data-act]');
    if (btn) { await doAction(btn); return; }
    const mb = e.target.closest('[data-mact]');
    if (mb) { await doModalAction(mb); return; }
    const tab = e.target.closest('[data-tab]');
    if (tab) { renderIncidentTab(tab.dataset.tab); return; }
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
      S.timer = setTimeout(() => route(), 300);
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
    S.timer = setTimeout(() => route(), 40);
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
