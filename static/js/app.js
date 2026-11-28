/* SecurityOps SOC – Frontend-Logik. Alle Daten kommen von der eigenen API. */
(function () {
  'use strict';
  const esc = v => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const $ = s => document.querySelector(s);
  const $$ = s => Array.from(document.querySelectorAll(s));
  const C = window.SOCCharts;
  const S = { token: localStorage.getItem('soc-token') || '', user: null, perms: [], view: 'dashboard',
              ws: null, feed: [], paused: false, filters: {}, timer: null };

  const can = p => S.perms.includes(p) || S.perms.includes('admin') === true && S.user && S.user.role === 'admin';
  const short = v => v ? String(v).replace('T', ' ').slice(0, 19) : '–';
  const sev = v => `<span class="badge ${esc(v || 'info')}">${esc(v || 'info')}</span>`;

  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (S.token) headers.Authorization = 'Bearer ' + S.token;
    if (opts.body && !(opts.body instanceof FormData)) headers['Content-Type'] = 'application/json';
    let res;
    try {
      res = await fetch(path, Object.assign({}, opts, { headers }));
    } catch (e) { throw new Error('Verbindung zur SOC-API nicht verfügbar'); }
    if (res.status === 401 && !path.endsWith('/auth/login')) { logout(); throw new Error('Sitzung abgelaufen'); }
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
    if (!res.ok) throw new Error((data && data.detail) || ('HTTP ' + res.status));
    return data;
  }

  async function download(path, filename) {
    try {
      const res = await fetch(path, { headers: S.token ? { Authorization: 'Bearer ' + S.token } : {} });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = href; a.download = filename || path.split('/').pop() || 'download';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(href), 2000);
    } catch (e) { toast('Download fehlgeschlagen: ' + e.message, 'err'); }
  }

  function toast(msg, kind = '') {
    const node = document.createElement('div');
    node.className = 'toast ' + kind;
    node.textContent = msg;
    $('#toast-root').appendChild(node);
    setTimeout(() => node.remove(), 4200);
  }

  function card(label, value, foot, accent) {
    return `<div class="card"${accent ? ` data-accent="${esc(accent)}"` : ''}><div class="label">${esc(label)}</div>` +
      `<div class="value">${esc(value == null ? '–' : value)}</div><div class="foot">${foot || ''}</div></div>`;
  }
  function empty(msg) { return `<div class="empty">${esc(msg)}</div>`; }
  function panel(title, body, headExtra = '') {
    return `<section class="panel"><div class="panel-head"><h2>${esc(title)}</h2>${headExtra}</div>${body}</section>`;
  }
  function table(cols, rows, opts = {}) {
    if (!rows || !rows.length) return empty(opts.empty || 'Keine Daten – keine verbundene Quelle oder keine Ereignisse');
    const head = cols.map(c => `<th${c.num ? ' class="num"' : ''}>${esc(c.t)}</th>`).join('');
    const body = rows.map((r, i) => '<tr>' + cols.map(c => `<td${c.num ? ' class="num"' : ''}${c.ts ? ' class="ts"' : ''}>${c.r(r, i) || ''}</td>`).join('') + '</tr>').join('');
    return `<div class="tblwrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }
  function toolbar(filters) {
    return `<div class="toolbar">${filters.map(f => {
      if (f.type === 'select') return `<select data-filter="${f.key}">${f.options.map(o =>
        `<option value="${esc(o[0])}"${String(S.filters[f.key] || '') === String(o[0]) ? ' selected' : ''}>${esc(o[1])}</option>`).join('')}</select>`;
      return `<input type="${f.type || 'text'}" data-filter="${f.key}" placeholder="${esc(f.label)}" value="${esc(S.filters[f.key] || '')}">`;
    }).join('')}<button class="btn small" data-act="refresh">Aktualisieren</button></div>`;
  }
  const QUERY_ALIASES = {
    status_filter:'status', inc_status:'status', inc_sev:'severity', inc_q:'q',
    audit_actor:'actor_filter', audit_action:'action', audit_entity:'entity',
  };
  function query(keys) {
    const p = new URLSearchParams();
    keys.forEach(k => { const v = S.filters[k]; if (v) p.set(QUERY_ALIASES[k] || k, v); });
    return p.toString();
  }
  function openModal(html) { $('#modal-box').innerHTML = html; $('#modal-root').classList.remove('hidden'); }
  function closeModal() { $('#modal-root').classList.add('hidden'); $('#modal-box').innerHTML = ''; }
  function modalHead(title) { return `<h2>${esc(title)}</h2><button class="btn ghost small modal-close" data-act="close-modal">Schließen</button>`; }

  async function login(form) {
    const fd = new FormData(form);
    try {
      const data = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({
        username: fd.get('username'), password: fd.get('password'), mfa_code: fd.get('mfa_code') || '' }) });
      S.token = data.token; localStorage.setItem('soc-token', data.token);
      S.user = data.user; S.perms = data.permissions;
      showShell(); await route(); connectWS();
    } catch (e) { $('#login-error').textContent = e.message; }
  }
  function logout() {
    if (S.token) api('/api/auth/logout', { method: 'POST' }).catch(() => {});
    S.token = ''; S.user = null; S.perms = []; localStorage.removeItem('soc-token');
    if (S.ws) S.ws.close();
    $('#app-shell').classList.add('hidden'); $('#login-screen').classList.remove('hidden');
  }
  function showShell() {
    $('#login-screen').classList.add('hidden'); $('#app-shell').classList.remove('hidden');
    $('#user-name').textContent = S.user.full_name || S.user.username;
    $('#user-role').textContent = S.user.role_label;
    const p = $('#pill-status'); p.textContent = 'SYSTEM ONLINE'; p.className = 'pill good';
  }

  function connectWS() {
    if (!S.token || S.ws) return;
    const proto = location.protocol === 'https:' ? 'wss' : 'ws';
    const ws = new WebSocket(`${proto}://${location.host}/ws/live?token=${encodeURIComponent(S.token)}`);
    S.ws = ws;
    ws.onmessage = e => {
      let msg; try { msg = JSON.parse(e.data); } catch (_) { return; }
      if (msg.kind === 'event') {
        S.feed.unshift(msg); S.feed = S.feed.slice(0, 60);
        if (S.view === 'live') renderLiveFeed();
        const n = $('#nav-alerts'); if (msg.alerts) n.textContent = String(Number(n.textContent) + msg.alerts);
      } else if (msg.kind === 'ping') {
        const el = $('#pill-status'); if (el) el.textContent = 'LIVE VERBUNDEN';
      }
    };
    ws.onclose = () => { S.ws = null; const el = $('#pill-status'); if (el) { el.textContent = 'WS GETRENNT'; el.className = 'pill bad'; } setTimeout(connectWS, 4000); };
    ws.onerror = () => ws.close();
  }

  const TITLES = {
    dashboard:'SOC Übersicht', live:'Live Monitoring', alarms:'Alarmzentrale', incidents:'Incident Management',
    siem:'SIEM', intel:'Threat Intelligence', network:'Network Security', endpoints:'Endpoint Security',
    vulnerabilities:'Vulnerability Management', soar:'SOAR', rules:'Automatisierungsregeln',
    playbooks:'Playbooks', explorer:'Event Explorer', analytics:'Security Analytics', reports:'Reports',
    audit:'Audit Trail', users:'SOC-Team', roles:'Rollen & Berechtigungen', sources:'Datenquellen',
    integrations:'Integrationen', config:'Systemkonfiguration'
  };

  async function route() {
    if (!S.user) return;
    const view = (location.hash || '#dashboard').slice(1).split('/')[0];
    S.view = TITLES[view] ? view : 'dashboard';
    $$('nav a').forEach(a => a.classList.toggle('active', a.dataset.view === S.view));
    $('#crumb').textContent = ({dashboard:'COMMAND CENTER',live:'COMMAND CENTER',alarms:'COMMAND CENTER',
      incidents:'SECURITY OPERATIONS',siem:'SECURITY OPERATIONS',intel:'SECURITY OPERATIONS',
      network:'SECURITY OPERATIONS',endpoints:'SECURITY OPERATIONS',vulnerabilities:'SECURITY OPERATIONS',
      soar:'AUTOMATION',rules:'AUTOMATION',playbooks:'AUTOMATION',explorer:'ANALYSE',analytics:'ANALYSE',
      reports:'ANALYSE',audit:'ANALYSE',users:'VERWALTUNG',roles:'VERWALTUNG',sources:'VERWALTUNG',
      integrations:'VERWALTUNG',config:'VERWALTUNG'})[S.view] || 'COMMAND CENTER';
    $('#view-title').textContent = TITLES[S.view];
    $('#main').innerHTML = '<div class="empty">Daten werden geladen …</div>';
    try { await VIEWS[S.view](); }
    catch (e) { $('#main').innerHTML = `<div class="notice">${esc(e.message)}</div>`; }
  }

  const VIEWS = {};

  // ---------- COMMAND CENTER ----------
  VIEWS.dashboard = async function () {
    const d = await api('/api/analytics/overview');
    const c = d.counts, m = d.metrics;
    const demoNotice = (c.demo_events || c.demo_alerts || c.demo_incidents)
      ? `<div class="notice">SYNTHETISCHE DEMODATEN aktiv: ${c.demo_events || 0} Ereignisse, ${c.demo_alerts || 0} Alarme, ${c.demo_incidents || 0} Incidents. ` +
        (can('admin.config') ? '<button class="btn small" data-act="clear-demo">Demodaten entfernen</button>' : '') + '</div>' : '';
    const srcPill = $('#pill-sources'); srcPill.textContent = `QUELLEN ${c.sources_connected}/${c.sources_total}`;
    srcPill.className = 'pill ' + (c.sources_connected ? 'good' : 'bad');
    $('#nav-alerts').textContent = String(c.new_alerts);
    $('#main').innerHTML = demoNotice +
      `<div class="view-head"><div><h1>SOC Lagebild</h1><div class="sub">Aktuelle Sicherheitslage aus Ereignissen, Alarmen und Incidents der eigenen Datenbank.</div></div><div class="spacer"></div>` +
      `<button class="btn" data-nav="explorer">Event Explorer</button><button class="btn primary" data-nav="incidents">Incident Management</button></div>` +
      `<div class="grid cards">` +
      card('Aktive Bedrohungen', c.active_threats, 'letzte 24 Stunden', 'var(--red)') +
      card('Offene Incidents', c.open_incidents, `${c.critical_incidents} kritisch`, 'var(--amber)') +
      card('Neue Alerts', c.new_alerts, 'Alarmzentrale', 'var(--purple)') +
      card('Security Events', c.events_30d, 'letzte 30 Tage', 'var(--cyan)') +
      card('Verbundene Quellen', `${c.sources_connected}/${c.sources_total}`, 'Datenquellen', 'var(--green)') +
      card('Endpoints', d.counts.endpoints, `${d.endpoints.online} online`, 'var(--blue)') +
      card('Offene Schwachstellen', c.vulnerabilities, 'risikobasiert priorisiert', 'var(--amber)') +
      card('SOAR freigabepflichtig', c.soar_pending, 'Wartet auf Freigabe', 'var(--red)') +
      `</div><div class="grid two" style="margin-top:14px">` +
      panel('Defense Posture', `<div class="donut-wrap">${C.gauge(Math.min(100, (c.critical_incidents * 20 + c.new_alerts * 4)), 100)}` +
        `<div><div class="detail-grid"><div class="detail-item"><span>MTTD</span><b>${m.mttd_minutes == null ? 'keine Daten' : m.mttd_minutes + ' min'}</b></div>` +
        `<div class="detail-item"><span>MTTR</span><b>${m.mttr_minutes == null ? 'keine Daten' : m.mttr_minutes + ' min'}</b></div>` +
        `<div class="detail-item"><span>Bestätigte Vorfälle</span><b>${m.confirmed}</b></div>` +
        `<div class="detail-item"><span>Erkennungsquote</span><b>${m.detection_rate}%</b></div></div></div></div>` +
        `<div class="tagline">${Object.entries(d.severity_events).map(([k, v]) => `<span class="badge ${k}">${k} ${v}</span>`).join('') || '<span class="dim">Keine Ereignisse</span>'}</div>`) +
      panel('Ereignisaufkommen / 14 Tage', C.line([{ label: 'Events', color: '#35d8ff', points: d.event_trend.map(x => ({ label: x.day, value: x.count })) }])) +
      `</div><div class="grid three" style="margin-top:14px">` +
      panel('Top Angreifer-IPs', C.bars((d.top_sources || []).map(x => ({ label: x.src_ip, value: x.n, color: x.worst === 'critical' ? '#ff4d6a' : '#35d8ff' })))) +
      panel('Angriffsmuster', C.bars((d.top_types || []).map(x => ({ label: x.event_type, value: x.n, color: '#a98bff' })))) +
      panel('Alarmverteilung', C.donut(Object.entries(d.severity_alerts).map(([k, v]) => ({ label: k, value: v })))) +
      `</div><div class="grid two" style="margin-top:14px">` +
      panel('Neueste Alarme', table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Schwere', r:r=>sev(r.severity) },
        { t:'Titel', r:r=>esc(r.title) }, { t:'Status', r:r=>`<span class="badge">${esc(r.status)}</span>` }], d.recent_alerts,
        { empty:'Keine Alarme – keine Erkennung ausgelöst' }) +
        '<div style="margin-top:10px"><button class="btn small" data-nav="alarms">Zur Alarmzentrale</button></div>') +
      panel('SOC-Team Aktivitäten', table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Benutzer', r:r=>esc(r.actor) },
        { t:'Aktion', r:r=>esc(r.action) }, { t:'Objekt', r:r=>esc(r.entity) }], d.team_activity,
        { empty:'Noch keine Benutzeraktivitäten protokolliert' })) + `</div>`;
  };

  VIEWS.live = async function () {
    const d = await api('/api/events?limit=60&demo=all');
    S.feed = d.items.map(x => ({ kind:'event', id:x.id, ts:x.ts, severity:x.severity, title:x.title,
      source:x.source, src_ip:x.src_ip, event_type:x.event_type, alerts:0, is_demo:x.is_demo }));
    $('#main').innerHTML = `<div class="view-head"><div><h1>Live Monitoring</h1>` +
      `<div class="sub">Echtzeit-Ereignisse aus der Event-Pipeline. <span id="live-state" class="live-indicator"></span> WebSocket verbunden.</div></div>` +
      `<div class="spacer"></div><button class="btn" data-act="toggle-live">${S.paused ? 'Fortsetzen' : 'Pause'}</button>` +
      `<button class="btn" data-act="refresh">Neu laden</button></div>` +
      panel('Ereignisstrom', `<div class="toolbar"><input data-filter="q" placeholder="Suche in Titel/IP …" value="${esc(S.filters.q || '')}">` +
        `<select data-filter="severity"><option value="">Alle Schweregrade</option>${['critical','high','medium','low','info'].map(x=>`<option${S.filters.severity===x?' selected':''}>${x}</option>`).join('')}</select>` +
        `<span class="pill" id="feed-count">${S.feed.length} Ereignisse im Puffer</span></div><div id="live-feed" class="live-feed"></div>`);
    renderLiveFeed();
  };
  function renderLiveFeed() {
    const node = $('#live-feed'); if (!node) return;
    const q = (S.filters.q || '').toLowerCase(), sevf = S.filters.severity || '';
    const rows = S.feed.filter(x => (!sevf || x.severity === sevf) &&
      (!q || (x.title + ' ' + x.src_ip + ' ' + x.source).toLowerCase().includes(q))).slice(0, 60);
    node.innerHTML = rows.length ? rows.map(x => `<div class="feed-row" data-event="${x.id}">` +
      `<span class="ts">${esc(short(x.ts))}</span>${sev(x.severity)}` +
      `<span class="msg" title="${esc(x.title)}">${esc(x.title)}${x.is_demo ? ' <span class="badge">DEMO</span>' : ''}</span>` +
      `<span class="dim">${esc(x.src_ip || x.source || '–')}</span></div>`).join('') : empty('Keine passenden Live-Ereignisse');
    const c = $('#feed-count'); if (c) c.textContent = rows.length + ' Ereignisse im Puffer';
  }

  VIEWS.alarms = async function () {
    S.filters = Object.assign({ status: 'new' }, S.filters);
    const d = await api('/api/alerts?' + query(['severity','status','q']));
    $('#main').innerHTML = `<div class="view-head"><div><h1>Alarmzentrale</h1><div class="sub">${d.total} Alarme aus regelbasierter Erkennung.</div></div></div>` +
      toolbar([{ key:'q', label:'Suche Alarm …' }, { key:'status', type:'select', options:[['','Alle Status'],['new','Neu'],['acknowledged','Bestätigt'],['in_progress','In Bearbeitung'],['resolved','Gelöst']] },
        { key:'severity', type:'select', options:[['','Alle Schweregrade'],['critical','Kritisch'],['high','Hoch'],['medium','Mittel'],['low','Niedrig']] }]) +
      panel('Security Alerts', table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'ID', r:r=>esc(r.alert_uid) },
        { t:'Schwere', r:r=>sev(r.severity) }, { t:'Titel', r:r=>esc(r.title) },
        { t:'Regel', r:r=>esc(r.rule_id) }, { t:'Status', r:r=>esc(r.status) },
        { t:'Zugewiesen', r:r=>esc(r.assignee || '–') },
        { t:'Aktion', r:r=> can('alerts.manage') ? `<div class="row-actions"><button class="btn small" data-alert-ack="${r.id}">Bestätigen</button>` +
          `<button class="btn small" data-alert-assign="${r.id}">Zuweisen</button><button class="btn small good" data-alert-resolve="${r.id}">Lösen</button></div>` : '–' }], d.items) +
        '<div class="muted" style="margin-top:8px">Alarme entstehen ausschließlich aus korrelierten Ereignissen und IoC-Treffern.</div>');
  };

  VIEWS.incidents = async function () {
    const d = await api('/api/incidents?' + query(['inc_status','inc_sev','inc_q']));
    $('#main').innerHTML = `<div class="view-head"><div><h1>Incident Management</h1><div class="sub">Vollständiger Lebenszyklus mit Status, Zuweisung, Beweisen und Abschlussbericht.</div></div>` +
      `<div class="spacer"></div>${can('incidents.create') ? '<button class="btn primary" data-act="new-incident">Neuer Incident</button>' : ''}</div>` +
      toolbar([{ key:'inc_q', label:'Suche Incident …' }, { key:'inc_status', type:'select', options:[['','Alle Status']].concat(d.statuses.map(x=>[x,x])) },
        { key:'inc_sev', type:'select', options:[['','Alle Schweregrade'],['critical','Kritisch'],['high','Hoch'],['medium','Mittel'],['low','Niedrig']] }]) +
      panel('Incidents', table([{ t:'ID', r:r=>esc(r.incident_uid) }, { t:'Erkannt', ts:true, r:r=>short(r.detected_at) },
        { t:'Schwere', r:r=>sev(r.severity) }, { t:'Titel', r:r=>`<a href="#incidents/${r.id}" data-incident="${r.id}">${esc(r.title)}</a>` },
        { t:'Status', r:r=>`<span class="badge new">${esc(r.status)}</span>` }, { t:'Analyst', r:r=>esc(r.assigned_to||'–') },
        { t:'Systeme', r:r=>esc(r.systems||'–') }], d.items));
  };

  async function incidentDetail(id) {
    try {
      const i = await api('/api/incidents/' + id);
      const detail = [['ID',i.incident_uid],['Status',i.status],['Schwere',i.severity],['Kategorie',i.category||'–'],
        ['Erkannt',short(i.detected_at)],['Analyst',i.assigned_to||'nicht zugewiesen'],['MTTD',i.detection_minutes==null?'–':i.detection_minutes+' min'],
        ['Betroffene Systeme',i.systems||'–'],['IP-Adressen',i.ips||'–']];
      openModal(modalHead('Incident ' + i.incident_uid) +
        `<h3>${esc(i.title)}</h3><p class="muted">${esc(i.description || 'Keine Beschreibung')}</p>` +
        `<div class="detail-grid">${detail.map(([k,v])=>`<div class="detail-item"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}</div>` +
        `<div class="tabs" id="inc-tabs">${['overview','events','comments','evidence','actions','escalation','report'].map(t=>
          `<button data-tab="${t}" class="${t==='overview'?'active':''}">${t}</button>`).join('')}</div><div id="inc-tab-body"></div>`);
      window.__incident = i;
      renderIncidentTab('overview');
    } catch (e) { toast(e.message, 'err'); }
  }
  function renderIncidentTab(tab) {
    const i = window.__incident; if (!i) return;
    $$('#inc-tabs button').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    const node = $('#inc-tab-body');
    if (tab === 'overview') {
      node.innerHTML = `<div class="grid two">` +
        panel('Status ändern', can('incidents.update') || can('incidents.resolve') || can('incidents.escalate') ?
          `<div class="form-grid"><div><label>Neuer Status</label><select id="inc-status">${['Neu','Triage','In Analyse','In Bearbeitung','Eskaliert','Eingedämmt','Gelöst','Geschlossen'].map(s=>`<option${s===i.status?' selected':''}>${s}</option>`).join('')}</select></div>` +
          `<div><label>Grund</label><input id="inc-status-reason" placeholder="Optional"></div></div>` +
          `<div style="margin-top:10px"><button class="btn primary" data-mact="inc-status">Status speichern</button></div>` : '<div class="empty">Keine Berechtigung</div>') +
        panel('Zuweisung', can('incidents.assign') ? `<div class="form-grid"><div><label>Analyst (MFA aktiviert)</label><input id="inc-assign-user" placeholder="benutzername"></div></div>` +
          `<div style="margin-top:10px"><button class="btn" data-mact="inc-assign">Zuweisen</button></div>` +
          `<div class="muted" style="margin-top:8px">Aktuell: ${esc(i.assigned_to || '–')}</div>` : '<div class="empty">Keine Berechtigung</div>') + `</div>`;
    } else if (tab === 'events') {
      node.innerHTML = table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Schwere', r:r=>sev(r.severity) },
        { t:'Typ', r:r=>esc(r.event_type) }, { t:'Quelle/IP', r:r=>esc(r.src_ip||r.source) },
        { t:'Beschreibung', r:r=>esc(r.title) }, { t:'MITRE', r:r=>esc(r.mitre||'–') }], i.events);
    } else if (tab === 'comments') {
      node.innerHTML = (can('incidents.update') ? `<div class="form-grid"><div><label>Neuer Kommentar</label><textarea id="inc-comment"></textarea></div></div>` +
        `<div style="margin-top:8px"><button class="btn" data-mact="inc-comment">Kommentar speichern</button></div>` : '') +
        table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Autor', r:r=>esc(r.author) }, { t:'Text', r:r=>esc(r.text) }], i.comments);
    } else if (tab === 'evidence') {
      node.innerHTML = (can('incidents.update') ? `<div class="form-grid"><div><label>Name</label><input id="ev-name" placeholder="z. B. Logauszug"></div>` +
        `<div><label>Inhalt</label><textarea id="ev-content"></textarea></div></div><div style="margin-top:8px"><button class="btn" data-mact="inc-evidence">Beweis hinzufügen</button></div>` : '') +
        table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Autor', r:r=>esc(r.author) }, { t:'Name', r:r=>esc(r.name) },
          { t:'Größe', r:r=>esc(r.size)+' B' },
          { t:'Aktion', r:r=>can('incidents.delete_evidence') ? `<button class="btn small danger" data-evidence-del="${r.id}">Löschen</button>` : '–' }], i.evidence);
    } else if (tab === 'actions') {
      node.innerHTML = (can('incidents.update') ? `<div class="form-grid"><div><label>Maßnahme</label><input id="act-name" placeholder="z. B. Passwort zurückgesetzt"></div>` +
        `<div><label>Ergebnis</label><input id="act-result" placeholder="Ergebnis"></div></div><div style="margin-top:8px"><button class="btn" data-mact="inc-action">Maßnahme dokumentieren</button></div>` : '') +
        table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Autor', r:r=>esc(r.author) }, { t:'Maßnahme', r:r=>esc(r.action) },
          { t:'Ergebnis', r:r=>esc(r.result||'–') }], i.actions);
    } else if (tab === 'escalation') {
      node.innerHTML = (can('incidents.escalate') ? `<div class="form-grid"><div><label>Eskalationsgrund</label><input id="esc-reason" placeholder="Grund"></div></div>` +
        `<div style="margin-top:8px"><button class="btn danger" data-mact="inc-escalate">Eskalieren</button></div>` : '') +
        table([{ t:'Zeit', ts:true, r:r=>short(r.ts) }, { t:'Von', r:r=>esc(r.from_status) }, { t:'Nach', r:r=>esc(r.to_status) },
          { t:'Grund', r:r=>esc(r.reason) }, { t:'Autor', r:r=>esc(r.author) }], i.escalations);
    } else {
      node.innerHTML = (can('incidents.resolve') ? `<div class="form-grid"><div><label>Abschlussbericht</label><textarea id="inc-report" style="min-height:160px">${esc(i.final_report||'')}</textarea></div></div>` +
        `<div style="margin-top:8px"><button class="btn primary" data-mact="inc-report">Bericht speichern</button></div>` : '<div class="empty">Keine Berechtigung zum Schreiben von Abschlussberichten</div>') +
        (i.final_report ? `<div class="panel" style="margin-top:10px"><h2>Gespeicherter Bericht</h2><pre class="mono" style="white-space:pre-wrap">${esc(i.final_report)}</pre></div>` : '');
    }
  }

  VIEWS.siem = async function () {
    const [d, det, ov] = await Promise.all([api('/api/events?limit=100&' +
      query(['q','severity','event_type','ip','demo'])),
      api('/api/analytics/detail'), api('/api/analytics/overview')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>SIEM</h1><div class="sub">Normalisierte Ereignisse, Erkennungsregeln und Korrelation aus einer Pipeline.</div></div></div>` +
      `<div class="grid two">` + panel('Ereignisvolumen / 14 Tage', C.line([{ label:'Events', color:'#4b8dff', points:ov.event_trend.map(x=>({label:x.day,value:x.count})) }])) +
      panel('Treffer der Erkennungsregeln', C.bars(det.detection_rules.map(x=>({label:x.name,value:x.hits,color:'#35d8ff'})))) + `</div>` +
      `<div style="margin-top:14px">` + panel('Ereignisexplorer', toolbar([{key:'q',label:'Volltextsuche …'},{key:'severity',type:'select',options:[['','Alle Schweregrade'],['critical','Kritisch'],['high','Hoch'],['medium','Mittel'],['low','Niedrig']]},
        {key:'event_type',label:'Ereignistyp'},{key:'ip',label:'IP-Adresse'},{key:'demo',type:'select',options:[['all','Alle Daten'],['only','Nur DEMO'],['live','Nur Live']]}] ) +
        table([{t:'Zeit',ts:true,r:r=>short(r.ts)},{t:'Schwere',r:r=>sev(r.severity)},{t:'Typ',r:r=>esc(r.event_type)},
          {t:'Quelle',r:r=>esc(r.source)},{t:'Src',r:r=>esc(r.src_ip||'–')},{t:'Ziel',r:r=>esc(r.dst_ip||'–')},
          {t:'Beschreibung',r:r=>esc(r.title)},
           {t:'Kennzeichnung',r:r=>r.is_demo?'<span class="badge">DEMODATEN</span>':'<span class="badge low">live</span>'},
           {t:'Rohdaten',r:r=>`<button class="btn small" data-event="${r.id}">Ansehen</button>`}], d.items)) + `</div>`;
  };

  VIEWS.explorer = VIEWS.siem;

  VIEWS.intel = async function () {
    const [iocs, feeds, actors, mitre, ints] = await Promise.all([
      api('/api/intel/iocs?limit=200'), api('/api/intel/feeds'), api('/api/intel/actors'), api('/api/intel/mitre'),
      can('admin.integrations') ? api('/api/admin/integrations') : Promise.resolve({ items:[] }) ]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Threat Intelligence</h1><div class="sub">IoCs, Feeds, Akteure und MITRE-Mapping. Externe Dienste nur bei getesteter Verbindung.</div></div></div>` +
      `<div class="grid three">` +
      panel('IoC hinzufügen', can('intel.write') ? `<div class="form-grid"><div><label>Typ</label><select id="ioc-type">${['ip','cidr','domain','url','hash','email'].map(x=>`<option>${x}</option>`).join('')}</select></div>` +
        `<div><label>Wert</label><input id="ioc-value" placeholder="Indikator"></div><div><label>Schwere</label><select id="ioc-sev"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select></div>` +
        `<div><label>Quelle</label><input id="ioc-source" placeholder="Quelle"></div></div><div style="margin-top:10px"><button class="btn primary" data-mact="ioc-add">IoC speichern</button></div>` : '<div class="empty">Keine Schreibberechtigung</div>') +
      panel('Reputation abfragen', can('intel.reputation') ? `<div class="form-grid"><div><label>IP-Adresse</label><input id="rep-ip" placeholder="1.2.3.4"></div></div>` +
        `<div style="margin-top:10px"><button class="btn" data-mact="reputation">Abfragen</button></div><div id="rep-result" class="muted" style="margin-top:10px"></div>` : '<div class="empty">Keine Berechtigung</div>') +
      panel('Integrationsstatus', table([{t:'Name',r:r=>esc(r.name)},{t:'Status',r:r=>`<span class="badge ${r.status==='connected'?'low':''}">${esc(r.status)}</span>`}], ints.items) +
        `<div class="muted" style="margin-top:8px">Nur erfolgreich getestete Integrationen liefern Reputationsdaten.</div>`) + `</div>` +
      `<div style="margin-top:14px">` + panel('Indicators of Compromise', table([{t:'Typ',r:r=>esc(r.type)},{t:'Wert',r:r=>esc(r.value)},
        {t:'Schwere',r:r=>sev(r.severity)},{t:'Quelle',r:r=>esc(r.source||'–')},{t:'Konfidenz',r:r=>esc(r.confidence)},
        {t:'Aktion',r:r=>can('intel.write')?`<button class="btn small danger" data-ioc-del="${r.id}">Deaktivieren</button>`:'–'}], iocs.items)) + `</div>` +
      `<div class="grid two" style="margin-top:14px">` +
      panel('Threat Feeds', table([{t:'Name',r:r=>esc(r.name)},{t:'Typ',r:r=>esc(r.type)},{t:'Status',r:r=>esc(r.status)},
        {t:'Indikatoren',r:r=>esc(r.count)},{t:'Aktion',r:r=>can('intel.write')?`<button class="btn small" data-feed-sync="${esc(r.id)}">Sync</button>`:'–'}], feeds.items) +
        (can('intel.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>Feed-ID</label><input id="feed-id" placeholder="mein-feed"></div><div><label>Name</label><input id="feed-name" placeholder="Feed Name"></div><div><label>URL</label><input id="feed-url" placeholder="https://…"></div></div><button class="btn small" data-mact="feed-add" style="margin-top:8px">Feed anlegen</button>` : '')) +
      panel('Bedrohungsakteure', table([{t:'Name',r:r=>esc(r.name)},{t:'Aliase',r:r=>esc(r.aliases||'–')},{t:'MITRE',r:r=>esc(r.mitre||'–')}], actors.items) +
        (can('intel.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>Akteur</label><input id="actor-name" placeholder="Name"></div><div><label>MITRE</label><input id="actor-mitre" placeholder="T1110"></div></div><button class="btn small" data-mact="actor-add" style="margin-top:8px">Akteur anlegen</button>` : '')) + `</div>` +
      `<div style="margin-top:14px">` + panel('MITRE ATT&amp;CK Techniken', table([{t:'Code',r:r=>esc(r.code)},{t:'Name',r:r=>esc(r.name)},
        {t:'Taktik',r:r=>esc(r.tactic)},{t:'Beschreibung',r:r=>esc(r.description)}], mitre.items)) + `</div>`;
  };

  VIEWS.network = async function () {
    const [dev, conn, topo, rules] = await Promise.all([
      api('/api/network/devices'), api('/api/network/connections?limit=200'), api('/api/network/topology'), api('/api/network/firewall/rules')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Network Security</h1><div class="sub">Geräte, Verbindungen und Firewall-Vorschläge aus erfassten Netzwerkereignissen.</div></div></div>` +
      `<div class="grid two">` + panel('Netzwerktopologie', `<svg class="topology" viewBox="0 0 800 400">` + topologySVG(topo) + `</svg>` +
        `<div class="muted">${esc(topo.note)}</div>`) +
      panel('Geräte', table([{t:'Name',r:r=>esc(r.name)},{t:'Typ',r:r=>esc(r.type)},{t:'IP',r:r=>esc(r.ip||'–')},
        {t:'Status',r:r=>esc(r.status)},{t:'Kritikalität',r:r=>esc(r.criticality)}], dev.items) +
        (can('network.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>ID</label><input id="dev-id" placeholder="gw-01"></div><div><label>Name</label><input id="dev-name" placeholder="Gateway"></div><div><label>Typ</label><select id="dev-type"><option>router</option><option>switch</option><option>firewall</option><option>server</option></select></div><div><label>IP</label><input id="dev-ip" placeholder="192.168.0.1"></div></div><button class="btn small" data-mact="dev-add" style="margin-top:8px">Gerät registrieren</button>` : '')) + `</div>` +
      `<div style="margin-top:14px">` + panel('Aktive / erfasste Verbindungen', table([{t:'Zeit',ts:true,r:r=>short(r.ts)},{t:'Quelle',r:r=>esc(r.src_ip)},
        {t:'Ziel',r:r=>esc(r.dst_ip)},{t:'Port',r:r=>esc(r.dst_port||'–')},{t:'Protokoll',r:r=>esc(r.protocol||'–')},
        {t:'Bytes',r:r=>esc(r.bytes)},{t:'Auffällig',r:r=>r.suspicious?'<span class="badge critical">ja</span>':'–'}], conn.items)) + `</div>` +
      `<div style="margin-top:14px">` + panel('Firewall-Regeln (Vorschläge – keine automatische Umsetzung)', table([{t:'Zeit',ts:true,r:r=>short(r.ts)},
        {t:'Richtung',r:r=>esc(r.direction)},{t:'Aktion',r:r=>esc(r.action)},{t:'Quelle',r:r=>esc(r.src)},{t:'Ziel',r:r=>esc(r.dst||'–')},
        {t:'Kommentar',r:r=>esc(r.comment||'–')},{t:'Freigabe',r:r=>r.applied?`<span class="ok">${esc(r.approved_by)}</span>`:'<span class="warn">ausstehend</span>'},
        {t:'Aktion',r:r=>can('admin.config')&&!r.applied?`<button class="btn small good" data-fw-apply="${r.id}">Freigeben</button>`:'–'}], rules.items) +
        (can('network.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>Quelle</label><input id="fw-src" placeholder="IP oder Netz"></div><div><label>Aktion</label><select id="fw-action"><option>deny</option><option>allow</option></select></div><div><label>Kommentar</label><input id="fw-comment" placeholder="Grund"></div></div><button class="btn small" data-mact="fw-add" style="margin-top:8px">Regel vorschlagen</button>` : '')) + `</div>`;
  };
  function topologySVG(topo) {
    const nodes = topo.nodes.slice(0, 14);
    if (!nodes.length) return '<text x="400" y="200" text-anchor="middle" fill="#5c7185">Keine registrierten Netzwerkgeräte</text>';
    const pos = nodes.map((n, i) => {
      const a = (i / nodes.length) * Math.PI * 2 - Math.PI / 2;
      return { ...n, x: 400 + Math.cos(a) * 190, y: 200 + Math.sin(a) * 140 };
    });
    const links = topo.links.filter(l => l.src_node && l.dst_node).slice(0, 20).map(l => {
      const a = pos.find(p => p.id === l.src_node), b = pos.find(p => p.id === l.dst_node);
      if (!a || !b) return '';
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${l.suspicious ? '#ff4d6a' : '#2a5267'}" stroke-width="${l.suspicious ? 2 : 1}"/>`;
    }).join('');
    const circles = pos.map(p => `<g><circle cx="${p.x}" cy="${p.y}" r="14" fill="#122a38" stroke="${p.status==='online'?'#3dfbc0':'#35d8ff'}"/>` +
      `<text x="${p.x}" y="${p.y + 3}" text-anchor="middle" fill="#dce7f2" font-size="9">${esc(p.name.slice(0,6))}</text>` +
      `<text x="${p.x}" y="${p.y + 26}" text-anchor="middle" fill="#5c7185" font-size="8">${esc(p.ip||'')}</text></g>`).join('');
    return links + circles;
  }

  VIEWS.endpoints = async function () {
    const d = await api('/api/endpoints');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Endpoint Security</h1><div class="sub">Registrierte Endgeräte mit Agent-Status, Betriebssystem und Incident-Zuordnung.</div></div></div>` +
      panel('Registrierte Endpoints', table([{t:'Name',r:r=>esc(r.name)},{t:'ID',r:r=>esc(r.id)},{t:'OS',r:r=>esc(r.os||'–')},
        {t:'IP',r:r=>esc(r.ip||'–')},{t:'Status',r:r=>esc(r.status)},{t:'Agent',r:r=>esc(r.agent_version||'–')},
        {t:'Ereignisse 24h',r:r=>esc(r.events_24h)},{t:'Incidents',r:r=>esc((r.incidents||[]).length)},
        {t:'Aktion',r:r=>`<button class="btn small" data-endpoint="${esc(r.id)}">Details</button>`}], d.items) +
        (can('endpoints.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>ID</label><input id="ep-id" placeholder="wk-01"></div><div><label>Name</label><input id="ep-name" placeholder="Workstation 01"></div><div><label>Betriebssystem</label><input id="ep-os" placeholder="Windows 11"></div><div><label>IP</label><input id="ep-ip" placeholder="192.168.0.50"></div><div><label>Agent-Version</label><input id="ep-agent" placeholder="1.0"></div></div><button class="btn small" data-mact="ep-add" style="margin-top:8px">Endpoint registrieren</button>` : ''));
  };

  VIEWS.vulnerabilities = async function () {
    const [d, st] = await Promise.all([api('/api/vulnerabilities'), api('/api/vulnerabilities/stats')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Vulnerability Management</h1><div class="sub">Priorisierung aus CVSS, Ausnutzbarkeit, Asset-Kritikalität und Threat-Intel-Treffern.</div></div></div>` +
      `<div class="grid cards">` + card('Offen',st.open,'ungeschlossen','var(--amber)') + card('Kritisch',st.critical,'sofortige Prüfung','var(--red)') +
      card('Überfällig',st.overdue,'Frist überschritten','var(--red)') + card('Gesamt',d.items.length,'Schwachstellen','var(--cyan)') + `</div>` +
      `<div style="margin-top:14px">` + panel('Risikobasierte Priorisierung', table([{t:'Risiko',r:r=>`<b class="${r.risk>500?'crit':r.risk>250?'warn':'ok'}">${esc(r.risk)}</b>`},
        {t:'CVE',r:r=>esc(r.cve)},{t:'Titel',r:r=>esc(r.title)},{t:'CVSS',r:r=>esc(r.cvss)},{t:'Ausnutzbar',r:r=>esc(r.exploitability)},
        {t:'Asset',r:r=>esc(r.asset_id||'–')},{t:'Patch',r:r=>esc(r.patch_status)},{t:'Frist',r:r=>esc(r.due_date||'–')},
        {t:'Verantwortlich',r:r=>esc(r.owner||'–')},
        {t:'Aktion',r:r=>can('vulns.write')?`<button class="btn small" data-mact="vuln-patch" data-id="${r.id}">Status</button>`:'–'}], d.items) +
        (can('vulns.write') ? `<div class="form-grid" style="margin-top:10px"><div><label>CVE</label><input id="vuln-cve" placeholder="CVE-2026-0001"></div><div><label>Titel</label><input id="vuln-title" placeholder="Schwachstelle"></div><div><label>CVSS</label><input id="vuln-cvss" type="number" step="0.1" value="7.5"></div><div><label>Asset-ID</label><input id="vuln-asset" placeholder="server-01"></div><div><label>Ausnutzbarkeit</label><select id="vuln-exploit"><option>unknown</option><option>local</option><option>known</option><option>public</option></select></div><div><label>Frist</label><input id="vuln-due" type="date"></div></div><button class="btn small" data-mact="vuln-add" style="margin-top:8px">Schwachstelle erfassen</button>` : '') + `</div>`);
  };

  VIEWS.soar = async function () {
    const [ex, st, rules] = await Promise.all([api('/api/soar/executions?limit=200'), api('/api/soar/stats'), api('/api/soar/rules')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>SOAR</h1><div class="sub">Automatisierte Reaktionen mit expliziter Freigabe für kritische Aktionen. Keine destruktiven Systemeingriffe ohne Operator.</div></div></div>` +
      `<div class="grid cards">` + card('Aktive Regeln',st.rules,'regelbasiert','var(--cyan)') + card('Ausgeführt',st.executed,'protokolliert','var(--green)') +
      card('Freigabe erforderlich',st.pending,'kritische Aktionen','var(--red)') + `</div>` +
      `<div style="margin-top:14px">` + panel('Automatisierungs-Executions', table([{t:'Zeit',ts:true,r:r=>short(r.ts)},{t:'Regel',r:r=>esc(r.rule_id)},
        {t:'Aktion',r:r=>esc(r.action)},{t:'Ziel',r:r=>esc(r.target||'–')},{t:'Status',r:r=>`<span class="badge ${r.status==='pending_approval'?'critical':r.status==='executed'?'low':''}">${esc(r.status)}</span>`},
        {t:'Detail',r:r=>esc(r.detail||'–')},
        {t:'Freigabe',r:r=>r.status==='pending_approval'&&can('soar.approve')?`<div class="row-actions"><button class="btn small good" data-soar-approve="${r.id}">Freigeben</button><button class="btn small danger" data-soar-deny="${r.id}">Ablehnen</button></div>`:'–'}], ex.items)) + `</div>` +
      `<div style="margin-top:14px">` + panel('Regeln', table([{t:'ID',r:r=>esc(r.id)},{t:'Name',r:r=>esc(r.name)},
        {t:'Aktiv',r:r=>r.enabled?'<span class="ok">ja</span>':'<span class="dim">nein</span>'},
        {t:'Trigger',r:r=>`<span class="mono dim">${esc(JSON.stringify(r.trigger).slice(0,90))}</span>`},
        {t:'Aktionen',r:r=>`<span class="mono dim">${esc(JSON.stringify(r.actions).slice(0,90))}</span>`}], rules.items)) + `</div>`;
  };

  VIEWS.rules = async function () {
    const [soarRules, det] = await Promise.all([api('/api/soar/rules'), api('/api/analytics/detail')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Automatisierungsregeln</h1><div class="sub">SOAR-Trigger und Aktionen := JSON-Konfiguration; Erkennungsregeln der Pipeline.</div></div>` +
      `${can('soar.write')?'<div class="spacer"></div><button class="btn primary" data-act="new-rule">Neue Regel</button>':''}</div>` +
      `<div class="grid two">` + panel('SOAR-Regeln', table([{t:'ID',r:r=>esc(r.id)},{t:'Name',r:r=>esc(r.name)},
        {t:'Aktiv',r:r=>r.enabled?'<span class="ok">ja</span>':'nein'},
        {t:'Aktion',r:r=>r.enabled&&can('soar.write')?`<button class="btn small" data-rule-toggle="${esc(r.id)}" data-enabled="${r.enabled}">${r.enabled?'Deaktivieren':'Aktivieren'}</button>`:'–'}], soarRules.items)) +
      panel('Erkennungsregeln', table([{t:'Regel',r:r=>esc(r.name)},{t:'Treffer',r:r=>esc(r.hits)},{t:'Beschreibung',r:r=>esc(r.description||'–')}], det.detection_rules)) + `</div>`;
  };

  VIEWS.playbooks = async function () {
    const [rules, ex] = await Promise.all([api('/api/soar/rules'), api('/api/soar/executions?status=pending_approval')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Playbooks</h1><div class="sub">Ablaufketten aus SOAR-Regeln. Kritische Schritte bleiben freigabepflichtig.</div></div></div>` +
      `<div class="grid cards">` + card('Playbooks',rules.items.length,'SOAR-Regeln','var(--cyan)') +
      card('Freigaben offen',ex.items.length,'manuelle Entscheidung','var(--red)') + `</div>` +
      `<div style="margin-top:14px">` + panel('Ablaufketten', rules.items.length ? rules.items.map(r =>
        `<div class="feed-row"><span class="badge ${r.enabled?'low':''}">${r.enabled?'AKTIV':'INAKTIV'}</span>` +
        `<b>${esc(r.name)}</b><span class="msg">${esc(JSON.stringify(r.actions))}</span><span class="dim">${esc(r.id)}</span></div>`).join('') : empty('Keine Playbooks konfiguriert')) + `</div>`;
  };

  VIEWS.analytics = async function () {
    const [ov, d] = await Promise.all([api('/api/analytics/overview'), api('/api/analytics/detail')]);
    $('#main').innerHTML = `<div class="view-head"><div><h1>Security Analytics</h1><div class="sub">Kennzahlen und Trends aus Ereignissen, Wartezeiten, Alarmen und Schwachstellen.</div></div></div>` +
      `<div class="grid cards">` + card('MTTD',ov.metrics.mttd_minutes==null?'–':ov.metrics.mttd_minutes+' min','Erkennung','var(--cyan)') +
      card('MTTR',ov.metrics.mttr_minutes==null?'–':ov.metrics.mttr_minutes+' min','Reaktion','var(--green)') +
      card('Erkennungsquote',ov.metrics.detection_rate+'%','Ereignisse mit Alarm','var(--purple)') +
      card('Bestätigte Vorfälle',ov.metrics.confirmed,'Incidents gesamt','var(--amber)') + `</div>` +
      `<div class="grid two" style="margin-top:14px">` +
      panel('Incident-Entwicklung', C.line([{label:'Incidents',color:'#ffc14d',points:ov.incident_trend.map(x=>({label:x.day,value:x.count}))}])) +
      panel('Alarmverlauf', C.line([{label:'Alarme',color:'#ff4d6a',points:ov.alert_trend.map(x=>({label:x.day,value:x.count}))}])) + `</div>` +
      `<div class="grid three" style="margin-top:14px">` +
      panel('Analysten-Auslastung', C.bars(d.workload.map(x=>({label:x.analyst,value:x.n,color:'#a98bff'})))) +
      panel('Häufigste Angriffsmuster', C.bars(d.top_attacks.map(x=>({label:x.event_type,value:x.n,color:'#ff4d6a'})))) +
      panel('Schwachstellenentwicklung', C.line([{label:'CVEs',color:'#ffc14d',points:d.vuln_trend.map(x=>({label:x.day,value:x.count}))}])) + `</div>` +
      `<div style="margin-top:14px">` + panel('Reaktionszeiten je Incident', table([{t:'ID',r:r=>esc(r.incident_uid)},{t:'Schwere',r:r=>sev(r.severity)},
        {t:'Dauer (min)',r:r=>esc(r.minutes)}], d.response)) + `</div>`;
  };

  VIEWS.reports = async function () {
    const ov = await api('/api/analytics/overview');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Reports</h1><div class="sub">Nachvollziehbare Exporte direkt aus der SOC-Datenbank.</div></div></div>` +
      `<div class="grid cards">` + card('Ereignisse',ov.counts.events_total,'im Archiv','var(--cyan)') +
      card('Incidents',ov.counts.incidents,'dokumentiert','var(--amber)') +
      card('Datenquellen',`${ov.counts.sources_connected}/${ov.counts.sources_total}`,'verbunden','var(--green)') + `</div>` +
      `<div class="grid two" style="margin-top:14px">` + panel('Lagebericht', `<p class="muted">PDF mit Kennzahlen, aktuellen Incidents, Alarmen und Datenquellenstatus.</p>` +
        `<a class="btn primary" href="/api/reports/situation.pdf" data-download="pdf">Lagebericht als PDF</a>`) +
      panel('CSV-Exporte', `<div class="row-actions">${['events','alerts','incidents','iocs','assets','vulnerabilities','audit'].map(k=>
        `<a class="btn" href="/api/reports/export/${k}.csv" data-download="csv">${k}.csv</a>`).join('')}</div>` +
        `<p class="muted" style="margin-top:10px">Exporte benötigen die Berechtigung <span class="mono">reports.export</span>.</p>`) + `</div>`;
  };

  VIEWS.audit = async function () {
    const [a, n] = await Promise.all([api('/api/audit?limit=300&' + query(['audit_actor','audit_action','audit_entity'])),
      api('/api/notifications')]);
    $('#main').innerHTML = `<div class="grid two">` +
      panel('Audit Trail', toolbar([{key:'audit_actor',label:'Benutzer'},{key:'audit_action',label:'Aktion'},{key:'audit_entity',label:'Objekt'}]) +
        table([{t:'Zeit',ts:true,r:r=>short(r.ts)},{t:'Benutzer',r:r=>esc(r.actor)},{t:'Aktion',r:r=>esc(r.action)},
          {t:'Objekt',r:r=>esc(r.entity)},{t:'ID',r:r=>esc(r.entity_id)},{t:'Detail',r:r=>esc(r.detail||'–')}], a.items)) +
      panel('Benachrichtigungen', table([{t:'Zeit',ts:true,r:r=>short(r.ts)},{t:'Empfänger',r:r=>esc(r.recipient)},
        {t:'Titel',r:r=>esc(r.title)},{t:'Inhalt',r:r=>esc(r.body)},{t:'Gelesen',r:r=>r.read_by_user?'ja':'nein'},
        {t:'Aktion',r:r=>r.read_by_user?'–':`<button class="btn small" data-notif-read="${r.id}">Gelesen</button>`}], n.items)) + `</div>`;
  };

  VIEWS.users = async function () {
    const d = await api('/api/admin/users');
    $('#main').innerHTML = `<div class="view-head"><div><h1>SOC-Team</h1><div class="sub">Benutzer, Rollen und MFA-Status. Zuweisungen berücksichtigen Rolle und MFA.</div></div>` +
      `${can('admin.users')?'<div class="spacer"></div><button class="btn primary" data-act="new-user">Benutzer anlegen</button>':''}</div>` +
      panel('Benutzer', table([{t:'Benutzername',r:r=>esc(r.username)},{t:'Name',r:r=>esc(r.full_name||'–')},
        {t:'Rolle',r:r=>esc(r.role_label)},{t:'MFA',r:r=>r.mfa_enabled?'<span class="ok">aktiv</span>':'<span class="warn">inaktiv</span>'},
        {t:'Aktiv',r:r=>r.active?'ja':'nein'},{t:'Fehlversuche',r:r=>esc(r.failed_logins)},
        {t:'Letzte Anmeldung',ts:true,r:r=>short(r.last_login)},
        {t:'Aktion',r:r=>can('admin.users')?`<button class="btn small" data-user-edit="${r.id}">Bearbeiten</button>`:'–'}], d.items));
  };

  VIEWS.roles = async function () {
    const d = await api('/api/admin/roles');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Rollen &amp; Berechtigungen</h1><div class="sub">Fein granulare Rechte je SOC-Rolle.</div></div></div>` +
      panel('Rollenmatrix', table([{t:'Rolle',r:r=>`<b>${esc(r.label)}</b>`},{t:'Schlüssel',r:r=>`<span class="mono">${esc(r.role)}</span>`},
        {t:'Berechtigungen',r:r=>r.permissions.map(p=>`<span class="badge">${esc(p)}</span>`).join(' ')}], d.items));
  };

  VIEWS.sources = async function () {
    const d = await api('/api/admin/sources');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Datenquellen</h1><div class="sub">Nicht konfigurierte Quellen werden klar gekennzeichnet – keine vorgetäuschten Verbindungen.</div></div></div>` +
      panel('Quellen', table([{t:'Name',r:r=>esc(r.name)},{t:'Typ',r:r=>esc(r.type)},
        {t:'Status',r:r=>`<span class="badge ${r.status==='connected'?'low':r.status==='demo'?'new':''}">${esc(r.status)}</span>`},
        {t:'Ereignisse',r:r=>esc(r.event_count)},{t:'Letzte Übertragung',ts:true,r:r=>short(r.last_success)},
        {t:'Fehler',r:r=>esc(r.last_error||'–')},{t:'Aktiv',r:r=>r.enabled?'ja':'nein'},
        {t:'Aktion',r:r=>can('admin.sources')?`<div class="row-actions"><button class="btn small" data-source-toggle="${esc(r.id)}" data-enabled="${r.enabled}">${r.enabled?'Deaktivieren':'Aktivieren'}</button><button class="btn small" data-source-test="${esc(r.id)}">Test</button></div>`:'–'}], d.items) +
        `<div class="notice info" style="margin-top:10px">Ingestion über <span class="mono">POST /api/ingest/token</span> mit <span class="mono">X-Ingest-Token</span>. ` +
        `Syslog-Listener über <span class="mono">SOC_SYSLOG_ENABLED=1</span> aktivierbar.</div>`);
  };

  VIEWS.integrations = async function () {
    const d = await api('/api/admin/integrations');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Integrationen</h1><div class="sub">Externe Dienste erst nach erfolgreichem Test als verbunden markiert. Secrets verschlüsselt gespeichert.</div></div></div>` +
      panel('Konfigurierte Integrationen', table([{t:'Name',r:r=>esc(r.name)},{t:'Typ',r:r=>esc(r.type)},
        {t:'Status',r:r=>`<span class="badge ${r.status==='connected'?'low':r.status==='error'?'critical':''}">${esc(r.status)}</span>`},
        {t:'Letzter Test',ts:true,r:r=>short(r.last_test)},{t:'Fehler',r:r=>esc(r.error||'–')},
        {t:'Konfiguration',r:r=>`<span class="mono dim">${esc(JSON.stringify(r.config).slice(0,100))}</span>`},
        {t:'Aktion',r:r=>can('admin.integrations')?`<div class="row-actions"><button class="btn small" data-int-config="${esc(r.id)}">Konfigurieren</button><button class="btn small" data-int-test="${esc(r.id)}">Testen</button></div>`:'–'}], d.items));
  };

  VIEWS.config = async function () {
    const d = await api('/api/admin/config');
    $('#main').innerHTML = `<div class="view-head"><div><h1>Systemkonfiguration</h1><div class="sub">Laufzeitparameter, gespeicherte Einstellungen und DEMO-Datenverwaltung.</div></div></div>` +
      `<div class="grid two">` + panel('Laufzeit', `<div class="detail-grid">${Object.entries(d.runtime).map(([k,v])=>
        `<div class="detail-item"><span>${esc(k)}</span><b>${esc(String(v))}</b></div>`).join('')}</div>`) +
      panel('Einstellungen', table([{t:'Schlüssel',r:r=>esc(r.key)},{t:'Wert',r:r=>esc(r.value)},{t:'Verschlüsselt',r:r=>r.encrypted?'ja':'nein'},
        {t:'Geändert',ts:true,r:r=>short(r.updated_at)}], d.items) +
        (can('admin.config') ? `<div class="form-grid" style="margin-top:10px"><div><label>Schlüssel</label><input id="cfg-key" placeholder="z. B. org.name"></div><div><label>Wert</label><input id="cfg-value" placeholder="Wert"></div></div>` +
        `<div class="row-actions" style="margin-top:8px"><button class="btn small" data-mact="cfg-save">Speichern</button><button class="btn small danger" data-act="seed-demo">Demodaten laden</button><button class="btn small" data-act="clear-demo">Demodaten entfernen</button></div>` : '')) + `</div>`;
  };

  // ---------- Globale Aktionen ----------
  async function doAction(btn) {
    const act = btn.dataset.act;
    if (act === 'close-modal') return closeModal();
    if (act === 'refresh') return route();
    if (act === 'toggle-live') { S.paused = !S.paused; btn.textContent = S.paused ? 'Fortsetzen' : 'Pause'; return; }
    if (act === 'clear-demo') { if (!confirm('Alle als DEMO gekennzeichneten Daten entfernen?')) return;
      await api('/api/admin/demo/clear', {method:'POST'}); toast('Demodaten entfernt','ok'); return route(); }
    if (act === 'seed-demo') { await api('/api/admin/demo/seed', {method:'POST'}); toast('Demodaten erzeugt (gekennzeichnet)','warn'); return route(); }
    if (act === 'new-incident') return openModal(modalHead('Neuer Incident') + `<div class="form-grid">` +
      `<div><label>Titel</label><input id="ni-title" placeholder="Kurztitel"></div><div><label>Schwere</label><select id="ni-sev"><option>low</option><option selected>medium</option><option>high</option><option>critical</option></select></div>` +
      `<div><label>Kategorie</label><input id="ni-cat" placeholder="z. B. Authentication"></div><div><label>Systeme</label><input id="ni-systems" placeholder="HOST-01"></div>` +
      `<div><label>IP-Adressen</label><input id="ni-ips" placeholder="1.2.3.4"></div><div><label>Beschreibung</label><textarea id="ni-desc"></textarea></div></div>` +
      `<div style="margin-top:12px"><button class="btn primary" data-mact="ni-save">Incident anlegen</button></div>`);
    if (act === 'new-user') return openModal(modalHead('Benutzer anlegen') + `<div class="form-grid">` +
      `<div><label>Benutzername</label><input id="nu-user"></div><div><label>Passwort (min. 12)</label><input id="nu-pass" type="password"></div>` +
      `<div><label>Rolle</label><select id="nu-role">${['analyst_l1','analyst_l2','analyst_l3','soc_manager','auditor','read_only','admin'].map(r=>`<option>${r}</option>`).join('')}</select></div>` +
      `<div><label>Name</label><input id="nu-name"></div><div><label>E-Mail</label><input id="nu-mail" type="email"></div></div>` +
      `<div style="margin-top:12px"><button class="btn primary" data-mact="nu-save">Benutzer anlegen</button></div>`);
    if (act === 'new-rule') return openModal(modalHead('Neue SOAR-Regel') + `<div class="form-grid">` +
      `<div><label>ID</label><input id="nr-id" placeholder="rule-id"></div><div><label>Name</label><input id="nr-name"></div>` +
      `<div><label>Trigger (JSON)</label><textarea id="nr-trigger">{"severity":["high"],"min_count":3,"window_seconds":300}</textarea></div>` +
      `<div><label>Aktionen (JSON)</label><textarea id="nr-actions">[{"type":"notify","target":"soc-manager"}]</textarea></div></div>` +
      `<div style="margin-top:12px"><button class="btn primary" data-mact="nr-save">Regel speichern</button></div>`);
  }

  async function doModalAction(btn) {
    const act = btn.dataset.mact;
    const inc = window.__incident;
    const val = id => { const e = document.getElementById(id); return e ? e.value.trim() : ''; };
    try {
      if (act === 'inc-status') { await api(`/api/incidents/${inc.id}/status`, {method:'POST',body:JSON.stringify({status:val('inc-status'),reason:val('inc-status-reason')})}); toast('Status gespeichert','ok'); }
      else if (act === 'inc-assign') { await api(`/api/incidents/${inc.id}/assign`, {method:'POST',body:JSON.stringify({username:val('inc-assign-user')})}); toast('Zugewiesen','ok'); }
      else if (act === 'inc-comment') { await api(`/api/incidents/${inc.id}/comments`, {method:'POST',body:JSON.stringify({text:val('inc-comment')})}); toast('Kommentar gespeichert','ok'); }
      else if (act === 'inc-evidence') { await api(`/api/incidents/${inc.id}/evidence`, {method:'POST',body:JSON.stringify({name:val('ev-name'),content:val('ev-content')})}); toast('Beweis gespeichert','ok'); }
      else if (act === 'inc-action') { await api(`/api/incidents/${inc.id}/actions`, {method:'POST',body:JSON.stringify({action:val('act-name'),result:val('act-result')})}); toast('Maßnahme dokumentiert','ok'); }
      else if (act === 'inc-escalate') { await api(`/api/incidents/${inc.id}/escalate`, {method:'POST',body:JSON.stringify({text:val('esc-reason')})}); toast('Eskaliert','warn'); }
      else if (act === 'inc-report') { await api(`/api/incidents/${inc.id}/report`, {method:'PUT',body:JSON.stringify({final_report:val('inc-report')})}); toast('Bericht gespeichert','ok'); }
      else if (act === 'ioc-add') { await api('/api/intel/iocs', {method:'POST',body:JSON.stringify({type:val('ioc-type'),value:val('ioc-value'),severity:val('ioc-sev'),source:val('ioc-source')})}); toast('IoC gespeichert','ok'); }
      else if (act === 'reputation') { const r = await api('/api/intel/reputation', {method:'POST',body:JSON.stringify({ip:val('rep-ip')})});
        $('#rep-result').textContent = r.connected ? `${r.provider}: ${JSON.stringify(r)}` : (r.message || 'Keine Verbindung'); }
      else if (act === 'feed-add') { await api('/api/intel/feeds', {method:'POST',body:JSON.stringify({id:val('feed-id'),name:val('feed-name'),url:val('feed-url'),type:'json'})}); toast('Feed angelegt','ok'); }
      else if (act === 'actor-add') { await api('/api/intel/actors', {method:'POST',body:JSON.stringify({name:val('actor-name'),mitre:val('actor-mitre')})}); toast('Akteur angelegt','ok'); }
      else if (act === 'dev-add') { await api('/api/network/devices', {method:'POST',body:JSON.stringify({id:val('dev-id'),name:val('dev-name'),type:val('dev-type'),ip:val('dev-ip')})}); toast('Gerät registriert','ok'); }
      else if (act === 'fw-add') { await api('/api/network/firewall/rules', {method:'POST',body:JSON.stringify({src:val('fw-src'),action:val('fw-action'),comment:val('fw-comment')})}); toast('Regel vorgeschlagen – Freigabe erforderlich','warn'); }
      else if (act === 'ep-add') { await api('/api/endpoints', {method:'POST',body:JSON.stringify({id:val('ep-id'),name:val('ep-name'),os:val('ep-os'),ip:val('ep-ip'),agent_version:val('ep-agent')})}); toast('Endpoint registriert','ok'); }
      else if (act === 'vuln-add') { await api('/api/vulnerabilities', {method:'POST',body:JSON.stringify({cve:val('vuln-cve'),title:val('vuln-title'),cvss:Number(val('vuln-cvss')||0),asset_id:val('vuln-asset'),exploitability:val('vuln-exploit'),due_date:val('vuln-due')})}); toast('Schwachstelle erfasst','ok'); }
      else if (act === 'vuln-patch') { const s = prompt('Neuer Patch-Status (open/in_progress/patched/closed):','in_progress'); if (s) { await api('/api/vulnerabilities/'+encodeURIComponent(btn.dataset.id),{method:'PUT',body:JSON.stringify({patch_status:s})}); toast('Status aktualisiert','ok'); } }
      else if (act === 'cfg-save') { await api('/api/admin/config/'+encodeURIComponent(val('cfg-key')),{method:'PUT',body:JSON.stringify({value:val('cfg-value')})}); toast('Einstellung gespeichert','ok'); }
      else if (act === 'ue-save') { await api('/api/admin/users/'+encodeURIComponent(btn.dataset.id), {method:'PUT',
        body:JSON.stringify({role:val('ue-role'), full_name:val('ue-name'), email:val('ue-mail'), active:val('ue-active') === '1'})});
        closeModal(); toast('Benutzer aktualisiert','ok'); }
      else if (act === 'ue-unlock') { await api('/api/admin/users/'+encodeURIComponent(btn.dataset.id), {method:'PUT',
        body:JSON.stringify({unlock:true})}); toast('Konto entsperrt','ok'); }
      else if (act === 'ni-save') { await api('/api/incidents',{method:'POST',body:JSON.stringify({title:val('ni-title'),severity:val('ni-sev'),category:val('ni-cat'),systems:val('ni-systems'),ips:val('ni-ips'),description:val('ni-desc')})}); closeModal(); toast('Incident angelegt','ok'); }
      else if (act === 'nu-save') { await api('/api/admin/users',{method:'POST',body:JSON.stringify({username:val('nu-user'),password:val('nu-pass'),role:val('nu-role'),full_name:val('nu-name'),email:val('nu-mail')})}); closeModal(); toast('Benutzer angelegt','ok'); }
      else if (act === 'nr-save') { await api('/api/soar/rules',{method:'POST',body:JSON.stringify({id:val('nr-id'),name:val('nr-name'),trigger:JSON.parse(val('nr-trigger')),actions:JSON.parse(val('nr-actions'))})}); closeModal(); toast('Regel gespeichert','ok'); }
      else if (act.startsWith('tab-')) return;
      else return;
      if (act.startsWith('inc-') && inc) { const fresh = await api('/api/incidents/'+inc.id); window.__incident = fresh;
        const active = $('#inc-tabs button.active'); renderIncidentTab(active ? active.dataset.tab : 'overview'); }
      route();
    } catch (e) { toast(e.message,'err'); }
  }

  document.addEventListener('click', async e => {
    const dl = e.target.closest('[data-download]'); if (dl) { e.preventDefault();
      const name = dl.textContent.trim().replace(/\.csv$/, '') + (dl.dataset.download === 'pdf' ? '.pdf' : '.csv');
      await download(dl.getAttribute('href'), name); return; }
    const nav = e.target.closest('[data-nav]'); if (nav) { location.hash = nav.dataset.nav; return; }
    const btn = e.target.closest('[data-act]'); if (btn) { await doAction(btn); return; }
    const mb = e.target.closest('[data-mact]'); if (mb) { await doModalAction(mb); return; }
    const tab = e.target.closest('[data-tab]'); if (tab) { renderIncidentTab(tab.dataset.tab); return; }
    const inc = e.target.closest('[data-incident]'); if (inc) { e.preventDefault(); incidentDetail(inc.dataset.incident); return; }
    const ev = e.target.closest('[data-event]'); if (ev) { try { const d = await api('/api/events/'+ev.dataset.event);
      openModal(modalHead('Ereignis '+d.event_uid) + `<div class="detail-grid">` +
      [['Zeit',short(d.ts)],['Schwere',d.severity],['Typ',d.event_type],['Quelle',d.source],['Src-IP',d.src_ip||'–'],
       ['Ziel-IP',d.dst_ip||'–'],['Port',d.dst_port||'–'],['MITRE',d.mitre||'–'],['Status',d.status],['DEMO',d.is_demo?'JA':'nein']]
      .map(([k,v])=>`<div class="detail-item"><span>${k}</span><b>${esc(v)}</b></div>`).join('') + `</div>` +
      `<h3 style="margin-top:12px">${esc(d.title)}</h3><p class="muted">${esc(d.description)}</p>` +
      `<pre class="mono" style="white-space:pre-wrap;background:#0b141c;padding:10px;border-radius:6px">${esc(d.raw)}</pre>` +
      (can('events.ack')&&d.status!=='acknowledged'?`<button class="btn" data-ack-event="${d.id}">Bestätigen</button>`:''));
      } catch(err){toast(err.message,'err');} return; }
    const ackE = e.target.closest('[data-ack-event]'); if (ackE) { await api('/api/events/'+ackE.dataset.ackEvent+'/ack',{method:'POST'}); closeModal(); toast('Ereignis bestätigt','ok'); route(); return; }
    const aAck = e.target.closest('[data-alert-ack]'); if (aAck) { await api('/api/alerts/'+aAck.dataset.alertAck+'/ack',{method:'POST'}); toast('Alarm bestätigt','ok'); route(); return; }
    const aRes = e.target.closest('[data-alert-resolve]'); if (aRes) { await api('/api/alerts/'+aRes.dataset.alertResolve+'/resolve',{method:'POST'}); toast('Alarm gelöst','ok'); route(); return; }
    const aAss = e.target.closest('[data-alert-assign]'); if (aAss) { const u = prompt('Analyst (Benutzername):'); if (u) { await api('/api/alerts/'+aAss.dataset.alertAssign+'/assign',{method:'POST',body:JSON.stringify({assignee:u})}); toast('Zugewiesen','ok'); route(); } return; }
    const iocD = e.target.closest('[data-ioc-del]'); if (iocD) { await api('/api/intel/iocs/'+iocD.dataset.iocDel,{method:'DELETE'}); toast('IoC deaktiviert','ok'); route(); return; }
    const feedS = e.target.closest('[data-feed-sync]'); if (feedS) { const r = await api('/api/intel/feeds/'+encodeURIComponent(feedS.dataset.feedSync)+'/sync',{method:'POST'}); toast(r.message,r.ok?'ok':'err'); route(); return; }
    const fwA = e.target.closest('[data-fw-apply]'); if (fwA) { if(!confirm('Freigabe für diese Firewall-Regel erteilen? Es wird keine externe Firewall verändert.')) return; await api('/api/network/firewall/rules/'+fwA.dataset.fwApply+'/apply',{method:'POST'}); toast('Freigabe protokolliert','ok'); route(); return; }
    const sT = e.target.closest('[data-source-toggle]'); if (sT) { await api('/api/admin/sources/'+encodeURIComponent(sT.dataset.sourceToggle),{method:'PUT',body:JSON.stringify({enabled:!(sT.dataset.enabled==='1'||sT.dataset.enabled==='true')})}); toast('Quelle aktualisiert','ok'); route(); return; }
    const sTest = e.target.closest('[data-source-test]'); if (sTest) { const r=await api('/api/admin/sources/'+encodeURIComponent(sTest.dataset.sourceTest)+'/test',{method:'POST'}); toast(r.message,r.ok?'ok':'warn'); return; }
    const iC = e.target.closest('[data-int-config]'); if (iC) { const id=iC.dataset.intConfig;
      openModal(modalHead('Integration ' + id) + `<div class="form-grid"><div><label>URL</label><input id="int-url" placeholder="https://…"></div><div><label>API-Key / Token</label><input id="int-key" type="password"></div><div><label>Username (optional)</label><input id="int-user"></div><div><label>Passwort (optional)</label><input id="int-pass" type="password"></div></div>` +
      `<div style="margin-top:12px"><button class="btn primary" data-mact="int-save" data-id="${esc(id)}">Speichern</button></div>`); return; }
    const iTest = e.target.closest('[data-int-test]'); if (iTest) { const r=await api('/api/admin/integrations/'+encodeURIComponent(iTest.dataset.intTest)+'/test',{method:'POST'}); toast(r.message,r.ok?'ok':'err'); route(); return; }
    const uE = e.target.closest('[data-user-edit]'); if (uE) {
      const [d, r] = await Promise.all([api('/api/admin/users'), api('/api/admin/roles')]);
      const u = d.items.find(x => String(x.id) === uE.dataset.userEdit);
      if (!u) return;
      openModal(modalHead('Benutzer ' + u.username) + `<div class="form-grid">` +
        `<div><label>Rolle</label><select id="ue-role">${r.items.map(x =>
          `<option value="${esc(x.role)}"${x.role === u.role ? ' selected' : ''}>${esc(x.label)}</option>`).join('')}</select></div>` +
        `<div><label>Name</label><input id="ue-name" value="${esc(u.full_name || '')}"></div>` +
        `<div><label>E-Mail</label><input id="ue-mail" value="${esc(u.email || '')}"></div>` +
        `<div><label>Aktiv</label><select id="ue-active"><option value="1"${u.active ? ' selected' : ''}>ja</option><option value="0"${!u.active ? ' selected' : ''}>nein</option></select></div>` +
        `<div><label>MFA</label><span class="badge ${u.mfa_enabled ? 'low' : ''}">${u.mfa_enabled ? 'aktiv' : 'inaktiv'}</span></div>` +
        `<div><label>Sperre</label><button class="btn small" data-mact="ue-unlock" data-id="${u.id}">Entsperren</button></div></div>` +
        `<div style="margin-top:12px"><button class="btn primary" data-mact="ue-save" data-id="${u.id}">Änderungen speichern</button></div>`);
      return;
    }
    const rT = e.target.closest('[data-rule-toggle]'); if (rT) { await api('/api/soar/rules/'+encodeURIComponent(rT.dataset.ruleToggle)+'/enabled',{method:'PUT',body:JSON.stringify({enabled:!(rT.dataset.enabled==='1'||rT.dataset.enabled==='true')})}); toast('Regel aktualisiert','ok'); route(); return; }
    const sA = e.target.closest('[data-soar-approve]'); if (sA) { await api('/api/soar/executions/'+sA.dataset.soarApprove+'/approve',{method:'POST',body:JSON.stringify({reason:'Freigabe über SOC-UI'})}); toast('Freigabe erteilt – keine Systemänderung ausgeführt','warn'); route(); return; }
    const sD = e.target.closest('[data-soar-deny]'); if (sD) { await api('/api/soar/executions/'+sD.dataset.soarDeny+'/deny',{method:'POST',body:JSON.stringify({reason:'Abgelehnt über SOC-UI'})}); toast('Aktion abgelehnt','ok'); route(); return; }
    const eD = e.target.closest('[data-endpoint]'); if (eD) { const d=await api('/api/endpoints'); const ep=d.items.find(x=>x.id===eD.dataset.endpoint);
      openModal(modalHead('Endpoint '+ep.name) + `<div class="detail-grid">${[['ID',ep.id],['OS',ep.os||'–'],['IP',ep.ip||'–'],['Status',ep.status],['Agent',ep.agent_version||'–'],['Ereignisse 24h',ep.events_24h]].map(([k,v])=>`<div class="detail-item"><span>${k}</span><b>${esc(v)}</b></div>`).join('')}</div>` +
      (can('endpoints.write') ? `<div style="margin-top:12px"><label>Status</label><select id="ep-status"><option>online</option><option>offline</option><option>quarantined</option><option>unknown</option></select><button class="btn" data-mact="ep-status" data-id="${esc(ep.id)}" style="margin-left:8px">Speichern</button></div>` : '')); return; }
    const evD = e.target.closest('[data-evidence-del]'); if (evD && window.__incident) { await api('/api/incidents/'+window.__incident.id+'/evidence/'+evD.dataset.evidenceDel,{method:'DELETE'}); toast('Beweis gelöscht','ok'); const fresh=await api('/api/incidents/'+window.__incident.id); window.__incident=fresh; renderIncidentTab('evidence'); return; }
    const nR = e.target.closest('[data-notif-read]'); if (nR) { await api('/api/notifications/'+nR.dataset.notifRead+'/read',{method:'POST'}); route(); return; }
    if (e.target.closest('.modal-backdrop')) closeModal();
  });

  // Nachgelagerte Modul-Aktionen, die im zentralen Handler ergänzt werden
  document.addEventListener('click', async e => {
    const b = e.target.closest('[data-mact="int-save"],[data-mact="ep-status"]');
    if (!b) return;
    const act = b.dataset.mact, val = id => { const x=document.getElementById(id); return x?x.value.trim():''; };
    try {
      if (act === 'int-save') { const payload={}; if(val('int-url'))payload.url=val('int-url'); if(val('int-key'))payload.api_key=val('int-key'); if(val('int-user'))payload.username=val('int-user'); if(val('int-pass'))payload.password=val('int-pass');
        const r=await api('/api/admin/integrations/'+encodeURIComponent(b.dataset.id),{method:'PUT',body:JSON.stringify(payload)}); toast(r.message,'ok'); }
      if (act === 'ep-status') { await api('/api/endpoints/'+encodeURIComponent(b.dataset.id),{method:'PUT',body:JSON.stringify({status:val('ep-status')})}); toast('Endpoint-Status aktualisiert','ok'); closeModal(); route(); }
    } catch(err){ toast(err.message,'err'); }
  });

  document.addEventListener('input', e => {
    const f = e.target.closest('[data-filter]'); if (!f) return;
    S.filters[f.dataset.filter] = f.value;
    if (S.view === 'live') return renderLiveFeed();
    clearTimeout(S.timer); S.timer = setTimeout(() => route(), 280);
  });
  document.addEventListener('change', e => {
    const f = e.target.closest('[data-filter]'); if (!f) return;
    S.filters[f.dataset.filter] = f.value; route();
  });
  window.addEventListener('hashchange', route);
  $('#login-form').addEventListener('submit', e => { e.preventDefault(); login(e.target); });
  $('#logout-btn').addEventListener('click', logout);
  $('#menu-toggle').addEventListener('click', () => $('#sidebar').classList.toggle('open'));
  $('#notif-btn').addEventListener('click', () => { location.hash = 'audit'; });

  if (S.token) {
    api('/api/auth/me').then(u => { S.user = u; S.perms = u.permissions || []; showShell(); route(); connectWS(); })
      .catch(() => logout());
  }
})();
