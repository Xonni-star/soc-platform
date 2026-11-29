/* SOC Designsystem – wiederverwendbare, datengetriebene UI-Bausteine. */
window.SOCUI = (function () {
  'use strict';

  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const short = (v) => v ? String(v).replace('T', ' ').slice(0, 19) : '–';
  const num = (v) => (v == null || v === '' ? '–' : new Intl.NumberFormat('de-DE').format(v));

  const SEVERITY_CLASS = {
    critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info'
  };
  const STATUS_CLASS = {
    connected: 'low', online: 'low', ok: 'low', normal: 'low', executed: 'low',
    approved_manual: 'low', active: 'low', enabled: 'low',
    warning: 'high', degraded: 'high', stale: 'high', pending_approval: 'high',
    in_progress: 'medium', acknowledged: 'medium', assigned: 'medium',
    error: 'critical', critical: 'critical', denied: 'critical', quarantined: 'critical',
    new: 'new', demo: 'new', not_configured: '', disabled: '', unknown: '', info: ''
  };

  function sev(value) {
    const v = String(value || 'info').toLowerCase();
    return `<span class="badge ${SEVERITY_CLASS[v] || ''}">${esc(v)}</span>`;
  }

  function status(value) {
    const v = String(value || ' unbekannt').toLowerCase();
    return `<span class="badge ${STATUS_CLASS[v] || ''}">${esc(v.replaceAll('_', ' '))}</span>`;
  }

  function priority(value) {
    return sev(value || 'info');
  }

  function kpiCard(o) {
    const attrs = [
      o.nav ? `data-nav="${esc(o.nav)}"` : '',
      o.act ? `data-act="${esc(o.act)}"` : '',
      o.filterKey ? `data-filter-key="${esc(o.filterKey)}"` : '',
      o.filterValue !== undefined ? `data-filter-value="${esc(o.filterValue)}"` : '',
      o.title ? `title="${esc(o.title)}"` : ''
    ].filter(Boolean).join(' ');
    const tag = attrs ? 'button type="button"' : 'div';
    const indicator = o.status ? `<span class="kpi-dot ${esc(o.status)}"></span>` : '';
    const delta = o.delta ? `<span class="kpi-delta ${esc(o.deltaKind || '')}">${esc(o.delta)}</span>` : '';
    return `<${tag} class="kpi-card ${attrs ? 'interactive' : ''}" ${attrs}>` +
      `<div class="kpi-top"><span class="label">${indicator}${esc(o.label)}</span>${delta}</div>` +
      `<div class="value"${o.accent ? ` style="--accent:${esc(o.accent)}"` : ''}>${esc(o.value == null ? '–' : o.value)}</div>` +
      `<div class="foot">${o.foot || ''}</div>` +
      (o.spark ? `<div class="kpi-spark">${o.spark}</div>` : '') + `</${tag}>`;
  }

  function panel(title, body, headExtra = '') {
    return `<section class="panel"><div class="panel-head"><h2>${esc(title)}</h2>${headExtra}</div>${body}</section>`;
  }

  function table(cols, rows, opts = {}) {
    if (!rows || !rows.length) return empty(opts.empty || 'Keine Daten – keine verbundene Quelle oder keine Ereignisse');
    const head = cols.map((c) => {
      const cls = [c.num ? 'num' : '', c.ts ? 'ts' : ''].filter(Boolean).join(' ');
      const label = c.key ? `<button class="th-sort" data-sort="${esc(c.key)}" type="button">${esc(c.t)}` +
        `${opts.sortKey === c.key ? `<span class="sort-mark">${opts.sortDir === 'asc' ? '▲' : '▼'}</span>` : ''}</button>` : esc(c.t);
      return `<th${cls ? ` class="${cls}"` : ''}>${label}</th>`;
    }).join('');
    const body = rows.map((r, i) => '<tr' + (opts.rowAttr ? ` ${opts.rowAttr(r)}` : '') + '>' +
      cols.map((c) => {
        const cls = [c.num ? 'num' : '', c.ts ? 'ts' : ''].filter(Boolean).join(' ');
        return `<td${cls ? ` class="${cls}"` : ''}>${c.r(r, i) == null ? '' : c.r(r, i)}</td>`;
      }).join('') + '</tr>').join('');
    return `<div class="tblwrap${opts.compact ? ' compact' : ''}"><table><thead><tr>${head}</tr></thead>` +
      `<tbody>${body}</tbody></table></div>`;
  }

  function toolbar(filters, state = {}) {
    return `<div class="toolbar">${filters.map((f) => {
      const value = state[f.key] == null ? '' : String(state[f.key]);
      if (f.type === 'select') {
        return `<label class="field"><span>${esc(f.label || '')}</span><select data-filter="${esc(f.key)}">` +
          f.options.map((o) => `<option value="${esc(o[0])}"${value === String(o[0]) ? ' selected' : ''}>${esc(o[1])}</option>`).join('') +
          `</select></label>`;
      }
      return `<label class="field"><span>${esc(f.label || '')}</span><input type="${esc(f.type || 'search')}" ` +
        `data-filter="${esc(f.key)}" placeholder="${esc(f.placeholder || '')}" value="${esc(value)}"></label>`;
    }).join('')}<button class="btn small" type="button" data-act="refresh">Aktualisieren</button></div>`;
  }

  function empty(msg) {
    return `<div class="empty-state"><span class="empty-mark">–</span><span>${esc(msg)}</span></div>`;
  }

  function loading(msg = 'Daten werden geladen …') {
    return `<div class="loading-state"><span class="spinner"></span><span>${esc(msg)}</span></div>`;
  }

  function errorState(msg) {
    return `<div class="error-state"><b>Fehler beim Laden</b><span>${esc(msg || 'Unbekannter Fehler')}</span>` +
      `<button class="btn small" type="button" data-act="refresh">Erneut versuchen</button></div>`;
  }

  function breadcrumb(group, view, detail) {
    const parts = [`<span>${esc(group || 'COMMAND CENTER')}</span>`];
    if (view) parts.push(`<span class="crumb-sep">/</span><span>${esc(view)}</span>`);
    if (detail) parts.push(`<span class="crumb-sep">/</span><b>${esc(detail)}</b>`);
    return parts.join(' ');
  }

  function modalHead(title, sub = '') {
    return `<div class="modal-heading"><div><h2>${esc(title)}</h2>${sub ? `<p class="muted">${esc(sub)}</p>` : ''}</div>` +
      `<button class="btn ghost small modal-close" type="button" data-act="close-modal">Schließen</button></div>`;
  }

  function tabs(items, active) {
    return `<div class="tabs" id="inc-tabs" role="tablist">${items.map((t) =>
      `<button type="button" role="tab" data-tab="${esc(t)}" class="${t === active ? 'active' : ''}">${esc(t)}</button>`).join('')}</div>`;
  }

  function uptime(seconds) {
    const s = Math.max(0, Number(seconds) || 0);
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? `${d} T ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  }

  function trendDelta(points, label = 'zum Vortag') {
    if (!points || points.length < 2) return '';
    const current = Number(points[points.length - 1].count) || 0;
    const previous = Number(points[points.length - 2].count) || 0;
    const diff = current - previous;
    return `${diff >= 0 ? '+' : ''}${diff} ${label}`;
  }

  return {
    esc, short, num, sev, status, priority, kpiCard, panel, table, toolbar,
    empty, loading, errorState, breadcrumb, modalHead, tabs, uptime, trendDelta
  };
})();
