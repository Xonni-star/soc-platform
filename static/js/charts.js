/* Kleine, abhängigkeitsfreie SVG-Charts für das SOC. */
window.SOCCharts = (function () {
  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const colors = ['#35d8ff', '#ff4d6a', '#ffc14d', '#3dfbc0', '#a98bff', '#4b8dff'];

  function line(series, opts = {}) {
    const width = opts.width || 640, height = opts.height || 190, pad = 28;
    const labels = (series[0] && series[0].points) ? series[0].points.map(p => p.label) : [];
    const all = series.flatMap(s => s.points.map(p => Number(p.value) || 0));
    const max = Math.max(1, ...all);
    const n = Math.max(1, labels.length);
    const x = i => pad + (i / Math.max(1, n - 1)) * (width - pad * 2);
    const y = v => height - pad - (v / max) * (height - pad * 2);
    let grid = '';
    for (let i = 0; i <= 4; i++) {
      const gy = pad + i * (height - pad * 2) / 4;
      grid += `<line x1="${pad}" y1="${gy}" x2="${width - pad}" y2="${gy}" stroke="#1d2c39" stroke-dasharray="2 4"/>`;
      grid += `<text x="2" y="${gy + 3}" fill="#647b8e" font-size="9">${Math.round(max * (4 - i) / 4)}</text>`;
    }
    let paths = '';
    series.forEach((s, si) => {
      const pts = s.points.map((p, i) => `${x(i).toFixed(1)},${y(Number(p.value) || 0).toFixed(1)}`).join(' ');
      const color = s.color || colors[si % colors.length];
      paths += `<polyline points="${pts}" fill="none" stroke="${color}" stroke-width="2" stroke-linejoin="round"/>`;
      s.points.forEach((p, i) => {
        const cx = x(i).toFixed(1), cy = y(Number(p.value) || 0).toFixed(1);
        paths += `<circle class="chart-point" cx="${cx}" cy="${cy}" r="5" fill="transparent" ` +
          `data-filter-key="${esc(s.filterKey || 'date_from')}" data-filter-value="${esc(p.label)}">` +
          `<title>${esc(p.label)}: ${esc(p.value)}</title></circle>`;
        if (i === s.points.length - 1 || i === 0) paths += `<circle cx="${cx}" cy="${cy}" r="2.5" fill="${color}"/>`;
      });
    });
    const ticks = labels.map((l, i) => (i % Math.max(1, Math.ceil(n / 6)) === 0 || i === n - 1)
      ? `<text x="${x(i).toFixed(1)}" y="${height - 6}" fill="#647b8e" font-size="9" text-anchor="middle">${esc(String(l).slice(5))}</text>` : '').join('');
    return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Zeitverlauf">${grid}${paths}${ticks}</svg>`;
  }

  function bars(items, opts = {}) {
    if (!items.length) return '<div class="empty">Keine Daten</div>';
    const list = items.slice(0, opts.limit || 8);
    const max = Math.max(1, ...list.map(i => Number(i.value) || 0));
    const rowH = 24, width = 620;
    const rows = list.map((i, n) => {
      const pct = Math.max(2, ((Number(i.value) || 0) / max) * 100);
      const color = i.color || '#35d8ff';
      const y = n * rowH;
      const key = i.filterKey || opts.filterKey || '';
      const val = i.filterValue == null ? i.label : i.filterValue;
      const attrs = key ? ` class="chart-click" data-filter-key="${esc(key)}" data-filter-value="${esc(val)}" role="button" tabindex="0"` : '';
      return `<g${attrs}>` +
        `<title>${esc(i.label)}: ${esc(i.value)}</title>` +
        `<text x="0" y="${y + 15}" fill="#a9bdcf" font-size="10">${esc(String(i.label).slice(0, 30))}</text>` +
        `<rect x="180" y="${y + 5}" width="${(pct * 3.8).toFixed(1)}" height="10" rx="3" fill="${color}"/>` +
        `<text x="${width}" y="${y + 15}" fill="${color}" font-size="10" text-anchor="end">${esc(i.value)}</text></g>`;
    }).join('');
    return `<svg viewBox="0 0 ${width} ${list.length * rowH}" role="img" aria-label="Rangfolge">${rows}</svg>`;
  }

  function donut(parts, opts = {}) {
    const total = parts.reduce((a, b) => a + (Number(b.value) || 0), 0);
    if (!total) return '<div class="empty">Keine Daten</div>';
    const r = 54, c = 2 * Math.PI * r, size = 140;
    let offset = 0, segs = '';
    parts.forEach((p, i) => {
      const frac = (Number(p.value) || 0) / total;
      const len = frac * c;
      segs += `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${p.color || colors[i % colors.length]}" stroke-width="15" stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 70 70)"><title>${esc(p.label)}: ${esc(p.value)}</title></circle>`;
      offset += len;
    });
    const legend = parts.map((p) => {
      const key = p.filterKey || opts.filterKey || '';
      const attrs = key ? ` class="chart-click" data-filter-key="${esc(key)}" data-filter-value="${esc(p.filterValue == null ? p.label : p.filterValue)}" role="button" tabindex="0"` : '';
      return `<span class="badge chart-legend"${attrs}>${esc(p.label)} ${esc(p.value)}</span>`;
    }).join(' ');
    return `<div class="donut-wrap">` +
      `<svg viewBox="0 0 ${size} ${size}" width="140" height="140" role="img" aria-label="Verteilung">${segs}` +
      `<text x="70" y="75" text-anchor="middle" fill="#dce7f2" font-size="18">${total}</text></svg>` +
      `<div class="tagline">${legend}</div></div>`;
  }

  function heat(cells, opts = {}) {
    if (!cells.length) return '<div class="empty">Keine Daten</div>';
    const width = Math.max(640, cells[0].length * 9);
    return `<div class="heat"><div class="heat-grid">${cells.map(row => row.map(v =>
      `<span class="heat-cell l${v > 8 ? 4 : v > 4 ? 3 : v > 1 ? 2 : v > 0 ? 1 : 0}" title="${v}"></span>`).join('')).join('')}</div></div>`;
  }

  function gauge(value, max, opts = {}) {
    const v = Math.min(max, Math.max(0, Number(value) || 0));
    const ratio = max ? v / max : 0;
    const color = ratio > .75 ? '#ff4d6a' : ratio > .45 ? '#ffc14d' : '#3dfbc0';
    return `<svg viewBox="0 0 120 68" width="150" height="85" role="img" aria-label="Risiko">` +
      `<path d="M10 60 A50 50 0 0 1 110 60" fill="none" stroke="#1d2c39" stroke-width="10"/>` +
      `<path d="M10 60 A50 50 0 0 1 110 60" fill="none" stroke="${color}" stroke-width="10" stroke-dasharray="${(ratio * 157).toFixed(1)} 157"/>` +
      `<text x="60" y="56" text-anchor="middle" fill="${color}" font-size="18">${esc(Math.round(ratio * 100))}%</text></svg>`;
  }

  function sparkline(values, color = '#35d8ff') {
    const list = (values || []).map((v) => Number(v) || 0);
    if (!list.length) return '<div class="empty">Keine Daten</div>';
    const width = 120, height = 26, max = Math.max(1, ...list);
    const pts = list.map((v, i) => `${(i / Math.max(1, list.length - 1) * width).toFixed(1)},` +
      `${(height - 2 - (v / max) * (height - 4)).toFixed(1)}`).join(' ');
    return `<svg viewBox="0 0 ${width} ${height}" class="sparkline" role="img" aria-label="Trend">` +
      `<polyline points="${pts}" fill="none" stroke="${color}" stroke-width="1.6" stroke-linejoin="round"/></svg>`;
  }

  return { line, bars, donut, heat, gauge, sparkline, colors, esc };
})();
