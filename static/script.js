// <!-- ═══════════════════════ SCRIPTS ═══════════════════════ -->
 
// ────────────────────────────────────────────────────────────────
//  UTILITIES
// ────────────────────────────────────────────────────────────────

const chartInstances = {};

function destroyChart(id) {
  if (chartInstances[id]) {
    chartInstances[id].destroy();
    delete chartInstances[id];
  }
}

function validateUrl(url) {
  return typeof url === 'string' &&
    (url.startsWith('http://') || url.startsWith('https://')) &&
    url.length > 10 &&
    url.includes('.');
}

function formatBytes(b) {
  if (b < 1024) return b + ' B';
  if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
  return (b / 1048576).toFixed(2) + ' MB';
}

function getBadgeClass(label) {
  const map = {
    'Streaming': 'badge-streaming',
    'Social Media': 'badge-social',
    'Static Content': 'badge-static',
    'API-Heavy': 'badge-api',
  };
  return map[label] || 'badge-unknown';
}

// ────────────────────────────────────────────────────────────────
//  TABS
// ────────────────────────────────────────────────────────────────

document.querySelectorAll('.tab-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById('tab-' + btn.dataset.tab).classList.add('active');
  });
});

// ────────────────────────────────────────────────────────────────
//  PROGRESS ANIMATION (simulated since we can't stream from Scapy)
// ────────────────────────────────────────────────────────────────

let progressInterval = null;

function startProgress(fillId, msgId, pctId, stepsId) {
  const stages = [
    { pct: 10, msg: 'Resolving DNS...', step: null },
    { pct: 25, msg: 'Sniffing packets (10s)...', step: 'capture' },
    { pct: 60, msg: 'Still capturing...', step: null },
    { pct: 75, msg: 'Extracting features...', step: 'extract' },
    { pct: 88, msg: 'Classifying behavior...', step: 'classify' },
    { pct: 95, msg: 'Building fingerprint...', step: null },
  ];
  let i = 0;
  const fill = document.getElementById(fillId);
  const msg  = document.getElementById(msgId);
  const pct  = document.getElementById(pctId);

  progressInterval = setInterval(() => {
    if (i >= stages.length) { clearInterval(progressInterval); return; }
    const s = stages[i];
    fill.style.width = s.pct + '%';
    msg.textContent = s.msg;
    pct.textContent = s.pct + '%';
    if (stepsId && s.step) activateStep(stepsId, s.step);
    i++;
  }, 1800);
}

function activateStep(stepsId, stepName) {
  const wrap = document.getElementById(stepsId);
  if (!wrap) return;
  const steps = ['capture','extract','classify','render'];
  const idx = steps.indexOf(stepName);
  wrap.querySelectorAll('.step-pill').forEach((pill, i) => {
    const name = pill.dataset.step;
    const ni = steps.indexOf(name);
    if (ni < idx) { pill.classList.remove('active'); pill.classList.add('done'); }
    else if (ni === idx) { pill.classList.add('active'); pill.classList.remove('done'); }
  });
}

function finishProgress(fillId, msgId, pctId, stepsId) {
  clearInterval(progressInterval);
  document.getElementById(fillId).style.width = '100%';
  document.getElementById(msgId).textContent = 'Done!';
  document.getElementById(pctId).textContent = '100%';
  if (stepsId) {
    document.querySelectorAll(`#${stepsId} .step-pill`).forEach(p => {
      p.classList.remove('active'); p.classList.add('done');
    });
  }
}

// ────────────────────────────────────────────────────────────────
//  SINGLE ANALYSIS
// ────────────────────────────────────────────────────────────────

async function startAnalysis() {
  const url   = document.getElementById('urlInput').value.trim();
  const errEl = document.getElementById('urlError');
  const input = document.getElementById('urlInput');
  const btn   = document.getElementById('analyzeBtn');

  // Validate
  errEl.classList.remove('show');
  input.classList.remove('error');
  if (!validateUrl(url)) {
    errEl.classList.add('show');
    input.classList.add('error');
    return;
  }

  // Reset UI
  document.getElementById('singleError').classList.remove('show');
  document.getElementById('results').classList.remove('show');
  document.getElementById('results').innerHTML = '';
  document.getElementById('progressWrap').classList.add('show');
  document.querySelectorAll('#progressSteps .step-pill').forEach(p => {
    p.classList.remove('active','done');
  });

  btn.disabled = true;
  startProgress('progressFill', 'progressMsg', 'progressPct', 'progressSteps');

  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await res.json();

    finishProgress('progressFill', 'progressMsg', 'progressPct', 'progressSteps');

    if (!res.ok || data.error) {
      throw new Error(data.error || 'Analysis failed');
    }

    setTimeout(() => {
      renderFingerprint(data, 'results');
      document.getElementById('results').classList.add('show');
    }, 400);

  } catch (err) {
    clearInterval(progressInterval);
    document.getElementById('progressWrap').classList.remove('show');
    const errBox = document.getElementById('singleError');
    errBox.textContent = '⚠ ' + err.message;
    errBox.classList.add('show');
  } finally {
    btn.disabled = false;
  }
}

// Enter key support
document.getElementById('urlInput').addEventListener('keydown', e => {
  if (e.key === 'Enter') startAnalysis();
});

// ────────────────────────────────────────────────────────────────
//  COMPARISON
// ────────────────────────────────────────────────────────────────

async function startCompare() {
  const urlA = document.getElementById('urlA').value.trim();
  const urlB = document.getElementById('urlB').value.trim();
  const btn  = document.getElementById('compareBtn');

  let hasErr = false;
  ['A','B'].forEach(id => {
    const input = document.getElementById('url'+id);
    const err   = document.getElementById('url'+id+'Error');
    const url   = id === 'A' ? urlA : urlB;
    err.classList.remove('show'); input.classList.remove('error');
    if (!validateUrl(url)) {
      err.classList.add('show'); input.classList.add('error');
      hasErr = true;
    }
  });
  if (hasErr) return;

  document.getElementById('compareError').classList.remove('show');
  document.getElementById('compareResults').classList.remove('show');
  document.getElementById('compareResults').innerHTML = '';
  document.getElementById('compareProgressWrap').classList.add('show');

  btn.disabled = true;
  startProgress('compareProgressFill', 'compareProgressMsg', 'compareProgressPct', null);

  try {
    const res = await fetch('/api/compare', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url_a: urlA, url_b: urlB })
    });
    const data = await res.json();

    finishProgress('compareProgressFill', 'compareProgressMsg', 'compareProgressPct', null);

    if (!res.ok || data.error) throw new Error(data.error || 'Comparison failed');

    setTimeout(() => {
      renderComparison(data, 'compareResults');
      document.getElementById('compareResults').classList.add('show');
    }, 400);

  } catch (err) {
    clearInterval(progressInterval);
    document.getElementById('compareProgressWrap').classList.remove('show');
    const errBox = document.getElementById('compareError');
    errBox.textContent = '⚠ ' + err.message;
    errBox.classList.add('show');
  } finally {
    btn.disabled = false;
  }
}

// ────────────────────────────────────────────────────────────────
//  RENDER SINGLE FINGERPRINT
// ────────────────────────────────────────────────────────────────

function renderFingerprint(fp, containerId) {
  const container = document.getElementById(containerId);
  const badgeClass = getBadgeClass(fp.behavior_label);

  container.innerHTML = `
    <!-- Header -->
    <div class="fp-header">
      <div>
        <div style="font-size:0.65rem;text-transform:uppercase;letter-spacing:0.12em;color:var(--text-dim);margin-bottom:0.25rem;">
          Fingerprint — ${fp.capture_timestamp || ''}
        </div>
        <div class="fp-url">${fp.site_url}</div>
      </div>
      <span class="behavior-badge ${badgeClass}">${fp.behavior_label}</span>
    </div>

    <!-- Confidence -->
    <div class="confidence-row">
      <span class="conf-label">Classification Confidence</span>
      <div class="conf-bar-wrap">
        <div class="conf-bar-fill" style="width:${Math.round((fp.behavior_confidence||0)*100)}%"></div>
      </div>
      <span class="conf-pct">${Math.round((fp.behavior_confidence||0)*100)}%</span>
    </div>
    ${fp.behavior_reasons && fp.behavior_reasons.length
      ? `<ul class="reasons-list" style="margin-bottom:1.5rem">
          ${fp.behavior_reasons.map(r => `<li>${r}</li>`).join('')}
         </ul>`
      : ''}

    <!-- Stats -->
    <div class="section-title">Network Statistics</div>
    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">Total Packets</div>
        <div class="stat-value">${(fp.total_packets||0).toLocaleString()}</div>
        <div class="stat-sub">captured in ${fp.capture_duration_sec||0}s</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Total Bytes</div>
        <div class="stat-value">${formatBytes(fp.total_bytes||0)}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Mean Pkt Size</div>
        <div class="stat-value">${fp.mean_packet_size||0}<span style="font-size:0.7rem;font-weight:400"> B</span></div>
        <div class="stat-sub">max: ${fp.max_packet_size||0} B</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Top Protocol</div>
        <div class="stat-value" style="font-size:1rem">${fp.top_protocol||'—'}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Unique IPs</div>
        <div class="stat-value">${fp.unique_ip_count||0}</div>
        <div class="stat-sub">servers contacted</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">DNS Queries</div>
        <div class="stat-value">${fp.dns_query_count||0}</div>
      </div>
    </div>

    <!-- Charts -->
    <div class="section-title">Traffic Analysis</div>
    <div class="charts-grid">
      <div class="chart-card">
        <div class="chart-title">Protocol Distribution</div>
        <div class="chart-container"><canvas id="${containerId}_protoChart"></canvas></div>
      </div>
      <div class="chart-card">
        <div class="chart-title">Packet Size Histogram</div>
        <div class="chart-container"><canvas id="${containerId}_histChart"></canvas></div>
      </div>
      <div class="chart-card full">
        <div class="chart-title">Traffic Timeline (bytes/sec)</div>
        <div class="chart-container tall"><canvas id="${containerId}_timeChart"></canvas></div>
      </div>
    </div>

    <!-- DNS Queries -->
    <div class="section-title">DNS Queries</div>
    <div style="margin-bottom:1.5rem">
      ${fp.dns_queries && fp.dns_queries.length
        ? `<div class="tag-list">${fp.dns_queries.map(q => `<span class="tag">${q}</span>`).join('')}</div>`
        : '<span class="tag-empty">No DNS queries captured</span>'}
    </div>

    <!-- Destination IPs -->
    <div class="section-title">Destination IPs</div>
    <div style="margin-bottom:1rem">
      ${fp.unique_ips && fp.unique_ips.length
        ? `<div class="tag-list">${fp.unique_ips.map(ip => `<span class="tag">${ip}</span>`).join('')}</div>`
        : '<span class="tag-empty">No IP data</span>'}
    </div>
  `;

  // Draw charts after DOM is ready
  requestAnimationFrame(() => {
    drawProtoChart(`${containerId}_protoChart`, fp.protocol_distribution || {});
    drawHistChart(`${containerId}_histChart`, fp.packet_size_histogram || {});
    drawTimelineChart(`${containerId}_timeChart`, fp.bytes_per_second || {}, fp.site_url);
  });
}

// ────────────────────────────────────────────────────────────────
//  CHART DRAWING
// ────────────────────────────────────────────────────────────────

const CHART_COLORS = [
  '#00ff88', '#4db8ff', '#ffa500', '#ff64c8',
  '#a78bfa', '#f97316', '#34d399'
];

function chartDefaults() {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { labels: { color: '#7a8899', font: { family: 'Space Mono', size: 11 } } }
    }
  };
}

function drawProtoChart(canvasId, distribution) {
  destroyChart(canvasId);
  const labels = Object.keys(distribution).filter(k => distribution[k] > 0);
  const data   = labels.map(k => distribution[k]);
  if (!labels.length) return;
  const ctx = document.getElementById(canvasId).getContext('2d');
  chartInstances[canvasId] = new Chart(ctx, {
    type: 'doughnut',
    data: {
      labels,
      datasets: [{
        data,
        backgroundColor: CHART_COLORS.slice(0, labels.length),
        borderColor: '#080c10',
        borderWidth: 2,
        hoverOffset: 6
      }]
    },
    options: {
      ...chartDefaults(),
      cutout: '55%',
      plugins: {
        legend: {
          position: 'right',
          labels: { color: '#7a8899', font: { family: 'Space Mono', size: 10 }, padding: 12 }
        }
      }
    }
  });
}

function drawHistChart(canvasId, histogram) {
  destroyChart(canvasId);
  const labels = Object.keys(histogram);
  const data   = Object.values(histogram);
  const ctx = document.getElementById(canvasId).getContext('2d');
  chartInstances[canvasId] = new Chart(ctx, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Packets',
        data,
        backgroundColor: 'rgba(0,255,136,0.25)',
        borderColor: '#00ff88',
        borderWidth: 1,
        borderRadius: 4
      }]
    },
    options: {
      ...chartDefaults(),
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#7a8899', font: { size: 9 } }, grid: { color: '#1e2d3d' } },
        y: { ticks: { color: '#7a8899', font: { size: 9 } }, grid: { color: '#1e2d3d' } }
      }
    }
  });
}

function drawTimelineChart(canvasId, bps, label, color) {
  destroyChart(canvasId);
  color = color || '#00ff88';
  const sorted = Object.entries(bps).sort((a, b) => parseFloat(a[0]) - parseFloat(b[0]));
  const labels = sorted.map(e => e[0] + 's');
  const data   = sorted.map(e => e[1]);
  if (!data.length) return;
  const ctx = document.getElementById(canvasId).getContext('2d');
  chartInstances[canvasId] = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [{
        label: label || 'Bytes/sec',
        data,
        borderColor: color,
        backgroundColor: color.replace(')', ', 0.08)').replace('rgb', 'rgba').replace('#00ff88', 'rgba(0,255,136,0.08)'),
        borderWidth: 2,
        pointRadius: 3,
        pointBackgroundColor: color,
        tension: 0.35,
        fill: true
      }]
    },
    options: {
      ...chartDefaults(),
      scales: {
        x: { ticks: { color: '#7a8899', font: { size: 9 } }, grid: { color: '#1e2d3d' } },
        y: {
          ticks: {
            color: '#7a8899', font: { size: 9 },
            callback: v => formatBytes(v)
          },
          grid: { color: '#1e2d3d' }
        }
      }
    }
  });
}

function drawOverlayTimeline(canvasId, bpsA, bpsB, labelA, labelB) {
  destroyChart(canvasId);

  const keysA = Object.keys(bpsA).map(Number);
  const keysB = Object.keys(bpsB).map(Number);
  const allKeys = [...new Set([...keysA, ...keysB])].sort((a, b) => a - b);
  const labels = allKeys.map(k => k + 's');

  const ctx = document.getElementById(canvasId).getContext('2d');
  chartInstances[canvasId] = new Chart(ctx, {
    type: 'line',
    data: {
      labels,
      datasets: [
        {
          label: labelA,
          data: allKeys.map(k => bpsA[k] || 0),
          borderColor: '#00ff88',
          backgroundColor: 'rgba(0,255,136,0.07)',
          borderWidth: 2, pointRadius: 3, tension: 0.35, fill: true
        },
        {
          label: labelB,
          data: allKeys.map(k => bpsB[k] || 0),
          borderColor: '#4db8ff',
          backgroundColor: 'rgba(77,184,255,0.07)',
          borderWidth: 2, pointRadius: 3, tension: 0.35, fill: true
        }
      ]
    },
    options: {
      ...chartDefaults(),
      scales: {
        x: { ticks: { color: '#7a8899', font: { size: 9 } }, grid: { color: '#1e2d3d' } },
        y: {
          ticks: { color: '#7a8899', font: { size: 9 }, callback: v => formatBytes(v) },
          grid: { color: '#1e2d3d' }
        }
      }
    }
  });
}

// ────────────────────────────────────────────────────────────────
//  RENDER COMPARISON
// ────────────────────────────────────────────────────────────────

function renderComparison(data, containerId) {
  const container = document.getElementById(containerId);
  const fpA = data.fingerprint_a;
  const fpB = data.fingerprint_b;
  const diff = data.differences;

  container.innerHTML = `
    <div class="section-title">Side-by-Side Fingerprints</div>
    <div class="compare-grid" style="margin-bottom:1.5rem">
      ${['A','B'].map(id => {
        const fp = id === 'A' ? fpA : fpB;
        const bc = getBadgeClass(fp.behavior_label);
        return `
          <div class="fp-col">
            <div class="fp-col-label">Site ${id}</div>
            <div class="fp-col-url">${fp.site_url}</div>
            <span class="behavior-badge ${bc}" style="margin-bottom:0.75rem;display:inline-block">${fp.behavior_label}</span>
            <table class="diff-table">
              <tr><td>Total Packets</td><td>${(fp.total_packets||0).toLocaleString()}</td></tr>
              <tr><td>Total Bytes</td><td>${formatBytes(fp.total_bytes||0)}</td></tr>
              <tr><td>Mean Pkt Size</td><td>${fp.mean_packet_size||0} B</td></tr>
              <tr><td>Unique IPs</td><td>${fp.unique_ip_count||0}</td></tr>
              <tr><td>DNS Queries</td><td>${fp.dns_query_count||0}</td></tr>
              <tr><td>Top Protocol</td><td>${fp.top_protocol||'—'}</td></tr>
              <tr><td>Confidence</td><td>${Math.round((fp.behavior_confidence||0)*100)}%</td></tr>
            </table>
          </div>
        `;
      }).join('')}
    </div>

    <div class="section-title">Differences</div>
    <div class="chart-card" style="margin-bottom:1.5rem">
      <table class="diff-table">
        <tr class="diff-row">
          <td>Bytes Difference</td>
          <td>${formatBytes(fpA.total_bytes||0)}</td>
          <td>${formatBytes(fpB.total_bytes||0)}</td>
          <td>Δ ${formatBytes(diff.total_bytes_diff||0)}</td>
        </tr>
        <tr class="diff-row">
          <td>Packet Count Diff</td>
          <td>${fpA.total_packets||0}</td>
          <td>${fpB.total_packets||0}</td>
          <td>Δ ${diff.total_packets_diff||0}</td>
        </tr>
        <tr class="diff-row">
          <td>Unique IPs Diff</td>
          <td>${fpA.unique_ip_count||0}</td>
          <td>${fpB.unique_ip_count||0}</td>
          <td>Δ ${diff.unique_ip_count_diff||0}</td>
        </tr>
        <tr class="diff-row">
          <td>Mean Pkt Size Diff</td>
          <td>${fpA.mean_packet_size||0} B</td>
          <td>${fpB.mean_packet_size||0} B</td>
          <td>Δ ${diff.mean_packet_size_diff||0} B</td>
        </tr>
        <tr>
          <td>Behavior Match</td>
          <td colspan="3" style="color:${diff.behavior_match ? 'var(--green)' : 'var(--amber)'}">
            ${diff.behavior_match ? '✓ Same behavior class' : `✗ ${diff.behavior_label_a} vs ${diff.behavior_label_b}`}
          </td>
        </tr>
      </table>
    </div>

    <div class="section-title">Protocol Distribution Overlay</div>
    <div class="charts-grid" style="margin-bottom:1.5rem">
      <div class="chart-card">
        <div class="chart-title">${fpA.site_url} — Protocols</div>
        <div class="chart-container"><canvas id="cmpProtoA"></canvas></div>
      </div>
      <div class="chart-card">
        <div class="chart-title">${fpB.site_url} — Protocols</div>
        <div class="chart-container"><canvas id="cmpProtoB"></canvas></div>
      </div>
      <div class="chart-card full">
        <div class="chart-title">Traffic Timeline Overlay (bytes/sec)</div>
        <div class="chart-container tall"><canvas id="cmpTimeline"></canvas></div>
      </div>
    </div>
  `;

  requestAnimationFrame(() => {
    drawProtoChart('cmpProtoA', fpA.protocol_distribution || {});
    drawProtoChart('cmpProtoB', fpB.protocol_distribution || {});
    drawOverlayTimeline('cmpTimeline',
      fpA.bytes_per_second || {}, fpB.bytes_per_second || {},
      fpA.site_url, fpB.site_url
    );
  });
} 