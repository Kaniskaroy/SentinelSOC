const $ = id => document.getElementById(id);

let state = { events: 0, alerts: [] };
let selected = null;
let savedSnapshot = { status: '', notes: '' };
const activeOps = new Set();
const CONSEQUENTIAL_STATES = new Set(['Escalated', 'Closed - Benign', 'Closed - Confirmed']);

function prefersReducedMotion() {
  return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function make(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (cls) node.className = cls;
  return node;
}

function makeIcon(name, cls = 'icon') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('aria-hidden', 'true');
  const use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  use.setAttribute('href', `#icon-${name}`);
  svg.appendChild(use);
  return svg;
}

function statusClass(status) {
  return 'status-' + String(status || 'New').replace(/[^A-Za-z0-9]+/g, '-');
}

function formatUtc(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC').replace(/Z$/, ' UTC');
}

function notify(text, kind = 'info', hint = '') {
  const bar = $('statusBar');
  const msg = $('message');
  const hintNode = $('messageHint');
  const iconUse = $('statusIcon').querySelector('use');

  bar.hidden = false;
  bar.className = `status-bar is-${kind}`;
  msg.setAttribute('role', kind === 'error' ? 'alert' : 'status');
  msg.textContent = text;

  if (hint) {
    hintNode.hidden = false;
    hintNode.textContent = hint;
  } else {
    hintNode.hidden = true;
    hintNode.textContent = '';
  }

  const iconName = kind === 'success' ? 'check' : kind === 'error' ? 'alert' : 'info';
  if (iconUse) iconUse.setAttribute('href', `#icon-${iconName}`);
}

function clearNotify() {
  $('statusBar').hidden = true;
}

function recoveryHint(errMsg, context) {
  const msg = String(errMsg || '');
  if (/Content-Type|JSON|Expecting|Unterminated|Unexpected token/i.test(msg)) {
    return 'Check that the uploaded file is valid JSON formatted as an array of event objects.';
  }
  if (/string fields|event_type|timezone|2,000/i.test(msg)) {
    return 'Each event requires non-empty id, timestamp (ISO 8601 with timezone, e.g. Z), host, event_type, plus string source_ip, user, and detail.';
  }
  if (/investigation notes|valid status/i.test(msg)) {
    return 'Select a valid disposition and enter 1–4,000 characters of investigation notes before saving.';
  }
  if (/Failed to fetch|NetworkError|Load failed/i.test(msg)) {
    return 'Could not reach the local server. Verify that python app.py is running on 127.0.0.1.';
  }
  if (context === 'upload') {
    return 'Fix the JSON structure or schema field values and re-import the file.';
  }
  return '';
}

function reportError(err, context = '') {
  const message = err instanceof Error ? err.message : String(err);
  notify(message, 'error', recoveryHint(message, context));
}

async function api(path, body) {
  const res = await fetch(
    path,
    body === undefined
      ? { cache: 'no-store' }
      : {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        }
  );
  let data;
  try {
    data = await res.json();
  } catch {
    throw new Error(`Server returned invalid response (HTTP ${res.status}).`);
  }
  if (!res.ok) throw new Error(data.error || `Request failed (HTTP ${res.status}).`);
  return data;
}

async function runWithLock(key, button, loadingText, fn) {
  if (activeOps.has(key)) return;
  activeOps.add(key);
  const originalNodes = button ? Array.from(button.childNodes).map(n => n.cloneNode(true)) : null;
  if (button) {
    button.disabled = true;
    button.classList.add('is-loading');
    button.setAttribute('aria-busy', 'true');
    if (loadingText) {
      button.replaceChildren(make('span', loadingText));
    }
  }
  try {
    return await fn();
  } finally {
    activeOps.delete(key);
    if (button) {
      button.disabled = false;
      button.classList.remove('is-loading');
      button.removeAttribute('aria-busy');
      if (originalNodes) button.replaceChildren(...originalNodes);
    }
  }
}

async function copyText(text, btn) {
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) {
    const tmp = document.createElement('textarea');
    tmp.value = text;
    tmp.setAttribute('readonly', '');
    tmp.className = 'skip-link';
    document.body.appendChild(tmp);
    tmp.select();
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    tmp.remove();
  }
  if (ok && btn) {
    btn.classList.add('copied');
    btn.replaceChildren(makeIcon('check'));
    setTimeout(() => {
      btn.classList.remove('copied');
      btn.replaceChildren(makeIcon('copy'));
    }, 1400);
  }
  if (!ok) {
    notify('Clipboard copy is blocked in this browser context. Select the text manually to copy.', 'info');
  }
}

function makeCopyBtn(value, label) {
  const btn = make('button', null, 'btn-icon copy-btn');
  btn.type = 'button';
  btn.setAttribute('aria-label', label);
  btn.title = label;
  btn.append(makeIcon('copy'));
  btn.addEventListener('click', ev => {
    ev.stopPropagation();
    copyText(value, btn);
  });
  return btn;
}

function isDirty() {
  if (!selected) return false;
  return $('status').value !== savedSnapshot.status || $('notes').value !== savedSnapshot.notes;
}

function syncDirtyState() {
  $('dirtyBadge').hidden = !isDirty();
}

function confirmAction({ title, body, confirmLabel = 'Confirm', danger = false }) {
  const dialog = $('confirmDialog');
  $('confirmTitle').textContent = title;
  $('confirmBody').textContent = body;
  const okBtn = $('confirmOk');
  okBtn.textContent = confirmLabel;
  okBtn.className = danger ? 'btn btn-danger-outline' : 'btn btn-primary';

  if (typeof dialog.showModal !== 'function') {
    return Promise.resolve(window.confirm(`${title}\n\n${body}`));
  }

  return new Promise(resolve => {
    const cleanup = result => {
      okBtn.removeEventListener('click', onConfirm);
      $('confirmCancel').removeEventListener('click', onCancel);
      dialog.removeEventListener('cancel', onCancel);
      if (dialog.open) dialog.close();
      resolve(result);
    };
    const onConfirm = () => cleanup(true);
    const onCancel = ev => {
      if (ev) ev.preventDefault();
      cleanup(false);
    };
    okBtn.addEventListener('click', onConfirm);
    $('confirmCancel').addEventListener('click', onCancel);
    dialog.addEventListener('cancel', onCancel);
    dialog.showModal();
    $('confirmCancel').focus();
  });
}

function setActiveNav(sectionId) {
  document.querySelectorAll('.nav-link').forEach(link => {
    const active = link.dataset.section === sectionId;
    link.classList.toggle('active', active);
    if (active) {
      link.setAttribute('aria-current', 'page');
    } else {
      link.removeAttribute('aria-current');
    }
  });
}

function scrollToSection(el) {
  el.scrollIntoView({ behavior: prefersReducedMotion() ? 'auto' : 'smooth', block: 'start' });
}

function hasActiveFilters() {
  return Boolean($('search').value.trim()) || $('severity').value !== 'All' || $('filter').value !== 'All';
}

function resetAllFilters() {
  $('search').value = '';
  $('severity').value = 'All';
  $('filter').value = 'All';
  draw();
}

function draw() {
  const alerts = state.alerts;

  $('metrics').replaceChildren();
  const kpis = [
    ['Events Ingested', state.events, ''],
    ['Total Alerts', alerts.length, ''],
    ['High Severity', alerts.filter(x => x.severity === 'High').length, 'metric-high'],
    ['Open Investigations', alerts.filter(x => !x.status.startsWith('Closed')).length, ''],
    ['Escalated', alerts.filter(x => x.status === 'Escalated').length, 'metric-escalated'],
  ];
  for (const [label, value, extraCls] of kpis) {
    const card = make('div', null, `metric ${extraCls}`.trim());
    card.append(make('span', label), make('strong', value));
    $('metrics').append(card);
  }

  const hasEvents = state.events > 0;
  $('emptyState').hidden = hasEvents;
  $('tableWrap').hidden = !hasEvents;
  $('resetFilters').disabled = !hasActiveFilters();

  const query = $('search').value.trim().toLowerCase();
  const sev = $('severity').value;
  const st = $('filter').value;

  const filtered = alerts.filter(x => {
    if (sev !== 'All' && x.severity !== sev) return false;
    if (st !== 'All' && x.status !== st) return false;
    if (!query) return true;
    const haystack = [x.id, x.rule, x.title, x.host, x.source_ip, x.user, x.status]
      .join(' ')
      .toLowerCase();
    return haystack.includes(query);
  });

  $('queueCount').textContent =
    alerts.length === filtered.length
      ? `${alerts.length} ${alerts.length === 1 ? 'alert' : 'alerts'}`
      : `Showing ${filtered.length} of ${alerts.length}`;

  const tbody = $('alerts');
  tbody.replaceChildren();

  if (!hasEvents) return;

  if (!filtered.length) {
    const tr = make('tr');
    const td = make('td', null, 'empty-filter-cell');
    td.colSpan = 7;
    const wrap = make('div', null, 'empty-filter-wrap');
    wrap.append(make('span', 'No alerts match the current search or filter criteria.'));
    const resetBtn = make('button', null, 'btn btn-secondary btn-sm');
    resetBtn.type = 'button';
    resetBtn.append(makeIcon('reset'), make('span', 'Reset Filters'));
    resetBtn.addEventListener('click', resetAllFilters);
    wrap.append(resetBtn);
    td.append(wrap);
    tr.append(td);
    tbody.append(tr);
    return;
  }

  for (const x of filtered) {
    const tr = make('tr', null, selected === x.id ? 'is-selected' : '');

    const tdSev = make('td');
    tdSev.dataset.label = 'Severity';
    tdSev.append(make('span', x.severity, `sev-badge sev-${x.severity}`));

    const tdRule = make('td');
    tdRule.dataset.label = 'Rule / Alert';
    tdRule.append(make('div', x.title, 'alert-title'));
    const sub = make('div', null, 'alert-sub');
    sub.append(make('span', `${x.rule} · ${x.id.slice(0, 10)}…`));
    sub.append(makeCopyBtn(x.id, `Copy full alert ID ${x.id}`));
    tdRule.append(sub);

    const tdHost = make('td');
    tdHost.dataset.label = 'Host & Source IP';
    tdHost.append(make('div', x.host, 'mono'));
    if (x.source_ip) {
      const ipWrap = make('div', null, 'inline-copy mono muted-note');
      ipWrap.append(make('span', x.source_ip), makeCopyBtn(x.source_ip, `Copy source IP ${x.source_ip}`));
      tdHost.append(ipWrap);
    }

    const tdUser = make('td', x.user || '—', 'mono');
    tdUser.dataset.label = 'User';

    const tdTime = make('td', formatUtc(x.timestamp), 'mono');
    tdTime.dataset.label = 'Timestamp';
    tdTime.title = x.timestamp;

    const tdStatus = make('td');
    tdStatus.dataset.label = 'Status';
    tdStatus.append(make('span', x.status, `status-pill ${statusClass(x.status)}`));

    const tdAction = make('td');
    tdAction.dataset.label = 'Action';
    const btn = make('button', null, selected === x.id ? 'btn btn-primary btn-sm' : 'btn btn-secondary btn-sm');
    btn.type = 'button';
    btn.append(make('span', selected === x.id ? 'Reviewing' : 'Investigate'));
    btn.addEventListener('click', () => openCase(x.id).catch(err => reportError(err)));
    tdAction.append(btn);

    tr.append(tdSev, tdRule, tdHost, tdUser, tdTime, tdStatus, tdAction);
    tbody.append(tr);
  }
}

function renderCaseMeta(x) {
  const strip = $('caseMeta');
  strip.replaceChildren();

  const items = [
    ['Alert ID', x.id, true],
    ['Host', x.host, false],
    ['Source IP', x.source_ip || '—', Boolean(x.source_ip)],
    ['User', x.user || '—', false],
    ['Detected', formatUtc(x.timestamp), false],
  ];

  for (const [label, val, copyable] of items) {
    const item = make('div', null, 'meta-item');
    item.append(make('span', `${label}:`, 'meta-key'));
    item.append(make('span', val, 'mono'));
    if (copyable) {
      item.append(makeCopyBtn(val, `Copy ${label} ${val}`));
    }
    strip.append(item);
  }
}

function renderEvidenceList(evidence) {
  const list = $('evidenceList');
  list.replaceChildren();
  const items = Array.isArray(evidence) ? evidence : [];
  $('evidenceCount').textContent = `${items.length} correlated ${items.length === 1 ? 'event' : 'events'}`;

  for (const ev of items) {
    const card = make('div', null, 'evidence-card');
    const top = make('div', null, 'evidence-top');
    top.append(make('span', ev.event_type, 'event-type-tag'));
    const right = make('div', null, 'inline-copy mono muted-note');
    right.append(make('span', `ID: ${ev.id}`), makeCopyBtn(ev.id, `Copy event ID ${ev.id}`));
    top.append(right);

    const detail = make('p', ev.detail || 'No detail provided.', 'evidence-detail');

    const meta = make('div', null, 'evidence-meta mono');
    meta.append(make('span', `Time: ${formatUtc(ev.timestamp)}`));
    meta.append(make('span', `Host: ${ev.host}`));
    if (ev.source_ip) {
      const ipNode = make('span', null, 'inline-copy');
      ipNode.append(make('span', `IP: ${ev.source_ip}`), makeCopyBtn(ev.source_ip, `Copy source IP ${ev.source_ip}`));
      meta.append(ipNode);
    }
    if (ev.user) meta.append(make('span', `User: ${ev.user}`));

    card.append(top, detail, meta);
    list.append(card);
  }
}

function renderHistoryList(entries) {
  const container = $('historyList');
  container.replaceChildren();
  if (!entries.length) {
    container.append(make('p', 'No case history recorded yet.', 'empty-muted'));
    return;
  }

  for (const item of entries) {
    const row = make('div', null, 'history-entry');
    const head = make('div', null, 'history-head');
    head.append(make('span', item.status, `status-pill ${statusClass(item.status)}`));
    head.append(make('span', formatUtc(item.at), 'mono muted-note'));
    const notes = make('p', item.notes, 'history-notes');
    row.append(head, notes);
    container.append(row);
  }
}

async function openCase(id, { skipDirtyCheck = false, scroll = true } = {}) {
  if (!skipDirtyCheck && selected && selected !== id && isDirty()) {
    const proceed = await confirmAction({
      title: 'Discard unsaved investigation changes?',
      body: 'You have unsaved changes to disposition or notes on the current alert. Switching alerts will discard those edits.',
      confirmLabel: 'Discard & Switch',
      danger: true,
    });
    if (!proceed) return;
  }

  const x = state.alerts.find(a => a.id === id);
  if (!x) return;

  selected = id;
  $('case').hidden = false;
  $('caseTitle').textContent = `${x.rule} · ${x.title}`;

  const badge = $('caseStatusBadge');
  badge.textContent = x.status;
  badge.className = `status-pill ${statusClass(x.status)}`;

  $('recommendation').textContent = x.recommendation;
  $('mapping').textContent = x.attack
    ? `Possible ATT&CK association: ${x.attack} (requires analyst validation)`
    : 'No ATT&CK mapping assigned.';

  renderCaseMeta(x);
  renderEvidenceList(x.evidence);
  $('evidence').textContent = JSON.stringify(x.evidence, null, 2);

  $('status').value = x.status;
  $('notes').value = x.notes;
  savedSnapshot = { status: x.status, notes: x.notes };
  syncDirtyState();

  const hist = await api(`/api/history/${encodeURIComponent(id)}`);
  renderHistoryList(hist);
  $('history').textContent = JSON.stringify(hist, null, 2);

  draw();
  setActiveNav('case');
  if (scroll) scrollToSection($('case'));
}

async function closeCaseView() {
  if (isDirty()) {
    const proceed = await confirmAction({
      title: 'Discard unsaved investigation changes?',
      body: 'Closing the investigation view will discard your unsaved disposition or note edits.',
      confirmLabel: 'Discard & Close',
      danger: true,
    });
    if (!proceed) return;
  }
  $('case').hidden = true;
  selected = null;
  savedSnapshot = { status: '', notes: '' };
  syncDirtyState();
  draw();
  setActiveNav('queueSection');
}

async function commitTriage(targetStatus, button) {
  if (!selected) return;
  const notes = $('notes').value;
  if (!notes.trim()) {
    notify(
      'Investigation notes are required before saving a disposition.',
      'error',
      'Enter 1–4,000 characters summarizing the evidence reviewed and your rationale.'
    );
    $('notes').focus();
    return;
  }

  const alertObj = state.alerts.find(a => a.id === selected);
  if (CONSEQUENTIAL_STATES.has(targetStatus)) {
    const label = alertObj ? `${alertObj.rule} (${alertObj.id.slice(0, 10)}…)` : selected;
    const confirmed = await confirmAction({
      title: `Confirm disposition: ${targetStatus}`,
      body: `Update alert ${label} to "${targetStatus}" and record this decision in the case audit history?`,
      confirmLabel: `Save as ${targetStatus}`,
      danger: targetStatus === 'Escalated',
    });
    if (!confirmed) return;
  }

  await runWithLock('triage', button, 'Saving…', async () => {
    await api('/api/triage', { id: selected, status: targetStatus, notes });
    savedSnapshot = { status: targetStatus, notes };
    await refresh();
    await openCase(selected, { skipDirtyCheck: true, scroll: false });
    notify(`Investigation saved (${targetStatus}).`, 'success');
  });
}

function renderEmailSummary(data) {
  const box = $('emailSummary');
  box.replaceChildren();

  const top = make('div', null, 'email-header-row');
  top.append(make('strong', 'Heuristic Assessment'));
  top.append(make('span', `${data.risk} Risk`, `risk-badge risk-${data.risk}`));
  box.append(top);

  box.append(make('p', data.note, 'muted-note'));

  const kv = make('div', null, 'email-kv');
  const addKv = (label, val, copyable = false) => {
    const row = make('div', null, 'email-kv-row');
    row.append(make('span', `${label}:`, 'meta-key'));
    row.append(make('span', val || '—', 'mono'));
    if (copyable && val) row.append(makeCopyBtn(val, `Copy ${label} ${val}`));
    kv.append(row);
  };
  addKv('Subject', data.subject, false);
  addKv('From', data.sender, true);
  addKv('Reply-To', data.reply_to, true);
  box.append(kv);

  box.append(make('h3', `Indicators (${data.indicators.length})`));
  if (data.indicators.length) {
    const ul = make('ul', null, 'indicator-list');
    for (const ind of data.indicators) {
      ul.append(make('li', ind));
    }
    box.append(ul);
  } else {
    box.append(make('p', 'No phishing indicators triggered by static heuristics.', 'muted-note'));
  }

  box.append(make('h3', `Extracted URLs (${data.urls.length})`));
  if (data.urls.length) {
    const ul = make('ul', null, 'url-list');
    for (const url of data.urls) {
      const li = make('li');
      const row = make('div', null, 'inline-copy');
      row.append(make('code', url, 'url-pill'));
      row.append(make('span', '(non-clickable)', 'non-clickable-tag'));
      row.append(makeCopyBtn(url, 'Copy URL text'));
      li.append(row);
      ul.append(li);
    }
    box.append(ul);
  } else {
    box.append(make('p', 'No HTTP/HTTPS URLs detected.', 'muted-note'));
  }

  box.append(make('h3', `Attachments (${data.attachments.length})`));
  if (data.attachments.length) {
    const ul = make('ul', null, 'indicator-list');
    for (const att of data.attachments) {
      ul.append(make('li', att, 'mono'));
    }
    box.append(ul);
  } else {
    box.append(make('p', 'No attachments detected.', 'muted-note'));
  }
}

async function loadDemo(triggerBtn) {
  await runWithLock('demo', triggerBtn, 'Loading…', async () => {
    const r = await api('/api/demo', {});
    await refresh();
    const kind = r.new_events > 0 || r.new_alerts > 0 ? 'success' : 'info';
    const hint =
      r.new_events === 0 && r.new_alerts === 0
        ? 'Demo events are already present; duplicate ingestion is ignored to prevent duplicate alerts.'
        : '';
    notify(`Imported ${r.new_events} new events; generated ${r.new_alerts} new alerts.`, kind, hint);
  });
}

async function refresh() {
  state = await api('/api/state');
  draw();
}

/* Event Bindings */
$('dismissMessage').addEventListener('click', clearNotify);

document.querySelectorAll('.nav-link').forEach(link => {
  link.addEventListener('click', ev => {
    const targetId = link.dataset.section;
    if (targetId === 'case' && $('case').hidden) {
      ev.preventDefault();
      setActiveNav('queueSection');
      scrollToSection($('queueSection'));
      notify(
        'No alert is currently open.',
        'info',
        'Click Investigate on any alert row in the Alert Queue to open the investigation view.'
      );
      return;
    }
    setActiveNav(targetId);
  });
});

$('demo').addEventListener('click', () => loadDemo($('demo')).catch(err => reportError(err)));
$('emptyDemoBtn').addEventListener('click', () => loadDemo($('emptyDemoBtn')).catch(err => reportError(err)));

$('upload').addEventListener('change', async e => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    if (file.size > 1_800_000) {
      throw new Error('File exceeds the 1.8 MB upload limit.');
    }
    const text = await file.text();
    const parsed = JSON.parse(text);
    const r = await api('/api/ingest', parsed);
    await refresh();
    notify(`Imported ${r.new_events} new events; generated ${r.new_alerts} new alerts.`, 'success');
  } catch (err) {
    reportError(err, 'upload');
  } finally {
    e.target.value = '';
  }
});

$('search').addEventListener('input', draw);
$('severity').addEventListener('change', draw);
$('filter').addEventListener('change', draw);
$('resetFilters').addEventListener('click', resetAllFilters);

$('status').addEventListener('change', syncDirtyState);
$('notes').addEventListener('input', syncDirtyState);
$('closeCase').addEventListener('click', () => closeCaseView().catch(err => reportError(err)));
$('save').addEventListener('click', () => commitTriage($('status').value, $('save')).catch(err => reportError(err)));
$('quickEscalate').addEventListener('click', () => {
  $('status').value = 'Escalated';
  syncDirtyState();
  commitTriage('Escalated', $('quickEscalate')).catch(err => reportError(err));
});

$('sampleEmail').addEventListener('click', () =>
  runWithLock('sampleEmail', $('sampleEmail'), 'Loading…', async () => {
    const res = await api('/api/sample-email');
    $('email').value = res.raw;
    notify('Loaded synthetic phishing sample email. Click Analyze Email to inspect.', 'info');
  }).catch(err => reportError(err))
);

$('clearEmail').addEventListener('click', () => {
  $('email').value = '';
  $('emailResult').textContent = 'No email analyzed.';
  $('emailSummary').replaceChildren(
    make('p', 'No email analyzed yet. Load the synthetic sample or paste raw email source to inspect indicators.', 'empty-muted')
  );
});

$('analyze').addEventListener('click', () =>
  runWithLock('analyze', $('analyze'), 'Analyzing…', async () => {
    const raw = $('email').value;
    if (!raw.trim()) {
      notify('Paste raw email source or click Load Sample Email before analyzing.', 'error');
      $('email').focus();
      return;
    }
    const result = await api('/api/email', { raw });
    renderEmailSummary(result);
    $('emailResult').textContent = JSON.stringify(result, null, 2);
  }).catch(err => {
    $('emailResult').textContent = err.message;
    reportError(err);
  })
);

window.addEventListener('beforeunload', ev => {
  if (isDirty()) {
    ev.preventDefault();
    ev.returnValue = '';
  }
});

refresh().catch(err => reportError(err));
