// opgate approval page. Every piece of text that came from an agent (project,
// ref, reason) or from the server is rendered with textContent via el(); the
// page never assigns innerHTML. What gets approved is the server's payload:
// the confirmation lists the server's summary lines for it, and the passkey
// signs the server's challenge over it.
'use strict';

const $ = (id) => document.getElementById(id);
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));

// Characters that render invisibly or reorder text are shown as ⟦U+XXXX⟧.
// The server already does this; doing it again here keeps the page safe if
// a field is ever missed there.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}\p{Variation_Selector}�]|(?! )\p{Zs}/gu;
const SHOW_MAX = 400;
function show(s) {
  const t = String(s ?? '').replace(HIDDEN, (c) => `⟦U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}⟧`);
  const cps = [...t];
  return cps.length > SHOW_MAX ? cps.slice(0, SHOW_MAX).join('') + '…' : t;
}

// el builds an element. Strings become text nodes; nothing is parsed as HTML.
function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    n.append(k instanceof Node ? k : document.createTextNode(show(k)));
  }
  return n;
}

// The server has already escaped and bounded these fields independently.
function field(tag, className, text) {
  if (!text) return null;
  const n = el(tag, { class: className });
  n.textContent = text;
  return n;
}

async function api(path, body, signal) {
  const opts = body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
  const r = await fetch(path, { ...opts, cache: 'no-store', credentials: 'same-origin', signal });
  let j = {};
  try { j = await r.json(); } catch { /* non-JSON error */ }
  if (signal?.aborted) throw signal.reason;
  if (!r.ok) {
    const error = new Error(j.error || `HTTP ${r.status}`);
    error.failedRequestIds = j.failedRequestIds;
    error.uncheckedRequestIds = j.uncheckedRequestIds;
    error.noncanonicalRequestIds = j.noncanonicalRequestIds;
    throw error;
  }
  return j;
}

function notice(cls, text) {
  const n = $('notice');
  n.hidden = !text;
  n.className = 'notice ' + (cls || '');
  n.textContent = show(text || '');
}

// --- time formatting ---
function until(iso) {
  if (!iso) return '';
  const t = new Date(iso), mins = Math.max(0, Math.round((t - Date.now()) / 60000));
  const left = mins >= 60 ? `${Math.floor(mins / 60)}h ${mins % 60}m` : `${mins}m`;
  return `until ${t.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} (${left} left)`;
}
function ago(iso) {
  if (!iso) return '';
  const m = Math.max(0, Math.round((Date.now() - new Date(iso)) / 60000));
  if (m < 1) return 'just now';
  if (m < 60) return `${m}m ago`;
  if (m < 1440) return `${Math.floor(m / 60)}h ago`;
  return new Date(iso).toLocaleDateString();
}
const when = (iso) => (iso ? new Date(iso).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');

// --- selection model (survives refreshes) ---
const linkID = location.pathname.startsWith('/r/') ? decodeURIComponent(location.pathname.slice(3)) : '';
let S = null;          // last /api/state
let firstLoad = true;
const sel = {
  approve: new Set(),
  arm: { on: false, dur: null },
  open: { on: false, dur: null, sets: ['shared', 'project'] },
  items: {},   // name -> { on, dur }
  presets: {}, // name -> { on, dur }
};

function defaultChip(chips) {
  const d = (chips || []).find((c) => c.default);
  return d ? d.value : chips && chips.length ? chips[0].value : '';
}

// --- duration chips ---
function chipRow(chips, cur, onPick) {
  const wrap = el('div', { class: 'chips' });
  const isPreset = chips.some((c) => c.value === cur);
  const custom = el('input', { type: 'text', inputmode: 'decimal', placeholder: 'e.g. 90m', 'aria-label': 'Custom duration', hidden: isPreset });
  if (!isPreset) custom.value = cur;
  custom.addEventListener('input', () => onPick(custom.value.trim(), false));
  for (const c of chips) {
    wrap.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': String(c.value === cur), onclick: () => onPick(c.value, true) }, c.label));
  }
  wrap.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': String(!isPreset), onclick: () => { custom.hidden = false; custom.focus(); onPick(custom.value.trim(), false); } }, 'Custom'));
  wrap.append(custom);
  return wrap;
}

// --- rendering ---
function render() {
  $('enroll').hidden = !S.enroll;
  renderStatus();
  renderPending();
  renderUnlock();
  renderApproved();
  renderActivity();
  renderPasskeys();
  updateReview();
}

function section(id) {
  const b = $(id).querySelector('.body');
  b.replaceChildren();
  return b;
}

function renderStatus() {
  const b = section('status');
  const st = S.status;
  const rows = [];
  if (st.arm) rows.push(['Daily arm', until(st.arm), 'tier', 'arm']);
  if (st.open) rows.push([`Open access (${(st.openSets || []).join(' and ')})`, until(st.open), 'tier', 'open']);
  for (const it of st.items) {
    rows.push([`${it.label} (${it.name})`, until(it.until) + (it.usesLeft ? `, ${it.usesLeft} uses left` : ''), 'item', it.name]);
  }
  if (!rows.length) {
    b.append(el('p', { class: 'empty' }, 'Everything is locked.'));
    return;
  }
  for (const [name, text, kind, what] of rows) {
    b.append(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, name), el('div', { class: 'meta' }, text)),
      el('button', { type: 'button', onclick: () => lock(kind, what) }, 'Lock')));
  }
  b.append(el('div', { class: 'row' }, el('button', { type: 'button', class: 'danger', onclick: () => lock('all') }, 'Lock all')));
}

function renderPending() {
  const b = section('pending');
  if (!S.pending.length) {
    b.append(el('p', { class: 'empty' }, 'No pending requests.'));
    return;
  }
  // One "Deny all" per project with more than one row.
  const byProject = new Map();
  for (const p of S.pending) {
    if (!p.project) continue; // admin and open-access rows: one at a time
    byProject.set(p.project, [...(byProject.get(p.project) || []), p.id]);
  }
  for (const [project, ids] of byProject) {
    if (ids.length < 2) continue;
    b.append(el('div', { class: 'row' }, el('button', { type: 'button', class: 'danger', onclick: () => deny(ids) },
      `Deny all ${ids.length} from `, field('span', null, project))));
  }
  for (const p of S.pending) {
    const box = el('input', { type: 'checkbox', 'aria-label': 'Approve this request' });
    box.disabled = !!p.truncated;
    box.checked = sel.approve.has(p.id);
    box.addEventListener('change', () => { box.checked ? sel.approve.add(p.id) : sel.approve.delete(p.id); updateReview(); });
    const kind = p.kind === 'action' ? `One-time ${p.action || 'use'}` : 'Ref access';
    const meta = [kind, `asked ${ago(p.first)}`];
    if (p.unverified) meta.push('not yet verified');
    if (p.truncated) meta.push('Cannot approve because the full project or ref cannot be displayed');
    if (p.count > 1) meta.push(`${p.count} requests, last ${ago(p.last)}`);
    if (p.waiting > 0) meta.push(p.waiting === 1 ? 'an agent is waiting' : `${p.waiting} agents waiting`);
    const card = el('div', { class: 'card' + (p.sensitive ? ' sensitive' : ''), id: 'p-' + p.id },
      el('label', { class: 'pick' }, box,
        el('div', { class: 'grow' },
          el('div', { class: 'title' }, p.sensitive ? el('span', { class: 'badge' }, 'Sensitive') : null, field('span', null, p.project)),
          field('div', 'display', p.display),
          field('code', 'ref', p.ref),
          el('div', { class: 'reason' }, p.reason || '(no reason given)'),
          el('div', { class: 'meta' }, meta.join(' · ')))),
      el('div', { class: 'row' }, el('button', { type: 'button', class: 'danger', onclick: () => deny(p.id) }, 'Deny')));
    b.append(card);
  }
}

function unlockRow(title, sub, state, chips, extra) {
  if (!state.dur) state.dur = defaultChip(chips);
  const box = el('input', { type: 'checkbox', 'aria-label': title });
  box.checked = state.on;
  box.addEventListener('change', () => { state.on = box.checked; updateReview(); });
  const holder = el('div', {});
  const draw = () => holder.replaceChildren(chipRow(chips, state.dur, (v, redraw) => {
    state.dur = v;
    state.on = true;
    box.checked = true;
    if (redraw) draw();
    updateReview();
  }));
  draw();
  return el('div', { class: 'card' },
    el('label', { class: 'pick' }, box, el('div', { class: 'grow' }, el('div', { class: 'title' }, title), sub ? el('div', { class: 'meta' }, sub) : null)),
    extra || null, holder);
}

function renderUnlock() {
  const b = section('unlock');
  const u = S.unlock;
  b.append(unlockRow('Daily arm', `Project refs and shared vaults; up to ${u.arm.max}`, sel.arm, u.arm.chips));
  const sets = el('div', { class: 'sets', role: 'group', 'aria-label': 'Open access scope' });
  const drawSets = () => {
    sets.replaceChildren();
    for (const [label, val] of [['Shared', ['shared']], ['Project', ['project']], ['Both', ['shared', 'project']]]) {
      const on = sel.open.sets.length === val.length && val.every((v) => sel.open.sets.includes(v));
      sets.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': String(on), onclick: () => { sel.open.sets = val; drawSets(); } }, label));
    }
  };
  drawSets();
  b.append(unlockRow('Open access', `Any agent, without a project; up to ${u.open.max}`, sel.open, u.open.chips, sets));
  if (u.items.length) b.append(el('h3', {}, 'Sensitive items'));
  for (const it of u.items) {
    sel.items[it.name] ||= { on: false, dur: null };
    const mode = it.mode === 'budget' ? `, ${it.uses} uses` : '';
    b.append(unlockRow(it.label, `${it.name} (${it.kind}${mode}); up to ${it.max}`, sel.items[it.name], it.chips));
  }
  if (u.presets.length) b.append(el('h3', {}, 'Presets'));
  for (const p of u.presets) {
    sel.presets[p.name] ||= { on: false, dur: null };
    b.append(unlockRow(p.label || p.name, p.items.join(', '), sel.presets[p.name], p.chips));
  }
}

function renderApproved() {
  const b = section('approved');
  if (!S.approved.length) {
    b.append(el('p', { class: 'empty' }, 'No standing approvals.'));
    return;
  }
  for (const proj of S.approved) {
    const card = el('div', { class: 'card' }, el('div', { class: 'title' }, proj.project));
    for (const r of proj.refs) {
      card.append(el('div', { class: 'spread row' },
        el('div', {}, el('div', {}, r.display), el('code', {}, r.ref), el('div', { class: 'meta' }, `approved ${when(r.approvedAt)}`)),
        el('button', { type: 'button', class: 'danger', onclick: () => run({ revoke: [r.id] }) }, 'Revoke')));
    }
    b.append(card);
  }
}

function renderActivity() {
  const b = section('activity');
  if (!S.activity.length) {
    b.append(el('p', { class: 'empty' }, 'No activity yet.'));
    return;
  }
  const ul = el('ul', { class: 'events' });
  for (const e of S.activity) {
    const parts = [e.type, e.result || e.word, e.project, e.account, e.ref || e.item || e.tier, e.duration, e.reason, e.detail].filter(Boolean);
    ul.append(el('li', {}, el('span', { class: 'meta' }, when(e.time) + '  '), parts.join(' · ')));
  }
  b.append(ul);
}

function prfText(p) {
  const word = (v) => (v === true ? 'works' : v === false ? 'failed' : 'untested');
  return `PRF: iPhone/iPad ${word(p.prf.ios)}, Mac ${word(p.prf.macos)} · PRF wrap: ${p.wrap || 'none'}`;
}

function renderPasskeys() {
  const b = section('passkeys');
  for (const p of S.passkeys) {
    b.append(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, p.label), el('div', { class: 'meta' }, `${p.authenticator} · added ${when(p.created)}` + (p.lastUsed ? ` · used ${ago(p.lastUsed)}` : '')),
        el('div', { class: 'meta' }, prfText(p))),
      el('button', { type: 'button', class: 'danger', disabled: S.passkeys.length < 2, onclick: () => run({ removePasskey: p.id }) }, 'Remove')));
  }
  if (S.enroll) return;
  const name = el('input', { maxlength: '64', placeholder: 'Mac' });
  b.append(el('div', { class: 'card' },
    el('label', { class: 'field' }, 'New passkey name', name),
    el('p', { class: 'hint' }, 'Create the passkey on this device, then approve adding it with an existing passkey.'),
    el('button', { type: 'button', onclick: () => addPasskey(name.value) }, 'Add passkey')));
  if (!S.prfEvidence.ios && !S.prfEvidence.macos) {
    b.append(el('p', { class: 'hint' }, 'No passkey has unlocked with PRF yet.'));
  }
}

// --- selection to request ---
function selection() {
  const out = {};
  if (sel.approve.size) out.approve = [...sel.approve];
  if (sel.arm.on) out.arm = sel.arm.dur;
  if (sel.open.on) out.open = { duration: sel.open.dur, sets: sel.open.sets };
  const items = {};
  for (const [n, v] of Object.entries(sel.items)) if (v.on) items[n] = v.dur;
  if (Object.keys(items).length) out.items = items;
  const presets = Object.entries(sel.presets).filter(([, v]) => v.on);
  if (presets.length > 1) throw new Error('Choose one preset at a time.');
  if (presets.length) out.preset = { name: presets[0][0], duration: presets[0][1].dur };
  return out;
}

function updateReview() {
  let n = sel.approve.size + (sel.arm.on ? 1 : 0) + (sel.open.on ? 1 : 0);
  n += Object.values(sel.items).filter((v) => v.on).length + Object.values(sel.presets).filter((v) => v.on).length;
  const btn = $('review');
  btn.disabled = n === 0;
  btn.textContent = n ? `Review and approve (${n})` : 'Review and approve';
}

function clearSelection() {
  sel.approve.clear();
  sel.arm.on = false;
  sel.open.on = false;
  for (const v of Object.values(sel.items)) v.on = false;
  for (const v of Object.values(sel.presets)) v.on = false;
}

// --- confirmation and passkey ---
let pending = null; // { begin, resolve, reject }
let passkeyOperations = 0;

// Signed admin fields, labelled; the diff and diff stat keep their lines.
function adminFields(a) {
  const row = (name, cls, v) => v && el('div', {}, name + ' ', field('code', cls, v));
  return el('div', {},
    row('Operation', 'operation', a.operation),
    row('Commit', 'commit', a.commit),
    row('Subject', 'subject', a.subject),
    row('File', 'file', a.file),
    row(a.file ? 'New SHA-256' : 'SHA-256', 'sha256', a.sha256),
    a.diffStat && el('div', {}, 'Diff stat'), field('pre', 'signed-details', a.diffStat),
    a.diff && el('div', {}, 'Diff'), field('pre', 'signed-details', a.diff),
  );
}

function showConfirm(b) {
  const list = $('confirm-list');
  list.replaceChildren();
  // Lines arrive sorted sensitive first; group consecutive lines by kind.
  let ul = null, key = '';
  for (const l of b.summary) {
    const k = (l.sensitive ? 'Sensitive: ' : '') + l.kind;
    if (k !== key) {
      key = k;
      ul = el('ul', {});
      list.append(el('div', { class: l.sensitive ? 'group-sensitive' : '' }, el('h3', {}, k), ul));
    }
    ul.append(el('li', {},
      field('div', 'title', l.project),
      l.account && el('div', {}, 'Account ', field('code', 'account', l.account)),
      l.operation && el('div', {}, 'Operation ', field('code', 'operation', l.operation)),
      field('div', 'display', l.display),
      field('code', 'ref', l.ref),
      l.unverified && el('div', { class: 'meta' }, 'not yet verified'),
      l.credential && el('div', {}, 'Credential ID ', field('code', 'credential', l.credential)),
      l.spki && el('div', {}, 'SPKI SHA-256 ', field('code', 'spki', l.spki)),
      l.admin && adminFields(l.admin),
    ));
  }
  $('confirm-exp').textContent = `This approval is valid ${until(b.expires)}.`;
  $('confirm').hidden = false;
  $('confirm-go').focus();
  return new Promise((resolve, reject) => { pending = { begin: b, resolve, reject }; });
}

function hideConfirm() {
  $('confirm').hidden = true;
  pending = null;
}

// The passkey prompt runs straight from the Approve tap so Safari sees a
// user gesture.
$('confirm-go').addEventListener('click', async () => {
  if (!pending) return;
  const { begin: b, resolve, reject } = pending;
  hideConfirm();
  try {
    const pk = {
      challenge: unb64u(b.challenge), rpId: S.rpId, userVerification: 'required', timeout: 120000,
      allowCredentials: b.allow.map((id) => ({ type: 'public-key', id: unb64u(id) })),
    };
    if (b.prfSalt) pk.extensions = { prf: { eval: { first: unb64u(b.prfSalt) } } };
    const a = await navigator.credentials.get({ publicKey: pk });
    const r = a.response;
    const first = a.getClientExtensionResults().prf?.results?.first;
    resolve(await api('/api/finish', {
      id: a.id, clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData),
      signature: b64u(r.signature), prf: first ? b64u(first) : null,
    }));
  } catch (e) { reject(e); }
});
$('confirm-cancel').addEventListener('click', () => {
  if (pending) pending.reject(new Error('Cancelled.'));
  hideConfirm();
});

// run begins an approval for selection s, confirms it and signs it.
async function run(s, okText) {
  passkeyOperations++;
  try {
    notice('', '');
    const b = await api('/api/begin', s);
    await showConfirm(b);
    notice('ok', okText || 'Approved.');
    return true;
  } catch (e) {
    notice('bad', e.message || String(e));
    for (const [label, list] of [['Not found', e.failedRequestIds], ['Not checked', e.uncheckedRequestIds], ['Request again', e.noncanonicalRequestIds]]) {
      if (!list?.length) continue;
      $('notice').append(el('div', {}, label + ':'), el('ul', {}, list.map((id) =>
        el('li', {}, el('a', { href: '#p-' + id }, id)))));
    }
    return false;
  } finally {
    passkeyOperations--;
    refresh();
  }
}

$('review').addEventListener('click', async () => {
  let s;
  try { s = selection(); } catch (e) { notice('bad', e.message); return; }
  if (await run(s)) clearSelection();
});

async function deny(idOrIds) {
  const ids = Array.isArray(idOrIds) ? idOrIds : [idOrIds];
  try {
    await api('/api/deny', { ids });
    for (const id of ids) sel.approve.delete(id);
    notice('ok', 'Denied.');
  } catch (e) { notice('bad', e.message); }
  refresh();
}

async function lock(kind, what = '') {
  try {
    await api('/api/lock', { kind, what });
    notice('ok', kind === 'all' ? 'Everything locked.' : 'Locked.');
  } catch (e) { notice('bad', e.message); }
  refresh();
}

// --- registration ---
async function createCredential(rb, labelText) {
  const cred = await navigator.credentials.create({ publicKey: {
    rp: { id: rb.rpId, name: 'opgate' },
    user: { id: unb64u(rb.userId), name: 'opgate approver', displayName: labelText || 'opgate approver' },
    challenge: unb64u(rb.challenge),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    excludeCredentials: (rb.exclude || []).map((id) => ({ type: 'public-key', id: unb64u(id) })),
    attestation: 'none', timeout: 120000,
    extensions: { prf: {} },
  } });
  const r = cred.response;
  if (!r.getPublicKey || !r.getAuthenticatorData || !r.getPublicKey()) throw new Error('This browser cannot report the passkey public key.');
  return api('/api/register/finish', {
    challenge: rb.challenge, id: cred.id, label: labelText,
    clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.getAuthenticatorData()),
    publicKey: b64u(r.getPublicKey()), alg: r.getPublicKeyAlgorithm(),
  });
}

$('enroll-go').addEventListener('click', async () => {
  passkeyOperations++;
  try {
    const rb = await api('/api/register/begin', { enrollCode: $('enroll-code').value.trim() });
    const res = await createCredential(rb, $('enroll-label').value.trim());
    notice('ok', res.registered ? 'Passkey registered.' : 'A passkey already exists; approve this one from the Passkeys section.');
  } catch (e) { notice('bad', e.message || String(e)); }
  finally { passkeyOperations--; refresh(); }
});

async function addPasskey(labelText) {
  passkeyOperations++;
  try {
    const rb = await api('/api/register/begin', {});
    const res = await createCredential(rb, labelText.trim());
    if (!res.registered) {
      await run({ addPasskey: res.registration }, 'Passkey added.');
      return;
    }
    notice('ok', 'Passkey registered.');
  } catch (e) { notice('bad', e.message || String(e)); }
  finally { passkeyOperations--; }
  refresh();
}

// --- loading ---
const reload = $('reload');
let activeRefresh = null;
async function refresh() {
  activeRefresh?.abort();
  const request = activeRefresh = new AbortController();
  const timer = setTimeout(() => request.abort(), 15000);
  reload.textContent = 'Refreshing…';
  try {
    const state = await api('/api/state' + (linkID ? '?r=' + encodeURIComponent(linkID) : ''), undefined, request.signal);
    if (request !== activeRefresh) return;
    S = state;
    if (firstLoad) {
      firstLoad = false;
      // Only the single row a /r/<id> link names starts ticked; nothing else.
      for (const p of S.pending) if (p.selected && !p.truncated) sel.approve.add(p.id);
    }
    const approvable = new Set(S.pending.filter((p) => !p.truncated).map((p) => p.id));
    for (const id of sel.approve) if (!approvable.has(id)) sel.approve.delete(id);
    render();
    if (linkID && !refresh.scrolled) {
      refresh.scrolled = true;
      const row = document.getElementById('p-' + linkID);
      if (row) row.scrollIntoView({ block: 'center' });
    }
    $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
  } catch (e) {
    if (request === activeRefresh) notice('bad', request.signal.aborted ? 'Refresh timed out' : e.message);
  } finally {
    clearTimeout(timer);
    if (request === activeRefresh) {
      activeRefresh = null;
      reload.textContent = 'Refresh';
    }
  }
}

const inputFocused = () => document.activeElement?.matches('input, textarea, select, [contenteditable=true]');
const canPull = () => window.scrollY === 0 && !pending && !inputFocused() && !passkeyOperations && !activeRefresh;
const pullHint = $('pull-hint');
let pullStart = null;
function showPullHint(show) {
  pullHint.hidden = !show;
  $('updated').hidden = show;
}
function resetPull() {
  pullStart = null;
  showPullHint(false);
}
window.addEventListener('touchstart', (e) => {
  if (e.touches.length === 1 && canPull()) pullStart = e.touches[0].clientY;
  else resetPull();
}, { passive: true });
window.addEventListener('touchmove', (e) => {
  if (pullStart === null) return;
  if (e.touches.length !== 1 || !canPull()) { resetPull(); return; }
  const distance = e.touches[0].clientY - pullStart;
  if (distance <= 0) { resetPull(); return; }
  if (e.cancelable) e.preventDefault();
  showPullHint(distance > 70);
}, { passive: false });
window.addEventListener('touchend', () => {
  const ready = !pullHint.hidden && canPull();
  resetPull();
  if (ready) refresh();
}, { passive: true });
window.addEventListener('touchcancel', resetPull, { passive: true });

reload.addEventListener('click', refresh);
document.addEventListener('visibilitychange', () => { if (!document.hidden && !passkeyOperations) refresh(); });
setInterval(() => { if (!document.hidden && !passkeyOperations && !inputFocused() && !activeRefresh) refresh(); }, 30000);
refresh();
