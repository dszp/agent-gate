// opgate approval page. Every piece of text that came from an agent (project,
// ref, reason) or from the server is rendered with textContent via el(); the
// page never assigns innerHTML. What gets approved is the server's payload:
// the sticky bar lists the server's summary lines for it, and the passkey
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

// facts renders the broker's labelled values for an action, one element
// each, so no value can run into another or into the reason.
function facts(list) {
  if (!list || !list.length) return null;
  return el('dl', { class: 'facts' }, ...list.flatMap((f) => [field('dt', null, f.label), field('dd', 'fact', f.value)]));
}

const CF_MODES = { daily: 'Daily', stored: 'Stored' };

// cfScope renders a Cloudflare scope: the minter and account, then one entry
// per permission group with every resource it covers and its broad marks.
function cfScope(v) {
  if (!v) return null;
  const minter = v.minterLabel ? `${v.minterLabel} (${v.minter})` : v.minter;
  return el('div', { class: 'cf' },
    el('div', {}, 'Minter ', field('code', 'minter', minter), v.account ? ' · Account ' : null, field('code', 'account', v.account)),
    v.mode && el('div', {}, 'Mode ', field('span', 'mode', CF_MODES[v.mode] || v.mode)),
    v.vault && el('div', {}, 'Vault ', field('span', 'vault', v.vault)),
    v.lifetime && el('div', {}, 'Lifetime ', field('span', 'lifetime', v.lifetime)),
    cfLines(v));
}

// cfLines is the list of permission groups: each with every resource it
// covers, broad marks as badges, and a group the minter does not report
// flagged. The same rendering serves pending rows and approved scopes.
function cfLines(v) {
  return el('ul', { class: 'cf-lines' }, ...(v.lines || []).map((l) => el('li', { class: l.broad && l.broad.length ? 'broad' : '' },
    ...(l.broad || []).map((b) => el('span', { class: 'badge' }, b)),
    field('span', 'title', l.group),
    l.unresolved && el('span', { class: 'bad' }, ' Not reported by the minter'),
    el('div', { class: 'meta' }, (l.resources || []).join(' · ')))));
}

// ghScope renders a GitHub scope: the minter and account, then every
// permission and repository (the server's order), marks as badges.
function ghScope(v) {
  if (!v) return null;
  const minter = v.minterLabel ? `${v.minterLabel} (${v.minter})` : v.minter;
  return el('div', { class: 'cf' },
    el('div', {}, 'Minter ', field('code', 'minter', minter), v.account ? ' · Account ' : null, field('code', 'account', v.account)),
    v.noProject && el('div', {}, 'No project: only the user and machine that asked can use this token.'),
    v.window && el('div', {}, 'Window ', field('span', 'lifetime', v.window)),
    el('ul', { class: 'cf-lines' }, ...(v.lines || []).map((l) => el('li', { class: l.mark ? 'broad' : '' },
      l.mark && el('span', { class: 'badge' }, l.mark), field('span', 'title', l.text)))));
}

async function api(path, body, signal) {
  const opts = body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
  const r = await fetch(path, { ...opts, cache: 'no-store', credentials: 'same-origin', signal });
  let j = {};
  try { j = await r.json(); } catch { /* non-JSON error */ }
  if (signal?.aborted) throw signal.reason;
  if (!r.ok) {
    const error = new Error(j.error || `HTTP ${r.status}`);
    error.status = r.status;
    error.failedRequestIds = j.failedRequestIds;
    error.uncheckedRequestIds = j.uncheckedRequestIds;
    error.noncanonicalRequestIds = j.noncanonicalRequestIds;
    throw error;
  }
  return j;
}

let refreshFailed = false; // the notice shows a refresh failure
function notice(cls, text) {
  refreshFailed = false;
  const n = $('notice');
  n.hidden = !text;
  n.className = 'notice ' + (cls || '');
  n.textContent = show(text || '');
}

function showError(e) {
  const msg = e?.name === 'NotAllowedError' ? 'The passkey prompt was cancelled or timed out; nothing was approved.' : (e?.message || String(e));
  notice('bad', msg);
  for (const [label, list] of [['Not found', e?.failedRequestIds], ['Not checked', e?.uncheckedRequestIds], ['Request again', e?.noncanonicalRequestIds]]) {
    if (!list?.length) continue;
    $('notice').append(el('div', {}, label + ':'), el('ul', {}, list.map((id) =>
      el('li', {}, el('a', { href: '#p-' + id }, id)))));
  }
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
// Every pending request is ticked unless the owner unticked it in this page
// session; unlocks are never ticked for the owner. An admin request is
// approved on its own, so while one is pending only the newest admin request
// is ticked and agent requests wait unticked until no admin request is left.
const linkID = location.pathname.startsWith('/r/') ? decodeURIComponent(location.pathname.slice(3)) : '';
const historyView = location.pathname === '/activity';
let S = null;          // last /api/state
const unticked = new Set(); // pending IDs the owner unticked
const autoTicked = new Set(); // pending IDs the page ticked (not the owner)
const sel = {
  approve: new Set(),
  arm: { on: false, dur: null },
  open: {},    // origin ('' = this host, else remote name) -> { on, dur, sets }
  items: {},   // name -> { on, dur }
  presets: {}, // name -> { on, dur }
  cfMode: {},  // Cloudflare pending ID -> chosen mode
  cfHours: {}, // Cloudflare change request ID -> chosen hours
  cfVault: {}, // Cloudflare pending ID -> chosen vault ID, stored mode
  cfDays: {},  // Cloudflare pending ID -> chosen lifetime in days, stored mode
  ghHours: {}, // GitHub change request ID -> chosen window in hours
};

// --- origins: a tab per machine ---
// '' is this host; each configured remote machine is a tab of its own. With no
// remote configured there are no tabs and the page is unchanged.
const ORIGIN_KEY = 'opgate-origin';
let activeOrigin = '';
try { activeOrigin = localStorage.getItem(ORIGIN_KEY) || ''; } catch { /* not remembered */ }
const origins = () => (S && S.origins) || [];
const configured = (name) => origins().some((o) => o.name === name);
const originLabel = (name) => (origins().find((o) => o.name === name) || { label: name }).label;
// A row whose remote is no longer configured shows on This host, so no row
// is ever hidden; its origin line says so.
const tabOf = (p) => (p.origin && configured(p.origin) ? p.origin : '');
const rowsOf = (name) => (S ? S.pending.filter((p) => tabOf(p) === name) : []);
const originLine = (p) => (configured(p.origin) ? `from ${originLabel(p.origin)} (remote)` : `from ${p.origin} (remote, not configured)`);
// The bar acts on what the active tab shows and nothing else: ticks on other
// tabs are kept but inert until their tab is active.
// A row that cannot be approved as shown is never part of the selection.
const problemOf = (p) => (p.cf || p.gh || {}).problem;
const canApprove = (p) => !p.truncated && !problemOf(p);
const activeRows = () => rowsOf(activeOrigin).filter(canApprove);
const activeTicked = () => activeRows().filter((p) => sel.approve.has(p.id));
function otherTicks() {
  const own = new Set(activeRows().map((p) => p.id));
  let n = approvable().filter((p) => sel.approve.has(p.id) && !own.has(p.id)).length;
  const on = (o) => o && o.on;
  if (activeOrigin) {
    n += [sel.arm, sel.open[''], ...Object.values(sel.items), ...Object.values(sel.presets)].filter(on).length;
  } else {
    n += Object.keys(sel.open).filter((k) => k !== '' && on(sel.open[k])).length;
  }
  if (activeOrigin) n += Object.keys(sel.open).filter((k) => k !== '' && k !== activeOrigin && on(sel.open[k])).length;
  return n;
}
const openSel = (name) => (sel.open[name] ||= { on: false, dur: null, sets: ['shared', 'project'] });
function chooseOrigin(name) {
  if (passkeyOperations) return; // the prompt is for the selection shown
  activeOrigin = name;
  try { localStorage.setItem(ORIGIN_KEY, name); } catch { /* not remembered */ }
  render();
}

const approvable = () => (S ? S.pending.filter(canApprove) : []);

// autoTick is what the page ticks by itself: the newest admin request while
// any is pending, otherwise every request.
function autoTick() {
  const rows = approvable();
  const admins = rows.filter((p) => p.admin);
  if (!admins.length) return new Set(rows.map((p) => p.id));
  const newest = admins.reduce((a, b) => (b.first > a.first ? b : a));
  return new Set([newest.id]);
}

// syncPending ticks new requests, drops page ticks the admin rule no longer
// allows, and forgets requests that are gone. The owner's own ticks and
// unticks stand.
function syncPending() {
  const live = new Set(approvable().map((p) => p.id));
  for (const set of [sel.approve, unticked, autoTicked]) for (const id of set) if (!live.has(id)) set.delete(id);
  const want = autoTick();
  for (const id of autoTicked) {
    if (!want.has(id)) { autoTicked.delete(id); sel.approve.delete(id); }
  }
  const added = [];
  for (const id of want) {
    if (unticked.has(id) || sel.approve.has(id)) continue;
    sel.approve.add(id);
    autoTicked.add(id);
    added.push(id);
  }
  return added;
}

// tick records the owner's own choice for one request.
function tick(id, on) {
  autoTicked.delete(id);
  arrived.delete(id); // the owner has seen it; a later own tick is not an arrival
  if (on) { unticked.delete(id); sel.approve.add(id); } else { unticked.add(id); sel.approve.delete(id); }
}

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
  if (activeOrigin && !origins().some((o) => o.name === activeOrigin)) activeOrigin = ''; // the remote was removed
  for (const name of Object.keys(sel.open)) if (name && !configured(name)) delete sel.open[name];
  renderTabs();
  renderStatus();
  renderPending();
  renderUnlock();
  renderApproved();
  renderCloudflare();
  renderGitHub();
  renderActivity();
  renderPasskeys();
  selectionChanged();
}

function renderTabs() {
  const nav = $('tabs');
  const hadFocus = nav.contains(document.activeElement);
  const panel = $('origin-panel');
  nav.replaceChildren();
  nav.hidden = !origins().length;
  if (nav.hidden) { panel.removeAttribute('role'); panel.removeAttribute('aria-labelledby'); return; }
  panel.setAttribute('role', 'tabpanel');
  panel.setAttribute('aria-labelledby', 'tab-' + (activeOrigin || 'this-host'));
  // 'this-host' is a reserved remote name (config.reservedRemoteName), so tab ids cannot collide.
  const tabs = [{ name: '', label: 'This host' }, ...origins()];
  const buttons = tabs.map((o) => {
    const n = rowsOf(o.name).length;
    const b = el('button', {
      type: 'button', role: 'tab', id: 'tab-' + (o.name || 'this-host'), 'aria-controls': 'origin-panel', class: 'tab' + (n ? ' has-pending' : ''),
      'aria-selected': String(o.name === activeOrigin), tabindex: o.name === activeOrigin ? '0' : '-1',
      onclick: () => chooseOrigin(o.name),
    }, o.label + (n ? ` (${n})` : ''));
    return b;
  });
  // Arrow keys move between tabs, as a tablist does.
  nav.onkeydown = (e) => {
    const i = tabs.findIndex((o) => o.name === activeOrigin);
    const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (!d) return;
    e.preventDefault();
    chooseOrigin(tabs[(i + d + tabs.length) % tabs.length].name); // render() keeps the focus on the active tab
  };
  nav.append(...buttons);
  if (hadFocus) buttons.find((b) => b.getAttribute('aria-selected') === 'true').focus();
}

// The open state of the folded groups inside Status, which is rebuilt on every
// refresh; the folded sections keep their own <details> across refreshes.
const openFolds = new Set();
const FOLD_AFTER = 5;

// foldRows returns rows as they are, or folded behind a summary line when there
// are more than FOLD_AFTER of them, so a busy day doesn't push the rest of the
// page down. `key` keeps the fold open across refreshes once the owner opens it.
// `alert` (a count of rows with a failure or from a removed remote) shows on the
// summary line, so folding never hides a warning.
function foldRows(key, summary, rows, alert) {
  if (rows.length <= FOLD_AFTER) return rows;
  const d = el('details', { class: 'fold-group' },
    el('summary', {}, summary, alert ? el('span', { class: 'bad' }, ` · ${alert} ${alert === 1 ? 'needs' : 'need'} attention`) : null), ...rows);
  d.open = openFolds.has(key);
  d.addEventListener('toggle', () => (d.open ? openFolds.add(key) : openFolds.delete(key)));
  return [d];
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function section(id) {
  const b = $(id).querySelector('.body');
  b.replaceChildren();
  return b;
}

function renderStatus() {
  const b = section('status');
  const st = S.status;
  const rows = [];
  if (activeOrigin) {
    const w = (st.remote_open || {})[activeOrigin];
    if (w) rows.push([`Open access (${(w.sets || []).join(' and ')})`, until(w.until), 'tier', 'open:' + activeOrigin]);
  } else {
    if (st.arm) rows.push(['Daily arm', until(st.arm), 'tier', 'arm']);
    if (st.open) rows.push([`Open access (${(st.openSets || []).join(' and ')})`, until(st.open), 'tier', 'open']);
    for (const it of st.items) {
      rows.push([`${it.label} (${it.name})`, until(it.until) + (it.usesLeft ? `, ${it.usesLeft} uses left` : ''), 'item', it.name]);
    }
  }
  const cf = S.cloudflare;
  const cfTokens = cf ? cf.tokens.filter((t) => tabOf(t) === activeOrigin) : [];
  const cfChanges = cf ? (cf.changes || []).filter((c) => tabOf(c) === activeOrigin) : [];
  const cfWaiting = cf && !activeOrigin ? cf.awaitingCleanup : 0;
  const gh = S.github;
  const ghTokens = gh ? gh.tokens.filter((t) => tabOf(t) === activeOrigin) : [];
  const ghChanges = gh ? (gh.changes || []).filter((c) => tabOf(c) === activeOrigin) : [];
  const ghWaiting = gh && !activeOrigin ? gh.awaitingRevoke : 0;
  const ghGroup = ghTokens.length || ghChanges.length || ghWaiting;
  // Shown even with everything locked: that is when the fallback is used.
  if (gh && gh.askpass && !activeOrigin) {
    b.append(el('div', { class: 'card sensitive' }, 'When opgate refuses a GitHub request, git uses an askpass credential that bypasses opgate\'s scope and revocation. To stop that, set helper_fallback = "quit" in items.toml.'));
  }
  if (!rows.length && !cfTokens.length && !cfChanges.length && !cfWaiting && !ghGroup) {
    b.append(el('p', { class: 'empty' }, activeOrigin ? 'Open access is locked.' : 'Everything is locked.'));
    return;
  }
  for (const [name, text, kind, what] of rows) {
    b.append(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, name), el('div', { class: 'meta' }, text)),
      el('button', { type: 'button', onclick: () => lock(kind, what) }, 'Lock')));
  }
  if (cfTokens.length || cfChanges.length || cfWaiting) b.append(cfStatus(cfTokens, cfChanges, cfWaiting));
  if (ghGroup) b.append(ghStatus(ghTokens, ghChanges, ghWaiting));
  if (!activeOrigin) b.append(el('div', { class: 'row' }, el('button', { type: 'button', class: 'danger', onclick: () => lock('all') }, 'Lock all')));
}

const CF_DAILY_LOCKED = 'Locked. Cloudflare minting resumes at the next daily arm.';
const CF_CHANGE_LOCKED = 'Locked. The change token is deleted and is not minted again.';
const CF_UNMINTED_LOCKED = 'Locked. The change is not minted.';

// cfStatus is the Cloudflare group of Status: one row per live token with its
// own Lock, one per approved change with no token yet (locked by its ID), and
// the count of tokens opgate could not yet delete.
function cfStatus(tokens, changes, waiting) {
  const g = el('div', {}, el('h3', {}, 'Cloudflare'));
  const rows = [];
  for (const t of tokens) {
    const change = t.kind === 'change';
    rows.push(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, `${change ? 'Change ' : ''}${t.title} · ${t.minterLabel || t.minter} · ${until(t.expires)}`),
        // Same marker a pending row gets: it shows here only because its remote is gone.
        t.origin && !configured(t.origin) && el('div', { class: 'meta' }, `from ${t.origin} (remote, not configured)`)),
      el('button', { type: 'button', onclick: () => lock('cf', t.id, change ? CF_CHANGE_LOCKED : CF_DAILY_LOCKED) }, 'Lock')));
  }
  for (const c of changes) {
    rows.push(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, `Change ${c.id} · ${c.minterLabel || c.minter} · ${until(c.until)}`),
        el('div', { class: c.error ? 'bad' : 'meta' }, c.error ? `Not minted: ${c.error}` : 'Not minted yet.'),
        c.origin && !configured(c.origin) && el('div', { class: 'meta' }, `from ${c.origin} (remote, not configured)`)),
      el('button', { type: 'button', onclick: () => lock('cf-change', c.id, CF_UNMINTED_LOCKED) }, 'Lock')));
  }
  const cfAlert = tokens.filter((t) => t.origin && !configured(t.origin)).length
    + changes.filter((c) => c.error || (c.origin && !configured(c.origin))).length;
  g.append(...foldRows('status-cf', `${plural(tokens.length, 'live token', 'live tokens')}${changes.length ? `, ${plural(changes.length, 'change', 'changes')} not minted` : ''}`, rows, cfAlert));
  // A locked daily token is minted again after the next arm; a locked
  // change token never is (ruling F16).
  if (tokens.some((t) => t.kind !== 'change')) g.append(el('p', { class: 'hint' }, 'A locked project token is deleted at Cloudflare. Minting resumes at the next daily arm.'));
  if (tokens.some((t) => t.kind === 'change')) g.append(el('p', { class: 'hint' }, 'A locked change token is deleted at Cloudflare and is not minted again.'));
  if (waiting) g.append(el('p', { class: 'hint' }, `${waiting} Cloudflare ${waiting === 1 ? 'token' : 'tokens'} awaiting cleanup`));
  return g;
}

const GH_DAILY_LOCKED = 'Locked. GitHub minting for this project resumes at the next daily arm.';
const GH_CHANGE_LOCKED = 'Locked. The change gets no more tokens.';

// ghStatus is the GitHub group of Status: one row per live token and one per
// approved change with no live token, each with its own Lock.
function ghStatus(tokens, changes, waiting) {
  const g = el('div', {}, el('h3', {}, 'GitHub'));
  const rows = [];
  // Same marker a pending row gets: it shows here only because its remote is gone.
  const gone = (t) => t.origin && !configured(t.origin) && el('div', { class: 'meta' }, `from ${t.origin} (remote, not configured)`);
  for (const t of tokens) {
    const change = t.kind === 'change';
    rows.push(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, `${change ? 'Change ' : ''}${t.title} · ${t.minterLabel || t.minter} · ${until(t.until)}`), gone(t)),
      el('button', { type: 'button', onclick: () => lock('gh', t.id, change ? GH_CHANGE_LOCKED : GH_DAILY_LOCKED) }, 'Lock')));
  }
  for (const c of changes) {
    rows.push(el('div', { class: 'card spread' },
      el('div', {}, el('div', { class: 'title' }, `Change ${c.id} · ${c.minterLabel || c.minter} · ${until(c.until)}`),
        el('div', { class: c.error ? 'bad' : 'meta' }, c.error ? `No live token. Last failure: ${c.error}` : 'No live token.'),
        gone(c)),
      el('button', { type: 'button', onclick: () => lock('gh-change', c.id, GH_CHANGE_LOCKED) }, 'Lock')));
  }
  const ghAlert = tokens.filter((t) => t.origin && !configured(t.origin)).length
    + changes.filter((c) => c.error || (c.origin && !configured(c.origin))).length;
  g.append(...foldRows('status-gh', `${plural(tokens.length, 'live token', 'live tokens')}${changes.length ? `, ${plural(changes.length, 'change', 'changes')} without one` : ''}`, rows, ghAlert));
  // A locked daily token is minted again after the next arm; a locked change
  // never is.
  if (tokens.some((t) => t.kind !== 'change')) g.append(el('p', { class: 'hint' }, 'Lock revokes a project token at GitHub. The project gets a new one after the next daily arm.'));
  if (changes.length || tokens.some((t) => t.kind === 'change')) g.append(el('p', { class: 'hint' }, 'Lock ends a change for good.'));
  if (waiting) g.append(el('p', { class: 'hint' }, `${waiting} GitHub ${waiting === 1 ? 'token' : 'tokens'} awaiting revoke`));
  return g;
}

const rowName = (p) => (p.title || p.path || p.project || 'an unnamed request') + (p.origin ? ` (${originLabel(p.origin)})` : '');

function renderPending() {
  const b = section('pending');
  const mine = rowsOf(activeOrigin);
  if (!mine.length) {
    b.append(el('p', { class: 'empty' }, 'No pending requests.'));
    return;
  }
  const ids = mine.filter(canApprove).map((p) => p.id);
  const controls = el('div', { class: 'row' });
  if (ids.some((id) => sel.approve.has(id))) {
    controls.append(el('button', { type: 'button', onclick: () => { for (const id of ids) tick(id, false); render(); } }, 'Untick all'));
  }
  // Tick all returns the listed requests to the page's own rule (which,
  // while an admin request is pending, ticks only the newest admin request).
  if (ids.some((id) => unticked.has(id))) {
    controls.append(el('button', { type: 'button', onclick: () => {
      for (const id of ids) unticked.delete(id);
      syncPending(); // the owner's own action: nothing counts as arrived
      render();
    } }, 'Tick all'));
  }
  // One "Deny all" per project with more than one row.
  const byProject = new Map();
  for (const p of mine) {
    if (!p.project) continue; // admin and SSH rows have no project
    byProject.set(p.project, [...(byProject.get(p.project) || []), p]);
  }
  for (const [project, rows] of byProject) {
    if (rows.length < 2) continue;
    controls.append(el('button', { type: 'button', class: 'danger', onclick: () => deny(rows) },
      `Deny all ${rows.length} from `, field('span', null, rows[0].path || project), rows[0].origin ? ` (${originLabel(rows[0].origin)})` : ''));
  }
  if (controls.childElementCount) b.append(controls);
  for (const p of mine) {
    const box = el('input', { type: 'checkbox', 'aria-label': 'Approve this request' });
    box.disabled = !canApprove(p);
    box.checked = sel.approve.has(p.id);
    box.addEventListener('change', () => { tick(p.id, box.checked); renderPending(); selectionChanged(); });
    const kind = p.admin ? 'Admin request' : p.kind === 'action' ? `One-time ${p.action || 'use'}`
      : p.kind === 'unlock' ? 'Unlock request' : p.cf ? (p.cf.change ? 'Cloudflare change token' : 'Cloudflare token scope')
        : p.gh ? (p.gh.change ? 'GitHub change token' : 'GitHub token scope') : 'Ref access';
    const meta = [kind, `asked ${ago(p.first)}`];
    if (p.kind === 'unlock') meta.push('unlocks for the default time unless you pick one under Unlock');
    if (p.unverified) meta.push('not yet verified');
    if (p.truncated) meta.push('Cannot approve because the full project or ref cannot be displayed');
    if (problemOf(p)) meta.push('Cannot approve: ' + problemOf(p));
    if (p.count > 1) meta.push(`${p.count} requests, last ${ago(p.last)}`);
    if (p.waiting > 0) meta.push(p.waiting === 1 ? 'an agent is waiting' : `${p.waiting} agents waiting`);
    b.append(el('div', { class: 'card' + (p.sensitive ? ' sensitive' : ''), id: 'p-' + p.id },
      el('label', { class: 'pick' }, box,
        el('div', { class: 'grow' },
          el('div', { class: 'title' }, p.sensitive ? el('span', { class: 'badge' }, 'Sensitive') : null, field('span', null, p.title || p.path || p.project)),
          p.origin && el('div', { class: 'meta origin' }, originLine(p)),
          field('div', 'display', p.display),
          field('code', 'ref', p.ref),
          facts(p.facts),
          cfScope(p.cf),
          ghScope(p.gh),
          p.admin ? null : el('div', { class: 'reason' }, p.reason || '(no reason given)'),
          el('div', { class: 'meta' }, meta.join(' · ')))),
      p.cf && (p.cf.change ? cfHoursRow(p) : cfModeRow(p)),
      p.gh && p.gh.change && ghHoursRow(p)));
  }
}

// cfHours is the lifetime chosen for a change row: the owner's pick, or the
// lifetime asked for.
function cfHours(p) {
  const chips = p.cf.hours || [];
  const d = chips.find((c) => c.default) || chips[chips.length - 1];
  return sel.cfHours[p.id] || (d ? d.hours : 0);
}

// cfHoursRow is the lifetime choice for a change row: whole hours up to the
// lifetime asked. The owner can shorten a request, never lengthen it.
function cfHoursRow(p) {
  const cur = cfHours(p);
  return el('div', { class: 'chips', role: 'group', 'aria-label': 'Token lifetime' },
    ...(p.cf.hours || []).map((c) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(c.hours === cur),
      onclick: () => { sel.cfHours[p.id] = c.hours; renderPending(); selectionChanged(); } }, c.label)));
}

// ghHours is the window chosen for a change row: the owner's pick, or the
// longest on offer.
function ghHours(p) {
  const chips = p.gh.hours || [];
  const d = chips.find((c) => c.default) || chips[chips.length - 1];
  return sel.ghHours[p.id] || (d ? d.hours : 0);
}

// ghHoursRow is the window choice for a change row: whole hours up to the
// window asked. The owner can shorten a request, never lengthen it.
function ghHoursRow(p) {
  const cur = ghHours(p);
  return el('div', { class: 'chips', role: 'group', 'aria-label': 'Change window' },
    ...(p.gh.hours || []).map((c) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(c.hours === cur),
      onclick: () => { sel.ghHours[p.id] = c.hours; renderPending(); selectionChanged(); } }, c.label)));
}

// cfModeRow is the mode choice for a Cloudflare row. Stored mode adds the
// vault the token is written to and its lifetime in days.
function cfModeRow(p) {
  const cur = cfModeOf(p);
  const pick = (key, v) => () => { sel[key][p.id] = v; renderPending(); selectionChanged(); };
  const row = el('div', {}, el('div', { class: 'chips', role: 'group', 'aria-label': 'Token mode' },
    ...p.cf.modes.map((m) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(m === cur),
      onclick: pick('cfMode', m) }, CF_MODES[m] || m))));
  if (cur !== 'stored') return row;
  const vault = cfVaultOf(p), days = cfDaysOf(p);
  row.append(
    el('div', { class: 'chips', role: 'group', 'aria-label': 'Vault for the stored token' },
      ...(p.cf.projectVaults || []).map((v) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(v.id === vault),
        onclick: pick('cfVault', v.id) }, v.label))),
    el('div', { class: 'chips', role: 'group', 'aria-label': 'Stored token lifetime' },
      ...(p.cf.days || []).map((c) => el('button', { type: 'button', class: 'chip', 'aria-pressed': String(c.days === days),
        onclick: pick('cfDays', c.days) }, c.label))),
    el('p', { class: 'hint' }, 'opgate writes the token to an item in this vault and renews it while the daily arm is on. Locking does not delete it; revoke the approval to end it.'));
  return row;
}

// The owner's stored-mode choices for row p, or the defaults the page shows.
const cfModeOf = (p) => sel.cfMode[p.id] || p.cf.modes[0];
const cfVaultOf = (p) => sel.cfVault[p.id] || (p.cf.projectVaults && p.cf.projectVaults[0] ? p.cf.projectVaults[0].id : '');
function cfDaysOf(p) {
  const chips = p.cf.days || [];
  const d = chips.find((c) => c.default) || chips[0];
  return sel.cfDays[p.id] || (d ? d.days : 0);
}

function unlockRow(title, sub, state, chips, extra) {
  if (!state.dur) state.dur = defaultChip(chips);
  const box = el('input', { type: 'checkbox', 'aria-label': title });
  box.checked = state.on;
  box.addEventListener('change', () => { state.on = box.checked; selectionChanged(); });
  const holder = el('div', {});
  const draw = () => holder.replaceChildren(chipRow(chips, state.dur, (v, redraw) => {
    state.dur = v;
    state.on = true;
    box.checked = true;
    if (redraw) draw();
    selectionChanged();
  }));
  draw();
  return el('div', { class: 'card' },
    el('label', { class: 'pick' }, box, el('div', { class: 'grow' }, el('div', { class: 'title' }, title), sub ? el('div', { class: 'meta' }, sub) : null)),
    extra || null, holder);
}

// openRow is one origin's open-access row: its own window and its own sets.
function openRow(origin, sub) {
  const o = openSel(origin);
  const sets = el('div', { class: 'sets', role: 'group', 'aria-label': 'Open access scope' });
  const drawSets = () => {
    sets.replaceChildren();
    for (const [label, val] of [['Shared', ['shared']], ['Project', ['project']], ['Both', ['shared', 'project']]]) {
      const on = o.sets.length === val.length && val.every((v) => o.sets.includes(v));
      sets.append(el('button', { type: 'button', class: 'chip', 'aria-pressed': String(on), onclick: () => { o.sets = val; drawSets(); selectionChanged(); } }, label));
    }
  };
  drawSets();
  return unlockRow('Open access', sub, o, S.unlock.open.chips, sets);
}

function renderUnlock() {
  const b = section('unlock');
  const u = S.unlock;
  if (activeOrigin) {
    b.append(openRow(activeOrigin, `Any agent on ${originLabel(activeOrigin)}, without a project; up to ${u.open.max}`));
    return;
  }
  b.append(unlockRow('Daily arm', `Project refs and shared vaults; up to ${u.arm.max}`, sel.arm, u.arm.chips));
  b.append(openRow('', `Any agent, without a project; up to ${u.open.max}`));
  // Presets come first: one tick unlocks the usual set.
  if (u.presets.length) b.append(el('h3', {}, 'Presets'));
  for (const p of u.presets) {
    sel.presets[p.name] ||= { on: false, dur: null };
    b.append(unlockRow(p.label || p.name, p.items.join(', '), sel.presets[p.name], p.chips));
  }
  if (u.items.length) b.append(el('h3', {}, 'Sensitive items'));
  for (const it of u.items) {
    sel.items[it.name] ||= { on: false, dur: null };
    const mode = it.mode === 'budget' ? `, ${it.uses} uses` : '';
    b.append(unlockRow(it.label, `${it.name} (${it.kind}${mode}); up to ${it.max}`, sel.items[it.name], it.chips));
  }
}

// serveText is the server's served-now state for one approved ref, with
// times in local time like the rest of the page.
function serveText(v) {
  const hhmm = (iso) => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  if (!v.served) return `Not served · ${v.locked}`;
  return ['Served now', ...v.holds.map((h) => `${h.what} until ${hhmm(h.until)}` + (h.usesLeft ? ` (${h.usesLeft} uses left)` : ''))].join(' · ');
}

function renderApproved() {
  const b = section('approved');
  const nRefs = S.approved.reduce((n, p) => n + p.refs.length, 0);
  $('approved-title').textContent = S.approved.length
    ? `Approved refs — ${plural(nRefs, 'ref', 'refs')} in ${plural(S.approved.length, 'project', 'projects')}`
    : 'Approved refs';
  if (!S.approved.length) {
    b.append(el('p', { class: 'empty' }, 'No standing approvals.'));
    return;
  }
  for (const proj of S.approved) {
    const card = el('div', { class: 'card' }, el('div', { class: 'title' }, proj.origin ? `${originLabel(proj.origin)}: ${proj.path}` : proj.project));
    for (const r of proj.refs) {
      card.append(el('div', { class: 'spread row' },
        el('div', {}, el('div', {}, r.display), el('code', {}, r.ref), el('div', { class: 'meta' }, `approved ${when(r.approvedAt)}`),
          el('div', { class: 'serve ' + (r.serve.served ? 'on' : 'off') }, serveText(r.serve))),
        el('button', { type: 'button', class: 'danger', onclick: () => runAction({ revoke: [r.id] }, 'Revoked.') }, 'Revoke')));
    }
    b.append(card);
  }
}

// renderCloudflare fills the approved-scope and minter sections; both stay
// hidden when no minter is configured. The minter section also shows a
// minter that records still need but the config no longer gives, even with
// no minter configured at all (the [cloudflare] section removed).
function renderCloudflare() {
  const cf = S.cloudflare;
  const missing = S.cfMissingMinters || [];
  $('cf-scopes').hidden = !cf;
  $('cf-minters').hidden = !cf && !missing.length;
  const mb = section('cf-minters');
  for (const m of missing) {
    // The records are kept: a missing minter's deletes wait for it, and a
    // changed one's are not sent (they would answer not found). A token
    // record goes only through the minter or at its expiry, so revoking is
    // offered only when no token is left.
    const fix = m.tokens ? 'restore it there and reload.' : 'restore it there and reload, or revoke what uses it.';
    const text = m.problem === 'missing'
      ? `Minter ${m.minter} is missing from items.toml: ${fix}`
      : `Minter ${m.minter} has another kind or account_id in items.toml than what uses it was made with: ${fix}`;
    mb.append(el('div', { class: 'card' }, el('div', { class: 'bad' }, text), el('div', { class: 'meta' }, `Used by ${m.uses}`)));
  }
  if (!cf) return;
  const sb = section('cf-scopes');
  const cfGone = cf.scopes.filter((sc) => sc.origin && !configured(sc.origin)).length;
  $('cf-scopes-title').textContent = (cf.scopes.length ? `Approved Cloudflare scopes — ${cf.scopes.length}` : 'Approved Cloudflare scopes')
    + (cfGone ? ` (${cfGone} from a removed remote)` : '');
  if (!cf.scopes.length) sb.append(el('p', { class: 'empty' }, 'No Cloudflare scopes are approved.'));
  for (const sc of cf.scopes) {
    const where = sc.origin ? `${originLabel(sc.origin)}${configured(sc.origin) ? '' : ' (remote, not configured)'}: ${sc.title}` : sc.title;
    const day = (iso) => new Date(iso).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' });
    sb.append(el('div', { class: 'card' },
      el('div', { class: 'spread' },
        el('div', { class: 'title' }, `${where} · ${sc.minterLabel || sc.minter} · ${CF_MODES[sc.mode] || sc.mode}`),
        // sc.project is the key the server revokes by; it is never shown.
        el('button', { type: 'button', class: 'danger', onclick: () => runAction({ cfRevoke: [sc.project] }, 'Revoked.') }, 'Revoke')),
      sc.mode === 'stored' && el('div', { class: 'meta' }, [sc.vault && `Vault ${sc.vault}`, sc.lifetime, sc.expires && `current token ends ${day(sc.expires)}`].filter(Boolean).join(' · ')),
      sc.item && el('div', {}, 'Ref ', field('code', 'ref', sc.item)),
      sc.item && el('p', { class: 'hint' }, "List this ref in the project's secrets to use the token."),
      // A first mint that stopped (a restart) is retried by the next armed pass.
      sc.mode === 'stored' && !sc.item && el('p', { class: 'hint' }, 'The token is not written to the vault yet.'),
      sc.storedError && el('div', { class: 'bad' }, `Last failure: ${sc.storedError}`),
      sc.filterMismatch && el('p', { class: 'hint' }, "The minter's IP filter changed since this token was minted."),
      el('div', { class: 'cf' }, cfLines(sc))));
  }
  for (const it of cf.itemsLeft || []) {
    sb.append(el('div', { class: 'card' },
      // A pass retries the delete while the seal is open (after the token's own delete).
      el('div', { class: 'bad' }, '1Password item ', field('code', 'ref', it.ref), ' is not deleted yet. opgate retries while the seal is open, or you can delete it by hand.'),
      el('div', { class: 'meta' }, [it.title, it.error].filter(Boolean).join(' · '))));
  }
  for (const m of cf.minters) {
    const failed = m.status === 'failed' || !!m.lastError; // an unverified minter is not a failure
    const day = (iso) => new Date(iso).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' });
    mb.append(el('div', { class: 'card' },
      el('div', { class: failed ? 'bad' : '' }, [m.label || m.name, m.kind, m.status, m.expires && `expires ${day(m.expires)}`].filter(Boolean).join(' · ')),
      m.lastError && el('div', { class: 'meta' }, `Last failure: ${m.lastError}`)));
  }
}

// renderGitHub fills the approved scope and minter sections.
function renderGitHub() {
  const gh = S.github;
  $('gh-scopes').hidden = !gh;
  $('gh-minters').hidden = !gh || !gh.minters.length;
  const sb = section('gh-scopes'), mb = section('gh-minters');
  if (!gh) return;
  const ghGone = gh.scopes.filter((sc) => sc.origin && !configured(sc.origin)).length;
  $('gh-scopes-title').textContent = (gh.scopes.length ? `Approved GitHub scopes — ${gh.scopes.length}` : 'Approved GitHub scopes')
    + (ghGone ? ` (${ghGone} from a removed remote)` : '');
  if (!gh.scopes.length) sb.append(el('p', { class: 'empty' }, 'No GitHub scopes are approved.'));
  for (const sc of gh.scopes) {
    const where = sc.origin ? `${originLabel(sc.origin)}${configured(sc.origin) ? '' : ' (remote, not configured)'}: ${sc.title}` : sc.title;
    sb.append(el('div', { class: 'card' },
      el('div', { class: 'spread' },
        el('div', { class: 'title' }, where),
        // sc.project is the key the server revokes by; it is never shown.
        el('button', { type: 'button', class: 'danger', onclick: () => runAction({ ghRevoke: [sc.project] }, 'Revoked.') }, 'Revoke')),
      ghScope(sc)));
  }
  for (const m of gh.minters) {
    mb.append(el('div', { class: 'card' },
      el('div', { class: m.status === 'failed' || m.suspended || m.lastMintError ? 'bad' : '' }, `${m.label || m.name} · ${m.status}`),
      el('div', { class: 'meta' }, [`Account ${m.account} (${m.accountType})`, m.selection && `Repositories: ${m.selection}`].filter(Boolean).join(' · ')),
      m.permissions && el('div', { class: 'meta' }, `Permissions: ${m.permissions.join(', ')}`),
      m.suspended && el('div', { class: 'bad' }, 'Suspended: unsuspend the app installation in GitHub settings.'),
      m.error && el('div', { class: 'meta' }, `Verification failure: ${m.error}`),
      m.lastMintError && el('div', { class: 'meta' }, `Last mint failure: ${m.lastMintError}`)));
  }
}

function eventItem(e) {
  const parts = [e.type, e.result || e.word, e.project, e.account, e.ref || e.item || e.tier, e.duration, e.reason, e.detail].filter(Boolean);
  return el('li', {}, el('span', { class: 'meta' }, when(e.time) + '  '), parts.join(' · '));
}

function renderActivity() {
  const b = section('activity');
  const n = S.activityCount || 0;
  $('activity-summary').textContent = `Activity — ${n} in the last 3 days`;
  if (!S.activity.length) {
    b.append(el('p', { class: 'empty' }, 'No activity in the last 3 days.'));
    return;
  }
  if (n > S.activity.length) b.append(el('p', { class: 'hint' }, `Showing the newest ${S.activity.length}.`));
  b.append(el('ul', { class: 'events' }, S.activity.map(eventItem)));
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
      el('button', { type: 'button', class: 'danger', disabled: S.passkeys.length < 2, onclick: () => runAction({ removePasskey: p.id }, 'Passkey removed.') }, 'Remove')));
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
  // A Cloudflare row is approved with the digest shown here: a scope with
  // its mode, a change with its hours. A GitHub row is the same, but a scope
  // has no choice to make.
  const ticked = activeTicked();
  const ids = ticked.filter((p) => !p.cf && !p.gh).map((p) => p.id);
  if (ids.length) out.approve = ids.sort();
  const cf = {};
  for (const p of ticked.filter((p) => p.cf)) {
    if (p.cf.change) cf[p.id] = { hours: cfHours(p), digest: p.cf.digest };
    else if (cfModeOf(p) === 'stored') cf[p.id] = { mode: 'stored', vault: cfVaultOf(p), days: cfDaysOf(p), digest: p.cf.digest };
    else cf[p.id] = { mode: cfModeOf(p), digest: p.cf.digest };
  }
  if (Object.keys(cf).length) out.cf = cf;
  const gh = {};
  for (const p of ticked.filter((p) => p.gh)) {
    gh[p.id] = p.gh.change ? { hours: ghHours(p), digest: p.gh.digest } : { digest: p.gh.digest };
  }
  if (Object.keys(gh).length) out.gh = gh;
  const o = sel.open[activeOrigin];
  if (activeOrigin) {
    // A remote tab holds only that machine's open window.
    if (o?.on) out.remote_open = { [activeOrigin]: { duration: o.dur, sets: o.sets } };
    return out;
  }
  if (sel.arm.on) out.arm = sel.arm.dur;
  if (o?.on) out.open = { duration: o.dur, sets: o.sets };
  const items = {};
  for (const [n, v] of Object.entries(sel.items)) if (v.on) items[n] = v.dur;
  if (Object.keys(items).length) out.items = items;
  const presets = Object.entries(sel.presets).filter(([, v]) => v.on);
  if (presets.length > 1) throw new Error('Choose one preset at a time.');
  if (presets.length) out.preset = { name: presets[0][0], duration: presets[0][1].dur };
  return out;
}

function selectionKey() {
  try { return JSON.stringify(selection()); } catch (e) { return 'error: ' + e.message; }
}

// A ticked request's displayed fields only: a re-request bumping count or
// time must not hold Approve off indefinitely.
const rowKey = (p) => JSON.stringify([p.id, p.title, p.project, p.display, p.ref, p.reason, p.action, p.sensitive, p.unverified, p.admin, p.facts, p.cf, p.gh]);

// approvalKey is what a prepared approval was built from: the selection and
// the ticked requests as displayed. The server's summary is a snapshot taken
// at /api/begin, and a request's display can change afterwards without the
// selection changing (a label the names cache learns later, a ref verified
// later), so a change to either asks for a new begin. The summary then always
// describes the requests as the cards show them, and noteShown starts the
// settle wait when the new summary is shown.
function approvalKey() {
  return JSON.stringify([selectionKey(), activeTicked().map(rowKey).sort()]);
}

// clearUnlocks clears the active tab's unlock selections, the ones that were sent.
function clearUnlocks() {
  if (activeOrigin) { if (sel.open[activeOrigin]) sel.open[activeOrigin].on = false; return; }
  sel.arm.on = false;
  if (sel.open['']) sel.open[''].on = false;
  for (const v of Object.values(sel.items)) v.on = false;
  for (const v of Object.values(sel.presets)) v.on = false;
}

// --- prefetched approval ---
// Whenever the selection changes, the page asks the server for a challenge
// over it (/api/begin; not an approval) and shows the server's summary in
// the sticky bar. Approve or Return then calls the passkey prompt directly,
// so Safari still sees the user's gesture.
const BEGIN_DEBOUNCE = 300, RENEW_EARLY = 20000, RETRY = 15000;
let prepared = null;       // { key, begin }: the latest begin for the current selection
let preparing = null;      // AbortController of the begin in flight
let preparingKey = '';
let beginTimer = null, renewTimer = null, retryTimer = null;
let renewDue = false;
let barMsg = '';
let barAction = null;      // { begin, okText }: a one-off approval (revoke, passkeys)
let barShownKey = '';
let passkeyOperations = 0;

// Settle guard: Approve and Return wait settleMs() whenever a pending
// request arrives after the initial load: pushed in and ticked by the page,
// or a ticked request whose displayed fields change. This holds whether or
// not the owner has touched the selection yet, so a request pre-ticked while
// the owner is idle cannot be signed by an immediate Return. The initial
// load and the owner's own ticks, unticks and duration choices never start
// it, so ticking an unlock alone gives a live Approve at once.
// While a wait runs, time behind a passkey prompt, a confirm dialog or a
// hidden tab does not count: the full wait starts again when the bar is
// back in view and usable. The arrived lines are marked New.
// approve_settle in opgate.toml (1-5 s); 2 s until the state has loaded.
const settleMs = () => S?.approveSettleMs || 2000;
let loaded = false;            // the initial state has been applied
const arrived = new Set();     // requests ticked by a refresh after that
let shownLineKeys = [];        // line keys (a multiset) of the selection last shown
let shownRows = new Map();     // ticked request id -> displayed fields, as last shown
let newLineKeys = new Set();
let waitOn = false;            // a wait is running
let shownSince = 0;
let settleTimer = null;
let settleNote = '';
// resumeOnShow: the summary left the screen (a prompt, a reload); a wait
// still running starts again in full at its next display.
let resumeOnShow = false;

// Every field of a line, so any change to what is displayed counts.
const lineKey = (l) => JSON.stringify(l);
const usable = () => !document.hidden && !passkeyOperations;
function settled() {
  if (!usable()) return false;
  // A revoke or passkey action carries no requests, so it is never held;
  // a selection wait is not used up behind it and restarts in full when
  // the selection returns (Cancel, the action's prompt, its expiry).
  if (barAction) return true;
  if (waitOn && Date.now() - shownSince < settleMs()) return false;
  waitOn = false;
  return true;
}

// forgetSelection drops the wait and marks of a selection that was
// approved or emptied. Requests that arrive later still start a wait.
function forgetSelection() {
  waitOn = false;
  newLineKeys = new Set();
  settleNote = '';
}

// startWait starts the full wait now.
function startWait() {
  waitOn = true;
  shownSince = Date.now();
  clearTimeout(settleTimer);
  settleTimer = setTimeout(renderBar, settleMs() + 50);
}

// resumeWait restarts a running wait after the bar was out of view.
function resumeWait() { if (waitOn) startWait(); }

// added lists keys in next beyond their count in prev (multisets).
function addedKeys(prev, next) {
  const count = new Map();
  for (const k of prev) count.set(k, (count.get(k) || 0) + 1);
  return next.filter((k) => {
    const n = count.get(k) || 0;
    if (n) count.set(k, n - 1);
    return !n;
  });
}

// noteShown records what the bar now shows and reports whether a request
// arrived since it was last shown, which starts the wait. A one-off action
// (revoke, passkeys) carries no requests; the selection's record is kept
// for when it returns.
function noteShown(lines, isAction) {
  if (resumeOnShow) {
    resumeOnShow = false;
    resumeWait();
  }
  if (isAction) return false;
  const rows = new Map(activeTicked().map((p) => [p.id, rowKey(p)]));
  const keys = lines.map(lineKey);
  const came = [...rows].some(([id, k]) => arrived.has(id) || (shownRows.has(id) && shownRows.get(id) !== k));
  const added = addedKeys(shownLineKeys, keys);
  arrived.clear();
  shownLineKeys = keys;
  shownRows = rows;
  if (!came) return false;
  newLineKeys = new Set(added);
  settleNote = 'New request added — review before approving.';
  startWait();
  return true;
}

function discardPrepared() {
  prepared = null;
  preparing?.abort();
  preparing = null;
  preparingKey = '';
  for (const t of [beginTimer, renewTimer, retryTimer]) clearTimeout(t);
  renewDue = false;
}

function selectionChanged() {
  const key = approvalKey();
  if ((prepared && prepared.key === key && live(prepared.begin)) || preparingKey === key) { renderBar(); return; }
  discardPrepared();
  barMsg = '';
  if (selectionKey() !== '{}') beginTimer = setTimeout(prepare, BEGIN_DEBOUNCE);
  renderBar();
}

async function prepare() {
  beginTimer = null;
  let s;
  try { s = selection(); } catch (e) { barMsg = e.message; renderBar(); return; }
  if (JSON.stringify(s) === '{}') { renderBar(); return; }
  const key = approvalKey();
  preparing?.abort();
  const ctl = preparing = new AbortController();
  preparingKey = key;
  renderBar();
  try {
    const b = await api('/api/begin', s, ctl.signal);
    if (preparing !== ctl) return;
    prepared = { key, begin: stampExpiry(b) };
    barMsg = '';
    clearTimeout(renewTimer);
    renewTimer = setTimeout(renew, Math.max(1000, b.expiresAt - Date.now() - RENEW_EARLY));
  } catch (e) {
    if (preparing !== ctl) return;
    // A failed renewal leaves a challenge that is still valid in place.
    if (!(prepared && prepared.key === key && live(prepared.begin))) prepared = null;
    barMsg = e.message || String(e);
    // A refused selection waits for the owner to change it; a busy or
    // unreachable server is asked again.
    if (!e.status || e.status === 429 || e.status >= 500) retryTimer = setTimeout(prepare, RETRY);
  } finally {
    if (preparing === ctl) { preparing = null; preparingKey = ''; }
    renderBar();
  }
}

// renew replaces the challenge shortly before it expires. The current one
// stays usable until the new one arrives.
function renew() {
  if (document.hidden || passkeyOperations) { renewDue = true; return; }
  renewDue = false;
  prepare();
}

// stampExpiry records when b's challenge expires on this device's clock,
// from the server's remaining seconds, and redraws the bar then.
function stampExpiry(b) {
  b.expiresAt = Date.now() + (Number.isFinite(b.ttl) ? b.ttl * 1000 : new Date(b.expires) - Date.now());
  setTimeout(() => expired(b), Math.max(0, b.expiresAt - Date.now() - 2000));
  return b;
}

// expired drops a challenge that can no longer be used. A one-off action
// must be started again; the selection is prepared again, but only while
// the page is visible (a hidden tab waits until it is shown).
function expired(b) {
  if (barAction?.begin === b) {
    barAction = null;
    resumeWait();
    notice('bad', 'That approval expired; start it again.');
  } else if (prepared?.begin === b) {
    prepared = null;
    if (document.hidden) { renewDue = true; renderBar(); return; }
    selectionChanged();
  }
  renderBar();
}
// A challenge within 2 s of expiry is not offered: the prompt itself takes time.
const live = (b) => Date.now() < b.expiresAt - 2000;

function shownApproval() {
  if (barAction) return live(barAction.begin) ? { key: 'action:' + barAction.begin.challenge, begin: barAction.begin } : null;
  return prepared && prepared.key === approvalKey() && live(prepared.begin) ? prepared : null;
}

// Signed admin fields, labelled; the diff and diff stat keep their lines.
function adminFields(a) {
  const row = (name, cls, v) => v && el('div', {}, name + ' ', field('code', cls, v));
  return el('div', {},
    row('Operation', 'operation', a.operation),
    row('Requested via', 'via', a.via),
    row('Commit', 'commit', a.commit),
    row('Subject', 'subject', a.subject),
    row('File', 'file', a.file),
    row(a.file ? 'New SHA-256' : 'SHA-256', 'sha256', a.sha256),
    a.diffStat && el('div', {}, 'Diff stat'), field('pre', 'signed-details', a.diffStat),
    a.diff && el('div', {}, 'Diff'), field('pre', 'signed-details', a.diff),
  );
}

// Lines arrive sorted sensitive first; group consecutive lines by kind.
function renderSummary(list, summary, isNew = () => false) {
  let ul = null, key = '';
  for (const l of summary) {
    const k = (l.sensitive ? 'Sensitive: ' : '') + l.kind;
    if (k !== key) {
      key = k;
      ul = el('ul', {});
      list.append(el('div', { class: l.sensitive ? 'group-sensitive' : '' }, el('h3', {}, k), ul));
    }
    ul.append(el('li', {},
      isNew(l) && el('span', { class: 'badge' }, 'New'),
      field('div', 'title', l.project),
      l.origin && el('div', { class: 'meta origin' }, '— from ', field('span', null, l.origin)),
      l.account && el('div', {}, 'Account ', field('code', 'account', l.account)),
      l.operation && el('div', {}, 'Operation ', field('code', 'operation', l.operation)),
      facts(l.facts),
      field('div', 'display', l.display),
      field('code', 'ref', l.ref),
      l.unverified && el('div', { class: 'meta' }, 'not yet verified'),
      l.credential && el('div', {}, 'Credential ID ', field('code', 'credential', l.credential)),
      l.spki && el('div', {}, 'SPKI SHA-256 ', field('code', 'spki', l.spki)),
      l.admin && adminFields(l.admin),
      cfScope(l.cf),
      ghScope(l.gh),
    ));
  }
}

function renderBar() {
  const bar = $('bar');
  if (historyView || !S) { bar.hidden = true; return; }
  const shown = shownApproval();
  const ticked = activeTicked().length;
  const selected = selectionKey() !== '{}';
  bar.hidden = !barAction && !selected;
  if (bar.hidden) { barShownKey = ''; shownLineKeys = []; shownRows = new Map(); forgetSelection(); return; }

  const list = $('bar-list');
  list.replaceChildren();
  const details = $('bar-details');
  details.hidden = !shown;
  if (shown) {
    const lines = shown.begin.summary;
    const added = noteShown(lines, !!barAction);
    renderSummary(list, lines, (l) => newLineKeys.has(lineKey(l)));
    const sensitive = lines.some((l) => l.sensitive || l.admin);
    $('bar-count').textContent = `${lines.length} ${lines.length === 1 ? 'item' : 'items'} to approve` + (sensitive ? ' · includes sensitive' : '');
    // Open by default when anything sensitive is in it; keep the owner's
    // choice while the same approval is shown.
    if (shown.key !== barShownKey) details.open = sensitive;
    if (added) details.open = true;
    barShownKey = shown.key;
  } else {
    barShownKey = '';
  }
  const waiting = !!shown && !settled();
  const msg = (waiting && settleNote) ||
    (barAction ? '' : barMsg || (!shown && (preparing || beginTimer) ? 'Preparing the approval…' : ''));
  $('bar-msg').hidden = !msg;
  $('bar-msg').textContent = show(msg);
  const approve = $('approve');
  approve.disabled = !shown || passkeyOperations > 0 || waiting;
  approve.textContent = shown ? `Approve (${shown.begin.summary.length})` : 'Approve';
  const denyBtn = $('bar-deny');
  denyBtn.hidden = !!barAction || ticked === 0;
  denyBtn.textContent = `Deny selected (${ticked})`;
  $('bar-cancel').hidden = !barAction;
  const other = barAction ? 0 : otherTicks();
  $('bar-other').hidden = !other;
  $('bar-other').textContent = `${other} ticked on other tabs`;
}

function passkeyOptions(b) {
  const pk = {
    challenge: unb64u(b.challenge), rpId: S.rpId, userVerification: 'required', timeout: 120000,
    allowCredentials: b.allow.map((id) => ({ type: 'public-key', id: unb64u(id) })),
  };
  if (b.prfSalt) pk.extensions = { prf: { eval: { first: unb64u(b.prfSalt) } } };
  return { publicKey: pk };
}

// approveNow runs from the Approve tap or the Return key. The passkey prompt
// starts before anything is awaited.
function approveNow() {
  const shown = shownApproval();
  if (!shown || passkeyOperations || !settled()) return;
  const action = barAction;
  barAction = null;
  passkeyOperations++;
  let get;
  try { get = navigator.credentials.get(passkeyOptions(shown.begin)); } catch (e) { get = Promise.reject(e); }
  renderBar();
  finishApproval(get, action ? action.okText : 'Approved.', !action);
}

async function finishApproval(get, okText, fromSelection) {
  try {
    notice('', '');
    const a = await get;
    const r = a.response;
    const first = a.getClientExtensionResults().prf?.results?.first;
    await api('/api/finish', {
      id: a.id, clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData),
      signature: b64u(r.signature), prf: first ? b64u(first) : null,
    });
    notice('ok', okText);
    if (fromSelection) {
      // Everything ticked was in the approval; new requests are ticked again
      // when the refresh lists them, as a new selection.
      for (const p of activeTicked()) sel.approve.delete(p.id); // other tabs' ticks were not in it
      clearUnlocks();
      forgetSelection();
    }
  } catch (e) {
    showError(e);
  } finally {
    passkeyOperations--;
    discardPrepared(); // a used or refused challenge is never offered again
    resumeWait();        // the bar was behind the prompt
    resumeOnShow = true; // and the summary returns only after a new begin
    refresh();
  }
}

$('approve').addEventListener('click', approveNow);
$('bar-cancel').addEventListener('click', () => { barAction = null; resumeWait(); renderBar(); });
$('bar-deny').addEventListener('click', () => deny(activeTicked()));

const typingFocus = () => document.activeElement?.matches('input:not([type=checkbox]):not([type=radio]), textarea, select, [contenteditable=true]');
const controlFocus = () => document.activeElement?.matches('button, a[href], summary');
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || e.isComposing || e.repeat || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
  // Return on a button or link keeps its own meaning; in a field it types.
  if (historyView || typingFocus() || controlFocus() || $('approve').disabled) return;
  e.preventDefault();
  approveNow();
});

// runAction prepares a one-off approval (revoke, passkey changes) and shows
// it in the bar in place of the selection until Approve or Cancel.
async function runAction(s, okText) {
  try {
    notice('', '');
    barAction = { begin: stampExpiry(await api('/api/begin', s)), okText };
    renderBar();
  } catch (e) { showError(e); }
}

async function deny(rows) {
  if (!rows.length) return;
  const from = [...new Set(rows.map(rowName))];
  const where = from.length <= 3 ? from.join(', ') : `${from.length} sources`;
  const ok = window.confirm(`Deny ${rows.length} ${rows.length === 1 ? 'request' : 'requests'} from ${where}?`);
  resumeWait(); // the dialog covered the bar
  renderBar();
  if (!ok) return;
  // The server takes at most DENY_BATCH IDs per call.
  let denied = 0;
  try {
    for (let i = 0; i < rows.length; i += DENY_BATCH) {
      const batch = rows.slice(i, i + DENY_BATCH);
      await api('/api/deny', { ids: batch.map((p) => p.id) });
      for (const p of batch) sel.approve.delete(p.id);
      denied += batch.length;
    }
    notice('ok', 'Denied.');
  } catch (e) {
    notice('bad', `Denied ${denied} of ${rows.length}. ${e.message}`);
  }
  refresh();
}
const DENY_BATCH = 50;

async function lock(kind, what = '', done = '') {
  try {
    await api('/api/lock', { kind, what });
    notice('ok', done || (kind === 'all' ? 'Everything locked.' : 'Locked.'));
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
  } catch (e) { showError(e); }
  finally { passkeyOperations--; refresh(); }
});

async function addPasskey(labelText) {
  passkeyOperations++;
  let res = null;
  try {
    const rb = await api('/api/register/begin', {});
    res = await createCredential(rb, labelText.trim());
    if (res.registered) notice('ok', 'Passkey registered.');
  } catch (e) { showError(e); }
  finally { passkeyOperations--; }
  // A later passkey is stored only once an existing one approves it.
  if (res && !res.registered) await runAction({ addPasskey: res.registration }, 'Passkey added.');
  refresh();
}

// --- loading ---
const reload = $('reload');
let activeRefresh = null;
let refreshWanted = false;

async function refresh() {
  if (historyView) return;
  refreshWanted = false;
  activeRefresh?.abort();
  const request = activeRefresh = new AbortController();
  const timer = setTimeout(() => request.abort(), 15000);
  reload.textContent = 'Refreshing…';
  try {
    const state = await api('/api/state' + (linkID ? '?r=' + encodeURIComponent(linkID) : ''), undefined, request.signal);
    if (request !== activeRefresh) return;
    if (passkeyOperations) { refreshWanted = true; return; } // redraw after the prompt
    S = state;
    noteSeen(state.pending);
    closeStaleNotes(state.pending);
    // Requests the page ticks after the initial load count as arrived.
    for (const id of syncPending()) if (loaded) arrived.add(id);
    loaded = true;
    render();
    if (linkID && !refresh.scrolled) {
      refresh.scrolled = true;
      const target = S.pending.find((p) => p.id === linkID);
      if (target && (target.origin || '') !== activeOrigin) { activeOrigin = target.origin || ''; render(); }
      const row = document.getElementById('p-' + linkID);
      if (row) row.scrollIntoView({ block: 'center' });
    }
    if (renewDue) renew();
    // A refresh that failed earlier (the network was down after sleep, say)
    // left its message up; this one succeeded, so the message is stale.
    // Other notices (Denied, passkey errors) stay until the next action.
    if (refreshFailed) { refreshFailed = false; notice('', ''); }
    $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
  } catch (e) {
    if (request === activeRefresh) { notice('bad', request.signal.aborted ? 'Refresh timed out' : e.message); refreshFailed = true; }
  } finally {
    clearTimeout(timer);
    if (request === activeRefresh) {
      activeRefresh = null;
      reload.textContent = 'Refresh';
      if (refreshWanted) setTimeout(requestRefresh, 0);
    }
  }
}

// requestRefresh redraws now unless a passkey prompt is open or the owner is
// typing; then it waits until they are done.
function requestRefresh() {
  // One refresh at a time: a ping during a refresh queues one more after it.
  if (document.hidden || passkeyOperations || typingFocus() || activeRefresh) { refreshWanted = true; return; }
  refresh();
}
document.addEventListener('focusout', () => setTimeout(() => { if (refreshWanted) requestRefresh(); }, 0));

// Pushed change pings; the 30 s poll below stays as the fallback.
let events = null, eventsOpened = false, eventsRetry = null, resetSeen = false;
function connectEvents() {
  if (historyView || events || !('EventSource' in window)) return;
  const es = events = new EventSource('/api/events');
  es.onmessage = () => { requestRefresh(); if (document.hidden) checkNotify(); };
  // After a reconnect, catch up on what changed while the stream was down.
  // "reset": a reload or shutdown ended the stream and replaced the
  // challenge table, so the reconnect drops prefetched challenges. A plain
  // network reconnect keeps them.
  es.addEventListener('reset', () => { resetSeen = true; });
  // "replaced": a newer page on this device took the stream. Stop here
  // (the 30 s poll covers this page) and reconnect when shown again, so
  // pages on one device do not take turns evicting each other.
  es.addEventListener('replaced', () => {
    es.close();
    if (events === es) events = null;
  });
  es.onopen = () => {
    if (eventsOpened) {
      if (resetSeen) {
        resetSeen = false;
        discardPrepared();
        resumeOnShow = true;
        if (barAction) { barAction = null; notice('', 'opgate reloaded; start that action again.'); }
        selectionChanged();
      }
      requestRefresh();
    }
    eventsOpened = true;
  };
  es.onerror = () => {
    if (es.readyState !== EventSource.CLOSED) return; // the browser retries by itself
    events = null;
    clearTimeout(eventsRetry);
    eventsRetry = setTimeout(connectEvents, 30000);
  };
}

// Pull to refresh for the Home Screen app only: standalone mode has no
// browser pull-to-refresh, and in a browser tab the native one must win.
const standalone = navigator.standalone === true || window.matchMedia?.('(display-mode: standalone)').matches;
// --- desktop notifications (opt-in; only while this page is open) ---
// The toggle asks for permission on click and is remembered per browser.
// A request that arrives by push while the tab is hidden shows one local
// notification; clicking it focuses the tab. No service worker, no web
// push. Hidden where the Notification API is absent (iOS Safari tabs).
const NOTIFY_KEY = 'opgate.notify';
const canNotify = 'Notification' in window && !historyView;
const notifyBtn = $('notify');
let seenPending = null; // pending IDs already known; null until the first state
function notifyWanted() {
  try { return localStorage.getItem(NOTIFY_KEY) === 'on'; } catch { return false; }
}
const notifying = () => canNotify && notifyWanted() && Notification.permission === 'granted';
function drawNotify() {
  notifyBtn.setAttribute('aria-pressed', String(notifying()));
  notifyBtn.textContent = notifying() ? 'Notifying' : 'Notify me';
}
if (canNotify) {
  notifyBtn.hidden = false;
  drawNotify();
  notifyBtn.addEventListener('click', async () => {
    let on = false;
    if (!notifying()) {
      const permission = await Notification.requestPermission();
      on = permission === 'granted';
      if (permission === 'denied') notice('bad', 'This browser blocks notifications for this page; allow them in its site settings.');
    }
    try { localStorage.setItem(NOTIFY_KEY, on ? 'on' : 'off'); } catch { /* not remembered */ }
    drawNotify();
  });
}

// noteSeen records the pending IDs in a state and returns the ones that are
// new since the last state (none for the first).
function noteSeen(pending) {
  const ids = new Set(pending.map((p) => p.id));
  const fresh = seenPending ? pending.filter((p) => !seenPending.has(p.id)) : [];
  seenPending = ids;
  return fresh;
}

// checkNotify runs on a push while the tab is hidden: the page itself is
// not redrawn until it is shown again.
// A push during a check is not dropped: the check runs once more after it.
let notifyCheck = false, notifyAgain = false;
async function checkNotify() {
  if (!notifying()) return;
  if (notifyCheck) { notifyAgain = true; return; }
  notifyCheck = true;
  try {
    const state = await api('/api/state');
    closeStaleNotes(state.pending);
    if (!document.hidden) return;
    for (const p of noteSeen(state.pending)) showNotification(p);
  } catch { /* the next push or the visible refresh catches up */ }
  finally {
    notifyCheck = false;
    if (notifyAgain) { notifyAgain = false; checkNotify(); }
  }
}

// Notifications stay on screen until clicked or until the request is no longer
// pending (requireInteraction); openNotes lets a refresh close the stale ones.
const openNotes = new Map();
function closeStaleNotes(pending) {
  const live = new Set((pending || []).map((p) => p.id));
  for (const [id, n] of openNotes) if (!live.has(id)) { n.close(); openNotes.delete(id); }
}

// showNotification fails quietly where the API exists but a page cannot
// construct notifications (some contexts need a service worker): the toggle
// is then switched off and hidden.
function showNotification(p) {
  try {
    const n = new Notification(show('opgate: ' + rowName(p)), {
      body: show([p.origin ? originLine(p) : '', p.project && p.title ? p.project : '', p.display || p.ref || p.action || ''].filter(Boolean).join(' · ')),
      tag: p.id,
      requireInteraction: true,
    });
    openNotes.set(p.id, n);
    n.onclose = () => openNotes.delete(p.id);
    n.onclick = () => { window.focus(); n.close(); };
  } catch {
    try { localStorage.setItem(NOTIFY_KEY, 'off'); } catch { /* not remembered */ }
    notifyBtn.hidden = true;
  }
}

const canPull = () => standalone && window.scrollY === 0 && !typingFocus() && !passkeyOperations && !activeRefresh;
const pullHint = $('pull-hint');
let pullStart = null;
function showPullHint(on) {
  pullHint.hidden = !on;
  $('updated').hidden = on;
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
  if (ready) (historyView ? loadHistory(true) : refresh());
}, { passive: true });
window.addEventListener('touchcancel', resetPull, { passive: true });

// --- activity history (/activity) ---
let historyNext = '';
async function loadHistory(fromStart) {
  const list = $('history').querySelector('.body');
  try {
    const p = await api('/api/activity' + (!fromStart && historyNext ? '?before=' + encodeURIComponent(historyNext) : ''));
    if (fromStart) list.replaceChildren(el('ul', { class: 'events' }));
    const ul = list.querySelector('ul');
    if (!p.events.length && fromStart) list.replaceChildren(el('p', { class: 'empty' }, 'No activity yet.'));
    else ul.append(...p.events.map(eventItem));
    historyNext = p.next || '';
    $('older').hidden = !historyNext;
  } catch (e) { notice('bad', e.message); }
}

if (historyView) {
  for (const id of ['status', 'pending', 'unlock', 'approved', 'activity', 'passkeys']) $(id).hidden = true;
  $('history').hidden = false;
  $('older').addEventListener('click', () => loadHistory(false));
  reload.addEventListener('click', () => loadHistory(true));
  loadHistory(true);
} else {
  reload.addEventListener('click', refresh);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    resumeWait();
    connectEvents();
    if (!passkeyOperations) refresh();
  });
  setInterval(() => { if (!document.hidden && !activeRefresh) requestRefresh(); }, 30000);
  connectEvents();
  refresh();
}
