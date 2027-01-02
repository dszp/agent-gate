// page.mjs runs static/app.js against a live test server in Node, with a
// minimal fake DOM, so a Go test can drive the approval page through real
// /api/state and /api/begin responses. Usage: node page.mjs <app.js> <base URL>
//
// It speaks line-delimited JSON on stdout. Commands arrive on stdin, one per
// line: "wait <ms>" sleeps, "refresh" runs the page's refresh(), "bar" prints
// what the sticky bar shows, "section <id>" prints a section's text and whether
// it is hidden, "text <id>" prints one element's text, "click <id> <label>" clicks that section's first button with
// that text, "quit" exits. Errors thrown inside the page are
// collected and reported with every "bar" line.
import fs from 'node:fs';
import vm from 'node:vm';
import readline from 'node:readline';

const [appPath, base] = process.argv.slice(2);
const errors = [];
process.on('unhandledRejection', (e) => errors.push(String(e?.stack || e)));
process.on('uncaughtException', (e) => errors.push(String(e?.stack || e)));

class FakeNode {}
class FakeText extends FakeNode {
  constructor(t) { super(); this.data = String(t); }
  get textContent() { return this.data; }
}
class FakeElement extends FakeNode {
  constructor(tag) {
    super();
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.attrs = {};
    this.listeners = {};
    this.style = {};
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.checked = false;
    this.open = false;
    this.value = '';
    this.className = '';
    const cls = new Set();
    this.classList = { add: (c) => cls.add(c), remove: (c) => cls.delete(c), contains: (c) => cls.has(c), toggle: (c, on) => ((on ?? !cls.has(c)) ? cls.add(c) : cls.delete(c)) };
  }
  get textContent() { return this.children.map((c) => c.textContent).join(''); }
  set textContent(t) { this.children = t === '' ? [] : [new FakeText(t)]; }
  append(...kids) { for (const k of kids) this.children.push(k instanceof FakeNode ? k : new FakeText(k)); }
  prepend(...kids) { this.children.unshift(...kids.map((k) => (k instanceof FakeNode ? k : new FakeText(k)))); }
  replaceChildren(...kids) { this.children = []; this.append(...kids); }
  appendChild(k) { this.append(k); return k; }
  remove() {}
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener() {}
  // One stand-in per selector, so a section's .body keeps what was rendered.
  querySelector(sel) { return ((this.found ||= {})[sel] ||= new FakeElement('div')); }
  querySelectorAll() { return []; }
  closest() { return null; }
  contains(n) { return n === this || this.children.some((c) => c === n || (c instanceof FakeElement && c.contains(n))); }
  insertBefore(n) { this.append(n); return n; }
  get firstChild() { return this.children[0] ?? null; }
  get parentNode() { return null; }
  matches() { return false; }
  scrollIntoView() {}
  focus() {}
  blur() {}
  getBoundingClientRect() { return { top: 0, bottom: 0, left: 0, right: 0, width: 0, height: 0 }; }
}

const byID = new Map();
const document = {
  hidden: false,
  activeElement: null,
  getElementById(id) {
    if (!byID.has(id)) byID.set(id, new FakeElement('div'));
    return byID.get(id);
  },
  createElement: (tag) => new FakeElement(tag),
  createTextNode: (t) => new FakeText(t),
  addEventListener() {},
  querySelector: () => new FakeElement('div'),
  querySelectorAll: () => [],
};
document.documentElement = new FakeElement('html');
document.body = new FakeElement('body');

class FakeEventSource {
  static CLOSED = 2;
  constructor() { this.readyState = 0; }
  addEventListener() {}
  close() { this.readyState = 2; }
}

const store = new Map();
const ctx = {
  document,
  Node: FakeNode,
  navigator: { credentials: { get: () => new Promise(() => {}), create: () => new Promise(() => {}) }, standalone: false, userAgent: 'test' },
  location: { pathname: '/', search: '', hash: '', origin: base, href: base + '/' },
  history: { replaceState() {}, pushState() {} },
  localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
  EventSource: FakeEventSource,
  Notification: { permission: 'default', requestPermission: async () => 'default' },
  fetch: (path, opts) => fetch(new URL(path, base), opts),
  AbortController, URL, URLSearchParams, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
  btoa, atob, console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
  structuredClone, queueMicrotask,
  scrollY: 0, innerHeight: 800,
  matchMedia: () => ({ matches: false, addEventListener() {} }),
  confirm: () => false,
  focus() {},
  addEventListener() {},
  requestAnimationFrame: (fn) => setTimeout(fn, 0),
};
ctx.window = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(appPath, 'utf8'), ctx, { filename: 'app.js' });

const out = (o) => process.stdout.write(JSON.stringify(o) + '\n');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const body = (id) => document.getElementById(id).querySelector('.body');
function button(n, label) {
  if (n.tagName === 'BUTTON' && n.textContent === label) return n;
  for (const c of n.children || []) {
    const found = button(c, label);
    if (found) return found;
  }
  return null;
}
const rl = readline.createInterface({ input: process.stdin });
for await (const line of rl) {
  const [cmd, arg, ...rest] = line.trim().split(/\s+/);
  if (cmd === 'wait') await sleep(Number(arg));
  else if (cmd === 'refresh') await vm.runInContext('refresh()', ctx);
  else if (cmd === 'section') out({ hidden: document.getElementById(arg).hidden, text: body(arg).textContent, errors: errors.splice(0) });
  else if (cmd === 'text') out({ text: document.getElementById(arg).textContent, errors: errors.splice(0) });
  else if (cmd === 'click') {
    const b = button(body(arg), rest.join(' '));
    if (b) for (const fn of b.listeners.click) fn();
    else errors.push(`no button ${rest.join(' ')} in ${arg}`);
  }
  else if (cmd === 'bar') {
    const approve = document.getElementById('approve');
    out({
      shown: !document.getElementById('bar-details').hidden,
      list: document.getElementById('bar-list').textContent,
      notice: document.getElementById('notice').textContent,
      msg: document.getElementById('bar-msg').textContent,
      approveDisabled: approve.disabled,
      approveText: approve.textContent,
      errors: errors.splice(0),
    });
  } else if (cmd === 'quit') break;
  out({ done: cmd });
}
process.exit(0);
