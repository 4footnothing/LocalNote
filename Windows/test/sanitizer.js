// Runs the page's real sanitizer (cut out of web\index.html) on hostile notes in headless Edge, where markup parses as it does in the app.
// node test\sanitizer.js
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const page = fs.readFileSync(path.join(__dirname, '../web/index.html'), 'utf8').replace(/\r\n/g, '\n');
const part = (a, b) => { const i = page.indexOf(a), j = page.indexOf(b, i); if (i < 0 || j < 0) throw new Error('not found in index.html: ' + a); return page.slice(i, j); };
const code = page.match(/^const COLORS = .*$/m)[0] + '\n' + part('const ALLOW = new Set', 'function btype(');

function check() { // in the browser; no CSP there, so only the sanitizer stands between these and window.hit
  const x = 'window.hit=1', out = [];
  const hostile = {
    'script': `<script>${x}</script>`, 'img onerror': `<img src=x onerror="${x}">`, 'svg onload': `<svg onload="${x}"><script>${x}</script></svg>`,
    'handler on allowed tags': `<div onclick="${x}" onfocus="${x}" tabindex=0 autofocus id=app style="position:fixed">t</div><b onmouseover="${x}">t</b>`,
    'javascript link': `<a href="javascript:${x}">t</a>`, 'iframe srcdoc': `<iframe srcdoc="<script>parent.hit=1</script>"></iframe>`,
    'media': `<video src=x onerror="${x}"></video><audio src=x onerror="${x}"></audio>`, 'form': `<form action="https://example.com"><input name=a autofocus onfocus="${x}"><button>t</button></form>`,
    'style and meta': `<style>*{background:url(https://example.com)}</style><link rel=stylesheet href="https://example.com"><meta http-equiv=refresh content="0;url=https://example.com">`,
    'custom element': `<x-y onclick="${x}"><b onclick="${x}">t</b></x-y>`, 'details': `<details open ontoggle="${x}">t</details>`,
    'mutation, math/style': `<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=${x}&gt;">`,
    'mutation, svg/title': `<svg></p><title><style></title><img src=x onerror="${x}"></style></svg>`,
    'mutation, noscript': `<noscript><p title="</noscript><img src=x onerror=${x}>">`, 'template': `<template><img src=x onerror="${x}"></template>`,
    'table cells': `<table onclick="${x}"><tr onclick="${x}"><td onclick="${x}" style="x"><img src=x onerror="${x}">t</td></tr></table>`,
    'fake picture': `<div class="img" data-img='0" onerror="${x}'>t</div><div class="media" data-media="0123456789abcdef" data-kind='video" onerror="${x}'>t</div>`,
    'colour': `<span data-c='red" onclick="${x}' data-bg="url(https://example.com)">t</span>`, 'escaped text stays text': `<div>&lt;img src=x onerror=${x}&gt;</div>`,
    'deep nesting': '<div>'.repeat(20000) + `<img src=x onerror="${x}">`,
  };
  const ATTR = new Set(['class', 'data-img', 'data-w', 'data-pw', 'data-ph', 'data-media', 'data-kind', 'data-c', 'data-bg', 'data-checked']);
  const TAG = new Set([...ALLOW, 'TABLE', 'TBODY', 'TR', 'TD', 'TH']);
  const bad = root => { for (const e of root.querySelectorAll('*')) { if (!TAG.has(e.tagName)) return 'tag ' + e.tagName; for (const a of e.attributes) if (!ATTR.has(a.name)) return 'attribute ' + a.name; } return ''; };
  for (const [name, html] of Object.entries(hostile)) {
    let why;
    try {
      const a = document.createElement('div'); document.body.append(a); a.append(sanitize(html)); why = bad(a);
      const b = document.createElement('div'); document.body.append(b); b.innerHTML = a.innerHTML; why = why || bad(b); // stored and parsed again
    } catch (e) { why = String(e); }
    out.push([name, why]);
  }
  const keep = '<h1>t</h1><div><b>b</b><span data-c="red">c</span></div><div class="todo" data-checked="true">d</div><ul><li>l</li></ul><table><tbody><tr><td>x</td></tr></tbody></table>';
  const k = document.createElement('div'); k.append(sanitize(keep)); out.push(['normal note unchanged', k.innerHTML === keep ? '' : k.innerHTML]);
  // Control: the same kind of markup without the sanitizer does run, so a clean result means something.
  const c = document.createElement('div'); document.body.append(c);
  setTimeout(() => { out.push(['nothing ran', window.hit ? 'script ran' : '']); c.innerHTML = '<img src=x onerror="window.control=1">';
    setTimeout(() => { out.push(['control: unsanitized markup does run', window.control ? '' : 'it did not']); document.body.textContent = 'RESULT' + JSON.stringify(out) + 'END'; }, 500); }, 500);
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pn-sanitizer-'));
try {
  const file = path.join(dir, 't.html');
  fs.writeFileSync(file, '<!DOCTYPE html><meta charset=utf-8><body><script>' + code + '\n(' + check.toString().replace(/<\/script/g, '<\\/script').replace(/<!--/g, '<\\!--') + ')()</script>');
  const edge = path.join(process.env['ProgramFiles(x86)'], 'Microsoft/Edge/Application/msedge.exe');
  const r = spawnSync(edge, ['--headless', '--disable-gpu', '--no-first-run', '--host-resolver-rules=MAP * ~NOTFOUND', '--user-data-dir=' + path.join(dir, 'p'), '--virtual-time-budget=5000', '--dump-dom', 'file:///' + file.replace(/\\/g, '/')], { encoding: 'utf8', timeout: 60000 });
  const m = /RESULT(.*)END/s.exec(r.stdout || '');
  if (!m) { console.log('FAIL Sanitizer: no result from Edge ' + (r.error || r.stderr || '').toString().slice(0, 500)); process.exitCode = 1; }
  else for (const [name, why] of JSON.parse(m[1].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'))) { console.log((why ? 'FAIL' : 'PASS') + ' Sanitizer: ' + name + (why ? ' (' + why + ')' : '')); if (why) process.exitCode = 1; }
} finally { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 300 }); }
