// Release acceptance for LogBell: black-box checks of one binary, through its command line, network ports and data directory.
// Usage: node scripts/release/verify.cjs <path to the logbell binary> [number of load lines]
// No dependencies beyond Node 22. Exit code 1 if any check fails.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawn, execFileSync } = require('node:child_process');

const binary = path.resolve(process.argv[2] || './logbell');
const LINES = Number(process.argv[3] || 50000);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'logbell-verify-'));
const PASSWORD = 'Accept-Pass-2026-x';
const running = new Set();

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});
async function until(what, test, seconds = 60) {
  const end = Date.now() + seconds * 1000;
  for (;;) {
    const value = await test().catch(() => undefined);
    if (value) return value;
    assert.ok(Date.now() < end, `timed out waiting for ${what}`);
    await sleep(200);
  }
}

async function start(data) {
  const web = await freePort();
  const syslog = await freePort();
  const child = spawn(binary, ['-http', '-web', `127.0.0.1:${web}`, '-syslog', `127.0.0.1:${syslog}`, '-data', data]);
  const server = { child, syslog, base: `http://127.0.0.1:${web}`, output: '', cookie: '', csrf: '' };
  for (const s of [child.stdout, child.stderr]) s.on('data', (d) => { server.output += d; });
  running.add(child);
  await until('the console to answer', async () => (await fetch(`${server.base}/api/v1/version`)).ok);
  return server;
}
async function stop(server) {
  const gone = new Promise((r) => server.child.once('exit', r));
  server.child.kill('SIGTERM');
  await gone;
  running.delete(server.child);
}

// One console request with the session cookie and CSRF token; returns { status, body }.
async function call(server, method, url, body) {
  const headers = { cookie: server.cookie };
  if (method !== 'GET') Object.assign(headers, { 'content-type': 'application/json', 'x-csrf-token': server.csrf });
  const res = await fetch(server.base + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const set = res.headers.getSetCookie();
  if (set.length) server.cookie = set.map((c) => c.split(';')[0]).join('; ');
  const text = await res.text();
  let parsed = text;
  try { parsed = JSON.parse(text); } catch { /* not JSON */ }
  return { status: res.status, body: parsed };
}
async function get(server, url) {
  const r = await call(server, 'GET', url);
  assert.equal(r.status, 200, `GET ${url}: ${JSON.stringify(r.body)}`);
  return r.body;
}
async function signIn(server, password) {
  const r = await call(server, 'POST', '/api/v1/login', { user: 'admin', password });
  assert.equal(r.status, 200, `sign-in: ${JSON.stringify(r.body)}`);
  server.csrf = r.body.csrf;
}

// Sends lines over one TCP connection, so that every missing line is the receiver's loss and not the network's.
function send(port, lines) {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () => socket.end(lines.map((l) => `${l}\n`).join('')));
    socket.on('error', reject);
    socket.on('close', resolve);
  });
}

// Lines in the raw archive that carry the marker, over plain and compressed files.
function archived(data, marker) {
  const hosts = path.join(data, 'hosts');
  let count = 0;
  for (const file of fs.readdirSync(hosts, { recursive: true })) {
    if (!/\.log(\.gz)?$/.test(file)) continue;
    let content = fs.readFileSync(path.join(hosts, file));
    if (file.endsWith('.gz')) content = zlib.gunzipSync(content);
    count += content.toString().split('\n').filter((l) => l.includes(marker)).length;
  }
  return count;
}

let failed = 0;
async function check(name, run) {
  try {
    const note = await run();
    console.log('ok  ', name, note ? `(${note})` : '');
  } catch (e) {
    failed++;
    console.log('FAIL', name, '\n     ', e.message.split('\n').slice(0, 5).join('\n      '));
  }
}

async function main() {
  const data = path.join(root, 'data');
  const marker = `accept-${Date.now()}`;
  let server, rules, alerts, backup;

  await check('the binary reports its version', async () => {
    const out = execFileSync(binary, ['-version']).toString().trim();
    assert.ok(out, 'no version printed');
    return out;
  });

  await check('a first start needs the printed password and forces a new one', async () => {
    server = await start(data);
    const temporary = /temporary password: (\S+)/.exec(server.output)?.[1];
    assert.ok(temporary, 'no temporary password printed');
    await signIn(server, temporary);
    assert.notEqual((await call(server, 'GET', '/api/v1/rules')).status, 200, 'the console is usable before the password change');
    const r = await call(server, 'POST', '/api/v1/password', { old_password: temporary, new_password: PASSWORD });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    await signIn(server, PASSWORD);
    assert.equal((await fetch(`${server.base}/healthz`)).status, 200);
  });

  await check('anonymous requests are refused', async () => {
    for (const url of ['/api/v1/rules', '/api/v1/logs', '/api/v1/backup', '/api/v1/audit']) {
      assert.equal((await fetch(server.base + url)).status, 401, url);
    }
  });

  await check(`${LINES} lines arrive and every one is in the raw archive`, async () => {
    const lines = Array.from({ length: LINES }, (_, i) => `<190>Dec 23 10:00:00 load-sw %SYS-6-INFO: ${marker} line ${i}`);
    const began = Date.now();
    await send(server.syslog, lines);
    await until('the archive to hold every line', async () => archived(data, marker) >= LINES, 180);
    assert.equal(archived(data, marker), LINES);
    return `${Math.round(LINES / ((Date.now() - began) / 1000))} lines per second`;
  });

  await check('a link-down line raises an alert', async () => {
    await send(server.syslog, ['<187>Dec 23 10:00:01 core-sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down']);
    alerts = await until('an alert', async () => {
      const list = await get(server, '/api/v1/alerts');
      return list.length && list;
    });
    rules = await get(server, '/api/v1/rules');
    const r = await call(server, 'GET', '/api/v1/backup');
    assert.equal(r.status, 200);
    backup = r.body;
    return `${alerts.length} alert(s)`;
  });

  await check('after a restart the account, rules, alerts and archive are all there', async () => {
    await stop(server);
    server = await start(data);
    assert.ok(!/temporary password/.test(server.output), 'a second initial password was issued');
    await signIn(server, PASSWORD);
    assert.deepEqual(await get(server, '/api/v1/rules'), rules);
    assert.equal((await get(server, '/api/v1/alerts')).length, alerts.length);
    assert.equal(archived(data, marker), LINES);
    const found = await get(server, `/api/v1/logs?q=${encodeURIComponent(`${marker} line ${LINES - 1}`)}`);
    assert.ok(JSON.stringify(found).includes(`${marker} line ${LINES - 1}`), 'the last load line cannot be searched');
    assert.equal((await get(server, '/api/v1/audit/verify')).ok, true, 'the audit chain is broken');
    await stop(server);
  });

  await check('a backup restores the rules and accounts into an empty installation', async () => {
    const other = await start(path.join(root, 'other'));
    const temporary = /temporary password: (\S+)/.exec(other.output)?.[1];
    await signIn(other, temporary);
    await call(other, 'POST', '/api/v1/password', { old_password: temporary, new_password: 'Other-Pass-2026-y' });
    await signIn(other, 'Other-Pass-2026-y');
    const r = await call(other, 'POST', '/api/v1/restore', backup);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    await signIn(other, PASSWORD);
    assert.deepEqual(await get(other, '/api/v1/rules'), rules);
    await stop(other);
  });

  for (const child of running) child.kill('SIGKILL');
  if (failed) {
    console.log(`\nFAILED: ${failed} check(s); data kept in ${root}`);
    process.exit(1);
  }
  fs.rmSync(root, { recursive: true, force: true });
  console.log('\nrelease accepted');
}

main().catch((e) => {
  console.error(e);
  for (const child of running) child.kill('SIGKILL');
  process.exit(1);
});
