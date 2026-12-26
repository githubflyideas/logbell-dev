// End-to-end tests of the web console: a real binary, a real browser, every main task done through the interface.
// Usage: node scripts/e2e/run.cjs <path to the logbell binary>
// Exit code 1 on a failed step, a script error, or console coverage below the floor.
'use strict';
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { chromium } = require('playwright');
const { startAgent } = require('./snmp-agent.cjs');

// Share of the console's script bytes the run must execute. Raise it when coverage rises.
const COVERAGE_FLOOR = 80;
const MARK = '<i data-x=1>';

const binary = path.resolve(process.argv[2] || './logbell');
const dir = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'logbell-e2e-'));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

const errors = [];
const scripts = new Map(); // url -> { source, covered: Uint8Array }

function addCoverage(entries) {
  for (const e of entries) {
    const name = new URL(e.url).pathname;
    if (!['/app.js', '/i18n.js', '/login.js'].includes(name)) continue;
    // The offsets refer to the shipped file; a script that was loaded before collection restarted comes without source.
    const length = fs.readFileSync(path.join(__dirname, '../../internal/web/static', name), 'utf8').length;
    // Ranges arrive outer first, so painting them in order leaves each byte with its innermost count.
    const hit = new Uint8Array(length);
    for (const f of e.functions) for (const r of f.ranges) hit.fill(r.count ? 1 : 0, r.startOffset, r.endOffset);
    const seen = scripts.get(name) || { covered: new Uint8Array(length) };
    hit.forEach((v, i) => { if (v) seen.covered[i] = 1; });
    scripts.set(name, seen);
  }
}

async function main() {
  const web = await freePort();
  const syslog = await freePort();
  const base = `http://127.0.0.1:${web}`;

  const received = [];
  const hook = http.createServer((req, res) => {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      if (req.url === '/refuse') res.statusCode = 403;
      else received.push(body);
      res.end('{"errcode":0}');
    });
  });
  await new Promise((r) => hook.listen(0, '127.0.0.1', r));

  const log = fs.createWriteStream(path.join(dir, 'server.log'));
  const server = spawn(binary, ['-http', '-web', `127.0.0.1:${web}`, '-syslog', `127.0.0.1:${syslog}`,
    '-data', path.join(dir, 'data')], { cwd: dir });
  let output = '';
  for (const stream of [server.stdout, server.stderr]) {
    stream.on('data', (d) => { output += d; });
    stream.pipe(log, { end: false });
  }

  const udp = dgram.createSocket('udp4');
  const send = (line) => new Promise((r) => udp.send(line, syslog, '127.0.0.1', r));
  const portDown = (host, port) => send(`<187>Dec 23 10:00:00 ${host} %LINK-3-UPDOWN: Interface ${port}, changed state to down`);

  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  const sessions = [];
  // A navigation discards the page's scripts together with their counters, so coverage is collected before leaving.
  const harvest = async (p) => {
    addCoverage(await p.coverage.stopJSCoverage());
    await p.coverage.startJSCoverage({ resetOnNavigation: false });
  };

  const open = async () => {
    const context = await browser.newContext({ viewport: { width: 1366, height: 900 }, acceptDownloads: true });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    // Loading a page in a new browser context also starts processes, which a busy machine can take long for: that is reported, and an error only after 30 s.
    page.setDefaultNavigationTimeout(30000);
    const waiting = new Map();
    page.on('request', (r) => waiting.set(r, Date.now()));
    for (const e of ['requestfinished', 'requestfailed']) page.on(e, (r) => waiting.delete(r));
    page.on('framenavigated', (f) => {
      if (f === page.mainFrame()) for (const r of waiting.keys()) if (r.isNavigationRequest()) waiting.delete(r);
    });
    page.waitingFor = () => [...waiting].map(([r, at]) => `${r.method()} ${r.url()} for ${((Date.now() - at) / 1000).toFixed(1)} s`);
    page.on('pageerror', (e) => errors.push(`${current}: ${e.message}`));
    page.on('console', (m) => {
      // Refused requests are expected where a step tries something the server must reject.
      if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) errors.push(`${current}: ${m.text()}`);
    });
    await page.coverage.startJSCoverage({ resetOnNavigation: false });
    sessions.push(page);
    return page;
  };

  let current = 'start';
  let failed = 0;
  const step = async (name, run) => {
    current = name;
    try {
      await run();
      for (const p of sessions) await harvest(p);
      console.log('ok  ', name);
    } catch (e) {
      failed++;
      console.log('FAIL', name, '\n     ', e.message.split('\n').slice(0, 4).join('\n      '), (/run\.cjs:\d+/.exec(e.stack) || [''])[0]);
      for (const [i, p] of sessions.entries()) {
        const open = p.waitingFor();
        if (open.length) console.log(`      browser ${i + 1} at ${p.url()} still waits for ${open.join('; ')}`);
        await p.screenshot({ path: path.join(dir, `fail-${failed}-${i + 1}.png`) }).catch(() => {});
      }
      // Leave no dialog open for the following steps.
      for (const p of sessions) await p.reload().catch(() => {});
    }
  };

  try {
    for (let i = 0; i < 100; i++) {
      if (await fetch(`${base}/api/v1/version`).then((r) => r.ok, () => false)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const temporary = /temporary password: (\S+)/.exec(output)?.[1];
    assert.ok(temporary, 'the first start prints a temporary password');
    const page = await open();
    const $ = (s) => page.locator(s);
    const click = (name, scope) => (scope ? $(scope) : page).getByRole('button', { name, exact: true }).first().click();
    const confirm = () => page.locator('.dlg .dlg-btns button').last().click();
    const go = async (hash) => { await harvest(page); await page.goto(`${base}/#${hash}`); await harvest(page); await page.reload(); };
    const sees = (selector, text) => $(selector).filter({ hasText: text }).first().waitFor();
    const gone = (selector, text) => $(selector).filter({ hasText: text }).first().waitFor({ state: 'detached' });
    const signIn = async (p, user, password) => {
      await harvest(p);
      const from = Date.now();
      const slow = setTimeout(() => console.log('slow', current, '\n      the sign-in page has not loaded after 5 s; waiting for', p.waitingFor().join('; ') || 'nothing'), 5000);
      await p.goto(`${base}/login.html`).finally(() => clearTimeout(slow));
      if (Date.now() - from > 5000) console.log('slow', current, `\n      the sign-in page took ${((Date.now() - from) / 1000).toFixed(1)} s`);
      await p.fill('#u', user);
      await p.fill('#p', password);
      await harvest(p);
      await p.click('#go');
    };

    await step('a wrong password is refused', async () => {
      await signIn(page, 'admin', 'not-the-password');
      await sees('#err', /password/i);
    });

    await step('the first sign-in forces a password change', async () => {
      await signIn(page, 'admin', temporary);
      await $('#dlgPw[open]').waitFor();
      await page.fill('#pw_old', temporary);
      await page.fill('#pw_new', 'Second-Pass-2026-y');
      await page.fill('#pw_new2', 'something else');
      await click('Save', '#dlgPw');
      await sees('#pw_err', 'do not match');
      await page.fill('#pw_new2', 'Second-Pass-2026-y');
      await click('Save', '#dlgPw');
      await page.waitForURL(/login\.html/);
      await signIn(page, 'admin', 'Second-Pass-2026-y');
      await sees('#who', 'admin');
    });

    await step('a log arrives, raises an alert and can be expanded', async () => {
      await go('mon');
      for (const n of [1, 2, 3]) await portDown('core-sw1', `GigabitEthernet1/0/${n}`);
      await page.waitForTimeout(500);
      await go('mon');
      await sees('#alerts .acard', 'Port down');
      // Three ports of one device are one row, with each of them behind the count.
      assert.equal(await $('#alerts .acard').filter({ hasText: 'core-sw1' }).filter({ hasText: 'Port down' }).count(), 1);
      await $('#alerts .agrp').first().click();
      assert.equal(await $('#alerts .alist > div').count(), 3);
      await sees('#alerts .alist', 'GigabitEthernet1/0/2');
      await $('#alerts .agrp').first().click();
      assert.equal(await $('#alerts .alist').count(), 0);
      await $('.lrow').first().click();
      await sees('.ldet', 'Source address');
    });

    await step('alerts are acknowledged, one and in a batch', async () => {
      await $('#alerts .acard').first().getByRole('button', { name: 'Ack', exact: true }).click();
      await page.locator('.dlg input[type=text]').fill('seen');
      await confirm();
      await click('All');
      await sees('#alerts .acard', 'Acknowledged by admin');
      await $('#alerts .acard').first().getByRole('button', { name: 'Un-ack' }).click();
      await click('Unacknowledged');
      await $('#aSelAll').check();
      await $('#aBatchBtn').click();
      await confirm();
      await sees('#alerts', 'No unacknowledged alerts');
    });

    await step('what a device keeps saying is one row of the log stream', async () => {
      const line = (host, n) => send(`<134>Dec 23 10:00:00 ${host} cron: job sync-${n} done`);
      await go('mon'); // no log is left open, which would hold new ones back
      await $('#logs .lrow').first().waitFor();
      for (let i = 1; i <= 5; i++) await line('busy-sw', i);
      await line('quiet-sw', 1);
      const rows = (host) => $('#logs > .lrow').filter({ hasText: host });
      await rows('busy-sw').filter({ hasText: '×5' }).waitFor();
      assert.equal(await rows('busy-sw').count(), 1);
      assert.equal(await rows('quiet-sw').count(), 1); // another device keeps its own row
      await line('busy-sw', 6); // a line that arrives later joins the row, which moves to the top
      await $('#logs > .lrow').first().filter({ hasText: '×6' }).waitFor();
      await rows('busy-sw').locator('.agrp').click();
      assert.equal(await $('#logs .lrep .lrow').count(), 5);
      assert.equal(await $('#logs .ldet').count(), 0, 'the count opens the earlier lines, not the details');
      await $('#logs .lrep .lrow').first().click();
      await sees('#logs .lrep .ldet', 'Source address');
      await rows('busy-sw').locator('.agrp').press('Enter');
      assert.equal(await $('#logs .lrep').count(), 0);
      await $('#fold').uncheck();
      await page.waitForFunction(() => [...document.querySelectorAll('#logs > .lrow')].filter((r) => r.textContent.includes('busy-sw')).length === 6);
      await $('#fold').check();
      await rows('busy-sw').filter({ hasText: '×6' }).waitFor();
    });

    await step('an incident is followed until the port is back', async () => {
      const row = (port) => $('#incList .inc').filter({ hasText: port });
      await portDown('core-sw1', 'GigabitEthernet1/0/20');
      await portDown('core-sw1', 'GigabitEthernet1/0/21');
      await page.waitForTimeout(500);
      await go('incidents');
      await row('1/0/20').waitFor();
      await $('#incN').filter({ hasText: /\d/ }).waitFor();
      await row('1/0/20').getByRole('button', { name: 'Ack', exact: true }).click();
      await page.locator('.dlg input[type=text]').fill('on it');
      await confirm();
      await sees('#incList .inc', 'Acknowledged by admin (on it)');
      await row('1/0/20').getByRole('button', { name: 'Un-ack' }).click();
      await row('1/0/20').getByRole('button', { name: 'Ack', exact: true }).waitFor();
      await send('<189>Dec 23 10:05:00 core-sw1 %LINK-3-UPDOWN: Interface GigabitEthernet1/0/20, changed state to up');
      await row('1/0/21').getByRole('button', { name: 'Close', exact: true }).click();
      await confirm();
      await row('1/0/21').waitFor({ state: 'detached' });
      await click('Closed', '#p-incidents');
      await row('1/0/20').filter({ hasText: 'Recovered' }).waitFor();
      await row('1/0/21').filter({ hasText: 'Closed by admin' }).waitFor();
      await page.selectOption('#incRange', '168');
      await page.fill('#incQ', '1/0/21');
      await row('1/0/20').waitFor({ state: 'detached' });
      await row('1/0/21').getByRole('button', { name: 'Logs' }).click();
      await page.waitForURL(/#history/);
      await sees('#hTbl', 'GigabitEthernet1/0/21');
    });

    await step('a server that is gone is said to be gone', async () => {
      await go('mon');
      await page.context().setOffline(true);
      await page.evaluate(() => { refresh(); }); // as the timer does: no script error may come of it
      await sees('#offline', 'Logbell cannot be reached');
      await page.context().setOffline(false);
      await page.evaluate(() => refresh());
      await $('#offline').waitFor({ state: 'hidden' });
    });

    await step('any number of tabs can be open, and one that comes back shows what it missed', async () => {
      // Over plain HTTP a browser opens at most six connections to a server: tabs in the background must not keep one each.
      const hide = (p, hidden) => p.evaluate((h) => {
        Object.defineProperty(document, 'hidden', { value: h, configurable: true }); // tabs of a headless browser all count as visible
        document.dispatchEvent(new Event('visibilitychange'));
      }, hidden);
      await go('mon');
      await $('#logs .lrow').first().waitFor();
      await hide(page, true);
      const tabs = [];
      for (let i = 0; i < 8; i++) {
        const tab = await page.context().newPage();
        tabs.push(tab);
        await tab.goto(`${base}/#mon`, { timeout: 8000 });
        await tab.locator('#logs .lrow').first().waitFor({ timeout: 8000 });
        await hide(tab, true);
      }
      await send('<190>Dec 23 10:06:00 app1 notes: written while the tab was in the background');
      await hide(page, false);
      await sees('#logs .lrow', 'written while the tab was in the background');
      for (const tab of tabs) await tab.close();
    });

    await step('the Live page says when logs cannot be saved', async () => {
      await go('mon');
      const change = (url, edit) => page.route(url, async (route) => {
        const response = await route.fetch();
        const json = await response.json();
        edit(json);
        await route.fulfill({ response, json });
      });
      await change('**/api/v1/stats', (j) => { j.ingest.store_dropped = 42; });
      await change('**/api/v1/health', (j) => {
        j.status = 'fail';
        Object.assign(j.checks.find((c) => c.name === 'storage'), { ok: false, detail: '7 written, latest error: disk is full' });
      });
      await page.evaluate(() => { ALERTS = []; INC.open = []; HEALTH.at = 0; return refresh(); });
      await sees('#drop', '42 logs could not be saved');
      assert.doesNotMatch(await $('#drop').innerText(), /none dropped/);
      assert.match(await page.evaluate(() => selfTrouble(HEALTH.checks.filter((c) => !c.ok))), /Storage.*disk is full.*#archive/);
      await page.unroute('**/api/v1/stats');
      await page.unroute('**/api/v1/health');
      await go('mon');
      await sees('#drop', 'received since start');
    });

    await step('a maintenance window is created and ended', async () => {
      await $('#m_host').selectOption('core-sw1'); // not the latest device behind the address all logs of this test come from
      await $('#m_reason').fill('planned work');
      await click('New maintenance window');
      await sees('#muteTbl', 'core-sw1');
      await $('#muteTbl').getByRole('button', { name: 'End now' }).click();
      await confirm();
      await gone('#muteTbl td', 'core-sw1');
    });

    await step('history is searchable', async () => {
      await go('history');
      await page.fill('#hQ', 'GigabitEthernet1/0/2');
      await $('[data-click=histSearch]').click();
      await sees('#hTbl', 'GigabitEthernet1/0/2');
      await $('#hTbl .hrow').first().click();
      await sees('#hTbl', 'Source address');
    });

    await step('a new rule is made in one window', async () => {
      await go('rules');
      await $('#newRule').click();
      await $('#wz_save').click();
      await sees('#wz_err', 'Choose a fault or type some words first');
      await page.fill('#wz_q', 'bgp nei');
      await page.press('#wz_q', 'Enter');
      await sees('#wz_sel .chip', 'BGP neighbor down');
      // Text that was typed and not added yet is not lost, and nothing is saved before the user has seen what it does.
      await page.fill('#wz_q', 'Peer Reset');
      await $('#wz_save').click();
      await sees('#wz_err', 'was added');
      await sees('#wz_sel .chip', 'Peer Reset');
      await sees('#wz_see', /Watches all devices: BGP neighbor down, and “Peer Reset”/);
      await sees('#wz_see', 'It did not happen');
      assert.equal(await $('#wz_cnt').isVisible(), false, 'nothing to set up before a rule can be saved');
      await $('#wz_more > summary').click();
      await $('#dlgWiz [name=wz_lv][value=critical]').check();
      await page.selectOption('#wz_cnt', '3/5m');
      await page.selectOption('#wz_cool', '30m');
      await sees('#wz_see', /3 times within 5 minutes.*quiet for 30 minutes/);
      await page.fill('#wz_name', 'E2E new rule');
      await $('#wz_save').click();
      await sees('#ruleTbl .row-new', 'E2E new rule');
      const rule = await page.evaluate(async () => (await (await fetch('/api/v1/rules')).json()).find((r) => r.name === 'E2E new rule'));
      assert.deepEqual([rule.enabled, rule.severity, rule.events, rule.conds, rule.count, rule.window, rule.cooldown],
        [true, 'critical', ['bgp_down'], [{ field: 'raw', op: 'contains', value: 'Peer Reset' }], 3, '5m', '30m']);
    });

    await step('a rule for named devices needs a device, and closing asks first', async () => {
      await $('#newRule').click();
      await $('#wz_res .wz-common > summary').click(); // folded away while there are logs to start from
      await $('#wz_res .wz-faults .pick').filter({ hasText: 'Power' }).first().click();
      await $('#wz_more > summary').click();
      await $('#dlgWiz [name=wz_dev][value=some]').check();
      await $('#wz_save').click();
      await sees('#wz_err', 'Choose at least one device');
      await page.selectOption('#wz_host', { index: 1 });
      await $('#wz_hosts .chip').waitFor();
      await page.keyboard.press('Escape');
      await sees('.dlg', 'Close without saving the rule?');
      await $('.dlg .dlg-btns button').first().click();
      await $('#dlgWiz[open]').waitFor();
      await click('Cancel', '#dlgWiz');
      await $('#dlgWiz[open]').waitFor({ state: 'detached' });
    });

    await step('a rule that exists already is pointed out', async () => {
      await $('#newRule').click();
      await $('#wz_res .wz-common > summary').click(); // folded away while there are logs to start from
      await $('#wz_res .wz-faults .pick').filter({ hasText: 'Port down' }).first().click();
      await sees('#wz_see .wz-warn', 'already reports this');
      await click('Open that rule', '#wz_see');
      await page.waitForFunction(() => document.querySelector('#wz_title').textContent === 'Edit rule');
      assert.equal(await page.inputValue('#wz_name'), 'Port down');
      assert.equal(await $('#wz_see .wz-warn').filter({ hasText: 'already reports' }).count(), 0, 'a rule is not compared with itself');
      await click('Cancel', '#dlgWiz');
    });

    await step('the window offers to switch on a rule that is off, and to limit one that is too loud', async () => {
      const saved = (name) => page.evaluate(async (n) => (await (await fetch('/api/v1/rules')).json()).find((r) => r.name === n), name);
      await $('#ruleTbl tr').filter({ hasText: 'E2E new rule' }).locator('input.switch').click();
      await sees('#ruleTbl .row-off', 'E2E new rule');
      await $('#newRule').click();
      await page.fill('#wz_q', 'bgp nei');
      await page.press('#wz_q', 'Enter');
      await page.fill('#wz_q', 'peer reset now');
      await page.press('#wz_q', 'Enter');
      await $('#wz_more > summary').click();
      await page.selectOption('#wz_cnt', '3/5m');
      // The default rule for the fault is on and reports first; the one that is off is offered once that is gone.
      await sees('#wz_see .wz-warn', 'Rule “BGP neighbor down” already reports this');
      await click('Cancel', '#dlgWiz');
      await page.evaluate(async () => {
        const csrf = (await (await fetch('/api/v1/me')).json()).csrf;
        const rules = (await (await fetch('/api/v1/rules')).json()).map((r) => (r.name === 'BGP neighbor down' ? { ...r, enabled: false, events: ['ospf_down'] } : r));
        await fetch('/api/v1/rules', { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(rules) });
      });
      await $('#newRule').click();
      await page.fill('#wz_q', 'bgp nei');
      await page.press('#wz_q', 'Enter');
      await page.fill('#wz_q', 'peer reset now');
      await page.press('#wz_q', 'Enter');
      await $('#wz_more > summary').click();
      await page.selectOption('#wz_cnt', '3/5m');
      await click('Switch it on', '#wz_see');
      await $('#dlgWiz[open]').waitFor({ state: 'detached' });
      assert.equal((await saved('E2E new rule')).enabled, true);
      await page.evaluate(async () => {
        const csrf = (await (await fetch('/api/v1/me')).json()).csrf;
        const rules = (await (await fetch('/api/v1/rules')).json()).map((r) => (r.name === 'BGP neighbor down' ? { ...r, enabled: true, events: ['bgp_down'] } : r));
        await fetch('/api/v1/rules', { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(rules) });
      });

      for (let i = 0; i < 30; i++) await send('<189>Dec 23 10:00:00 noisy1 app[7]: queue is full again');
      await page.waitForTimeout(1500);
      await $('#newRule').click();
      // A log line that is pasted becomes a rule of its own words.
      await page.evaluate(() => {
        const data = new DataTransfer();
        data.setData('text', '<189>Dec 23 10:00:00 noisy1 app[7]: queue is full again');
        document.querySelector('#wz_q').dispatchEvent(new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true }));
      });
      await sees('#wz_log', 'queue');
      await sees('#wz_see', '“queue is full again”');
      await sees('#wz_see', '30 alerts from 30 logs');
      await click('Limit to once every 30 minutes', '#wz_see');
      assert.equal(await page.inputValue('#wz_cool'), '30m');
      await sees('#wz_see', '1 alert from 30 logs');
      await click('Cancel', '#dlgWiz');
    });

    await step('a rule is edited, backtested and deleted', async () => {
      const row = () => $('#ruleTbl tr').filter({ hasText: 'E2E new rule' });
      await row().getByRole('button', { name: 'Edit' }).click();
      await sees('#wz_sel .chip', 'Peer Reset');
      await click('Advanced settings…', '#dlgWiz');
      // Everything chosen before is still there in the full editor.
      assert.equal(await page.inputValue('#r_name'), 'E2E new rule');
      assert.equal(await page.inputValue('#r_count'), '3');
      await page.fill('#r_count', '2');
      await $('[data-click=backtestRule]').click();
      await sees('#r_bt', /Scanned/);
      await $('[data-click=addCond]').click();
      await $('#r_conds > *').last().locator('[data-click=removeParent]').click();
      await click('Save', '#dlgRule');
      await sees('#ruleTbl', '2 times within 5 minutes');
      await row().getByRole('button', { name: 'Delete' }).click();
      await confirm();
      await gone('#ruleTbl tr', 'E2E new rule');
    });

    await step('a built-in template is added and the table sorts and toggles', async () => {
      await $('[data-click=toggleTpl]').click();
      const before = await $('#ruleTbl tr').count();
      await $('#tplBox [data-click=addTpl]').first().click();
      await page.waitForFunction((n) => document.querySelectorAll('#ruleTbl tr').length > n, before);
      await $('#ruleTbl th').filter({ hasText: 'Name' }).click();
      await $('#ruleTbl th').filter({ hasText: 'Name' }).click();
      await $('#ruleTbl input.switch').first().click();
      await page.waitForTimeout(400);
      // A default rule that is gone can be put back.
      const row = $('#ruleTbl tr').filter({ hasText: 'BGP neighbor down' }).first();
      await row.getByRole('button', { name: 'Edit' }).click();
      assert.ok(await page.isChecked('#wz_up'), 'the default BGP rule also notifies when it is over');
      await click('Cancel', '#dlgWiz');
      await row.getByRole('button', { name: 'Delete' }).click();
      await confirm();
      await gone('#ruleTbl tr', 'BGP neighbor down');
      if (!await $('#tplBox').isVisible()) await $('[data-click=toggleTpl]').click();
      await $('[data-click=addDefaults]').click();
      await sees('#ruleTbl', 'BGP neighbor down');
    });

    await step('rules are narrowed to a level, ticked and changed together', async () => {
      await go('rules');
      const saved = (name) => page.evaluate(async (n) => (await (await fetch('/api/v1/rules')).json()).find((r) => r.name === n), name);
      const rows = () => $('#ruleTbl [data-change=selRule]').count();
      await $('#ruleTbl [data-change=selRule]').first().waitFor();
      const all = await rows();
      await $('#ruleBar [data-arg=warning]').click();
      const warnings = await rows();
      assert.ok(warnings > 0 && warnings < all, `${warnings} of ${all} rules are warnings`);
      assert.equal(await $('#ruleTbl td .lv:not(.sv-warning)').count(), 0);
      await $('#ruleTbl [data-change=selAllRules]').check();
      await sees('#ruleBar .rule-bulk', `${warnings} selected`);
      await $('#ruleBar [data-arg=critical]').first().click(); // another level: nothing stays ticked unseen
      assert.equal(await $('#ruleBar .rule-bulk').count(), 0);
      await $('#ruleBar [data-arg=warning]').first().click();
      const name = await $('#ruleTbl [data-change=selRule]').first().getAttribute('aria-label');
      const before = await saved(name);
      const tick = () => $(`#ruleTbl [data-change=selRule][aria-label="${name}"]`).check();
      const bulk = async (what, done) => {
        await $(`#ruleBar [data-click=bulkRules][data-arg=${what}]`).click();
        await page.waitForFunction(async ([n, key, value]) => (await (await fetch('/api/v1/rules')).json()).find((r) => r.name === n)[key] === value, [name, ...done]);
      };
      await tick();
      await bulk('info', ['severity', 'info']);
      await $('#ruleBar .seg [data-arg=info]').click();
      await tick();
      await bulk('on', ['enabled', true]);
      await bulk('off', ['enabled', false]);
      if (before.enabled) await bulk('on', ['enabled', true]);
      await bulk('warning', ['severity', 'warning']);
      await $('#ruleBar .seg [data-arg=""]').click();
      await page.waitForFunction((n) => document.querySelectorAll('#ruleTbl [data-change=selRule]').length === n, all);
    });

    await step('markup typed as a rule or group name stays text', async () => {
      const status = await page.evaluate(async (m) => {
        const csrf = (await (await fetch('/api/v1/me')).json()).csrf;
        const rules = await (await fetch('/api/v1/rules')).json();
        rules.push({ name: 'n' + m, enabled: true, severity: 'warning', match: 'k' + m, logic: 'all', window: '5m', count: 1, cooldown: '0s', group_by: 'host', group_fields: ['g' + m] });
        return (await fetch('/api/v1/rules', { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf }, body: JSON.stringify(rules) })).status;
      }, MARK);
      assert.equal(status, 200);
      await send(`<187>Dec 23 10:00:00 h${MARK} %LINK-3-UPDOWN: Interface ${MARK}, changed state to down k${MARK}`);
      await page.waitForTimeout(500);
      for (const hash of ['rules', 'mon', 'history']) {
        await go(hash);
        await page.waitForTimeout(600);
        assert.equal(await $('i[data-x]').count(), 0, `markup parsed on ${hash}`);
      }
    });

    await step('a webhook channel is added, tested and used by an alert', async () => {
      await go('notify');
      await $('[data-click=editTarget][data-arg="-1"]').click();
      await page.fill('#n_name', 'e2e hook');
      await page.selectOption('#n_type', 'webhook');
      await page.fill('#dlgNt [data-np=url]', `http://127.0.0.1:${hook.address().port}/x`);
      await $('#n_test').click();
      await sees('#n_err', 'Test message sent');
      assert.ok(received.length > 0, 'the test message did not arrive');
      await click('Save', '#dlgNt');
      await sees('#ntTbl', 'e2e hook');
      const before = received.length;
      await portDown('edge-sw9', 'GigabitEthernet9/0/9');
      // Alert digests hold the first notification for up to 15 seconds by default.
      for (let i = 0; i < 250 && received.length === before; i++) await page.waitForTimeout(100);
      assert.ok(received.slice(before).some((b) => b.includes('edge-sw9')), 'the alert did not reach the webhook');
      await go('notify');
      await sees('#ntTbl', /\d+ delivered, 0 failed/);
      await $('#ntTbl').getByRole('button', { name: 'Edit' }).first().click();
      await click('Cancel', '#dlgNt');
    });

    await step('the delivery log shows the alerts in each message and what every channel did with it', async () => {
      await $('[data-click=editTarget][data-arg="-1"]').click();
      await page.fill('#n_name', 'e2e night shift');
      await page.selectOption('#n_type', 'webhook');
      await page.fill('#dlgNt [data-np=url]', `http://127.0.0.1:${hook.address().port}/refuse`);
      await click('Save', '#dlgNt');
      await sees('#ntTbl', 'e2e night shift');
      await page.fill('#dg_wait', '4');
      await click('Save', '#p-notify');
      await sees('#toasts', 'Digest settings saved');
      for (let i = 1; i <= 3; i++) await portDown('edge-sw10', `GigabitEthernet10/0/${i}`);
      // While it is being collected it is listed with a countdown; once sent, the line stays open.
      const line = $('.drow').filter({ hasText: 'edge-sw10' }).first();
      await line.filter({ hasText: /in \d s/ }).click();
      await sees('#dlAl', 'GigabitEthernet10/0/3');
      await sees('#dlChans', 'Waiting');
      const night = $('.dcr').filter({ hasText: 'e2e night shift' });
      await night.filter({ hasText: 'Not delivered' }).filter({ hasText: 'HTTP 403' }).waitFor();
      await $('.dcr').filter({ hasText: 'e2e hook' }).filter({ hasText: 'Delivered' }).waitFor();
      assert.equal(await $('.dar').count(), 3, 'every alert in the message is listed');
      await $('#dlTexts summary').click();
      await sees('#dlTexts pre', 'Aggregated 3 alerts');

      // The channel is corrected under the same name, and gets what it missed.
      const before = received.length;
      await $('#ntTbl tr').filter({ hasText: 'e2e night shift' }).getByRole('button', { name: 'Edit' }).click();
      await page.fill('#dlgNt [data-np=url]', `http://127.0.0.1:${hook.address().port}/night`);
      await click('Save', '#dlgNt');
      await night.getByRole('button', { name: 'Send again', exact: true }).click();
      await night.filter({ hasText: 'Delivered' }).waitFor();
      assert.ok(received.slice(before).filter((b) => b.includes('GigabitEthernet10/0/2')).length === 1, 'the message goes to the one channel that lacked it');

      // Searching finds the message by an alert folded into it; the menus narrow it down further.
      await page.fill('#dl_q', 'edge-sw10 10/0/3');
      await sees('.drow mark', '10/0/3');
      assert.equal(await $('.drow').count(), 1);
      await page.selectOption('#dl_st', 'failed');
      await sees('#dlList', 'Nothing matches these filters');
      await $('#dlClear').click();
      await sees('.drow', 'edge-sw9');
      await $('#ntTbl tr').filter({ hasText: 'e2e night shift' }).getByRole('button', { name: 'Show' }).click();
      await gone('.drow', 'edge-sw9');
      await $('.drow').filter({ hasText: 'edge-sw10' }).first().press('Enter');
      await click('Only this device', '#dlPan');
      assert.equal(await $('#dl_host').inputValue(), 'edge-sw10');
      await $('#dlClear').click();
      await sees('.drow', 'Notification channel failure');

      await $('#ntTbl tr').filter({ hasText: 'e2e night shift' }).getByRole('button', { name: 'Delete' }).click();
      await confirm();
      await gone('#ntTbl td', 'e2e night shift');
      await $('#ntTbl').getByRole('button', { name: 'Delete' }).first().click();
      await confirm();
      await gone('#ntTbl td', 'e2e hook');
    });

    await step('an unreachable SNMP device reports why', async () => {
      await go('ports');
      await page.fill('#pm_addr', '127.0.0.1');
      await page.fill('#pm_comm', 'public');
      await $('#pm_port').fill(String(await freePort())).catch(() => {});
      await $('[data-click=addPortDev]').first().click();
      await page.waitForFunction(() => /\S/.test(document.querySelector('#pm_msg').textContent), null, { timeout: 30000 });
      await go('monitored');
      await sees('#monTbl', /./);
    });

    await step('an SNMP switch is added, its ports monitored, edited and removed', async () => {
      const agent = await startAgent('public');
      try {
        await go('ports');
        await $('[data-click=pmAdvToggle]').click();
        await page.selectOption('#pm_auth', 'sha1');
        await $('[data-click=pmAdvToggle]').click();
        await page.fill('#pm_addr', 'localhost');
        await page.fill('#pm_comm', 'public');
        await page.fill('#pm_port', String(agent.port));
        await $('[data-click=addPortDev]').click();
        await page.locator('[data-pm="1:0:tag"], [data-pm="0:0:tag"]').first().waitFor();
        const editor = (suffix) => page.locator(`[data-pm$="${suffix}"]`);
        await editor(':0:tag').first().fill('uplink');
        await page.selectOption('[data-change=pmSetFilt]', 'unsel');
        await page.selectOption('[data-change=pmSetFilt]', 'all');
        await $('#pmDevs th.sortable, #pmDevs [data-click=pmSortBy]').first().click();
        await $('[data-click=pmInvert]').click();
        // The Clear selection button was removed in 3.4.0; unchecking Select all visible clears the same boxes.
        await $('[data-change=pmToggleAll]').first().check();
        await $('[data-change=pmToggleAll]').first().uncheck();
        await $('[data-change=pmToggleAll]').first().check();
        await $('[data-click=pmSaveAll]').click();
        await sees('#pmSum', 'Everything is saved');
        // One port is saved in its row, and the page stays.
        await editor(':tag').first().fill('uplink core');
        await editor(':tag').first().press('Enter');
        await sees('#toasts', 'Saved: ');
        await sees('#pmSum', 'Everything is saved');
        await page.fill('[data-pmd$=":interval_sec"]', '20');
        await page.locator('[data-pmd$=":quick_confirm"]').uncheck();
        const wakes = page.locator('[data-pmd$=":alert_unreachable"]');
        const waking = () => page.evaluate(async () => (await (await fetch('/api/v1/portmon')).json()).map((d) => d.alert_unreachable));
        assert.equal(await wakes.isChecked(), false);
        for (const on of [true, false]) {
          await wakes.setChecked(on);
          await sees('#pmSum', /not saved|change/i);
          await $('[data-click=pmSaveDev]').click();
          await sees('#pmSum', 'Everything is saved');
          assert.equal((await waking()).includes(true), on);
        }
        await $('[data-click=pmBack]').click();
        await sees('#pmDevs', 'Edit ports');

        await go('monitored');
        await sees('#monTbl', 'uplink');
        await page.fill('#mon_q', 'uplink');
        await sees('#monTbl', 'Gi0/');
        await page.fill('#mon_q', '');
        await $('#monTbl [data-click=monSort]').first().click();
        await $('#monTbl [data-click=monSort]').first().click();
        await $('#monTbl [data-change=monToggleAllSel]').check();
        await $('#monBatchEdit').click();
        await page.locator('.dlg label').filter({ hasText: 'Floor Mbps' }).locator('input').fill('5');
        await page.locator('.dlg').getByRole('button', { name: 'Save' }).click();
        await sees('#monTbl', 'Floor 5 ·');
        await $('#monTbl [data-click=monEdit]').first().click();
        await page.fill('.mon-form [name=min_mbps]', '6');
        await page.keyboard.press('Enter');
        await sees('#monTbl', 'Floor 6 ·');
        await sees('#monTbl', 'Floor 5 ·');
        // The interval: that of the device, one for all selected ports, and any other for a single one.
        await sees('#monTbl [data-click=monEvery]', '20 s');
        await $('#monBatchEdit').click();
        await page.selectOption('.mon-form [name=interval_sec]', { label: '5 min' });
        await click('Save', '.mon-form');
        await sees('#monTbl [data-click=monEvery]', '5 min');
        assert.equal(await $('#monTbl [data-click=monEvery]').filter({ hasText: '20 s' }).count(), 0);
        await $('#monTbl [data-click=monEvery]').first().click();
        await page.selectOption('.mon-form [name=interval_sec]', { label: 'Other…' });
        await page.fill('.mon-form [name=interval_sec]', '45');
        await page.keyboard.press('Enter');
        await sees('#monTbl [data-click=monEvery]', '45 s');
        await sees('#monTbl', /\d s ago/);
        // The switch stops answering: the page says so and the ports are unknown, but it is no alert.
        agent.mute(true);
        await $('#monTbl [data-click=monEvery]').filter({ hasText: '45 s' }).click();
        await page.selectOption('.mon-form [name=interval_sec]', { label: 'As the device (20 s)' });
        await click('Save', '.mon-form');
        await sees('#monTbl [data-click=monEvery]', '20 s');
        await page.waitForFunction(() => !document.querySelector('#monFail').hidden, null, { timeout: 30000 });
        // The label narrows the list to such devices, and the second click shows all again.
        await sees('#monTbl .band', /No SNMP data.*timeout/);
        await $('#monFail').click();
        assert.equal(await $('#mon_status').inputValue(), 'fails');
        await sees('#monTbl .band', 'No SNMP data');
        await $('#monFail').click();
        assert.equal(await $('#mon_status').inputValue(), '');
        await page.selectOption('#mon_status', 'fails');
        const alerts = await page.evaluate(async () => (await fetch('/api/v1/alerts?limit=500')).text());
        assert.doesNotMatch(alerts, /SNMP device unreachable/);
        agent.mute(false);
        await page.waitForFunction(() => document.querySelector('#monFail').hidden, null, { timeout: 30000 });
        await page.selectOption('#mon_status', '');
        // On a phone the page only shows: every port with its rates, no buttons and no columns to scroll to.
        await page.setViewportSize({ width: 390, height: 844 });
        for (const [what, seen] of [['.nm', true], ['.in', true], ['.out', true], ['.stt', true], ['.sel', false], ['[data-click=monDelPort]', false], ['[data-click=monEvery]', false]]) {
          assert.equal(await $('#monTbl tr:not(.band) ' + what).last().isVisible(), seen, what);
        }
        assert.equal(await $('#sub a[href="#ports"]').isVisible(), false);
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        await page.setViewportSize({ width: 1366, height: 900 });
        const monitored = () => $('#monTbl [data-click=monDelPort]').count();
        const rows = () => page.waitForFunction(() => document.querySelectorAll('#monTbl [data-click=monDelPort]').length).then(monitored);
        const fewer = (n) => page.waitForFunction((m) => document.querySelectorAll('#monTbl [data-click=monDelPort]').length === m, n);
        let left = await rows();
        // The selection survives a batch edit; clear it so the batch delete removes one port only.
        await $('#monTbl [data-change=monToggleAllSel]').check();
        await $('#monTbl [data-change=monToggleAllSel]').uncheck();
        await $('#monTbl [data-change=monToggleSel]').first().check();
        await $('#monBatchDel').click();
        await confirm();
        await fewer(--left);
        await $('#monTbl [data-click=monDelPort]').first().click();
        await confirm();
        await fewer(--left);
        await go('ports');
        await $('#pmDevs [data-click=discoverPortDev]').first().click();
        const port = page.locator('#pmDevs tr:has([data-click=pmDelPort])').first();
        await port.locator('[data-pm$=":enabled"]').uncheck();
        await sees('#pmSum', '1 to stop');
        await page.locator('[data-click=pmUndoPort]').click();
        await sees('#pmSum', 'Everything is saved');
        await port.locator('[data-pm$=":enabled"]').uncheck();
        await page.locator('[data-click=pmSavePort]').click();
        await $('[data-click=pmDelStopped]').click();
        await confirm();
        await page.locator('[data-click=pmDelStopped]').waitFor({ state: 'detached' });
        await editor(':tag').first().fill('left');
        await $('[data-click=pmBack]').click();
        await page.locator('.dlg').getByRole('button', { name: 'Discard changes' }).click();
        const devices = await $('#pmDevs [data-click=delPortDev]').count();
        await $('#pmDevs [data-click=delPortDev]').first().click();
        await confirm();
        await page.waitForFunction((n) => document.querySelectorAll('#pmDevs [data-click=delPortDev]').length === n - 1, devices);
      } finally {
        agent.close();
      }
    });

    await step('a rule is made from a log, and a log line is tried against the rules', async () => {
      await go('mon');
      await page.fill('#tline', '<187>Dec 23 10:00:00 core-sw1 %LINK-3-UPDOWN: Interface Gi0/7, changed state to down');
      await $('[data-click=tryLine]').click();
      await sees('#tres', 'Port down');
      await $('.lrow').first().click();
      await $('.ldet [data-click=copyRaw]').first().click();
      await $('.ldet [data-click=tryRaw]').first().click();
      await sees('#tres', 'Parsed: device');
      await $('.ldet [data-click=filterHost]').first().click();
      await page.waitForFunction(() => document.querySelector('#host').value !== '');
      await $('[data-click=clearLogFilter]').click();
      await page.waitForFunction(() => document.querySelector('#host').value === '');
      // Up to 3.7.2 this replaced all rules with the new one when the rules page had not been opened yet.
      const count = () => page.evaluate(async () => (await (await fetch('/api/v1/rules')).json()).length);
      const rules = await count();
      await go('mon');
      await $('.lrow').first().click();
      await $('.ldet [data-click=ruleFromLog]').first().click();
      await $('#dlgWiz[open]').waitFor();
      const device = $('#wz_log .tok').first();
      await device.click(); // the device is in the line to be clicked, like the words
      await sees('#wz_see', (await device.textContent()).trim());
      assert.equal(await $('#dlgWiz [name=wz_dev][value=some]').isChecked(), true);
      await device.click();
      assert.equal(await $('#dlgWiz [name=wz_dev][value=all]').isChecked(), true);
      await $('#wz_log .kwc:not(.tok)').first().click();
      await sees('#wz_see', 'Watches');
      await $('#wz_sel .chip').filter({ hasText: '“' }).first().waitFor(); // the word that was clicked, to be taken out again
      await $('#wz_more > summary').click();
      await page.fill('#wz_name', 'E2E rule from a log');
      await $('#wz_save').click();
      await $('#dlgWiz[open]').waitFor({ state: 'detached' });
      await page.waitForTimeout(300);
      assert.equal(await count(), rules + 1, 'the other rules are still there');
      await go('rules');
      await sees('#ruleTbl', 'E2E rule from a log');
    });

    await step('the command palette and keyboard reach every page', async () => {
      await go('mon');
      await page.keyboard.press('Control+k');
      await $('#palQ').fill('audit');
      await page.keyboard.press('ArrowDown');
      await page.keyboard.press('ArrowUp');
      await page.keyboard.press('Enter');
      await page.waitForURL(/#audit/);
      await go('mon');
      for (const key of ['j', 'k', 'Enter', 'Escape', '/']) await page.keyboard.press(key);
    });

    await step('receive settings are saved', async () => {
      await go('receive');
      await page.waitForTimeout(500);
      const file = path.join(dir, 'device.log');
      fs.writeFileSync(file, '');
      await $('#fwOn').check();
      await page.fill('#fwPaths', file);
      await $('[data-click=saveFileWatch]').click();
      await sees('#fwStat', /./);
      await go('receive');
      await page.waitForFunction((f) => document.querySelector('#fwPaths').value === f, file);
      await $('[data-click=watchLinux]').click();
      await $('[data-click=copyLinuxCmd]').click();
      await $('[data-click=saveSyslogTLS]').click();
      await page.waitForTimeout(500);
      await $('[data-click=saveSyslogAddr]').click();
      await page.waitForTimeout(500);
      await go('archive');
      await $('[data-click=resetUnknown]').click();
    });

    await step('accounts are created, edited and deleted', async () => {
      await go('users');
      await $('[data-click=editUser][data-arg="-1"]').click();
      await page.fill('#u_name', 'watcher');
      await page.selectOption('#u_role', 'viewer');
      await page.fill('#u_pw', 'Reader-Pass-2026-x');
      await click('Save', '#dlgUser');
      await sees('#userTbl', 'watcher');
      await $('#userTbl tr').filter({ hasText: 'watcher' }).getByRole('button', { name: 'Edit' }).click();
      await click('Save', '#dlgUser');
    });

    await step('a read-only account sees alerts and cannot change anything', async () => {
      const viewer = await open();
      await signIn(viewer, 'watcher', 'Reader-Pass-2026-x');
      await viewer.locator('#dlgPw[open]').waitFor();
      await viewer.fill('#pw_old', 'Reader-Pass-2026-x');
      await viewer.fill('#pw_new', 'Reader-Pass-2027-y');
      await viewer.fill('#pw_new2', 'Reader-Pass-2027-y');
      await viewer.locator('#dlgPw').getByRole('button', { name: 'Save' }).click();
      await viewer.waitForURL(/login\.html/);
      await signIn(viewer, 'watcher', 'Reader-Pass-2027-y');
      await viewer.locator('#who').filter({ hasText: 'watcher' }).waitFor();
      await viewer.locator('#alerts .acard').first().waitFor();
      assert.equal(await viewer.locator('#alerts [data-click=ackAlert]').count(), 0);
      assert.equal(await viewer.locator('nav a[href="#users"]:visible').count(), 0);
      await viewer.goto(`${base}/#rules`);
      await viewer.locator('#ruleTbl tr').nth(1).waitFor();
      assert.equal(await viewer.locator('#newRule:visible, #tplBtn:visible, #ruleTbl button:visible').count(), 0, 'no buttons that would be refused');
      assert.equal(await viewer.evaluate(async () => (await fetch('/api/v1/users')).status), 403);
      await viewer.locator('.hdr-act[data-click=logout]').click();
      await viewer.waitForURL(/login\.html/);
      await $('#userTbl tr').filter({ hasText: 'watcher' }).getByRole('button', { name: 'Delete' }).click();
      await confirm();
      await gone('#userTbl td', 'watcher');
    });

    await step('system pages load and the audit log verifies', async () => {
      for (const hash of ['system', 'receive', 'archive', 'audit']) {
        await go(hash);
        await page.waitForTimeout(500);
      }
      await $('[data-click=verifyAudit]').click();
      await sees('#auditMsg', '✓');
      const detail = (d) => page.evaluate((x) => auditDetail(x).replace(/ <details.*/, ''), d);
      assert.equal(await detail('{"name":"admin","role":"admin","disabled":false}'), 'Name: admin; Role: Admin; Disabled: No');
      assert.equal(await detail('[{"name":"a rule"},{"na'), await page.evaluate(() => rawText('[{"name":"a rule"},{"na'))); // stored cut off
    });

    await step('a backup restores, and a broken file is refused', async () => {
      await go('backup');
      const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('link', { name: 'Download backup' }).click()]);
      const good = path.join(dir, 'backup.json');
      await download.saveAs(good);
      const bad = path.join(dir, 'broken.json');
      fs.writeFileSync(bad, '{not json');
      await page.setInputFiles('#rsFile', bad);
      await click('Restore from backup');
      await confirm();
      await sees('#rsMsg', 'not valid JSON');
      await page.setInputFiles('#rsFile', good);
      await click('Restore from backup');
      await confirm();
      await sees('#rsMsg', 'restored');
      await page.waitForURL(/login\.html/);
      await signIn(page, 'admin', 'Second-Pass-2026-y');
      await sees('#who', 'admin');
    });

    await step('every language renders every page', async () => {
      const languages = await page.evaluate(() => window.LB.LANGS);
      assert.equal(languages.length, 17);
      for (const lang of languages) {
        await page.evaluate((l) => localStorage.setItem('logbell.lang.manual', l), lang);
        await go('mon'); // the language is read once per load; its pages are then opened without loading again
        for (const hash of ['mon', 'incidents', 'history', 'rules', 'notify', 'monitored', 'ports', 'system', 'users', 'audit', 'receive', 'archive', 'backup']) {
          await page.evaluate((h) => { location.hash = '#' + h; }, hash);
          await page.locator('main.on').waitFor();
          await page.waitForTimeout(250);
          const state = await page.evaluate(() => ({
            dir: document.documentElement.dir,
            junk: document.body.innerText.match(/\bundefined\b|\bNaN\b|\[object |\{\d\}/g),
          }));
          assert.equal(state.dir, ['ar', 'ur'].includes(lang) ? 'rtl' : 'ltr', `${lang} direction`);
          assert.equal(state.junk, null, `${lang} ${hash}`);
        }
      }
      await page.evaluate(() => localStorage.setItem('logbell.lang.manual', 'en'));
    });

    await step('signing out ends the session', async () => {
      await go('mon');
      await $('.hdr-act[data-click=logout]').click();
      await page.waitForURL(/login\.html/);
      assert.equal((await fetch(`${base}/api/v1/me`)).status, 401);
    });
  } finally {
    for (const p of sessions) addCoverage(await p.coverage.stopJSCoverage().catch(() => []));
    await browser.close();
    server.kill();
    udp.close();
    hook.close();
  }

  let total = 0;
  let covered = 0;
  console.log('\nconsole script coverage (bytes executed)');
  for (const [name, s] of [...scripts].sort()) {
    const n = s.covered.reduce((a, b) => a + b, 0);
    console.log(`  ${name.padEnd(10)} ${(100 * n / s.covered.length).toFixed(1)}%`);
    total += s.covered.length;
    covered += n;
  }
  const share = total ? 100 * covered / total : 0;
  console.log(`  total      ${share.toFixed(1)}% (floor ${COVERAGE_FLOOR}%)`);
  if (errors.length) console.log('\nscript errors:\n  ' + [...new Set(errors)].slice(0, 20).join('\n  '));
  if (failed || errors.length || share < COVERAGE_FLOOR) {
    console.log(`\nFAILED: ${failed} step(s), ${errors.length} script error(s); screenshots and server log in ${dir}`);
    process.exit(1);
  }
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('\nend-to-end tests passed');
}

main().catch((e) => { console.error(e); process.exit(1); });
