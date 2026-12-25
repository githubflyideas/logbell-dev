// Offline browser regression for the replacement-style port inventory API.
const assert = require('node:assert/strict');
const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  try {
    const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    await page.route('**/*', (r) => {
      const path = new URL(r.request().url()).pathname.slice(1) || 'index.html';
      if (path === 'notify-types.js') return r.fulfill({ body: '', contentType: 'application/javascript' });
      return r.fulfill({ path: 'internal/web/static/' + path });
    });
    await page.addInitScript(() => {
      window.fetch = async (url, options) => {
        if (url === '/api/v1/portmon/discover') {
          const ports = Array.from({ length: 256 }, (_, i) => ({
            index: i + 1,
            name: 'GE' + (i + 1),
            oper_status: i % 2 ? 1 : 2,
          }));
          return Response.json({ ports });
        }
        if (url !== '/api/v1/portmon') return new Promise(() => {});
        if (options.method === 'PUT') {
          const devices = JSON.parse(options.body);
          if (devices.some((d) => d.ports.some((p) => p.min_mbps < 0))) {
            return Response.json({ error: { message: 'bad threshold' } }, { status: 400 });
          }
          devices.forEach((d, i) => {
            d.id ||= 'sw' + i;
            d.community = '******';
          });
          localStorage.devices = JSON.stringify(devices);
        }
        return Response.json(JSON.parse(localStorage.devices || '[]'));
      };
    });
    await page.goto('https://logbell.invalid/#ports');
    const load = async () => {
      await page.evaluate(() => {
        ME.role = 'admin';
        route();
      });
      await page.waitForSelector('#p-ports[aria-busy=false]');
    };
    await load();
    const action = async (name) => {
      await page
        .locator('[data-click="' + name + '"]')
        .first()
        .click();
      await page.waitForSelector('#p-ports[aria-busy=false]');
    };
    // Saving returns to the device list, so open the editor again before reading or changing ports.
    const edit = async (i = 0) => {
      await page.click('[data-click=pmEditDev][data-arg="' + i + '"]');
      await page.waitForSelector('[data-pm="' + i + ':0:enabled"]');
    };
    const saved = () => page.evaluate(() => JSON.parse(localStorage.devices || '[]'));
    assert.ok(await page.isHidden('[data-click=pmSave]'));
    await page.fill('#pm_addr', '192.0.2.1');
    await action('addPortDev');
    await page.fill('[data-pm="0:1:tag"]', 'uplink');
    await action('pmSave');
    const first = (await saved())[0];
    assert.deepEqual(
      first.ports.map((p) => p.index),
      Array.from({ length: 128 }, (_, i) => 2 * i + 2),
    );
    assert.equal(first.ports[0].tag, 'uplink');
    await edit();
    // Only the ticked ports were saved; discovering again brings the others back, unticked.
    assert.equal(await page.locator('.pm-state').count(), 128);
    await action('discoverPortDev');
    assert.equal(await page.locator('.pm-state').count(), 256);
    await page.selectOption('[data-change=pmSetFilt]', 'unsel');
    await page.click('#pmAll0');
    await page.selectOption('[data-change=pmSetFilt]', 'all');
    assert.equal(await page.locator('[data-pm$=":enabled"]:checked').count(), 256);
    assert.match(await page.innerText('#pmSum'), /256 of 256 ports ticked · 128 to start/);
    await page.fill('[data-pm="0:1:min_mbps"]', '-1');
    await action('pmSave');
    // A refused save keeps the editor and what was typed, and says why where it can be seen.
    assert.equal(await page.inputValue('[data-pm="0:1:min_mbps"]'), '-1');
    assert.equal(await page.innerText('#pm_msg'), 'bad threshold');
    assert.deepEqual((await saved())[0], first);
    await page.fill('[data-pm="0:1:min_mbps"]', '85');
    await action('pmSave');
    await page.reload();
    await load();
    await edit();
    assert.equal(await page.locator('.pm-state').count(), 256);
    const on = async () => (await saved())[0].ports.filter((p) => p.enabled).map((p) => p.index);
    // Up to 3.7.2 an unticked port stayed monitored after saving. Now what is shown is what is saved,
    // and an unticked port keeps its settings.
    await page.locator('[data-change=pmToggleAll]').first().check();
    await page.locator('[data-change=pmToggleAll]').first().uncheck();
    assert.match(await page.innerText('#pmSum'), /0 of 256 ports ticked · 256 to stop/);
    await action('pmSave');
    assert.deepEqual(await on(), []);
    assert.equal((await saved())[0].ports.length, 256);
    assert.equal((await saved())[0].ports.find((p) => p.min_mbps === 85).tag, 'uplink');
    await edit();
    await page.check('[data-pm="0:5:enabled"]');
    await action('pmSave');
    assert.equal((await on()).length, 1);
    // Taking ports off the list waits for Save as well: Cancel brings them back.
    await edit();
    await action('pmDropOff');
    assert.equal(await page.locator('.pm-state').count(), 1);
    assert.match(await page.innerText('#pmSum'), /255 taken off the list/);
    await action('pmCancelEdit');
    assert.equal((await saved())[0].ports.length, 256);
    // A port paused on another page while the editor was open stays paused.
    await edit();
    await action('pmDropOff');
    await page.fill('[data-pm="0:0:tag"]', 'core');
    await page.evaluate(() => {
      const d = JSON.parse(localStorage.devices);
      d[0].ports.find((p) => p.enabled).paused = true;
      localStorage.devices = JSON.stringify(d);
    });
    await action('pmSave');
    const [left1] = (await saved())[0].ports;
    assert.equal((await saved())[0].ports.length, 1);
    assert.deepEqual([left1.tag, left1.paused, left1.enabled], ['core', true, true]);
    // A device that was off is switched on by ticking a port; one switched off here stays off.
    await edit();
    await page.uncheck('[data-pmd="0:enabled"]');
    assert.match(await page.innerText('#pmSum'), /The device is off/);
    await action('pmSave');
    assert.equal((await saved())[0].enabled, false);
    await edit();
    await action('discoverPortDev');
    await page.check('[data-pm="0:9:enabled"]');
    await action('pmSave');
    assert.equal((await saved())[0].enabled, true);
    await page.fill('#pm_addr', '192.0.2.2');
    await action('addPortDev');
    await action('pmInvert');
    assert.equal(await page.locator('#pmBox1 [data-pm$=":enabled"]:checked').count(), 128);
    await action('pmSave');
    assert.deepEqual((await saved()).map((d) => d.ports.length), [2, 128]);
    for (const left of [1, 0]) {
      if (await page.isVisible('[data-click=pmCancelEdit]')) await action('pmCancelEdit');
      await action('delPortDev');
      await page.click('.dlg .danger');
      await page.waitForFunction((n) => JSON.parse(localStorage.devices).length === n, left);
    }
    assert.deepEqual(errors, []);
    console.log('Port inventory checks passed');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
