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
      // A save that had nothing to change leaves the editor open.
      if (await page.locator('[data-pm="' + i + ':0:enabled"]').count()) return;
      await page.click('[data-click=pmEditDev][data-arg="' + i + '"]');
      await page.waitForSelector('[data-pm="' + i + ':0:enabled"]');
    };
    const saved = () => page.evaluate(() => JSON.parse(localStorage.devices || '[]'));
    assert.ok(await page.isDisabled('[data-click=pmSaveSelected]'));
    await page.fill('#pm_addr', '192.0.2.1');
    await action('addPortDev');
    await page.fill('[data-pm="0:1:tag"]', 'uplink');
    await action('pmSaveSelected');
    const first = (await saved())[0];
    assert.deepEqual(
      first.ports.map((p) => p.index),
      Array.from({ length: 128 }, (_, i) => 2 * i + 2),
    );
    assert.equal(first.ports[0].tag, 'uplink');
    await edit();
    assert.equal(await page.locator('.pm-state.ok').count(), 128);
    await page.selectOption('[data-change=pmSetFilt]', 'unsel');
    await page.click('#pmAll0');
    await page.selectOption('[data-change=pmSetFilt]', 'all');
    assert.equal(await page.locator('[data-pm$=":enabled"]:checked').count(), 256);
    await page.fill('[data-pm="0:1:min_mbps"]', '-1');
    await action('pmSaveSelected');
    assert.equal(await page.inputValue('[data-pm="0:1:min_mbps"]'), '-1');
    assert.deepEqual((await saved())[0], first);
    await page.fill('[data-pm="0:1:min_mbps"]', '85');
    await action('pmSaveSelected');
    await page.reload();
    await load();
    await edit();
    assert.equal(await page.locator('.pm-state.ok').count(), 256);
    await page.locator('[data-change=pmToggleAll]').first().check();
    await page.locator('[data-change=pmToggleAll]').first().uncheck();
    await action('pmSaveSelected');
    assert.equal((await saved())[0].ports.length, 256);
    await edit();
    await page.check('[data-pm="0:5:enabled"]');
    await action('pmSaveSelected');
    assert.equal((await saved())[0].ports.filter((p) => p.enabled).length, 256);
    await edit();
    await action('pmSaveSelected');
    // Save selected merges the ticked ports; previously saved ports stay monitored.
    assert.equal((await saved())[0].ports.filter((p) => p.enabled).length, 256);
    await page.fill('#pm_addr', '192.0.2.2');
    await action('addPortDev');
    await action('pmInvert');
    assert.equal(await page.locator('#pmBox1 [data-pm$=":enabled"]:checked').count(), 128);
    // Saving one port of a new device saves that device.
    await action('pmSaveSelected');
    assert.equal((await saved()).length, 2);
    for (const left of [1, 0]) {
      if (await page.locator('[data-click=pmCancelEdit]').count()) await action('pmCancelEdit');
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
