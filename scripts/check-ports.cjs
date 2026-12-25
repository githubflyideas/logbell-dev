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
          const ports = Array.from({ length: 96 }, (_, i) => ({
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
    const edit = async (i = 0) => {
      if (await page.isVisible('[data-click=pmBack]')) return;
      await page.click('[data-click=pmEditDev][data-arg="' + i + '"]');
      await page.waitForSelector('#pmDevs [data-pm$=":0:enabled"]');
    };
    const saved = () => page.evaluate(() => JSON.parse(localStorage.devices || '[]'));
    const change = (f) => page.evaluate('(() => { const d = JSON.parse(localStorage.devices); (' + f + ')(d); localStorage.devices = JSON.stringify(d); })()');
    const rows = () => page.locator('#pmDevs [id^=pmRow]').count();
    const row = (index) => page.locator('#pmRow' + index);
    const field = (index, name) => row(index).locator('[data-pm$=":' + name + '"]');
    const sum = () => page.innerText('#pmSum');
    const idle = () => page.waitForSelector('#p-ports[aria-busy=false]');
    const confirmed = async () => {
      await page.click('.dlg .danger');
      await page.waitForFunction(() => !document.querySelector('.dlg'));
      await idle();
    };
    assert.ok(await page.isHidden('#pmSaveAll'));
    await page.fill('#pm_addr', '192.0.2.1');
    await action('addPortDev');
    await field(2, 'tag').fill('uplink');
    await action('pmSaveAll');
    const first = (await saved())[0];
    assert.deepEqual(
      first.ports.map((p) => p.index),
      Array.from({ length: 48 }, (_, i) => 2 * i + 2),
    );
    assert.equal(first.ports[0].tag, 'uplink');
    // Saving stays on the page, with every port that was discovered.
    assert.equal(await rows(), 96);
    assert.match(await sum(), /48 of 96 ports ticked · Everything is saved/);
    assert.ok(await page.isDisabled('#pmSaveAll'));

    // One port is saved in its row, by the button or with Enter; the other changes stay as they are, unsaved.
    const box = page.locator('#pmDevs .pm-scroll');
    await field(4, 'tag').fill('not yet');
    await field(80, 'up_pct').fill('70');
    await row(90).evaluate((e) => { e.same = true; });
    const top = await box.evaluate((e) => e.scrollTop);
    assert.ok(top > 0);
    await field(80, 'up_pct').press('Enter');
    await idle();
    const byIndex = async (index) => (await saved())[0].ports.find((p) => p.index === index);
    assert.equal((await byIndex(80)).up_pct, 70);
    assert.equal((await byIndex(4)).tag, undefined);
    assert.equal(await field(4, 'tag').inputValue(), 'not yet');
    assert.match(await sum(), /1 modified/);
    // The reader is where they were: same scroll position, same field.
    assert.equal(await box.evaluate((e) => e.scrollTop), top);
    assert.equal(await page.evaluate(() => document.activeElement.closest('[id^=pmRow]').id + document.activeElement.dataset.pm.split(':')[2]), 'pmRow80up_pct');
    // Only the row that changed is drawn again: a switch can have hundreds.
    assert.equal(await row(90).evaluate((e) => e.same), true);
    await row(4).locator('[data-click=pmSavePort]').click();
    await idle();
    assert.equal((await byIndex(4)).tag, 'not yet');
    assert.equal(await row(4).locator('[data-click=pmSavePort]').count(), 0);
    // A port is taken back alone as well, whether it was ever saved or not.
    await field(4, 'min_mbps').fill('5');
    await field(1, 'tag').fill('spare');
    await field(1, 'enabled').check();
    await row(4).locator('[data-click=pmUndoPort]').click();
    await row(1).locator('[data-click=pmUndoPort]').click();
    assert.deepEqual([await field(4, 'min_mbps').inputValue(), await field(1, 'tag').inputValue(), await field(1, 'enabled').isChecked()], ['50', '', false]);
    assert.match(await sum(), /Everything is saved/);
    // Enter in a composed word (Chinese, Japanese) only ends the word.
    await field(4, 'tag').fill('hexin');
    await field(4, 'tag').evaluate((e) => e.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, isComposing: true })));
    assert.equal((await byIndex(4)).tag, 'not yet');
    await row(4).locator('[data-click=pmUndoPort]').click();

    // A refused save keeps what was typed and says why where it can be seen.
    const before = await saved();
    await field(2, 'min_mbps').fill('-1');
    await field(2, 'min_mbps').press('Enter');
    await idle();
    assert.equal(await field(2, 'min_mbps').inputValue(), '-1');
    assert.equal(await page.innerText('#pm_msg'), 'bad threshold');
    assert.deepEqual(await saved(), before);
    await field(2, 'min_mbps').fill('85');
    await action('pmSaveAll');
    assert.equal((await byIndex(2)).min_mbps, 85);

    // The settings of the device are saved alone, too.
    await page.fill('[data-pmd="0:interval_sec"]', '30');
    await field(2, 'tag').fill('later');
    assert.match(await sum(), /1 modified · Device settings changed/);
    await action('pmSaveDev');
    assert.deepEqual([(await saved())[0].interval_sec, (await byIndex(2)).tag], [30, 'uplink']);
    assert.equal(await field(2, 'tag').inputValue(), 'later');

    // Leaving with changes asks: stay, drop them, or save them.
    await page.click('[data-click=pmBack]');
    await page.keyboard.press('Escape');
    assert.equal(await field(2, 'tag').inputValue(), 'later');
    await page.click('[data-click=pmBack]');
    await page.getByRole('button', { name: 'Discard changes' }).last().click();
    await page.waitForSelector('[data-click=pmEditDev]');
    assert.equal((await byIndex(2)).tag, 'uplink');
    await edit();
    await field(2, 'tag').fill('later');
    await page.click('[data-click=pmBack]');
    await page.click('.dlg .primary');
    await page.waitForSelector('[data-click=pmEditDev]');
    assert.equal((await byIndex(2)).tag, 'later');

    // Up to 3.7.2 an unticked port stayed monitored after saving. Now it stops and keeps its settings.
    await edit();
    await action('discoverPortDev');
    const on = async () => (await saved())[0].ports.filter((p) => p.enabled).map((p) => p.index);
    await page.locator('[data-change=pmToggleAll]').first().check();
    assert.match(await sum(), /96 of 96 ports ticked · 48 to start/);
    await page.locator('[data-change=pmToggleAll]').first().uncheck();
    assert.match(await sum(), /0 of 96 ports ticked · 48 to stop/);
    await action('pmSaveAll');
    assert.deepEqual(await on(), []);
    assert.equal((await saved())[0].ports.length, 48);
    assert.equal((await byIndex(2)).min_mbps, 85);
    await field(6, 'enabled').check();
    await row(6).locator('[data-click=pmSavePort]').click();
    await idle();
    assert.deepEqual(await on(), [6]);

    // Deleting asks and is done at once: one port, or all that are not monitored. Unsaved changes stay.
    await field(6, 'tag').fill('core');
    await row(2).locator('[data-click=pmDelPort]').click();
    await confirmed();
    assert.equal(await byIndex(2), undefined);
    assert.equal(await row(2).count(), 0);
    await page.click('[data-click=pmDelStopped]');
    await confirmed();
    assert.deepEqual((await saved())[0].ports.map((p) => p.index), [6]);
    assert.equal(await page.locator('[data-click=pmDelStopped]').count(), 0);
    assert.equal(await field(6, 'tag').inputValue(), 'core');

    // What was changed elsewhere meanwhile stays: a port paused, another one added, one deleted.
    await change((d) => {
      d[0].ports[0].paused = true;
      d[0].ports.push({ index: 300, name: 'GE300', enabled: true, min_mbps: 9 });
    });
    await action('pmSaveAll');
    assert.deepEqual([(await byIndex(6)).tag, (await byIndex(6)).paused, (await byIndex(300)).min_mbps], ['core', true, 9]);
    assert.equal(await row(300).count(), 1);
    await field(6, 'tag').fill('edge');
    await change((d) => { d[0].ports = d[0].ports.filter((p) => p.index !== 300); });
    await action('pmSaveAll');
    assert.deepEqual([(await byIndex(6)).tag, await byIndex(300), await row(300).count()], ['edge', undefined, 0]);

    // A device that was off is switched on by ticking a port; one switched off here stays off.
    await page.click('label:has([data-pmd="0:enabled"])');
    assert.match(await sum(), /The device is off/);
    await action('pmSaveAll');
    assert.equal((await saved())[0].enabled, false);
    await action('discoverPortDev');
    await field(10, 'enabled').check();
    await field(10, 'enabled').press('Enter');
    await idle();
    assert.equal((await saved())[0].enabled, true);
    // The figures are refreshed around what is being edited.
    await field(10, 'tag').fill('typing');
    await change((d) => { d[0].live = [{ index: 10, oper_status: 1, has_in: true, in_mbps: 42, base_in_mbps: 40, updated_at: '2026-01-01T00:00:00Z' }]; });
    await page.evaluate(() => pmLive());
    assert.match(await row(10).innerText(), /42 \/ 40/);
    assert.equal(await page.evaluate(() => document.activeElement.value), 'typing');
    await page.click('#pmDiscard');
    assert.equal(await field(10, 'tag').inputValue(), '');
    await action('pmBack');

    // Saving one port of a new device adds the device with that port only.
    await page.fill('#pm_addr', '192.0.2.2');
    await action('addPortDev');
    await field(12, 'tag').fill('only');
    await field(12, 'tag').press('Enter');
    await idle();
    assert.deepEqual((await saved())[1].ports.map((p) => [p.index, p.tag]), [[12, 'only']]);
    assert.match(await sum(), /47 to start/);
    await action('pmDiscard');
    assert.match(await sum(), /1 of 96 ports ticked · Everything is saved/);
    await action('pmInvert');
    assert.match(await sum(), /95 of 96 ports ticked · 95 to start · 1 to stop/);
    await field(12, 'enabled').check();
    await action('pmSaveAll');
    assert.equal((await saved())[1].ports.filter((p) => p.enabled).length, 96);
    await action('pmBack');
    // A new device that is not wanted leaves nothing behind.
    await page.fill('#pm_addr', '192.0.2.3');
    await action('addPortDev');
    await action('pmDiscard');
    assert.equal((await saved()).length, 2);
    await page.waitForSelector('[data-click=pmEditDev]');

    // On the traffic page one port is edited where it is listed.
    await page.evaluate(() => { location.hash = '#monitored'; });
    const mon = page.locator('#monTbl tr', { hasText: 'only' });
    await mon.locator('[data-click=monEdit]').click();
    assert.equal(await page.inputValue('.mon-form [name=tag]'), 'only');
    await page.fill('.mon-form [name=min_mbps]', '-3');
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('.mon-form').count(), 1);
    await page.fill('.mon-form [name=min_mbps]', '7');
    await page.keyboard.press('Enter');
    await page.waitForFunction(() => !document.querySelector('.mon-form'));
    const changed = (await saved())[1].ports.filter((p) => p.min_mbps !== 50);
    assert.deepEqual(changed.map((p) => [p.index, p.min_mbps, p.tag, p.enabled]), [[12, 7, 'only', true]]);
    assert.equal(await page.evaluate(() => location.hash), '#monitored');
    await mon.locator('[data-click=monEdit]').click();
    await page.keyboard.press('Escape');
    await page.waitForFunction(() => !document.querySelector('.mon-form'));

    await page.evaluate(() => { location.hash = '#ports'; });
    await idle();
    for (const left of [1, 0]) {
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
