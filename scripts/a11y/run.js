// Check every console page in every colour theme for accessibility problems with axe-core; exit code 1 on any violation.
// Usage: first start a logbell (better with data), then
//   npm i axe-core playwright   (in any temporary directory)
//   LOGBELL_URL=https://127.0.0.1:8080 LOGBELL_USER=admin LOGBELL_PASSWORD=... node scripts/a11y/run.js
const { chromium } = require('playwright');
const fs = require('fs');
const BASE = process.env.LOGBELL_URL || 'https://127.0.0.1:8080';
const axe = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const VIEWS = ['mon', 'incidents', 'history', 'rules', 'notify', 'monitored', 'ports', 'system', 'users', 'audit', 'receive', 'archive', 'backup'];
const EDITORS = [['rules', '#newRule'], ['rules', '#newRule', '#wz_res .pick'], ['rules', '#newRule', '#wz_more > summary'], ['rules', '#newRule', '#wz_res .wz-common > summary'], ['mon', '#logs .agrp'], ['rules', '#newRule', '[data-click=wizAdv]'], ['notify', '[data-click=editTarget]'],
  ['ports', '[data-click=pmEditDev]'], ['monitored', '[data-click=monEdit]']];
const THEMES = ['light', 'gray', 'slate', 'navy', 'black']; // the console does not follow the system, a theme is chosen in it
(async () => {
  const b = await chromium.launch();
  let bad = 0;
  await Promise.all(THEMES.map(async theme => {
    const c = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, bypassCSP: true });
    await c.addInitScript(t => localStorage.setItem('logbell.theme', t), theme);
    const p = await c.newPage();
    const check = async name => {
      await p.addScriptTag({ content: axe }).catch(() => {});
      for (const v of (await p.evaluate(() => axe.run())).violations) {
        bad++;
        console.log(`${theme}:${name} ${v.id} (${v.impact}) ${v.help}\n  ${v.nodes.slice(0, 3).map(n => n.target.join(' ')).join('\n  ')}`);
      }
    };
    await p.goto(BASE + '/login.html'); await p.waitForTimeout(300);
    const shown = await p.evaluate(() => document.documentElement.dataset.theme);
    if (shown !== theme) throw new Error(`the page shows the theme ${shown}, not ${theme}`);
    await check('login');
    await p.fill('#u', process.env.LOGBELL_USER || 'admin'); await p.fill('#p', process.env.LOGBELL_PASSWORD || '');
    await p.click('#go'); await p.waitForTimeout(1500);
    for (const v of VIEWS) { await p.goto(BASE + '/#' + v); await p.waitForTimeout(1200); await check(v); }
    // The editors open on top of a page: what they hold is not there until then.
    for (const [v, open, then] of EDITORS) { // then: what to click inside the editor before it is checked
      await p.goto(BASE + '/#' + v); await p.reload(); await p.waitForTimeout(1200);
      const button = p.locator(`#p-${v} ${open}`).first();
      if (!await button.count()) { console.log(`${theme}:${v} has nothing to open with ${open}: skipped`); continue; }
      await button.click(); await p.waitForTimeout(600);
      if (then) { await p.locator(then).first().click(); await p.waitForTimeout(900); }
      await check(`${v} ${open}${then ? ' ' + then : ''}`);
    }
  }));
  await b.close();
  console.log(bad ? `${bad} accessibility problems` : 'accessibility check passed');
  process.exit(bad ? 1 : 0);
})();
