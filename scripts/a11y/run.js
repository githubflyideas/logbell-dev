// Check every console page (light and dark) for accessibility problems with axe-core; exit code 1 on any violation.
// Usage: first start a logbell (better with data), then
//   npm i axe-core playwright   (in any temporary directory)
//   LOGBELL_URL=https://127.0.0.1:8080 LOGBELL_USER=admin LOGBELL_PASSWORD=... node scripts/a11y/run.js
const { chromium } = require('playwright');
const fs = require('fs');
const BASE = process.env.LOGBELL_URL || 'https://127.0.0.1:8080';
const axe = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const VIEWS = ['mon', 'history', 'rules', 'notify', 'system', 'users', 'audit'];
(async () => {
  const b = await chromium.launch();
  let bad = 0;
  for (const scheme of ['light', 'dark']) {
    const c = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 900 }, colorScheme: scheme, bypassCSP: true });
    const p = await c.newPage();
    const check = async name => {
      await p.addScriptTag({ content: axe }).catch(() => {});
      for (const v of (await p.evaluate(() => axe.run())).violations) {
        bad++;
        console.log(`${scheme}:${name} ${v.id} (${v.impact}) ${v.help}\n  ${v.nodes.slice(0, 3).map(n => n.target.join(' ')).join('\n  ')}`);
      }
    };
    await p.goto(BASE + '/login.html'); await p.waitForTimeout(300); await check('login');
    await p.fill('#u', process.env.LOGBELL_USER || 'admin'); await p.fill('#p', process.env.LOGBELL_PASSWORD || '');
    await p.click('#go'); await p.waitForTimeout(1500);
    for (const v of VIEWS) { await p.goto(BASE + '/#' + v); await p.waitForTimeout(1200); await check(v); }
  }
  await b.close();
  console.log(bad ? `${bad} accessibility problems` : 'accessibility check passed');
  process.exit(bad ? 1 : 0);
})();
