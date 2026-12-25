// Generate an upgrade-compatibility fixture: use the just-released official version to create representative data, then record what it sees through the API.
// See cmd/logbell/testdata/upgrade/README.md for usage. Needs Node and Playwright (require('playwright')).
//
//   node fixture.js seed <temporary password>   change the admin password, create accounts/rules/notifications/source settings/SNMP probe devices
//   (then run sendlogs.sh to send logs and wait about 25 seconds for the alert-merging window to pass)
//   node fixture.js ack               acknowledge one alert; close one incident and acknowledge another
//   node fixture.js expect <version> <output expect.json>
//
// Only write data that does not expire with time: maintenance windows last at most 90 days and would expire, so they are not in the fixture.
const { request } = require('playwright');
const fs = require('fs');
const [, , mode, arg1, arg2] = process.argv;
const BASE = process.env.LOGBELL_URL || 'https://localhost:8080';
const ADMIN_PW = 'Upgrade-Check-2026!';
const USERS = { op1: ['operator', 'Operator-Pass-2026'], vic: ['viewer', 'Viewer-Pass-2026x'] };

async function session(user, pass) {
  const r = await request.newContext({ ignoreHTTPSErrors: true, baseURL: BASE });
  const lr = await r.post('/api/v1/login', { data: { user, password: pass } });
  if (lr.status() !== 200) throw new Error(`login ${user}: ${lr.status()} ${await lr.text()}`);
  const me = await (await r.get('/api/v1/me')).json();
  const call = async (method, path, data) => {
    const res = await r.fetch(path, { method, data, headers: { 'X-CSRF-Token': me.csrf } });
    const t = await res.text();
    if (res.status() >= 300) throw new Error(`${method} ${path}: ${res.status()} ${t}`);
    try { return JSON.parse(t); } catch { return t; }
  };
  return { me, call };
}

async function seed(tempPw) {
  let s = await session('admin', tempPw);
  await s.call('POST', '/api/v1/password', { old_password: tempPw, new_password: ADMIN_PW });
  s = await session('admin', ADMIN_PW);
  for (const [name, [role, password]] of Object.entries(USERS)) await s.call('POST', '/api/v1/users', { name, role, password });
  const rules = await s.call('GET', '/api/v1/rules');
  rules.push({ enabled: true, severity: 'critical', name: 'Upgrade test rule: core switch', events: ['port_down'], hosts: ['SW-Core-01'], count: 1, window: '5m', group_by: 'host', cooldown: '5m', notify_recovery: true }); // notify_recovery since v3.8
  rules.push({ enabled: true, severity: 'critical', name: 'Upgrade test rule: backup missing', match: 'backup completed', absent: '26h', count: 1, window: '5m', group_by: 'host', cooldown: '5m' }); // expected-but-absent (since v1.3)
  await s.call('PUT', '/api/v1/rules', rules);
  await s.call('PUT', '/api/v1/notify', [{ enabled: false, name: 'On-call DingTalk', type: 'dingtalk', url: 'https://oapi.dingtalk.com/robot/send?access_token=UPGRADETEST', secret: 'SECupgrade' },
    { enabled: false, name: 'On-call Telegram', type: 'telegram', params: { bot_token: '123:UPGRADETEST', chat_id: '-1001' } }]);
  // The delivery log (since v3.8.0) needs a channel that is switched on: Logbell's own address, which refuses the message for good.
  await s.call('PUT', '/api/v1/notify', [...await s.call('GET', '/api/v1/notify').then((ts) => ts.map(({ status, ...t }) => t)),
    { enabled: true, name: 'Upgrade test webhook', type: 'webhook', url: BASE + '/api/no-such-path' }]);
  await s.call('PUT', '/api/v1/sources', { source: '10.9.9.9', threshold_min: -1 });
  // Web HTTPS settings (since v2.2.2): store self-signed mode, which should survive the upgrade unchanged; skip if an old version lacks this API
  try { await s.call('PUT', '/api/v1/web-tls', { mode: 'self', redirect: false }); } catch (e) { console.log('web-tls skipped:', e.message); }
  // SNMP probe devices (since v2.2): a v2c community and SNMPv3 authPriv passwords (v3 since v2.4.16), all secrets the upgrade
  // must keep. Disabled, so nothing polls the documentation addresses and the recorded state does not drift.
  try {
    await s.call('PUT', '/api/v1/portmon', [
      { id: 'sw-v2c', name: 'Upgrade test switch v2c', addr: '192.0.2.10', community: 'Upgrade-Community-2026', enabled: false, interval_sec: 60, confirm: 3,
        ports: [{ index: 1, name: 'GigabitEthernet0/0/1', enabled: true, min_mbps: 10, up_pct: 200, down_pct: 80 },
          { index: 2, name: 'GigabitEthernet0/0/2', alias: 'paused uplink', enabled: true, paused: true, min_mbps: 5, up_pct: 300, down_pct: 90, interval_sec: 300 }] }, // paused (since v3.4.1), own interval (since v3.8.0)
      { id: 'sw-v3', name: 'Upgrade test switch v3', addr: '192.0.2.11', snmp_version: 'v3', v3_user: 'upgrade-monitor',
        v3_auth_proto: 'sha256', v3_auth_pass: 'Upgrade-Auth-2026', v3_priv_proto: 'aes128', v3_priv_pass: 'Upgrade-Priv-2026',
        enabled: false, interval_sec: 60, confirm: 2, quick_confirm: false, alert_unreachable: true, ports: [] }, // quick_confirm and alert_unreachable since v3.8.0
    ]);
  } catch (e) { console.log('portmon skipped:', e.message); }
  // Alert digest (since v3.7.0): values other than the defaults. A pending digest is not left behind: it is sent after the wait.
  try { await s.call('PUT', '/api/v1/notify/digest', { enabled: true, wait_sec: 5, interval_sec: 90 }); } catch (e) { console.log('digest skipped:', e.message); }
  console.log('seeded');
}

async function ack() {
  const s = await session('admin', ADMIN_PW);
  const a = await s.call('GET', '/api/v1/alerts');
  const list = Array.isArray(a) ? a : (a.alerts || []);
  if (!list.length) throw new Error('no alerts yet: run sendlogs.sh first and wait about 25 seconds');
  const one = list.find((a) => a.host) || list[0]; // not a notice of Logbell about its own channels
  await s.call('POST', '/api/v1/alerts/ack', { rule: one.rule, key: one.key });
  console.log('acked', one.rule, one.key);
  // Incidents (since v3.7.0): one closed by hand, one acknowledged with a comment; the others stay open.
  try {
    const open = (await s.call('GET', '/api/v1/incidents?state=firing')).incidents;
    await s.call('POST', `/api/v1/incidents/${open[0].id}/resolve`, {});
    await s.call('POST', `/api/v1/incidents/${open[1].id}/ack`, { comment: 'Upgrade test: spare part ordered', permanent: true });
    console.log('incidents', open.length, 'open, 1 resolved, 1 acked');
  } catch (e) { console.log('incidents skipped:', e.message); }
  // From here on nothing is sent, so that the version under test does not add to the delivery log by itself.
  await s.call('PUT', '/api/v1/notify', (await s.call('GET', '/api/v1/notify')).map(({ status, ...t }) => ({ ...t, enabled: false })));
  try { console.log('delivery log:', (await s.call('GET', '/api/v1/notify/log?limit=500')).items.length, 'notifications'); } catch (e) { console.log('delivery log skipped:', e.message); }
}

const GETS = ['/api/v1/logs?limit=500', '/api/v1/alerts/history?limit=500', '/api/v1/rules',
  '/api/v1/notify', '/api/v1/users', '/api/v1/sources', '/api/v1/handling',
  '/api/v1/syslog-addr', '/api/v1/audit'];

async function expect(version, out) {
  const s = await session('admin', ADMIN_PW);
  const api = {};
  for (const p of GETS) api[p] = await s.call('GET', p);
  for (const t of api['/api/v1/notify']) delete t.status; // counted up from the delivery log, which is recorded below
  try { api['/api/v1/web-tls'] = await s.call('GET', '/api/v1/web-tls'); } catch (e) { console.log('web-tls expect skipped:', e.message); }
  try { api['/api/v1/portmon'] = await s.call('GET', '/api/v1/portmon'); } catch (e) { console.log('portmon expect skipped:', e.message); }
  // Only what is stored: the statistics next to it cover the last hours and move with the clock.
  try { api['/api/v1/incidents?limit=500'] = { incidents: (await s.call('GET', '/api/v1/incidents?limit=500')).incidents }; } catch (e) { console.log('incidents expect skipped:', e.message); }
  try {
    const { enabled, wait_sec, interval_sec } = await s.call('GET', '/api/v1/notify/digest');
    api['/api/v1/notify/digest'] = { enabled, wait_sec, interval_sec };
  } catch (e) { console.log('digest expect skipped:', e.message); }
  try { api['/api/v1/notify/log?limit=500'] = { items: (await s.call('GET', '/api/v1/notify/log?limit=500')).items }; } catch (e) { console.log('delivery log expect skipped:', e.message); }
  const verify = await s.call('GET', '/api/v1/audit/verify');
  for (const [u, [, p]] of Object.entries(USERS)) await session(u, p);
  const e = {
    version,
    note: `Data directory (data/) generated by Logbell ${version} and what it saw through the API at the time (api). Frozen: never edit to make code pass.`,
    admin_password: ADMIN_PW,
    users: Object.fromEntries(Object.entries(USERS).map(([u, [, p]]) => [u, p])),
    audit_records: verify.count,
    api,
  };
  fs.writeFileSync(out, JSON.stringify(e, null, 1) + '\n');
  console.log('wrote', out, Object.fromEntries(Object.entries(api).map(([k, v]) => [k, Array.isArray(v) ? v.length : typeof v])));
}

(async () => {
  if (mode === 'seed') await seed(arg1);
  else if (mode === 'ack') await ack();
  else if (mode === 'expect') await expect(arg1, arg2);
  else throw new Error('usage: node fixture.js seed <temporary password> | ack | expect <version> <expect.json>');
})().catch(e => { console.error('ERROR', e.message); process.exit(2); });
