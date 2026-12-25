// A minimal SNMPv2c switch for the end-to-end tests: get, get-next and get-bulk over the interface tables.
'use strict';
const dgram = require('node:dgram');

// Reads one BER value at offset i.
function read(buf, i) {
  const tag = buf[i++];
  let length = buf[i++];
  if (length & 0x80) {
    let n = length & 0x7f;
    length = 0;
    while (n--) length = length * 256 + buf[i++];
  }
  return { tag, body: buf.subarray(i, i + length), next: i + length };
}
function children(body) {
  const out = [];
  for (let i = 0; i < body.length;) { const v = read(body, i); out.push(v); i = v.next; }
  return out;
}
function tlv(tag, body) {
  const length = body.length;
  const head = length < 128 ? [tag, length] : [tag, 0x82, length >> 8, length & 255];
  return Buffer.concat([Buffer.from(head), body]);
}
function number(tag, value) {
  const bytes = [];
  let n = BigInt(value);
  do { bytes.unshift(Number(n & 0xffn)); n >>= 8n; } while (n > 0n);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(tag, Buffer.from(bytes));
}
function decodeOID(body) {
  const arcs = [Math.floor(body[0] / 40), body[0] % 40];
  let n = 0;
  for (const b of body.subarray(1)) { n = n * 128 + (b & 0x7f); if (!(b & 0x80)) { arcs.push(n); n = 0; } }
  return arcs;
}
function encodeOID(arcs) {
  const out = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    const part = [arc & 0x7f];
    for (let n = arc >>> 7; n; n >>>= 7) part.unshift((n & 0x7f) | 0x80);
    out.push(...part);
  }
  return tlv(0x06, Buffer.from(out));
}
const compare = (a, b) => {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
};

function table(ports) {
  const started = Date.now();
  const rows = [];
  const column = (oid, value) => {
    for (let p = 1; p <= ports; p++) rows.push({ oid: [...oid.split('.').map(Number), p], value: () => value(p) });
  };
  const text = (s) => tlv(0x04, Buffer.from(s));
  const octets = (p) => BigInt(Date.now() - started) * BigInt(1000 * p);
  column('1.3.6.1.2.1.2.2.1.2', (p) => text(`GigabitEthernet0/${p}`));
  column('1.3.6.1.2.1.2.2.1.5', () => number(0x42, 1000000000));
  column('1.3.6.1.2.1.2.2.1.8', (p) => number(0x02, p % 4 === 0 ? 2 : 1));
  column('1.3.6.1.2.1.2.2.1.10', (p) => number(0x41, octets(p) % 4294967296n));
  column('1.3.6.1.2.1.2.2.1.16', (p) => number(0x41, octets(p) % 4294967296n));
  column('1.3.6.1.2.1.31.1.1.1.1', (p) => text(`Gi0/${p}`));
  column('1.3.6.1.2.1.31.1.1.1.6', (p) => number(0x46, octets(p)));
  column('1.3.6.1.2.1.31.1.1.1.10', (p) => number(0x46, octets(p)));
  column('1.3.6.1.2.1.31.1.1.1.15', () => number(0x42, 1000));
  column('1.3.6.1.2.1.31.1.1.1.18', (p) => text(p === 1 ? 'uplink to core' : ''));
  return rows.sort((a, b) => compare(a.oid, b.oid));
}

// Starts the agent on a free loopback port; resolves to { port, close, mute }; mute(true) stops the answers.
function startAgent(community, ports = 8) {
  const rows = table(ports);
  const socket = dgram.createSocket('udp4');
  let muted = false;
  socket.on('message', (message, peer) => {
    if (muted) return;
    const [version, name, pdu] = children(read(message, 0).body);
    if (name.body.toString() !== community) return;
    const [id, , repetitions, list] = children(pdu.body);
    const asked = children(list.body).map((bind) => decodeOID(children(bind.body)[0].body));
    const bind = (oid, value) => tlv(0x30, Buffer.concat([encodeOID(oid), value]));
    const next = (oid) => rows.findIndex((r) => compare(r.oid, oid) > 0);
    const binds = [];
    for (const oid of asked) {
      if (pdu.tag === 0xa0) {
        const row = rows.find((r) => compare(r.oid, oid) === 0);
        binds.push(bind(oid, row ? row.value() : tlv(0x81, Buffer.alloc(0))));
        continue;
      }
      const from = next(oid);
      const count = pdu.tag === 0xa5 ? repetitions.body[repetitions.body.length - 1] || 1 : 1;
      if (from < 0) binds.push(bind(oid, tlv(0x82, Buffer.alloc(0))));
      else for (const row of rows.slice(from, from + count)) binds.push(bind(row.oid, row.value()));
    }
    const body = Buffer.concat([tlv(0x02, id.body), number(0x02, 0), number(0x02, 0), tlv(0x30, Buffer.concat(binds))]);
    socket.send(tlv(0x30, Buffer.concat([tlv(0x02, version.body), tlv(0x04, name.body), tlv(0xa2, body)])), peer.port, peer.address);
  });
  return new Promise((resolve) => socket.bind(0, '127.0.0.1', () => resolve({ port: socket.address().port, close: () => socket.close(), mute: (on) => { muted = on; } })));
}

module.exports = { startAgent };
