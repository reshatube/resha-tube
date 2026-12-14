'use strict';
// Network guard: refuses any fetch that could reach a private, loopback,
// link-local, unique-local, multicast or otherwise reserved destination.
// Used for (a) validating a submitted link, (b) the thumbnail fetch with its
// redirects, and (c) a local filtering proxy that yt-dlp sends every request
// through, so redirects inside the downloader are checked hop by hop too.
const net = require('net');
const dns = require('dns').promises;
const http = require('http');

const ALLOWED_PORTS = new Set(['', '80', '443']);
const MAX_REDIRECTS = 5;
const FETCH_TIMEOUT_MS = 8000;
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const PROXY_CONNECT_TIMEOUT_MS = 20000;

function ipv4Blocked(ip) {
  const p = String(ip).split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = p;
  if (a === 0) return true;                          // 0.0.0.0/8 this network
  if (a === 10) return true;                         // 10/8 private
  if (a === 127) return true;                        // loopback
  if (a === 169 && b === 254) return true;           // link-local, cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16/12 private
  if (a === 192 && b === 168) return true;           // 192.168/16 private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true;          // benchmarking
  if (a === 198 && b === 51 && c === 100) return true;           // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true;            // TEST-NET-3
  if (a === 100 && b >= 64 && b <= 127) return true;             // CGNAT
  if (a >= 224) return true;                                     // multicast + reserved + broadcast
  return false;
}

function ipv6Blocked(ip) {
  const s = String(ip).toLowerCase().replace(/%.*$/, '');
  let m = s.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (m) return ipv4Blocked(m[1]);                    // IPv4-mapped
  m = s.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (m) {
    const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
    return ipv4Blocked([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.')); // IPv4-mapped, hex form
  }
  m = s.match(/^64:ff9b::(\d+\.\d+\.\d+\.\d+)$/);
  if (m) return ipv4Blocked(m[1]);                    // NAT64 well-known prefix
  m = s.match(/^64:ff9b:1::(\d+\.\d+\.\d+\.\d+)$/);
  if (m) return ipv4Blocked(m[1]);
  m = s.match(/^64:ff9b::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (m) {
    const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
    return ipv4Blocked([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.'));
  }
  m = s.match(/^64:ff9b:1::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (m) {
    const hi = parseInt(m[1], 16), lo = parseInt(m[2], 16);
    return ipv4Blocked([hi >> 8, hi & 255, lo >> 8, lo & 255].join('.'));
  }
  if (s === '::' || s === '::1') return true;         // unspecified, loopback
  if (/^f[cd]/.test(s)) return true;                  // fc00::/7 unique local
  if (/^fe[89ab]/.test(s)) return true;               // fe80::/10 link-local
  if (/^ff/.test(s)) return true;                     // multicast
  if (/^2001:db8/.test(s)) return true;               // documentation
  return false;
}

function addressBlocked(ip) {
  const v = net.isIP(ip);
  if (v === 4) return ipv4Blocked(ip);
  if (v === 6) return ipv6Blocked(ip);
  return true;                                        // unparseable: refuse
}

// Resolve and validate. Returns {ok:true, addresses} or {ok:false, reason}.
async function validateTarget(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl)); } catch (e) { return { ok: false, reason: 'not a URL' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, reason: 'scheme' };
  if (u.username || u.password) return { ok: false, reason: 'credentials' };
  if (!ALLOWED_PORTS.has(u.port)) return { ok: false, reason: 'port' };
  const host = u.hostname.replace(/^\[/, '').replace(/\]$/, '');
  if (!host) return { ok: false, reason: 'host' };
  if (net.isIP(host)) {
    return addressBlocked(host)
      ? { ok: false, reason: 'private-address', address: host }
      : { ok: true, addresses: [host] };
  }
  if (/^(localhost|.*\.localhost|.*\.local|.*\.internal|.*\.home\.arpa)$/i.test(host)) {
    return { ok: false, reason: 'private-name' };
  }
  let addrs;
  try { addrs = await dns.lookup(host, { all: true, verbatim: true }); }
  catch (e) { return { ok: false, reason: 'dns' }; }
  if (!addrs || !addrs.length) return { ok: false, reason: 'dns' };
  for (const a of addrs) {
    if (addressBlocked(a.address)) return { ok: false, reason: 'private-address', address: a.address };
  }
  return { ok: true, addresses: addrs.map((a) => a.address), url: u };
}

// Fetch an image with manual redirects, validating every hop before connecting.
async function safeFetchImage(rawUrl) {
  let current = String(rawUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const v = await validateTarget(current);
    if (!v.ok) throw new Error('blocked:' + v.reason);
    const res = await fetch(current, {
      redirect: 'manual',
      headers: { 'user-agent': 'Mozilla/5.0' },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS)
    });
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location');
      if (!loc) throw new Error('redirect without location');
      current = new URL(loc, current).toString();
      continue;
    }
    if (!res.ok) throw new Error('status ' + res.status);
    const ct = res.headers.get('content-type') || 'image/jpeg';
    if (!/^image\//i.test(ct)) throw new Error('not an image');
    const declared = Number(res.headers.get('content-length') || 0);
    if (declared > MAX_IMAGE_BYTES) throw new Error('too big');
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_IMAGE_BYTES) throw new Error('too big');
    return { buf, ct };
  }
  throw new Error('too many redirects');
}

// Local filtering proxy for yt-dlp: every plain request and every CONNECT
// tunnel is validated against the same rules before a socket is opened.
function startGuardProxy(onReady) {
  const server = http.createServer((req, res) => {
    let target;
    try { target = new URL(req.url); } catch (e) { res.writeHead(400); return res.end('bad request'); }
    validateTarget(target.href).then((v) => {
      if (!v.ok) { res.writeHead(403); return res.end('blocked'); }
      const opts = {
        host: v.addresses[0],
        port: target.port || 80,
        method: req.method,
        path: target.pathname + target.search,
        headers: Object.assign({}, req.headers, { host: target.host }),
        timeout: PROXY_CONNECT_TIMEOUT_MS
      };
      const up = http.request(opts, (ur) => {
        res.writeHead(ur.statusCode, ur.headers);
        ur.pipe(res);
      });
      up.on('timeout', () => up.destroy(new Error('timeout')));
      up.on('error', () => { try { res.writeHead(502); res.end('upstream error'); } catch (e) {} });
      req.pipe(up);
    }).catch(() => { try { res.writeHead(500); res.end('guard error'); } catch (e) {} });
  });
  server.on('connect', (req, socket, head) => {
    const m = String(req.url).match(/^\[?([^\]]+?)\]?:(\d+)$/);
    const host = m ? m[1] : String(req.url).split(':')[0];
    const port = m ? m[2] : (String(req.url).split(':')[1] || '443');
    const probe = 'https://' + (net.isIP(host) === 6 ? '[' + host + ']' : host) + ':' + port + '/';
    validateTarget(probe).then((v) => {
      if (!v.ok) { socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return; }
      const up = net.connect({ host: v.addresses[0], port: Number(port) }, () => {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length) up.write(head);
        up.pipe(socket);
        socket.pipe(up);
      });
      up.setTimeout(PROXY_CONNECT_TIMEOUT_MS, () => up.destroy());
      up.on('error', () => socket.destroy());
      socket.on('error', () => up.destroy());
    }).catch(() => socket.destroy());
  });
  server.on('error', () => {});
  server.listen(0, '127.0.0.1', () => { onReady(server.address().port); });
  return server;
}

module.exports = { validateTarget, addressBlocked, safeFetchImage, startGuardProxy, ipv4Blocked, ipv6Blocked };
