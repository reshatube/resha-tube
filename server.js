'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawn } = require('child_process');
const netguard = require('./netguard');
let PROXY_PORT = 0;
netguard.startGuardProxy((port) => { PROXY_PORT = port; console.log('netguard proxy on 127.0.0.1:' + port); });

const PORT = Number(process.env.PORT || 8080);
const TMP = path.join(os.tmpdir(), 'resha');
fs.mkdirSync(TMP, { recursive: true });

const MAX_DURATION_SEC = Number(process.env.MAX_DURATION_SEC || 1800);
const MAX_FILESIZE_MB = Number(process.env.MAX_FILESIZE_MB || 400);
const DL_TIMEOUT_MS = Number(process.env.DL_TIMEOUT_MS || 240000);
const LIMIT_PER_HOUR = Number(process.env.LIMIT_PER_HOUR || 8);
const MAX_CONCURRENT = Number(process.env.MAX_CONCURRENT || 2);
const JOB_TTL_MS = 15 * 60 * 1000;
const YTDLP = process.env.YTDLP || 'yt-dlp';
const FFMPEG_DIR = process.env.FFMPEG_DIR || '';

const jobs = new Map();
const hits = new Map();
const history = new Map();
let running = 0;

function clientIp(req) {
  const h = req.headers;
  return (h['cf-connecting-ip'] || (h['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress || 'unknown').trim();
}
function ensureRid(req, res) {
  const c = req.headers.cookie || '';
  const m = c.match(/(?:^|;\s*)rid=([a-f0-9]{16})/);
  if (m) return m[1];
  const rid = require('crypto').randomBytes(8).toString('hex');
  res.setHeader('set-cookie', 'rid=' + rid + '; Path=/; Max-Age=31536000; SameSite=Lax');
  return rid;
}
function snapshot(job) {
  return { id: job.id, url: job.url, title: job.title || '', size: job.size || 0, duration: job.duration || 0,
           status: job.status, progress: job.progress || 0, createdAt: job.createdAt, thumb: job.thumb ? 1 : 0 };
}
function json(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(body);
}
function sanitizeName(s) {
  return (s || 'video').replace(/[\u0000-\u001f<>:"/\\|?*]+/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 90) || 'video';
}
function mapError(stderr, job) {
  const s = (stderr || '').toLowerCase();
  if (/max-filesize|file is larger than/.test(s)) return ['tooLarge', 'This video is larger than the ' + MAX_FILESIZE_MB + ' MB limit. Try a lower quality or a shorter video.'];
  if (/does not pass filter|file is longer than|video is longer than/.test(s)) return ['tooLong', 'This video is longer than the ' + Math.round(MAX_DURATION_SEC / 60) + ' minute limit.'];
  if (/429|too many requests|not a bot|403: forbidden|unable to download (json )?metadata|http error 403|blocked|failed to extract any player response/.test(s)) return ['blocked', 'The site is refusing requests from this server right now (bot protection). Try again in a while, or another site.'];
  if (/private video|login required|sign in to confirm|requires authentication|use --cookies|only works when logged-in|account credentials|members-only/.test(s)) return ['private', 'This video is private or needs a sign-in, so it cannot be downloaded here.'];
  if (/age[- ]?restrict|confirm your age|inappropriate for some users|age verification/.test(s)) return ['age', 'This video is age-restricted and the site refuses the download.'];
  if (/unsupported url|no video formats found|is not a valid url|unable to extract|no suitable|there's no video|does not pass filter/.test(s)) return ['unsupported', 'That link is not supported, or it is not a video page. Try the video page URL itself.'];
  if (/http error 404|: not found/.test(s)) return ['notfound', 'That link does not exist (404). Check the address.'];
  if (/timed out|timeout/.test(s)) return ['timeout', 'The download took longer than allowed. Try a shorter video.'];
  if (job && job.killed) return ['timeout', 'The download took longer than allowed. Try a shorter video.'];
  return ['generic', 'Something went wrong during the download. Try another link or another site.'];
}

function finishJob(job, fn) {
  if (job._finished) return;
  job._finished = true;
  running--;
  fn();
}

function startJob(job) {
  const dir = path.join(TMP, job.id);
  fs.mkdirSync(dir, { recursive: true });
  job.status = 'running';
  job.progress = 2;
  running++;
  const base = ['--no-playlist', '--no-warnings', '--js-runtimes', 'node'];
  if (PROXY_PORT) base.push('--proxy', 'http://127.0.0.1:' + PROXY_PORT);

  let probe;
  try {
    probe = spawn(YTDLP, base.concat(['-J', job.url]), { stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return finishJob(job, () => { job.status = 'error'; job.code = 'generic'; job.error = 'The server could not start the downloader.'; });
  }
  let out = '', perr = '';
  const ptimer = setTimeout(() => { try { probe.kill('SIGKILL'); } catch (e) {} }, 60000);
  probe.stdout.on('data', (b) => { out += b.toString(); if (out.length > 12e6) { try { probe.kill('SIGKILL'); } catch (e) {} } });
  probe.stderr.on('data', (b) => { perr = (perr + b.toString()).slice(-6000); });

  probe.on('close', (code) => {
    clearTimeout(ptimer);
    if (code !== 0) {
      const r = mapError(perr, job);
      return finishJob(job, () => { job.status = 'error'; job.code = r[0]; job.error = r[1]; });
    }
    let info;
    try { info = JSON.parse(out.trim().split('\n').filter(Boolean).pop()); } catch (e) {}
    if (!info) return finishJob(job, () => { job.status = 'error'; job.code = 'generic'; job.error = 'Could not read the video info from that site.'; });
    if (info._type === 'playlist' && info.entries && info.entries.length) info = info.entries[0];
    if (info.is_live) return finishJob(job, () => { job.status = 'error'; job.code = 'live'; job.error = 'Live streams are not supported. Wait until the video is saved.'; });
    if (info.duration && info.duration > MAX_DURATION_SEC) {
      return finishJob(job, () => { job.status = 'error'; job.code = 'tooLong'; job.error = 'This video is longer than the ' + Math.round(MAX_DURATION_SEC / 60) + ' minute limit.'; });
    }
    job.title = sanitizeName(info.title || 'video');
    job.duration = Math.round(info.duration || 0);
    job.thumb = info.thumbnail || '';
    job.progress = 6;

    const args = base.concat([
      '--newline', '--restrict-filenames',
      '-f', 'bv*[ext=mp4][height<=1080]+ba[ext=m4a]/b[ext=mp4][height<=1080]/bv*+ba/b',
      '--merge-output-format', 'mp4',
      '--max-filesize', MAX_FILESIZE_MB + 'M',
      '-o', path.join(dir, 'video.%(ext)s'),
      '--print-to-file', 'after_move:%(filepath)s', path.join(dir, 'path.txt'),
      job.url
    ]);
    if (FFMPEG_DIR) args.unshift('--ffmpeg-location', FFMPEG_DIR);

    let dl, derr = '';
    try { dl = spawn(YTDLP, args, { stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (e) { return finishJob(job, () => { job.status = 'error'; job.code = 'generic'; job.error = 'The server could not start the downloader.'; }); }
    const dtimer = setTimeout(() => { job.killed = true; try { dl.kill('SIGKILL'); } catch (e) {} }, DL_TIMEOUT_MS);
    dl.stdout.on('data', (b) => {
      const t = b.toString();
      const m = t.match(/\[download\]\s+(\d+(?:\.\d+)?)%/);
      if (m) job.progress = Math.min(97, Math.round(Number(m[1]) * 0.9) + 6);
      if (/\[Merger\]|\[FixupM3u8\]/.test(t)) job.progress = Math.max(job.progress, 96);
    });
    dl.stderr.on('data', (b) => { derr = (derr + b.toString()).slice(-6000); });
    dl.on('close', (dcode) => {
      clearTimeout(dtimer);
      if (dcode !== 0) {
        const r = mapError(derr, job);
        return finishJob(job, () => { job.status = 'error'; job.code = r[0]; job.error = r[1]; });
      }
      let file = null;
      try {
        const p = fs.readFileSync(path.join(dir, 'path.txt'), 'utf8').trim().split('\n').filter(Boolean).pop();
        if (p && fs.existsSync(p)) file = p;
      } catch (e) {}
      if (!file) {
        try {
          const f = fs.readdirSync(dir).filter((n) => !/\.txt$/.test(n));
          if (f.length) file = path.join(dir, f[0]);
        } catch (e) {}
      }
      if (!file) return finishJob(job, () => { job.status = 'error'; job.code = 'generic'; job.error = 'The site returned no file. Try another link.'; });
      job.file = file;
      job.filename = job.title + path.extname(file);
      job.size = fs.statSync(file).size;
      job.progress = 100;
      finishJob(job, () => { job.status = 'done'; });
    });
  });
}

function readBody(req, cb) {
  let d = '';
  req.on('data', (c) => { d += c; if (d.length > 4096) req.destroy(); });
  req.on('end', () => cb(d));
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  const ip = clientIp(req);

  if (req.method === 'GET' && (u.pathname === '/' || u.pathname === '/index.html')) {
    ensureRid(req, res);
    const rootIdx = path.join(__dirname, 'index.html');
    const pub = path.join(__dirname, 'public', 'index.html');
    const f = fs.existsSync(rootIdx) ? rootIdx : pub;
    fs.readFile(f, (e, buf) => {
      if (e) { res.writeHead(500); res.end('error'); return; }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' });
      res.end(buf);
    });
    return;
  }
  const pageFiles = {
    '/how-it-works': 'how-it-works.html',
    '/supported-sites': 'supported-sites.html',
    '/faq': 'faq.html',
    '/about': 'about.html',
    '/contact': 'contact.html',
    '/dmca': 'dmca.html',
    '/privacy': 'privacy.html',
    '/terms': 'terms.html',
    '/why-downloads-fail': 'why-downloads-fail.html',
    '/video-formats-mp4-webm-mkv': 'video-formats-mp4-webm-mkv.html',
    '/resolution-bitrate-file-size': 'resolution-bitrate-file-size.html',
    '/what-happens-when-you-paste-a-link': 'what-happens-when-you-paste-a-link.html',
    '/drm-and-why-some-videos-cannot-be-saved': 'drm-and-why-some-videos-cannot-be-saved.html',
    '/copyright-and-personal-copies': 'copyright-and-personal-copies.html',
    '/downloading-safely': 'downloading-safely.html',
    '/offline-library-that-lasts': 'offline-library-that-lasts.html',
  };
  if (req.method === 'GET' && pageFiles[u.pathname]) {
    fs.readFile(path.join(__dirname, pageFiles[u.pathname]), (e, buf) => {
      if (e) { res.writeHead(404); res.end('not found'); return; }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=600' });
      res.end(buf);
    });
    return;
  }
  if (req.method === 'GET' && /^\/[A-Za-z0-9_.-]+\.html$/.test(u.pathname) && u.pathname !== '/index.html') {
    const name = u.pathname.slice(1);
    fs.readFile(path.join(__dirname, name), (e, buf) => {
      if (e) { res.writeHead(404, { 'content-type': 'text/plain' }); res.end('not found'); return; }
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'public, max-age=600' });
      res.end(buf);
    });
    return;
  }
  const staticFiles = {
    '/robots.txt': ['robots.txt', 'text/plain; charset=utf-8'],
    '/ads.txt': ['ads.txt', 'text/plain; charset=utf-8'],
    '/sitemap.xml': ['sitemap.xml', 'application/xml; charset=utf-8'],
    '/og.png': [null, 'image/png']
  };
  if (staticFiles[u.pathname]) {
    let [name, type] = staticFiles[u.pathname];
    if (!name) {
      const hit = fs.readdirSync(__dirname).filter((f) => /og\.png$/i.test(f)).sort()[0];
      if (!hit) {
        try {
          const b64 = fs.readFileSync(path.join(__dirname, 'og.b64'), 'utf8').replace(/\s+/g, '');
          const buf = Buffer.from(b64, 'base64');
          res.writeHead(200, { 'content-type': 'image/png', 'cache-control': 'public, max-age=86400' });
          return res.end(buf);
        } catch (e) { res.writeHead(404); return res.end('not found'); }
      }
      name = hit;
    }
    fs.readFile(path.join(__dirname, name), (e, buf) => {
      if (e) { res.writeHead(404); res.end('not found'); return; }
      res.writeHead(200, { 'content-type': type, 'cache-control': 'public, max-age=3600' });
      res.end(buf);
    });
    return;
  }
  if (u.pathname === '/healthz') { json(res, 200, { ok: true, running }); return; }

  if (req.method === 'POST' && u.pathname === '/api/download') {
    readBody(req, (body) => {
      let url = '';
      try { url = String(JSON.parse(body || '{}').url || '').trim(); } catch (e) {}
      if (!/^https?:\/\/[^\s]+\.[^\s]+/i.test(url)) return json(res, 400, { error: 'Enter a valid video link starting with http or https.' });
      netguard.validateTarget(url).then((v) => {
        if (!v.ok) return json(res, 400, { error: 'That address is not allowed here: this site only fetches public video pages over http or https.' });
        acceptJob(url);
      }).catch(() => json(res, 400, { error: 'That link could not be checked, so it was not used.' }));
      return;
      function acceptJob(url) {
      const now = Date.now();
      const list = (hits.get(ip) || []).filter((t) => now - t < 3600e3);
      if (list.length >= LIMIT_PER_HOUR) return json(res, 429, { error: 'You have used the hourly limit (' + LIMIT_PER_HOUR + ' downloads). Try again later.' });
      if (running >= MAX_CONCURRENT) return json(res, 429, { error: 'Two downloads are already running. Try again in a minute.' });
      list.push(now); hits.set(ip, list);
      const id = require('crypto').randomBytes(9).toString('hex');
      const rid = ensureRid(req, res);
      const job = { id, ip, rid, url, status: 'queued', progress: 0, createdAt: now };
      jobs.set(id, job);
      const list2 = history.get(rid) || [];
      list2.unshift(id);
      history.set(rid, list2.slice(0, 12));
      startJob(job);
      json(res, 202, { id });
      }
    });
    return;
  }
  if (req.method === 'GET' && u.pathname === '/api/history') {
    const rid = ensureRid(req, res);
    const ids = history.get(rid) || [];
    const items = ids.map((id) => jobs.get(id)).filter(Boolean).map(snapshot);
    return json(res, 200, { items });
  }
  const mThumb = u.pathname.match(/^\/api\/thumb\/([a-f0-9]{18})$/);
  if (req.method === 'GET' && mThumb) {
    const job = jobs.get(mThumb[1]);
    if (!job || !job.thumb) return json(res, 404, { error: 'no thumb' });
    if (job.thumbBuf) { res.writeHead(200, { 'content-type': job.thumbType || 'image/jpeg', 'cache-control': 'max-age=3600' }); return res.end(job.thumbBuf); }
    netguard.safeFetchImage(job.thumb).then(({ buf, ct }) => {
      job.thumbBuf = buf; job.thumbType = ct;
      res.writeHead(200, { 'content-type': ct, 'cache-control': 'max-age=3600' });
      res.end(job.thumbBuf);
    }).catch(() => { res.writeHead(302, { location: '/favicon.ico' }); res.end(); });
    return;
  }
  const mJob = u.pathname.match(/^\/api\/job\/([a-f0-9]{18})$/);
  if (req.method === 'GET' && mJob) {
    const job = jobs.get(mJob[1]);
    if (!job) return json(res, 404, { status: 'error', error: 'This download expired or does not exist.' });
    return json(res, 200, Object.assign(snapshot(job), { filename: job.filename || '', error: job.error || '', code: job.code || '' }));
  }
  const mFile = u.pathname.match(/^\/api\/file\/([a-f0-9]{18})$/);
  if (req.method === 'GET' && mFile) {
    const job = jobs.get(mFile[1]);
    if (!job || job.status !== 'done' || !job.file || !fs.existsSync(job.file)) { json(res, 404, { error: 'The file is gone or expired.' }); return; }
    const stat = fs.statSync(job.file);
    res.writeHead(200, {
      'content-type': 'video/mp4',
      'content-length': stat.size,
      'content-disposition': 'attachment; filename="' + job.filename.replace(/"/g, '') + '"; filename*=UTF-8\'\'' + encodeURIComponent(job.filename),
      'cache-control': 'no-store'
    });
    fs.createReadStream(job.file).pipe(res);
    return;
  }
  json(res, 404, { error: 'Not found.' });
});

setInterval(() => {
  const now = Date.now();
  for (const [id, job] of jobs) {
    if (now - job.createdAt > JOB_TTL_MS && job.status !== 'running') {
      jobs.delete(id);
      try { fs.rmSync(path.join(TMP, id), { recursive: true, force: true }); } catch (e) {}
    }
  }
  for (const [ip, list] of hits) {
    const keep = list.filter((t) => now - t < 3600e3);
    if (keep.length) hits.set(ip, keep); else hits.delete(ip);
  }
}, 60000).unref();

server.listen(PORT, () => console.log('resha listening on ' + PORT));
