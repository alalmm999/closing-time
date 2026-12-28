// 폐장 시간 중계 서버 (Cloudflare Workers + Durable Objects)
// 방 사람끼리 직접 연결하지 않고 전부 여기를 거친다. 그래서 서로의 IP 주소가 안 보인다.
import { DurableObject } from 'cloudflare:workers';

const MAX_MSG = 24000, MAX_GMSG = 4000, MAX_RATE = 70, MAX_GUEST = 6, GRACE = 25000, PLAZA = 40, PTICK = 400;
const num = (v, a, b) => Math.max(a, Math.min(b, Number(v) | 0));
const nameOf = (s) => String(s || '').replace(/[^\p{L}\p{N} _-]/gu, '').trim().slice(0, 8) || '손님';

// IP 를 그대로 두지 않는다. 방마다 다른 값을 섞어 되돌릴 수 없게 바꾼다
const hashIp = async (salt, ip) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + '|' + ip)))].slice(0, 12).map((x) => x.toString(16).padStart(2, '0')).join('');
// 한 곳에서 너무 많이 두드리면 막는다 (방 번호 찍어 맞추기 방지)
const tooMany = async (rl, key) => { try { return rl ? !(await rl.limit({ key })).success : false; } catch { return false; } };

export default {
  async fetch(req, env) {
    const u = new URL(req.url), o = req.headers.get('Origin') || '', ok = String(env.ORIGINS || '').split(',').map((s) => s.trim()).includes(o);
    const H = { 'Access-Control-Allow-Origin': ok ? o : 'null', 'Vary': 'Origin', 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }, ip = req.headers.get('CF-Connecting-IP') || '';
    if (u.pathname === '/') return new Response('폐장 시간 서버가 켜져 있어요.', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    if (u.pathname === '/rooms' && (!ok || await tooMany(env.RL_LIST, ip))) return new Response('[]', { status: ok ? 429 : 403, headers: H });
    if (u.pathname === '/rooms') return new Response(JSON.stringify(await env.BOARD.getByName('main').list()), { headers: H });
    // 노는 모드: 40명이 차면 다음 공원으로 보낸다
    if (u.pathname === '/plaza') {
      if (!ok) return new Response('허락되지 않은 사이트', { status: 403 });
      if (req.headers.get('Upgrade') !== 'websocket') return new Response('웹소켓만', { status: 426 });
      if (await tooMany(env.RL_JOIN, ip)) return new Response('잠깐 뒤에 다시', { status: 429 });
      for (let n = 1; n <= 6; n++) { const r = await env.ROOM.getByName('plaza-' + n).fetch(req); if (r.status !== 409) return r; }
      return new Response('자리가 없다', { status: 503 });
    }
    const m = u.pathname.match(/^\/room\/(\d{5})$/);
    if (!m) return new Response('없는 주소', { status: 404 });
    if (!ok) return new Response('허락되지 않은 사이트', { status: 403 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('웹소켓만', { status: 426 });
    if (await tooMany(env.RL_JOIN, ip)) return new Response('잠깐 뒤에 다시', { status: 429 });
    return env.ROOM.getByName(m[1]).fetch(req);
  },
};

// 공개 방 목록
export class Board extends DurableObject {
  rooms = new Map();
  put(code, r) { if (this.rooms.has(code) || this.rooms.size < 200) this.rooms.set(code, { ...r, t: Date.now() }); }
  del(code) { this.rooms.delete(code); }
  list() { const o = []; for (const [k, r] of this.rooms) { if (Date.now() - r.t > 50000) this.rooms.delete(k); else o.push([k, r.n, r.c, r.m, r.g, r.d]); } return o.slice(-40).reverse(); }
}

// 방 하나. 방장(h) 한 명과 손님(g) 여럿
export class Room extends DurableObject {
  rate = new Map();
  constructor(ctx, env) { super(ctx, env); ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong')); }
  live(tag) { return this.ctx.getWebSockets(tag).filter((w) => w.readyState === 1); }
  host() { return this.live('h')[0]; }
  reject(code, why) { const [c, s] = Object.values(new WebSocketPair()); s.accept(); s.close(code, why); return new Response(null, { status: 101, webSocket: c }); }

  /* ---- 노는 모드 (사람 40명) ---- 받은 것을 모아 0.4초마다 한 묶음으로 뿌린다 */
  pos = new Map(); dirty = new Set(); vote = new Map(); timer = 0;
  all(d, no) { const t = typeof d === 'string' ? d : JSON.stringify(d); for (const w of this.live('p')) if (w !== no && w.deserializeAttachment().ok) try { w.send(t); } catch {} }
  async plaza(req) {
    const L = this.live('p'); if (L.length >= PLAZA) return new Response('full', { status: 409 });
    const st = this.ctx.storage; let salt = await st.get('psalt'), ban = (await st.get('pban')) || [];
    if (!salt || Date.now() - salt[1] > 864e5) { salt = [crypto.randomUUID(), Date.now()]; ban = []; await st.put({ psalt: salt, pban: ban }); }
    const who = await hashIp(salt[0], req.headers.get('CF-Connecting-IP') || ''); if (ban.some((b) => b[0] === who && b[1] > Date.now())) return this.reject(4003, 'ban');
    const A = L.map((w) => w.deserializeAttachment()); if (A.filter((a) => a.who === who).length >= 15) return this.reject(4005, 'many');
    let id = 1; while (A.some((a) => a.id === id)) id++;
    const [c, s] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(s, ['p']); s.serializeAttachment({ r: 'p', id, who });
    s.send(JSON.stringify(['h', id, Date.now(), PLAZA, A.filter((a) => a.ok).map((a) => [a.id, a.n, a.c, a.l || null, this.pos.get(a.id) || a.p || null])]));
    return new Response(null, { status: 101, webSocket: c });
  }
  flush() {
    this.timer = 0; if (!this.dirty.size) return; const o = [];
    for (const w of this.live('p')) { const a = w.deserializeAttachment(); if (!a.ok || !this.dirty.has(a.id)) continue; const p = this.pos.get(a.id); if (p) { o.push([a.id, ...p]); a.p = p; w.serializeAttachment(a); } }
    this.dirty.clear(); if (o.length) this.all(['w', Date.now(), o]);
  }
  mark(id) { this.dirty.add(id); if (!this.timer) this.timer = setTimeout(() => this.flush(), PTICK); }
  async plazaMsg(ws, a, m) {
    if (m.length > 1400) return ws.close(4009, 'size');
    const now = Date.now(), q = this.rate.get(ws) || { t: now, n: 0, c: 0 }; if (now - q.t > 1000) { q.t = now; q.n = 0; } this.rate.set(ws, q); if (++q.n > 14) return ws.close(4008, 'rate');
    let d; try { d = JSON.parse(m); } catch { return; } if (!Array.isArray(d)) return;
    const f = (v, x, y) => { v = Number(v); return Number.isFinite(v) ? Math.round(Math.max(x, Math.min(y, v)) * 100) / 100 : 0; };
    if (d[0] === 'm' && !a.ok) { a.ok = 1; a.n = nameOf(d[1]); a.c = num(d[2], 0, 7); const l = d[3] && typeof d[3] === 'object' ? JSON.stringify(d[3]) : ''; a.l = l && l.length < 900 ? JSON.parse(l) : null; ws.serializeAttachment(a); this.all(['j', a.id, a.n, a.c, a.l], ws); return; }
    if (!a.ok) return;
    const p = this.pos.get(a.id) || a.p || [0, 0, 70, 0, 0, 0, -1, -1];
    if (d[0] === 'p') { this.pos.set(a.id, [f(d[1], -200, 200), f(d[2], -25, 60), f(d[3], -570, 80), f(d[4], -7, 7), f(d[5], 0, 9), num(d[6], 0, 255), p[6], p[7]]); this.mark(a.id); }
    if (d[0] === 'r') { const r = num(d[1], -1, 60), n = num(d[2], 1, 60); let s = -1; if (r >= 0) { const u = new Set(); for (const w of this.live('p')) { const b = w.deserializeAttachment(); if (b.id === a.id) continue; const e = this.pos.get(b.id) || b.p; if (e && e[6] === r) u.add(e[7]); } for (let i = 0; i < n; i++) if (!u.has(i)) { s = i; break; } } const e = p.slice(); e[6] = s < 0 ? -1 : r; e[7] = s; this.pos.set(a.id, e); a.p = e; ws.serializeAttachment(a); ws.send(JSON.stringify(['s', r, s])); this.mark(a.id); }
    if (d[0] === 'c' && now - q.c > 700) { const t = (typeof d[1] === 'string' ? d[1] : '').replace(/[\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').trim().slice(0, 80); if (t) { q.c = now; this.all(['c', a.id, t], ws); } }
    if (d[0] === 'e') this.all(['e', a.id, num(d[1], 0, 5)], ws);
    if (d[0] === 'x') { const t = this.live('p').find((w) => w.deserializeAttachment().id === num(d[1], 0, 99)); if (!t || t === ws) return; const b = t.deserializeAttachment(), v = this.vote.get(b.id) || new Set(); v.add(a.who); this.vote.set(b.id, v); if (v.size >= Math.max(3, Math.ceil(this.live('p').length * .2))) { const st = this.ctx.storage; await st.put('pban', [...((await st.get('pban')) || []), [b.who, now + 36e5]].slice(-200)); t.close(4003, 'ban'); } }
  }

  async fetch(req) {
    if (new URL(req.url).pathname === '/plaza') return this.plaza(req);
    const u = new URL(req.url), key = String(u.searchParams.get('key') || '').slice(0, 40), code = u.pathname.slice(-5), ip = req.headers.get('CF-Connecting-IP') || '', st = this.ctx.storage;
    if (u.searchParams.get('host')) {
      const old = await st.get('key');
      if (key.length < 8 || (old && old !== key)) return this.reject(4001, 'taken');
      for (const w of this.live('h')) w.close(4000, 'again');
      await st.put({ key, code, salt: (await st.get('salt')) || crypto.randomUUID() }); await st.deleteAlarm();
      const [c, s] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(s, ['h']); s.serializeAttachment({ r: 'h' });
      s.send('#ok ' + this.live('g').map((w) => w.deserializeAttachment().id).join(','));
      return new Response(null, { status: 101, webSocket: c });
    }
    const h = this.host();
    if (!h) return this.reject(4004, 'none');
    const who = await hashIp(await st.get('salt'), ip);
    if (((await st.get('ban')) || []).includes(who)) return this.reject(4003, 'ban');
    if (this.live('g').length >= MAX_GUEST) return this.reject(4005, 'full');
    const id = crypto.randomUUID().slice(0, 8), [c, s] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(s, ['g', id]); s.serializeAttachment({ r: 'g', id, who });
    h.send('#in ' + id); s.send('#ok');
    return new Response(null, { status: 101, webSocket: c });
  }

  async webSocketMessage(ws, m) {
    if (typeof m !== 'string' || m.length > MAX_MSG) return ws.close(4009, 'size');
    const a = ws.deserializeAttachment(); if (a.r === 'p') return this.plazaMsg(ws, a, m); if (a.r === 'g' && m.length > MAX_GMSG) return ws.close(4009, 'size');
    const now = Date.now(), q = this.rate.get(ws) || { t: now, n: 0 };
    if (now - q.t > 1000) { q.t = now; q.n = 0; }
    this.rate.set(ws, q); if (++q.n > MAX_RATE) return ws.close(4008, 'rate');
    if (a.r === 'g') { if (m[0] !== '#') { const h = this.host(); if (h) h.send(a.id + '\n' + m); } return; }
    if (m[0] === '#') return this.command(m);
    const i = m.indexOf('\n'), to = m.slice(0, i), d = m.slice(i + 1); if (i < 0) return;
    if (to[0] === '*') { const no = to.slice(1); for (const g of this.live('g')) if (g.deserializeAttachment().id !== no) g.send(d); } else for (const g of this.live(to)) g.send(d);
  }

  async command(m) {
    const st = this.ctx.storage, code = await st.get('code'), B = this.env.BOARD.getByName('main');
    if (m.startsWith('#pub ')) { let r; try { r = JSON.parse(m.slice(5)); } catch { return; } await B.put(code, { n: nameOf(r.n), c: num(r.c, 1, 4), m: num(r.m, 2, 4), g: r.g ? 1 : 0, d: num(r.d, 1, 3) }); }
    if (m === '#hide') await B.del(code);
    if (m.startsWith('#kick ')) for (const g of this.live(m.slice(6))) { const a = g.deserializeAttachment(); if (a.r !== 'g') continue; await st.put('ban', [...((await st.get('ban')) || []), a.who].slice(-50)); g.close(4003, 'ban'); }
    if (m.startsWith('#drop ')) for (const g of this.live(m.slice(6))) if (g.deserializeAttachment().r === 'g') g.close(4005, 'full');
    if (m === '#end') await this.end();
  }

  async webSocketClose(ws) {
    const a = ws.deserializeAttachment(); this.rate.delete(ws); try { ws.close(1000); } catch {} if (a.r === 'p') { this.pos.delete(a.id); this.vote.delete(a.id); this.dirty.delete(a.id); if (a.ok) this.all(['l', a.id], ws); return; }
    if (a.r === 'g') { const h = this.host(); if (h) h.send('#out ' + a.id); } else if (!this.host()) await this.ctx.storage.setAlarm(Date.now() + GRACE);
  }
  async webSocketError(ws) { await this.webSocketClose(ws); }
  async alarm() { if (!this.host()) await this.end(); }
  async end() { const code = await this.ctx.storage.get('code'); if (code) await this.env.BOARD.getByName('main').del(code); for (const w of this.ctx.getWebSockets()) try { w.close(4004, 'none'); } catch {} await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
}
