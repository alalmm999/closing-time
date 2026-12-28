// 폐장 시간 중계 서버 (Cloudflare Workers + Durable Objects)
// 방 사람끼리 직접 연결하지 않고 전부 여기를 거친다. 그래서 서로의 IP 주소가 안 보인다.
import { DurableObject } from 'cloudflare:workers';

const MAX_MSG = 24000, MAX_RATE = 70, MAX_GUEST = 6, GRACE = 25000;
const num = (v, a, b) => Math.max(a, Math.min(b, Number(v) | 0));
const nameOf = (s) => String(s || '').replace(/[^\p{L}\p{N} _-]/gu, '').trim().slice(0, 8) || '손님';

export default {
  async fetch(req, env) {
    const u = new URL(req.url), o = req.headers.get('Origin') || '', ok = String(env.ORIGINS || '').split(',').map((s) => s.trim()).includes(o);
    const H = { 'Access-Control-Allow-Origin': ok ? o : 'null', 'Vary': 'Origin', 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8' };
    if (u.pathname === '/') return new Response('폐장 시간 서버가 켜져 있어요.', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    if (u.pathname === '/rooms') return new Response(JSON.stringify(await env.BOARD.getByName('main').list()), { headers: H });
    const m = u.pathname.match(/^\/room\/(\d{5})$/);
    if (!m) return new Response('없는 주소', { status: 404 });
    if (!ok) return new Response('허락되지 않은 사이트', { status: 403 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('웹소켓만', { status: 426 });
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

  async fetch(req) {
    const u = new URL(req.url), key = String(u.searchParams.get('key') || '').slice(0, 40), code = u.pathname.slice(-5), ip = req.headers.get('CF-Connecting-IP') || '', st = this.ctx.storage;
    if (u.searchParams.get('host')) {
      const old = await st.get('key');
      if (key.length < 8 || (old && old !== key)) return this.reject(4001, 'taken');
      for (const w of this.live('h')) w.close(4000, 'again');
      await st.put({ key, code }); await st.deleteAlarm();
      const [c, s] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(s, ['h']); s.serializeAttachment({ r: 'h' });
      s.send('#ok ' + this.live('g').map((w) => w.deserializeAttachment().id).join(','));
      return new Response(null, { status: 101, webSocket: c });
    }
    const h = this.host();
    if (!h) return this.reject(4004, 'none');
    if (((await st.get('ban')) || []).includes(ip)) return this.reject(4003, 'ban');
    if (this.live('g').length >= MAX_GUEST) return this.reject(4005, 'full');
    const id = crypto.randomUUID().slice(0, 8), [c, s] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(s, ['g', id]); s.serializeAttachment({ r: 'g', id, ip });
    h.send('#in ' + id); s.send('#ok');
    return new Response(null, { status: 101, webSocket: c });
  }

  async webSocketMessage(ws, m) {
    if (typeof m !== 'string' || m.length > MAX_MSG) return ws.close(4009, 'size');
    const a = ws.deserializeAttachment(), now = Date.now(), q = this.rate.get(ws) || { t: now, n: 0 };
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
    if (m.startsWith('#kick ')) for (const g of this.live(m.slice(6))) { const a = g.deserializeAttachment(); if (a.r !== 'g') continue; if (a.ip) await st.put('ban', [...((await st.get('ban')) || []), a.ip].slice(-50)); g.close(4003, 'ban'); }
    if (m.startsWith('#drop ')) for (const g of this.live(m.slice(6))) if (g.deserializeAttachment().r === 'g') g.close(4005, 'full');
    if (m === '#end') await this.end();
  }

  async webSocketClose(ws) {
    const a = ws.deserializeAttachment(); this.rate.delete(ws); try { ws.close(1000); } catch {}
    if (a.r === 'g') { const h = this.host(); if (h) h.send('#out ' + a.id); } else if (!this.host()) await this.ctx.storage.setAlarm(Date.now() + GRACE);
  }
  async webSocketError(ws) { await this.webSocketClose(ws); }
  async alarm() { if (!this.host()) await this.end(); }
  async end() { const code = await this.ctx.storage.get('code'); if (code) await this.env.BOARD.getByName('main').del(code); for (const w of this.ctx.getWebSockets()) try { w.close(4004, 'none'); } catch {} await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
}
