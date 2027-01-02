// 폐장 시간 중계 서버 (Cloudflare Workers + Durable Objects)
// 방 사람끼리 직접 연결하지 않고 전부 여기를 거친다. 그래서 서로의 IP 주소가 안 보인다.
import { DurableObject } from 'cloudflare:workers';

const MAX_MSG = 24000, MAX_GMSG = 4000, MAX_RATE = 70, MAX_GUEST = 6, GRACE = 25000, PLAZA = 40, PRV = 20, PTICK = 400;
// 술래잡기 시간(초): 모이기, 숨기, 잡기, 결과
const TG = { count: 15, hide: 25, run: 300, end: 12 }, STAKE = 200, WIN = 200, PER = 50, INV = 10, INVCD = 40, taggers = (n) => Math.max(1, Math.floor(n / 5));
const num = (v, a, b) => Math.max(a, Math.min(b, Number(v) | 0));
const nameOf = (s) => String(s || '').replace(/[^\p{L}\p{N} _-]/gu, '').trim().slice(0, 8) || '손님';

// IP 를 그대로 두지 않는다. 방마다 다른 값을 섞어 되돌릴 수 없게 바꾼다
const hashIp = async (salt, ip) => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + '|' + ip)))].slice(0, 12).map((x) => x.toString(16).padStart(2, '0')).join('');
// 한 곳에서 너무 많이 두드리면 막는다 (방 번호 찍어 맞추기 방지)
const tooMany = async (rl, key) => { try { return rl ? !(await rl.limit({ key })).success : false; } catch { return false; } };

/* ---- 계정과 관리자 ---- 비번은 되돌릴 수 없게 바꿔서만 저장한다. 이메일, 전화번호는 저장하지 않는다. IP 는 접속 기록에만 30일 둔다 */
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join(''), enc = (s) => new TextEncoder().encode(s), sha = async (s) => hex(await crypto.subtle.digest('SHA-256', enc(s))), rand = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const kdf = async (pw, salt) => hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc(salt), iterations: 100000 }, await crypto.subtle.importKey('raw', enc(pw), 'PBKDF2', false, ['deriveBits']), 256));
const same = (a, b) => { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
const idOf = (s) => { s = typeof s === 'string' ? s.trim().normalize('NFC').toLowerCase() : ''; return /^[\p{L}\p{N}_]{3,12}$/u.test(s) ? s : ''; };
const EASY = /^(.)\1+$|^(0?12345678\d*|87654321|password\d*|qwer(ty)?1234|qwertyui.*|asdf1234|abcd1234|1q2w3e4r.*|11112222|12341234)$/i, pwBad = (p, id) => typeof p !== 'string' || p.length < 8 || p.length > 64 ? 'short' : EASY.test(p) || p.toLowerCase() === id ? 'weak' : '';
const dataOf = (d) => { const o = {}; if (d && typeof d === 'object') for (const k of Object.keys(d).slice(0, 12)) if (/^closing-[a-z0-9-]{2,12}$/.test(k) && typeof d[k] === 'string') o[k] = d[k]; return JSON.stringify(o).length <= 48000 ? o : null; };
const newCode = () => { const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789', B = crypto.getRandomValues(new Uint32Array(12)); return [...B].map((x, i) => (i && i % 4 === 0 ? '-' : '') + A[x % A.length]).join(''); }, codeOf = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 20);
const rcKey = (c) => sha('rcv|' + codeOf(c));
// 처음 한 번만 쓰는 관리자 비번(되돌릴 수 없게 바꾼 값). 게임 안에서 바꾸면 이 값은 안 쓰인다. 비번을 잊으면 v 를 올리고 새 값을 넣는다
const ADM = { v: 1, s: '5579a179742d459ad1ad043993de0765', h: '96864e1ef43abc783fd49106eb45f3317ee3f582493eadba62fd0e11019635ae' };

// 같이 하려면 로그인한 계정의 한 번짜리 표가 있어야 한다. 누구인지, 관리자인지는 여기서 붙이고 밖에서 온 값은 버린다
const OPEN = 0, shut = (code, why) => { const [c, s] = Object.values(new WebSocketPair()); s.accept(); s.close(code, why); return new Response(null, { status: 101, webSocket: c }); };
const badge = async (req, u, env) => { const id = idOf(u.searchParams.get('who')), p = u.searchParams.get('pass') || '', P = id && p.length === 48 ? await env.BOARD.getByName('u:' + id).usePass(p) : OPEN ? { adm: 0, mute: 0 } : null; if (!P) return null; const H = new Headers(req.headers); H.set('X-Uid', encodeURIComponent(id)); H.set('X-Adm', P.adm ? '1' : '0'); H.set('X-Mute', P.mute ? '1' : '0'); return new Request(req, { headers: H }); };
const tagOf = (req) => ({ uid: decodeURIComponent(req.headers.get('X-Uid') || ''), adm: req.headers.get('X-Adm') === '1' ? 1 : 0, mute: req.headers.get('X-Mute') === '1' ? 2 : 0, at: Date.now() });

/* ---- 접속 기록 (보안용) ---- IP, 나라, 통신사, 기기 종류만 30일 동안 적고 스스로 지운다. 관리자만 본다. 비번은 절대 적지 않는다 */
const SK = ['site', 'game', 'inok', 'inbad', 'made', 'play', 'adok', 'adbad', 'odd'], KEEP = 30, DAY = 864e5, dayOf = (t) => new Date(t + 324e5).toISOString().slice(0, 10);
// IPv6 는 한 집이 주소를 수없이 바꿀 수 있어 앞부분(/64)으로 묶는다
const ipKey = (ip) => { ip = String(ip || '').toLowerCase().slice(0, 45); if (!ip.includes(':')) return /^[\d.]{7,15}$/.test(ip) ? ip : ''; const m = ip.match(/^::ffff:([\d.]+)$/); if (m) return m[1]; if (!/^[0-9a-f:]+$/.test(ip)) return ''; const [a, b] = ip.split('::'), A = a ? a.split(':') : [], B = b ? b.split(':') : [], L = b === undefined ? A : [...A, ...Array(Math.max(0, 8 - A.length - B.length)).fill('0'), ...B]; return L.slice(0, 4).map((x) => x.replace(/^0+(?=.)/, '')).join(':') + '::/64'; };
const devOf = (s) => { s = String(s || ''); return /bot|crawl|spider|curl|wget|python|scan|http-client|go-http/i.test(s) ? '로봇' : /android/i.test(s) ? '안드로이드' : /iphone|ipad/i.test(s) ? '아이폰' : /windows/i.test(s) ? '윈도우' : /mac os/i.test(s) ? '맥' : /linux/i.test(s) ? '리눅스' : '모름'; };
const secOf = (req, env) => { const ip = req.headers.get('CF-Connecting-IP') || '', S = () => env.BOARD.getByName('sec'), i = { c: String(req.cf?.country || '').slice(0, 2), o: String(req.cf?.asOrganization || '').slice(0, 40), d: devOf(req.headers.get('User-Agent')) }; return { no: async () => { try { return await S().shutOut(ip); } catch { return 0; } }, hit: async (k, id) => { try { return await S().hit(ip, k, id || '', i); } catch { return 0; } } }; };

/* ---- 친구 ---- 로그인 아이디는 남에게 안 알려 준다. 찾을 때는 친구 코드, 확인은 계정 고유 번호(uid)로 한다 */
const FMAX = 50, FKEEP = 7 * DAY, frCode = (s) => { s = String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, ''); return s.length === 8 ? s : ''; }, frWh = (w) => /^(|solo|room|priv|(plaza|tag)-[1-6])$/.test(w) ? w : 'solo';
const frB = (env) => (n) => env.BOARD.getByName(n);
// 내 정보. 코드가 없으면 하나 만든다
async function frSelf(env, id) { const B = frB(env), me = await B('u:' + id).frMe(id); if (!me || me.c) return me; for (let i = 0; i < 5; i++) { const c = newCode().replace(/-/g, '').slice(0, 8); if (!await B('codes').codeSet(c, [id, me.uid])) continue; me.c = await B('u:' + id).frCodeSet(c); if (me.c !== c) await B('codes').codeDel(c, me.uid); return me; } return null; }
// 신청. 상대가 먼저 신청했으면 바로 친구가 된다. 거절하거나 차단한 사람에게는 보낸 것처럼만 보인다
async function frMeet(env, A, T) {
  const B = frB(env), me = B('u:' + A.id), to = B('u:' + T.id), k = await me.frOut(T); if (k === 'both') return { ok: 1, now: await frYes(env, A, T.uid) }; if (k) return { e: k };
  const s = await to.frReq(A); if (s === 'has') { await me.frAdd(T); return { ok: 1, now: 1 }; } if (s === 'both') { await me.frAdd(T); return { ok: 1, now: 1 }; } if (s === 'none' || s === 'busy') { await me.frDel(T.uid); return { e: s }; } return { ok: 1, quiet: s === 'quiet' ? 1 : 0 };
}
async function frYes(env, A, uid) { const B = frB(env), x = await B('u:' + A.id).frTake(uid); if (!x) return 0; if (await B('u:' + x.id).frDone(A)) return 1; await B('u:' + A.id).frDel(x.uid); return 0; }
async function friend(env, id, b) {
  const B = frB(env), me = B('u:' + id), e = await me.frIn(b); if (e) return { e }; if (b.a === 'bye') return { ok: 1 }; const A = await frSelf(env, id); if (!A) return { e: 'net' }; let now = 0; const who = frCode(b.who);
  if (b.a === 'ask') { if (!who) return { e: 'none' }; const t = await B('codes').codeGet(who); if (!t) return { e: 'none' }; if (t[1] === A.uid) return { e: 'me' }; const T = await B('u:' + t[0]).frMe(t[0]); if (!T || T.uid !== t[1]) return { e: 'none' }; const r = await frMeet(env, A, { ...T, c: who }); if (r.e) return r; now = r.now ? 1 : 0; }
  else if (!['beat', 'list'].includes(b.a)) {
    const x = await me.frFind(who); if (!x) return { e: 'none' };
    if (b.a === 'yes') { if (!await frYes(env, A, x.uid)) return { e: 'none' }; now = 1; }
    if (b.a === 'no' || b.a === 'cut') { await me.frNo(x, b.a === 'cut'); if (b.a === 'cut') await B('u:' + x.id).frDel(A.uid, 1); }
    if (b.a === 'del' || b.a === 'undo') { await me.frDel(x.uid); await B('u:' + x.id).frDel(A.uid); }
    if (b.a === 'uncut') await me.frUncut(x.uid); if (b.a === 'novite') await me.frNoV(x.uid);
    if (b.a === 'inv') { if (!/^(room-\d{5}|(plaza|tag)-[1-6]|priv-\d{6})$/.test(b.p)) return { e: 'no' }; const s = await B('u:' + x.id).frInv(A.uid, b.p); if (s) return { e: s }; }
  }
  const V = await me.frView(), F = V.f, o = { ok: 1, now, c: A.c, i: V.i.map((x) => [x.c, x.n]), o: V.o.map((x) => [x.c, x.n]), n: V.n.map((x) => [x.c, x.n]), v: V.v.map((x) => [x.c, x.n, '', x.p]) };
  // 친구가 켜 있는지는 목록을 볼 때만 물어본다
  if (b.a !== 'beat') { const S = await Promise.all(F.map((x) => B('u:' + x.id).frPeek(x.uid, A.uid).catch(() => ({ n: x.n, w: '', on: 0 })))), bad = F.filter((x, i) => !S[i]).map((x) => x.uid); if (bad.length) await me.frDrop(bad); o.f = F.map((x, i) => S[i] && [x.c, S[i].n || x.n, S[i].on ? S[i].w : '', S[i].on]).filter(Boolean); }
  return o;
}

export default {
  async fetch(req, env, ctx) {
    const u = new URL(req.url), o = req.headers.get('Origin') || '', ok = String(env.ORIGINS || '').split(',').map((s) => s.trim()).includes(o);
    const H = { 'Access-Control-Allow-Origin': ok ? o : 'null', 'Vary': 'Origin', 'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' }, ip = req.headers.get('CF-Connecting-IP') || '';
    const sec = secOf(req, env), log = (k, id) => ctx.waitUntil(sec.hit(k, id)), odd = async () => { if (!['/favicon.ico', '/robots.txt'].includes(u.pathname) && !await tooMany(env.RL_LIST, 'odd|' + ip)) await sec.hit('odd', u.pathname.slice(0, 40)); };
    if (u.pathname === '/') return new Response('폐장 시간 서버가 켜져 있어요.', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    if (u.pathname === '/rooms' && (!ok || await tooMany(env.RL_LIST, ip))) return new Response('[]', { status: ok ? 429 : 403, headers: H });
    if (u.pathname === '/rooms') return new Response(JSON.stringify(await env.BOARD.getByName('main').list()), { headers: H });
    // 사이트에 들어왔다는 신호. 아무 내용도 받지 않는다
    if (u.pathname === '/hi') { if (!ok || req.method !== 'POST') return new Response('{}', { status: 403, headers: H }); if (!await tooMany(env.RL_LIST, 'hi|' + ip)) log(u.searchParams.get('s') === '2' ? 'game' : 'site'); return new Response('{}', { headers: H }); }
    if (u.pathname === '/err') { if (!ok || req.method !== 'POST') return new Response('{}', { status: 403, headers: H }); if (!await tooMany(env.RL_LIST, 'er|' + ip)) try { const t = (await req.text()).slice(0, 1500), b = JSON.parse(t); if (b && typeof b === 'object') ctx.waitUntil(env.BOARD.getByName('sec').oops(b, devOf(req.headers.get('User-Agent')))); } catch {} return new Response('{}', { headers: H }); }
    // 계정, 관리자. 글은 전부 본문으로만 받는다 (주소에 비번이 남지 않게)
    if (u.pathname === '/acct' || u.pathname === '/admin') {
      const out = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: H }); if (!ok) { ctx.waitUntil(odd()); return out({ e: 'no' }, 403); } if (req.method !== 'POST') return out({ e: 'no' }, 405);
      let b; try { if (Number(req.headers.get('Content-Length') || 0) > 200000) return out({ e: 'big' }); const t = await req.text(); if (t.length > 60000) return out({ e: 'big' }); b = JSON.parse(t); } catch { return out({ e: 'no' }, 400); } if (!b || typeof b !== 'object') return out({ e: 'no' }, 400);
      const B = (n) => env.BOARD.getByName(n);
      if (u.pathname === '/admin') { if (await tooMany(env.RL_JOIN, 'adm|' + ip)) return out({ e: 'slow' }); if (await sec.no()) return out({ e: 'shut' }); const me = idOf(b.id), uid = me && await B('u:' + me).uidOf(b.t); if (!uid) return out({ e: 'login' }); if (['sec', 'block', 'unblock', 'wipe'].includes(b.a)) { const c = await B('admin').admin({ a: 'chk', k: b.k, id: me, uid }, ip); if (!c.ok) { log('adbad', me); return out(c); } return out(await B('sec').secDo({ a: b.a, who: b.who, n: b.n, d: b.d }, ip)); }
        const R = await B('admin').admin({ a: b.a, pw: b.pw, nw: b.nw, k: b.k, who: b.who, id: me, uid }, ip); if (b.a === 'in') log(R.ok ? 'adok' : 'adbad', me); else if (R.e === 'bad' || R.e === 'slow') log('adbad', me); return out(R); }
      if (b.a === 'find') { if (await tooMany(env.RL_JOIN, 'ac|' + ip)) return out({ e: 'slow' }); if (await sec.no()) return out({ e: 'shut' }); const R = await B('rcv').rcFind(b.code, ip); if (!R.ok) log('inbad', ''); return out(R); }
      const id = idOf(b.id); if (!id) return out({ e: 'id' }); if (!['new', 'in', 'load', 'save', 'out', 'pw', 'del', 'reset', 'pass', 'code'].includes(b.a)) return out({ e: 'no' }, 400);
      if (await tooMany(env.RL_JOIN, b.a === 'save' || b.a === 'load' || b.a === 'out' || b.a === 'pass' ? 'sv|' + id + '|' + ip : 'ac|' + ip)) return out({ e: 'slow' });
      if (['new', 'in', 'reset', 'pass'].includes(b.a) && await sec.no()) return out({ e: 'shut' });
      if (b.a === 'new') { const e = pwBad(b.pw, id); if (e) return out({ e }); if ((await B('u:' + id).acct({ a: 'has', id })).has) return out({ e: 'taken' }); if (!await B('signup').slot(ip)) return out({ e: 'many' }); }
      const R = await B('u:' + id).acct({ ...b, id }, ip); if (b.a === 'in' || b.a === 'reset') log(R.ok ? 'inok' : 'inbad', id); if (b.a === 'new' && R.ok) log('made', id); if (b.a === 'pass' && R.ok) log('play', id); return out(R);
    }
    if (u.pathname === '/prv') {
      const out = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: H }); if (!ok) { ctx.waitUntil(odd()); return out({ e: 'no' }, 403); } if (req.method !== 'POST') return out({ e: 'no' }, 405);
      let b; try { const t = await req.text(); if (t.length > 600) return out({ e: 'no' }); b = JSON.parse(t); } catch { return out({ e: 'no' }, 400); } const id = b && idOf(b.id); if (!id || !['new', 'info', 'ask'].includes(b.a)) return out({ e: 'no' }, 400);
      if (await tooMany(env.RL_JOIN, 'pv|' + ip)) return out({ e: 'slow' }); if (!await env.BOARD.getByName('u:' + id).valid(b.t)) return out({ e: 'out' }); const P = env.BOARD.getByName('prv'); if (b.a === 'info') return out(await P.prvInfo()); if (b.a === 'new') return out(await P.prvMake(id, b.p === 1)); const e = await P.prvIn(String(b.c || ''), id); return out(e ? { e } : { ok: 1 });
    }
    if (u.pathname === '/friend') {
      const out = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: H }); if (!ok) { ctx.waitUntil(odd()); return out({ e: 'no' }, 403); } if (req.method !== 'POST') return out({ e: 'no' }, 405);
      let b; try { const t = await req.text(); if (t.length > 2000) return out({ e: 'big' }); b = JSON.parse(t); } catch { return out({ e: 'no' }, 400); } if (!b || typeof b !== 'object' || !['beat', 'list', 'bye', 'ask', 'yes', 'no', 'cut', 'uncut', 'del', 'undo', 'inv', 'novite'].includes(b.a)) return out({ e: 'no' }, 400);
      const id = idOf(b.id); if (!id) return out({ e: 'out' }); if (await tooMany(env.RL_LIST, 'fr|' + id + '|' + ip) || b.a === 'ask' && await tooMany(env.RL_JOIN, 'fa|' + ip)) return out({ e: 'slow' }); return out(await friend(env, id, b));
    }
    // 노는 모드: 40명이 차면 다음 공원으로 보낸다
    if (u.pathname === '/plaza' || u.pathname === '/tag') {
      if (!ok) return new Response('허락되지 않은 사이트', { status: 403 });
      if (req.headers.get('Upgrade') !== 'websocket') return new Response('웹소켓만', { status: 426 });
      if (await tooMany(env.RL_JOIN, ip)) return new Response('잠깐 뒤에 다시', { status: 429 });
      const pq = await badge(req, u, env); if (!pq) return shut(4011, 'login');
      // 비공개방: 번호가 명부에 있어야 들어간다
      const pr = u.searchParams.get('pr'); if (pr !== null) { if (u.pathname !== '/plaza') return shut(4016, 'none'); const e = await env.BOARD.getByName('prv').prvIn(pr, decodeURIComponent(pq.headers.get('X-Uid') || '')); if (e) return shut({ none: 4016, many: 4017, slow: 4018 }[e], e); const Q = new Headers(pq.headers); Q.set('X-Park', '0'); Q.set('X-Priv', pr); const r = await env.ROOM.getByName('priv-' + pr).fetch(new Request(pq, { headers: Q })); return r.status === 409 ? shut(4017, 'many') : r; }
      const n0 = num(u.searchParams.get('n'), 0, 6); for (const n of [...new Set([n0, 1, 2, 3, 4, 5, 6])].filter(Boolean)) { const Q = new Headers(pq.headers); Q.set('X-Park', String(n)); Q.delete('X-Priv'); const r = await env.ROOM.getByName(u.pathname.slice(1) + '-' + n).fetch(new Request(pq, { headers: Q })); if (r.status !== 409) return r; }
      return new Response('자리가 없다', { status: 503 });
    }
    const m = u.pathname.match(/^\/room\/(\d{5})$/);
    if (!m) { ctx.waitUntil(odd()); return new Response('없는 주소', { status: 404 }); }
    if (!ok) return new Response('허락되지 않은 사이트', { status: 403 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('웹소켓만', { status: 426 });
    if (await tooMany(env.RL_JOIN, ip)) return new Response('잠깐 뒤에 다시', { status: 429 });
    const pq = await badge(req, u, env); return pq ? env.ROOM.getByName(m[1]).fetch(pq) : shut(4011, 'login');
  },
};

// 공개 방 목록
export class Board2 extends DurableObject {
  rooms = new Map();
  put(code, r) { if (this.rooms.has(code) || this.rooms.size < 200) this.rooms.set(code, { ...r, t: Date.now() }); }
  del(code) { this.rooms.delete(code); }
  list() { const o = []; for (const [k, r] of this.rooms) { if (Date.now() - r.t > 50000) this.rooms.delete(k); else o.push([k, r.n, r.c, r.m, r.g, r.d]); } return o.slice(-40).reverse(); }
  /* 틀린 횟수: 한 곳에서 10분에 6번, 전부 합쳐 한 시간에 60번까지. 비번을 맞춰 보기 전에 먼저 센다 */
  async tryOk(ip) { const st = this.ctx.storage, now = Date.now(), f = (await st.get('f')) || { s: crypto.randomUUID(), m: {}, g: [0, 0] }; for (const k in f.m) if (f.m[k][1] < now) delete f.m[k]; if (f.g[1] < now) f.g = [0, now + 36e5]; const who = await hashIp(f.s, ip), e = f.m[who] || [0, now + 6e5]; if (e[0] >= 6 || f.g[0] >= 60) return false; e[0]++; f.g[0]++; f.m[who] = e; await st.put('f', f); return true; }
  async good(ip) { const st = this.ctx.storage, f = await st.get('f'); if (f) { delete f.m[await hashIp(f.s, ip)]; f.g[0] = Math.max(0, f.g[0] - 1); await st.put('f', f); } }
  async ticket(only) { const st = this.ctx.storage, t = rand(32), now = Date.now(), L = only ? [] : ((await st.get('tok')) || []).filter((x) => x[1] > now).slice(-4); L.push([await sha(t), now + 90 * 864e5]); await st.put('tok', L); return t; }
  async valid(t) { if (typeof t !== 'string' || t.length !== 64) return false; const h = await sha(t); return ((await this.ctx.storage.get('tok')) || []).some((x) => x[1] > Date.now() && same(x[0], h)); }
  /* 하루에 한 곳에서 만들 수 있는 계정 수 */
  day = ''; made = new Map(); dsalt = '';
  async slot(ip) { const d = new Date().toISOString().slice(0, 10); if (this.day !== d) { this.day = d; this.made.clear(); this.dsalt = crypto.randomUUID(); } const w = await hashIp(this.dsalt, ip), n = this.made.get(w) || 0; if (n >= 10) return false; this.made.set(w, n + 1); return true; }
  /* 계정 하나마다 이 물건이 하나씩 따로 있다 */
  async acct(b, ip) {
    const st = this.ctx.storage, a = b.a, id = b.id, A = await st.get('acct');
    if (a === 'has') return { ok: 1, has: A ? 1 : 0 };
    if (a === 'new') { if (A) return { e: 'taken' }; const e = pwBad(b.pw, id), d = dataOf(b.d); if (e) return { e }; if (!d) return { e: 'big' }; const s = rand(16), h = await kdf(b.pw, s); if (await st.get('acct')) return { e: 'taken' }; const N = { s, h, at: Date.now(), uid: rand(8) }; await st.put({ acct: N, data: { d, v: 1, w: '' } }); const code = await this.codePut(N, id); return { ok: 1, t: await this.ticket(1), v: 1, code }; }
    if (!A) { if (a === 'in') await kdf(String(b.pw || '').slice(0, 64), 'none'); return { e: a === 'in' ? 'bad' : a === 'reset' ? 'code' : 'out' }; }
    if (a === 'in') { if (!await this.tryOk(ip)) return { e: 'slow' }; if (!same(await kdf(String(b.pw || '').slice(0, 64), A.s), A.h)) return { e: 'bad' }; await this.good(ip); if (A.ban) return { e: 'banned' }; const D = await st.get('data'); return { ok: 1, t: await this.ticket(), v: D.v, d: D.d, hp: A.hp || 0 }; }
    if (a === 'reset') { const e = pwBad(b.nw, id); if (e) return { e }; if (!await this.tryOk(ip)) return { e: 'slow' }; const c = codeOf(b.code), T = A.tmp && A.tmp.t > Date.now() ? A.tmp : 0; if (!same(await sha(A.cs + c), A.ch) && !(T && same(await sha(T.s + c), T.h))) return { e: 'code' }; await this.good(ip); const s = rand(16), code = await this.codePut(A, id, { s, h: await kdf(b.nw, s) }); await st.delete('tok'); return { ok: 1, code }; }
    if (!await this.valid(b.t)) return { e: 'out' }; if (A.ban) return { e: 'banned' };
    // 같이 하기 표: 한 번만 쓰고 1분 뒤에 못 쓴다
    if (a === 'pass') { if ((A.kick || 0) > Date.now()) return { e: 'kicked' }; const p = rand(24), now = Date.now(), adm = b.k && await this.env.BOARD.getByName('admin').isAdm(b.k, id, A.uid) ? 1 : 0; await st.put('pass', [...((await st.get('pass')) || []).filter((x) => x[1] > now).slice(-5), [await sha(p), now + 60000, adm]]); return { ok: 1, p }; }
    if (a === 'load') { const D = await st.get('data'); return { ok: 1, v: D.v, w: D.w, d: D.d, hp: A.hp || 0 }; }
    if (a === 'save') { const D = await st.get('data'), w = String(b.w || '').slice(0, 24), d = dataOf(b.d); if (!d) return { e: 'big' }; if (b.v !== D.v && !(w && w === D.w)) return { e: 'old' }; await st.put('data', { d, v: D.v + 1, w }); return { ok: 1, v: D.v + 1 }; }
    if (a === 'out') { const h = await sha(b.t); await st.put('tok', ((await st.get('tok')) || []).filter((x) => x[0] !== h)); return { ok: 1 }; }
    if (a === 'code') { if (!await this.tryOk(ip)) return { e: 'slow' }; if (!same(await kdf(String(b.pw || '').slice(0, 64), A.s), A.h)) return { e: 'bad' }; await this.good(ip); return { ok: 1, code: await this.codePut(A, id) }; }
    if (a === 'pw' || a === 'del') { const e = a === 'pw' && pwBad(b.nw, id); if (e) return { e }; if (!await this.tryOk(ip)) return { e: 'slow' }; if (!same(await kdf(String(b.pw || '').slice(0, 64), A.s), A.h)) return { e: 'bad' }; await this.good(ip); if (a === 'del') { const F = await this.frAll(); if (F.c) await this.env.BOARD.getByName('codes').codeDel(F.c, A.uid); await this.env.BOARD.getByName('admin').gone(id, A.uid); await this.env.BOARD.getByName('rcv').rcDel(A.rk, A.uid); await st.deleteAll(); return { ok: 1 }; } const s = rand(16); await st.put('acct', { ...A, s, h: await kdf(b.nw, s), tmp: 0, hp: 0 }); return { ok: 1, t: await this.ticket(1) }; }
    return { e: 'no' };
  }
  /* ---- 접속 기록 ---- 'sec' 이라는 물건 하나만 쓴다 */
  sq = null; blk = new Map(); thr = new Map();
  async secUp() { if (this.sq) return this.sq; const q = this.ctx.storage.sql; q.exec('CREATE TABLE IF NOT EXISTS hits(d TEXT,k TEXT,c TEXT,o TEXT,dv TEXT,f INTEGER,l INTEGER,ids TEXT,' + SK.map((x) => x + ' INTEGER DEFAULT 0').join(',') + ',PRIMARY KEY(d,k))'); q.exec('CREATE TABLE IF NOT EXISTS ev(n INTEGER PRIMARY KEY AUTOINCREMENT,t INTEGER,k TEXT,w TEXT,id TEXT)'); q.exec('CREATE TABLE IF NOT EXISTS er(k TEXT PRIMARY KEY,m TEXT,s TEXT,v TEXT,g TEXT,dv TEXT,n INTEGER,f INTEGER,l INTEGER)'); q.exec('CREATE TABLE IF NOT EXISTS blk(k TEXT PRIMARY KEY,u INTEGER,t INTEGER)'); this.blk = new Map(q.exec('SELECT k,u FROM blk').toArray().map((x) => [x.k, x.u])); if (!await this.ctx.storage.getAlarm()) await this.ctx.storage.setAlarm(Date.now() + DAY); return this.sq = q; }
  secCut() { const q = this.sq, now = Date.now(); q.exec('DELETE FROM hits WHERE d<=?', dayOf(now - KEEP * DAY)); q.exec('DELETE FROM ev WHERE t<?', now - KEEP * DAY); q.exec('DELETE FROM er WHERE l<?', now - KEEP * DAY); q.exec('DELETE FROM ev WHERE n<=(SELECT MAX(n) FROM ev)-3000'); q.exec('DELETE FROM blk WHERE u<?', now); for (const [k, u] of this.blk) if (u < now) this.blk.delete(k); }
  async alarm() { await this.secUp(); this.secCut(); await this.ctx.storage.setAlarm(Date.now() + DAY); }
  async shutOut(ip) { await this.secUp(); const k = ipKey(ip); return k && (this.blk.get(k) || 0) > Date.now() ? 1 : 0; }
  async hit(ip, w, id, i) {
    const q = await this.secUp(), k = ipKey(ip), now = Date.now(); if (!k || !SK.includes(w)) return 0; const no = (this.blk.get(k) || 0) > now ? 1 : 0;
    // 같은 곳에서 1분에 20번 넘게 오는 건 더 적지 않는다 (기록으로 서버를 지치게 하는 것 방지)
    if (this.thr.size > 5000) this.thr.clear(); const tk = k + w, h = this.thr.get(tk) || [0, now + 6e4]; if (h[1] < now) { h[0] = 0; h[1] = now + 6e4; } h[0]++; this.thr.set(tk, h); if (h[0] > 20) return no;
    const d = dayOf(now), r = q.exec('SELECT ids FROM hits WHERE d=? AND k=?', d, k).toArray()[0]; if (!r && q.exec('SELECT COUNT(*) AS n FROM hits WHERE d=?', d).one().n >= 5000) return no;
    const L = r ? JSON.parse(r.ids) : [], ok = ['inok', 'made', 'adok'].includes(w); if (ok && id && !L.includes(id) && L.length < 12) L.push(id);
    if (!r) q.exec('INSERT INTO hits(d,k,c,o,dv,f,l,ids,' + w + ') VALUES(?,?,?,?,?,?,?,?,1)', d, k, i.c, i.o, i.d, now, now, JSON.stringify(L)); else q.exec('UPDATE hits SET ' + w + '=' + w + '+1,l=?,ids=?,dv=? WHERE d=? AND k=?', now, JSON.stringify(L), i.d, d, k);
    if (['inbad', 'adok', 'adbad', 'odd'].includes(w)) q.exec('INSERT INTO ev(t,k,w,id) VALUES(?,?,?,?)', now, k, w, id); return no;
  }
  /* 게임 오류: 누가 냈는지는 적지 않는다. 같은 오류는 횟수만 센다 */
  async oops(b, dv) { const q = await this.secUp(), now = Date.now(), c = (v, n) => String(typeof v === 'string' ? v : '').replace(/[\u0000-\u0009\u000b-\u001f]/g, ' ').slice(0, n), m = c(b.m, 160); if (!m) return; const k = (await sha(m + '|' + c(b.v, 12))).slice(0, 24); if (q.exec('SELECT n FROM er WHERE k=?', k).toArray()[0]) q.exec('UPDATE er SET n=n+1,l=?,g=?,dv=? WHERE k=?', now, c(b.g, 30), dv, k); else if (q.exec('SELECT COUNT(*) AS n FROM er').one().n < 300) q.exec('INSERT INTO er VALUES(?,?,?,?,?,?,1,?,?)', k, m, c(b.s, 400), c(b.v, 12), c(b.g, 30), dv, now, now); }
  /* 관리자인지는 부르기 전에 이미 확인했다 */
  async secDo(b, ip) {
    const q = await this.secUp(), now = Date.now(), me = ipKey(ip); this.secCut();
    if (b.a === 'block') { const k = String(b.who || ''), n = [1, 7, 30].includes(b.n) ? b.n : 1; if (!k || ipKey(k.replace('/64', '')) !== k) return { e: 'no' }; if (k === me) return { e: 'me' }; if (this.blk.size >= 2000) return { e: 'big' }; const u = now + n * DAY; q.exec('INSERT OR REPLACE INTO blk(k,u,t) VALUES(?,?,?)', k, u, now); this.blk.set(k, u); }
    if (b.a === 'unblock') { const k = String(b.who || ''); q.exec('DELETE FROM blk WHERE k=?', k); this.blk.delete(k); }
    if (b.a === 'wipe') { q.exec('DELETE FROM er'); q.exec('DELETE FROM hits'); q.exec('DELETE FROM ev'); }
    const from = dayOf(now - ([1, 7, 30].includes(b.d) ? b.d - 1 : 0) * DAY), l = q.exec('SELECT k,c,o,dv,ids,f,l,' + SK.join(',') + ' FROM hits WHERE d>=? ORDER BY l DESC LIMIT 20000', from).toArray(), M = new Map();
    for (const r of l) { const m = M.get(r.k); if (!m) { M.set(r.k, { ...r, ids: JSON.parse(r.ids) }); continue; } m.f = Math.min(m.f, r.f); for (const x of SK) m[x] += r[x]; m.ids = [...new Set([...m.ids, ...JSON.parse(r.ids)])].slice(0, 12); }
    const bad = (m) => m.adbad * 20 + m.inbad * 3 + m.odd, A = [...M.values()], sum = { ip: A.length }; for (const x of SK) sum[x] = A.reduce((s, m) => s + m[x], 0); A.sort((x, y) => bad(y) - bad(x) || y.l - x.l);
    return { ok: 1, er: q.exec('SELECT m,s,v,g,dv,n,l FROM er ORDER BY l DESC LIMIT 60').toArray(), me, sum, l: A.slice(0, 300), ev: q.exec('SELECT t,k,w,id FROM ev WHERE t>=? ORDER BY n DESC LIMIT 100', now - ([1, 7, 30].includes(b.d) ? b.d : 1) * DAY).toArray(), b: [...this.blk].map(([k, u]) => [k, u]).sort((x, y) => y[1] - x[1]) };
  }
  /* ---- 친구 (계정 물건 안) ---- f 친구, i 받은 신청, o 보낸 신청, n 거절·차단, v 부름. 읽고 쓰는 사이에 다른 물건을 부르지 않는다 */
  async frAll() { const now = Date.now(), F = (await this.ctx.storage.get('fr')) || { c: '', f: [], i: [], o: [], n: [], v: [] }; F.i = F.i.filter((x) => now - x.t < FKEEP); F.o = F.o.filter((x) => now - x.t < FKEEP + 6e4); F.n = F.n.filter((x) => !x.u || x.u > now); F.v = F.v.filter((x) => now - x.t < 18e4); return F; }
  async frPut(F) { await this.ctx.storage.put('fr', F); }
  async frIn(b) { const st = this.ctx.storage, A = await st.get('acct'); if (!A || !await this.valid(b.t)) return 'out'; if (A.ban) return 'banned'; await st.put('seen', { t: b.a === 'bye' ? 0 : Date.now(), w: frWh(b.w), n: nameOf(b.n) }); return ''; }
  async frMe(id) { const st = this.ctx.storage, A = await st.get('acct'); if (!A || A.ban) return null; const s = await st.get('seen'), F = await this.frAll(); return { id, uid: A.uid, c: F.c, n: s ? s.n : '손님' }; }
  async frCodeSet(c) { const F = await this.frAll(); if (!F.c) { F.c = c; await this.frPut(F); } return F.c; }
  async frFind(c) { if (!c) return null; const F = await this.frAll(); return [...F.f, ...F.i, ...F.o, ...F.n].find((x) => x.c === c) || null; }
  async frView() { const F = await this.frAll(); return { f: F.f, i: F.i, o: F.o, n: F.n.filter((x) => !x.u), v: F.v.map((v) => ({ ...v, ...(F.f.find((x) => x.uid === v.uid) || {}) })).filter((v) => v.c) }; }
  async frOut(T) { const F = await this.frAll(), is = (x) => x.uid === T.uid; if (F.f.some(is)) return 'has'; if (F.f.length >= FMAX) return 'full'; if (F.i.some(is)) return 'both'; if (!F.o.some(is) && F.o.length >= 20) return 'many'; F.n = F.n.filter((x) => !is(x)); F.o = [...F.o.filter((x) => !is(x)), { c: T.c, id: T.id, uid: T.uid, n: T.n, t: Date.now() }]; await this.frPut(F); return ''; }
  async frReq(A) { const a = await this.ctx.storage.get('acct'); if (!a || a.ban) return 'none'; const F = await this.frAll(), is = (x) => x.uid === A.uid; if (F.f.some(is)) return 'has'; if (F.n.some(is)) return 'quiet'; if (F.o.some(is) && F.f.length < FMAX) { F.o = F.o.filter((x) => !is(x)); F.f.push({ c: A.c, id: A.id, uid: A.uid, n: A.n }); await this.frPut(F); return 'both'; } if (F.i.some(is)) return 'quiet'; if (F.i.length >= 30) return 'busy'; F.i.push({ c: A.c, id: A.id, uid: A.uid, n: A.n, t: Date.now() }); await this.frPut(F); return 'new'; }
  async frAdd(T) { const F = await this.frAll(), is = (x) => x.uid === T.uid; F.o = F.o.filter((x) => !is(x)); F.i = F.i.filter((x) => !is(x)); if (!F.f.some(is)) F.f.push({ c: T.c, id: T.id, uid: T.uid, n: T.n }); await this.frPut(F); }
  async frTake(uid) { const F = await this.frAll(), x = F.i.find((y) => y.uid === uid); if (!x || F.f.length >= FMAX) return null; F.i = F.i.filter((y) => y !== x); F.o = F.o.filter((y) => y.uid !== uid); F.f.push({ c: x.c, id: x.id, uid, n: x.n }); await this.frPut(F); return x; }
  async frDone(A) { const a = await this.ctx.storage.get('acct'); if (!a) return 0; const F = await this.frAll(), is = (x) => x.uid === A.uid; if (F.f.some(is)) return 1; if (!F.o.some(is) || F.f.length >= FMAX) return 0; F.o = F.o.filter((x) => !is(x)); F.f.push({ c: A.c, id: A.id, uid: A.uid, n: A.n }); await this.frPut(F); return 1; }
  // keep: 차단당한 쪽의 '보낸 신청'은 그대로 둔다 (차단된 걸 모르게)
  async frDel(uid, keep) { const F = await this.frAll(), no = (x) => x.uid !== uid; F.f = F.f.filter(no); F.i = F.i.filter(no); if (!keep) F.o = F.o.filter(no); F.v = F.v.filter(no); await this.frPut(F); }
  async frNo(x, cut) { const F = await this.frAll(), no = (y) => y.uid !== x.uid; if (!cut && !F.i.some((y) => y.uid === x.uid)) return; F.i = F.i.filter(no); if (cut) { F.f = F.f.filter(no); F.o = F.o.filter(no); F.v = F.v.filter(no); } F.n = [...F.n.filter(no), { c: x.c, id: x.id, uid: x.uid, n: x.n, u: cut ? 0 : Date.now() + DAY }].slice(-200); await this.frPut(F); }
  async frUncut(uid) { const F = await this.frAll(); F.n = F.n.filter((x) => x.uid !== uid); await this.frPut(F); }
  async frNoV(uid) { const F = await this.frAll(); F.v = F.v.filter((x) => x.uid !== uid); await this.frPut(F); }
  async frDrop(L) { const F = await this.frAll(); F.f = F.f.filter((x) => !L.includes(x.uid)); await this.frPut(F); }
  // 서로 친구일 때만 켜 있는지 알려 준다
  async frPeek(uid, by) { const st = this.ctx.storage, A = await st.get('acct'); if (!A || A.uid !== uid) return null; const F = await this.frAll(); if (!F.f.some((x) => x.uid === by)) return null; const s = (await st.get('seen')) || { t: 0, w: '', n: '' }; return { n: s.n, w: s.w, on: !A.ban && Date.now() - s.t < 15e4 ? 1 : 0 }; }
  async frInv(by, p) { const st = this.ctx.storage, F = await this.frAll(), now = Date.now(); if (!F.f.some((x) => x.uid === by)) return 'none'; const s = await st.get('seen'); if (!s || now - s.t > 15e4) return 'off'; const o = F.v.find((x) => x.uid === by); if (o && now - o.t < 8000) return 'slow'; F.v = [...F.v.filter((x) => x.uid !== by), { uid: by, p, t: now }].slice(-10); await this.frPut(F); return ''; }
  async codeSet(c, v) { const st = this.ctx.storage; if (await st.get('c:' + c)) return false; await st.put('c:' + c, v); return true; }
  async codeGet(c) { return (await this.ctx.storage.get('c:' + c)) || null; }
  async codeDel(c, uid) { const st = this.ctx.storage, v = await st.get('c:' + c); if (v && v[1] === uid) await st.delete('c:' + c); }
  /* ---- 비공개방 명부 ---- 최대 20개. 비운 지 2분이 지난 방은 자리가 모자랄 때 없앤다. 번호를 많이 틀리면 막는다 */
  prvBad = new Map();
  async prvAll() { return (await this.ctx.storage.get('prv')) || {}; }
  async prvSweep(own) { const M = await this.prvAll(), now = Date.now(), dead = []; await Promise.all(Object.keys(M).map(async (c) => { if (now - M[c].t > 120000 || own && M[c].w === own) { let n = 1; try { n = await this.env.ROOM.getByName('priv-' + c).prvN(); } catch {} if (!n) dead.push(c); } })); const N = await this.prvAll(); if (dead.length) { for (const c of dead) delete N[c]; await this.ctx.storage.put('prv', N); } return N; }
  async prvInfo() { const M = await this.prvSweep(), now = Date.now(), L = []; await Promise.all(Object.keys(M).filter((c) => M[c].p).map(async (c) => { let n = 0; try { n = await this.env.ROOM.getByName('priv-' + c).prvN(); } catch {} if (n || now - M[c].t < 60000) L.push([c, n]); })); return { ok: 1, n: Object.keys(M).length, L: L.sort((a, b) => b[1] - a[1]) }; }
  async prvMake(id, pub) { const w = await sha('prv|' + id), M = await this.prvSweep(w), mine = Object.keys(M).find((c) => M[c].w === w); if (mine) { if (!!M[mine].p !== pub) { M[mine].p = pub ? 1 : 0; await this.ctx.storage.put('prv', M); } return { ok: 1, c: mine }; } if (Object.keys(M).length >= PRV) return { e: 'full' }; let c; do c = String(100000 + crypto.getRandomValues(new Uint32Array(1))[0] % 900000); while (M[c]); M[c] = { t: Date.now(), w, p: pub ? 1 : 0 }; await this.ctx.storage.put('prv', M); return { ok: 1, c }; }
  async prvIn(c, id) { const now = Date.now(), b = this.prvBad.get(id); if (b && b.t > now && b.n >= 8) return 'slow'; const M = await this.prvAll(), r = /^\d{6}$/.test(c) && M[c]; let n = 0; if (r) n = await this.env.ROOM.getByName('priv-' + c).prvN(); if (!r || !n && now - r.t > 18e5) { if (this.prvBad.size > 5000) this.prvBad.clear(); this.prvBad.set(id, b && b.t > now ? { n: b.n + 1, t: b.t } : { n: 1, t: now + 6e5 }); return 'none'; } if (n >= PLAZA) return 'many'; const N = await this.prvAll(); if (N[c]) { N[c].t = now; await this.ctx.storage.put('prv', N); } return ''; }
  async usePass(p) { const st = this.ctx.storage, A = await st.get('acct'); if (!A || A.ban || (A.kick || 0) > Date.now()) return null; const h = await sha(p), L = (await st.get('pass')) || [], e = L.find((x) => x[1] > Date.now() && same(x[0], h)); if (!e) return null; await st.put('pass', L.filter((x) => x !== e)); return { adm: e[2], mute: A.mute ? 1 : 0 }; }
  /* 복구 코드로 아이디 찾기: 'rcv' 라는 물건 하나만 쓴다. 코드는 되돌릴 수 없게 바꿔서만 적는다 */
  async rcSet(k, v) { await this.ctx.storage.put('r:' + k, v); }
  async rcDel(k, uid) { const v = k && await this.ctx.storage.get('r:' + k); if (v && v[1] === uid) await this.ctx.storage.delete('r:' + k); }
  async rcFind(code, ip) { if (!await this.tryOk(ip)) return { e: 'slow' }; const v = await this.ctx.storage.get('r:' + await rcKey(code)); if (!v) return { e: 'code' }; await this.good(ip); return { ok: 1, id: v[0] }; }
  async codePut(A, id, more) { const R = this.env.BOARD.getByName('rcv'), code = newCode(), cs = rand(16), rk = await rcKey(code), old = A.rk; await R.rcSet(rk, [id, A.uid]); await this.ctx.storage.put('acct', { ...A, ...more, cs, ch: await sha(cs + codeOf(code)), rk, tmp: 0, hp: 0 }); await R.rcDel(old, A.uid); return code; }
  /* 관리자가 만들어 주는 임시 코드: 하루 안에 한 번만 쓸 수 있다 */
  async tmpCode() { const A = await this.ctx.storage.get('acct'); if (!A || A.ban) return ''; const code = newCode(), s = rand(16); await this.ctx.storage.put('acct', { ...A, tmp: { s, h: await sha(s + codeOf(code)), t: Date.now() + DAY }, hp: Date.now() }); return code; }
  async uidOf(t) { const A = await this.ctx.storage.get('acct'); return A && !A.ban && await this.valid(t) ? A.uid : null; }
  async flag(k, v) { const A = await this.ctx.storage.get('acct'); if (A && ['ban', 'mute', 'kick'].includes(k)) await this.ctx.storage.put('acct', { ...A, [k]: v }); }
  /* 관리자: 관리자 비번을 처음 맞힌 계정 하나만 관리자 계정이 된다 */
  async isAdm(k, id, uid) { const o = await this.ctx.storage.get('own'); return !!o && o.id === id && o.uid === uid && await this.valid(k); }
  async gone(id, uid) { const st = this.ctx.storage, o = await st.get('own'); if (o && o.id === id && o.uid === uid) await st.delete(['own', 'tok']); }
  async addBan(id, n) { const st = this.ctx.storage, L = ((await st.get('bans')) || []).filter((x) => x[0] !== id); L.push([id, n, Date.now()]); await st.put('bans', L.slice(-1000)); }
  async admin(b, ip) {
    const st = this.ctx.storage, S = await st.get('adm'), A = S && S.v >= ADM.v ? S : ADM; if (A === ADM && (await st.get('seed')) !== ADM.v) { await st.delete(['tok', 'own']); await st.put('seed', ADM.v); }
    const okPw = async () => { if (!await this.tryOk(ip)) return 'slow'; if (!same(await kdf(String(b.pw || '').slice(0, 64), A.s), A.h)) return 'bad'; await this.good(ip); return ''; };
    if (b.a === 'in') { const e = await okPw(); if (e) return { e }; const o = await st.get('own'); if (o && (o.id !== b.id || o.uid !== b.uid)) return { e: 'owner' }; if (!o) await st.put('own', { id: b.id, uid: b.uid }); return { ok: 1, t: await this.ticket() }; }
    if (!await this.isAdm(b.k, b.id, b.uid)) return { e: 'out' };
    if (b.a === 'bans') return { ok: 1, l: ((await st.get('bans')) || []).slice().reverse() }; if (b.a === 'unban') { const w = idOf(b.who); if (!w) return { e: 'no' }; await this.env.BOARD.getByName('u:' + w).flag('ban', 0); await st.put('bans', ((await st.get('bans')) || []).filter((x) => x[0] !== w)); return { ok: 1 }; } if (b.a === 'chk') return { ok: 1 };
    if (b.a === 'help') { const w = idOf(b.who); if (!w) return { e: 'id' }; const e = await okPw(); if (e) return { e }; const code = await this.env.BOARD.getByName('u:' + w).tmpCode(); return code ? { ok: 1, code } : { e: 'none' }; }
    if (b.a === 'pw') { const w = pwBad(b.nw, 'admin'); if (w) return { e: w }; const e = await okPw(); if (e) return { e }; const s = rand(16); await st.put('adm', { v: ADM.v, s, h: await kdf(b.nw, s) }); return { ok: 1, t: await this.ticket(1) }; }
    return { e: 'no' };
  }
}

// 방 하나. 방장(h) 한 명과 손님(g) 여럿
/* ================= 야차룰: 싸움 규칙 ================= 서버와 휴대폰이 똑같이 쓴다
   기술: [이름, 갈래, 데미지, 체력소모, 준비 ms, 뒷빈틈 ms, 거리 m, 동작, 그 밖] 갈래: p 주먹 k 발차기 t 넘기기 g 바닥 d 방어 */
const YK = (() => { const DMG = .68;
  const POS = ['클린치', '가드', '하프 가드', '사이드', '마운트', '백'], Mv = [
    ['잽', 'p', 5, 4, 260, 260, 1.6, 'jab', { h: 'H' }], ['원투', 'p', 9, 8, 330, 420, 1.65, 'one2', { h: 'H' }], ['크로스', 'p', 9, 8, 380, 400, 1.7, 'cross', { h: 'H' }], ['훅', 'p', 10, 9, 400, 430, 1.45, 'hook', { h: 'H' }], ['어퍼컷', 'p', 11, 10, 430, 480, 1.35, 'upper', { h: 'H', kd: .12 }],
    ['오버핸드', 'p', 14, 13, 560, 600, 1.7, 'over', { h: 'H', kd: .2 }], ['바디샷', 'p', 9, 8, 390, 400, 1.45, 'body', { h: 'B', tire: 12 }], ['슈퍼맨 펀치', 'p', 14, 15, 600, 650, 2.9, 'super', { h: 'H', go: 1.5, kd: .15 }], ['백스핀 블로', 'p', 15, 15, 640, 680, 1.7, 'spinfist', { h: 'H', kd: .22 }], ['엘보', 'p', 11, 9, 340, 420, 1.15, 'elbow', { h: 'H', cl: 1 }],
    ['스피닝 엘보', 'p', 16, 16, 620, 700, 1.3, 'spinelbow', { h: 'H', kd: .25 }], ['더블 잽', 'p', 8, 7, 320, 360, 1.65, 'jab2', { h: 'H' }], ['잽 훅', 'p', 11, 10, 420, 480, 1.55, 'jabhook', { h: 'H' }], ['원투 훅', 'p', 14, 14, 520, 620, 1.6, 'one2hook', { h: 'H', kd: .1 }], ['눈 찌르기', 'p', 4, 8, 360, 600, 1.4, 'poke', { h: 'H', fx: 'eye', cl: 1 }],
    ['눈 가격', 'p', 8, 11, 420, 560, 1.45, 'palm', { h: 'H', fx: 'eye' }], ['할퀴기', 'p', 5, 5, 280, 320, 1.25, 'scratch', { h: 'H', fx: 'bleed', cl: 1 }], ['머리채 뜯기', 'p', 6, 7, 380, 420, 1.1, 'pull', { h: 'H', st: 500, cl: 1 }], ['박치기', 'p', 12, 9, 360, 560, 1, 'head', { h: 'H', cl: 1, self: 3 }], ['해머 블로', 'p', 10, 9, 420, 440, 1.4, 'hammer', { h: 'H' }],
    ['로우킥', 'k', 7, 6, 340, 400, 1.9, 'low', { h: 'L', fx: 'leg' }], ['카프킥', 'k', 8, 7, 330, 420, 1.9, 'calf', { h: 'L', fx: 'leg2' }], ['안쪽 로우킥', 'k', 6, 5, 300, 360, 1.8, 'inlow', { h: 'L', fx: 'leg' }], ['미들킥', 'k', 12, 11, 460, 520, 2, 'mid', { h: 'B', tire: 10 }], ['하이킥', 'k', 18, 16, 580, 700, 2, 'high', { h: 'H', kd: .35 }],
    ['딥킥', 'k', 7, 8, 380, 420, 2.2, 'teep', { h: 'B', kb: 6.5 }], ['앞차기', 'k', 10, 9, 400, 460, 2, 'front', { h: 'B', kb: 3 }], ['사이드킥', 'k', 12, 12, 480, 560, 2.2, 'side', { h: 'B', kb: 7.5 }], ['오블리크 킥', 'k', 8, 7, 340, 440, 1.9, 'oblique', { h: 'L', fx: 'leg2', st: 250 }], ['뒤차기', 'k', 16, 15, 620, 700, 2.2, 'back', { h: 'B', kb: 9, tire: 14 }],
    ['뒤돌려차기', 'k', 20, 19, 720, 820, 2.1, 'spinheel', { h: 'H', kd: .4 }], ['찍어 차기', 'k', 15, 15, 640, 720, 1.9, 'axe', { h: 'H', kd: .2 }], ['물음표 킥', 'k', 16, 15, 600, 660, 1.95, 'question', { h: 'H', kd: .25, tricky: 1 }], ['니킥', 'k', 12, 10, 380, 460, 1.15, 'knee', { h: 'B', cl: 1, tire: 8 }], ['플라잉 니', 'k', 20, 20, 640, 820, 2.8, 'flyknee', { h: 'H', go: 1.6, kd: .4, kb: 5 }],
    ['고환 차기', 'k', 9, 12, 480, 800, 1.7, 'nut', { h: 'B', st: 1300, tire: 25 }], ['발 밟기', 'k', 4, 4, 240, 300, 1, 'stomp', { h: 'L', st: 350, cl: 1 }],
    ['더블렉', 't', 5, 14, 480, 700, 2.3, 'shoot', { to: 1, go: 1, p: .62 }], ['싱글렉', 't', 4, 11, 420, 600, 2, 'shoot1', { to: 2, go: .7, p: .56 }], ['앵클픽', 't', 3, 9, 380, 560, 1.7, 'ankle', { to: 1, p: .5 }], ['바디락', 't', 5, 13, 460, 600, 1.2, 'lock', { to: 4, cl: 1, p: .5 }], ['업어치기', 't', 13, 17, 560, 700, 1.15, 'seoi', { to: 3, cl: 1, p: .52 }],
    ['빗당겨치기', 't', 11, 15, 520, 660, 1.2, 'taio', { to: 3, cl: 1, p: .54 }], ['허벅다리걸기', 't', 14, 18, 580, 720, 1.15, 'uchi', { to: 4, cl: 1, p: .46 }], ['밭다리걸기', 't', 11, 14, 480, 620, 1.2, 'osoto', { to: 3, cl: 1, p: .55 }], ['안다리걸기', 't', 8, 11, 440, 560, 1.2, 'ouchi', { to: 1, cl: 1, p: .6 }], ['배대뒤치기', 't', 10, 14, 560, 640, 1.2, 'tomoe', { to: -1, cl: 1, p: .52, kb: 10 }],
    ['수플렉스', 't', 18, 22, 660, 800, 1.1, 'suplex', { to: 3, cl: 1, p: .42 }], ['암 드래그', 't', 2, 8, 380, 460, 1.2, 'drag', { to: 5, cl: 1, p: .42 }], ['클린치', 't', 0, 6, 300, 380, 1.5, 'clinch', { to: 0, p: .78 }], ['밀치기', 't', 2, 8, 300, 420, 1.6, 'push', { to: -1, cl: 1, p: .9, kb: 9 }], ['난간 던지기', 't', 6, 18, 560, 700, 1.2, 'hurl', { to: -1, cl: 1, p: .55, kb: 13 }], ['플라잉 암바', 't', 4, 20, 620, 900, 1.3, 'flyarm', { to: 1, cl: 1, p: .4, bot: 1, sub: '암바' }],
    /* 위에서: at = 가능한 자세, r: 1 위 0 아래 2 둘 다 */
    ['파운딩', 'g', 8, 7, 360, 380, 0, 'gnp', { at: [1, 2, 3, 4, 5], r: 1 }], ['그라운드 엘보', 'g', 10, 9, 420, 440, 0, 'gelb', { at: [1, 2, 3, 4], r: 1 }], ['해머피스트', 'g', 6, 5, 280, 320, 0, 'gham', { at: [1, 2, 3, 4, 5], r: 1 }],
    ['니컷 패스', 'g', 0, 10, 700, 400, 0, 'pass', { at: [1, 2], r: 1, to: 3, p: .5 }], ['토리안도 패스', 'g', 0, 11, 620, 420, 0, 'pass', { at: [1], r: 1, to: 3, p: .46 }], ['스택 패스', 'g', 2, 12, 760, 420, 0, 'pass', { at: [1], r: 1, to: 3, p: .54 }], ['하프 패스', 'g', 0, 9, 640, 380, 0, 'pass', { at: [2], r: 1, to: 3, p: .56 }],
    ['마운트 타기', 'g', 0, 9, 640, 380, 0, 'pass', { at: [3, 2], r: 1, to: 4, p: .52 }], ['백 잡기', 'g', 0, 10, 700, 400, 0, 'pass', { at: [3, 4], r: 1, to: 5, p: .46 }], ['곁누르기', 'g', 3, 8, 600, 380, 0, 'kesa', { at: [3, 4], r: 1, to: 3, p: .7, tire: 22 }], ['떨어져 일어나기', 'g', 0, 6, 520, 300, 0, 'up', { at: [0, 1, 2, 3, 4, 5], r: 1, to: -1, p: .95 }],
    ['리어네이키드 초크', 'g', 0, 14, 720, 700, 0, 'rnc', { at: [5], r: 1, sub: 8.5, p: .6 }], ['트라이앵글 초크', 'g', 0, 14, 760, 700, 0, 'tri', { at: [1], r: 0, sub: 6.5, p: .48 }], ['암바', 'g', 0, 14, 700, 700, 0, 'arm', { at: [1, 4, 3], r: 2, sub: 7, p: .48, only: { 1: 0, 4: 1, 3: 1 } }], ['기무라', 'g', 0, 12, 700, 640, 0, 'kim', { at: [1, 2, 3], r: 2, sub: 5.5, p: .5 }], ['아메리카나', 'g', 0, 11, 680, 620, 0, 'kim', { at: [3, 4], r: 1, sub: 5.5, p: .52 }],
    ['깃초크', 'g', 0, 11, 700, 620, 0, 'collar', { at: [1, 4, 5], r: 2, sub: 5.5, p: .5, only: { 1: 0, 4: 1, 5: 1 } }], ['길로틴 초크', 'g', 0, 13, 640, 680, 0, 'guil', { at: [0, 1, 2], r: 2, sub: 7, p: .46, only: { 1: 0, 2: 0 } }], ['오모플라타', 'g', 0, 13, 800, 680, 0, 'omo', { at: [1], r: 0, sub: 5, p: .46 }], ['에제키엘 초크', 'g', 0, 11, 660, 620, 0, 'collar', { at: [1, 4], r: 1, sub: 5.5, p: .48 }], ['니바', 'g', 0, 14, 760, 760, 0, 'kbar', { at: [1, 2], r: 2, sub: 7, p: .42 }],
    ['힐훅', 'g', 0, 14, 740, 800, 0, 'kbar', { at: [1, 2], r: 2, sub: 8, p: .36 }], ['앵클락', 'g', 0, 11, 700, 700, 0, 'kbar', { at: [1], r: 1, sub: 5, p: .46 }], ['다스 초크', 'g', 0, 13, 720, 680, 0, 'guil', { at: [2, 3], r: 1, sub: 6.5, p: .44 }], ['암트라이앵글', 'g', 0, 13, 740, 680, 0, 'collar', { at: [3, 4], r: 1, sub: 6.5, p: .46 }], ['고고플라타', 'g', 0, 16, 840, 760, 0, 'tri', { at: [1], r: 0, sub: 7.5, p: .36 }],
    ['시저 스윕', 'g', 0, 10, 680, 420, 0, 'sweep', { at: [1], r: 0, to: 4, flip: 1, p: .46 }], ['버터플라이 스윕', 'g', 0, 11, 700, 420, 0, 'sweep', { at: [1, 2], r: 0, to: 3, flip: 1, p: .46 }], ['힙범프 스윕', 'g', 0, 10, 620, 420, 0, 'sweep', { at: [1], r: 0, to: 4, flip: 1, p: .42 }], ['우파', 'g', 0, 12, 620, 440, 0, 'upa', { at: [4], r: 0, to: 1, flip: 1, p: .44 }], ['새우 빼기', 'g', 0, 8, 560, 380, 0, 'shrimp', { at: [2, 3, 4, 5], r: 0, to: 1, p: .5 }], ['업킥', 'g', 9, 8, 420, 460, 0, 'upkick', { at: [1], r: 0, away: .3 }], ['기술적 일어서기', 'g', 0, 9, 640, 360, 0, 'up', { at: [1, 2, 5], r: 0, to: -1, p: .48 }],
    /* 방어: on = 버티는 ms, no = 막는 것 */
    ['가드', 'd', 0, 3, 0, 250, 0, 'guard', { on: 1000 }], ['패링', 'd', 0, 4, 0, 350, 0, 'parry', { on: 450 }], ['위빙', 'd', 0, 5, 0, 300, 0, 'weave', { on: 480 }], ['슬립', 'd', 0, 4, 0, 260, 0, 'slip', { on: 400 }], ['더킹', 'd', 0, 5, 0, 300, 0, 'duck', { on: 480 }], ['백스텝', 'd', 0, 5, 0, 300, 0, 'stepb', { on: 420, kb: 5 }], ['로우킥 체크', 'd', 0, 4, 0, 300, 0, 'check', { on: 650 }],
    ['스프롤', 'd', 0, 7, 0, 350, 0, 'sprawl', { on: 800 }], ['언더훅', 'd', 0, 5, 0, 300, 0, 'under', { on: 950 }], ['숄더 롤', 'd', 0, 4, 0, 280, 0, 'roll', { on: 620 }], ['카운터', 'd', 0, 8, 0, 550, 0, 'counter', { on: 420 }], ['페인트', 'd', 0, 3, 0, 200, 0, 'feint', { on: 260 }], ['숨 고르기', 'd', 0, 0, 0, 900, 0, 'breath', { on: 900 }], ['버티기', 'd', 0, 4, 0, 250, 0, 'base', { on: 950, g: 1 }],
    /* ---- 여러 무술에서 온 기술 40 ---- */
    ['곁차기', 'k', 11, 10, 400, 460, 2, 'mid', { h: 'B' }], ['는질러차기', 'k', 9, 9, 380, 440, 2.2, 'teep', { h: 'B', kb: 8 }], ['낚시걸이', 't', 6, 9, 400, 520, 1.6, 'hooktrip', { to: 1, p: .52 }], ['품밟기', 'd', 0, 5, 0, 260, 0, 'ginga', { on: 620, like: '위빙' }],
    ['돌개차기', 'k', 19, 17, 660, 760, 2.2, 'spinround', { h: 'H', kd: .35 }], ['나래차기', 'k', 15, 14, 540, 600, 2, 'double', { h: 'B', tire: 8 }], ['뒤후려차기', 'k', 17, 16, 640, 720, 2.1, 'spinheel', { h: 'H', kd: .3 }], ['540도 차기', 'k', 25, 26, 860, 980, 2.3, 'spin540', { h: 'H', kd: .5, go: .8 }],
    ['정권 지르기', 'p', 12, 10, 420, 460, 1.7, 'gyaku', { h: 'B', tire: 8 }], ['손날 치기', 'p', 11, 9, 380, 430, 1.45, 'chop', { h: 'H', kd: .1 }], ['등주먹', 'p', 8, 6, 290, 330, 1.6, 'backfist', { h: 'H' }], ['몸통 막고 지르기', 'd', 0, 7, 0, 480, 0, 'parry', { on: 460, like: '카운터' }],
    ['내려찍기 엘보', 'p', 14, 12, 480, 560, 1.15, 'downelbow', { h: 'H', cl: 1, fx: 'bleed' }], ['빰 클린치 니', 'k', 14, 12, 420, 500, 1.15, 'knee', { h: 'H', cl: 1, kd: .15 }], ['무릎 연타', 'k', 16, 16, 620, 660, 1.15, 'knees', { h: 'B', cl: 1, tire: 14 }],
    ['연환권', 'p', 13, 13, 520, 480, 1.4, 'chain', { h: 'H' }], ['촌경', 'p', 12, 14, 480, 620, 1.1, 'oneinch', { h: 'B', cl: 1, kb: 9 }], ['철산고', 'p', 15, 15, 560, 680, 1.5, 'shoulder', { h: 'B', go: .8, kb: 11 }], ['호조수', 'p', 9, 8, 340, 420, 1.4, 'scratch', { h: 'H', fx: 'bleed' }], ['취권', 'p', 13, 11, 560, 520, 1.6, 'drunk', { h: 'H', tricky: 1 }], ['흘려 막기', 'd', 0, 4, 0, 320, 0, 'parry', { on: 520, like: '패링' }],
    ['콤파수', 'k', 20, 18, 700, 820, 2.3, 'compasso', { h: 'H', kd: .4 }], ['아르마다', 'k', 16, 15, 620, 700, 2.1, 'spinheel', { h: 'H', kd: .25 }], ['하스테이라', 't', 7, 10, 440, 560, 1.9, 'sweeplow', { to: 1, p: .54 }], ['징가', 'd', 0, 5, 0, 260, 0, 'ginga', { on: 600, like: '더킹' }],
    ['들배지기', 't', 15, 18, 600, 720, 1.15, 'lift', { to: 3, cl: 1, p: .5 }], ['뒤집기', 't', 17, 20, 640, 780, 1.15, 'suplex', { to: 4, cl: 1, p: .44 }], ['앞무릎치기', 't', 7, 9, 380, 500, 1.4, 'ankle', { to: 1, p: .54 }], ['호미걸이', 't', 9, 12, 460, 580, 1.2, 'osoto', { to: 3, cl: 1, p: .54 }],
    ['가위치기', 't', 10, 20, 640, 900, 1.6, 'flyarm', { to: 1, p: .42, bot: 1, sub: '니바' }], ['굴러 니바', 't', 4, 16, 600, 860, 1.8, 'shoot', { to: 1, p: .42, bot: 1, sub: '니바' }],
    ['사방 던지기', 't', 11, 13, 480, 600, 1.2, 'wrist', { to: 3, cl: 1, p: .54 }], ['손목 꺾어 던지기', 't', 10, 11, 440, 560, 1.3, 'wrist', { to: -1, p: .5, kb: 7 }], ['되돌려 던지기', 'd', 0, 8, 0, 560, 0, 'counter', { on: 460, like: '되치기' }],
    ['저먼 수플렉스', 't', 21, 24, 700, 860, 1.1, 'suplex', { to: 3, cl: 1, p: .4 }], ['파이어맨 캐리', 't', 13, 16, 580, 700, 1.3, 'seoi', { to: 3, p: .46 }], ['가츠 렌치', 'g', 9, 11, 620, 460, 0, 'kesa', { at: [3, 5], r: 1, to: 3, p: .6, tire: 10 }],
    ['손바닥 밀기', 't', 6, 10, 420, 440, 1.6, 'palms', { to: -1, p: .85, kb: 9 }], ['스모 돌진', 't', 8, 14, 540, 680, 2.4, 'shoulder', { to: -1, go: 1.2, p: .66, kb: 12 }], ['목젖 치기', 'p', 10, 12, 380, 520, 1.45, 'poke', { h: 'H', tire: 22 }],
  ];
  const AR = { 복싱: ['잽', '원투', '크로스', '훅', '어퍼컷', '오버핸드', '바디샷', '더블 잽', '잽 훅', '원투 훅', '패링', '위빙', '슬립', '더킹', '숄더 롤', '카운터', '페인트'], 무에타이: ['엘보', '스피닝 엘보', '로우킥', '카프킥', '안쪽 로우킥', '미들킥', '하이킥', '딥킥', '물음표 킥', '니킥', '플라잉 니', '로우킥 체크', '클린치', '내려찍기 엘보', '빰 클린치 니', '무릎 연타'], 태권도: ['앞차기', '사이드킥', '뒤차기', '뒤돌려차기', '찍어 차기', '돌개차기', '나래차기', '뒤후려차기', '540도 차기'], 택견: ['곁차기', '는질러차기', '낚시걸이', '품밟기'], 가라테: ['정권 지르기', '손날 치기', '등주먹', '몸통 막고 지르기', '백스핀 블로'], 쿵푸: ['연환권', '촌경', '철산고', '호조수', '취권', '흘려 막기'], 카포에라: ['콤파수', '아르마다', '하스테이라', '징가'], 유도: ['업어치기', '빗당겨치기', '허벅다리걸기', '밭다리걸기', '안다리걸기', '배대뒤치기', '곁누르기', '암트라이앵글'], 씨름: ['들배지기', '뒤집기', '앞무릎치기', '호미걸이'], 레슬링: ['더블렉', '싱글렉', '앵클픽', '바디락', '수플렉스', '저먼 수플렉스', '파이어맨 캐리', '가츠 렌치', '스프롤', '언더훅'], 주짓수: ['암 드래그', '플라잉 암바', '니컷 패스', '토리안도 패스', '스택 패스', '하프 패스', '마운트 타기', '백 잡기', '리어네이키드 초크', '트라이앵글 초크', '암바', '기무라', '아메리카나', '깃초크', '길로틴 초크', '오모플라타', '에제키엘 초크', '다스 초크', '고고플라타', '시저 스윕', '버터플라이 스윕', '힙범프 스윕', '우파', '새우 빼기', '기술적 일어서기', '업킥'], 삼보: ['가위치기', '굴러 니바', '니바', '힐훅', '앵클락'], 합기도: ['사방 던지기', '손목 꺾어 던지기', '되돌려 던지기'], 스모: ['손바닥 밀기', '스모 돌진'], MMA: ['슈퍼맨 펀치', '오블리크 킥', '파운딩', '그라운드 엘보', '해머피스트', '떨어져 일어나기', '가드', '백스텝', '숨 고르기', '버티기'] }, art = Mv.map((m) => Object.keys(AR).find((k) => AR[k].includes(m[0])) || '막싸움');
  /* 밸런스: 치명타가 생긴 만큼 기본 데미지를 낮추고, 약한 무술은 조금 올린다 */
  const TU = { 앞차기: [1.15, .9], 사이드킥: [1.12, .9], 뒤차기: [1.08, .9], 뒤돌려차기: [1.05, .9], '찍어 차기': [1.12, .9], 돌개차기: [1.05, .9], 나래차기: [1.15, .88], 뒤후려차기: [1.1, .9], '540도 차기': [1.05, .92], 로우킥: [1.12, 1], 카프킥: [1.12, 1], '안쪽 로우킥': [1.1, 1], 훅: [1.08, 1], 바디샷: [1.15, 1], 딥킥: [1.12, 1], 곁차기: [1.12, 1], 무릎연타: [1.1, 1], 박치기: [.85, 1.05], 하이킥: [.94, 1.04], '내려찍기 엘보': [.92, 1], '손날 치기': [.92, 1], 파운딩: [.9, 1] }, SP = { 니바: .07, 힐훅: .08, 앵클락: .08, 가위치기: .08, '굴러 니바': .08 };
  for (const m of Mv) { const t = TU[m[0]] || [1, 1]; if (m[2]) m[2] = Math.max(2, Math.round(m[2] * DMG * t[0])); if (m[4]) m[4] = Math.round(m[4] * t[1] / 10) * 10; if (SP[m[0]]) m[8].p += SP[m[0]]; }
  /* 급소: [자리, 거기 맞을 확률, 데미지 배, 그때 즉사 확률] */
  const VT = { '눈 찌르기': ['눈', .45, 2.1, 0], '눈 가격': ['눈', .35, 2, 0], '목젖 치기': ['목젖', .4, 2.1, .105], '고환 차기': ['낭심', .5, 2.1, .042], '손날 치기': ['목', .25, 2, .084], '스피닝 엘보': ['관자놀이', .25, 2, .112], '내려찍기 엘보': ['정수리', .25, 1.9, .084], 뒤돌려차기: ['관자놀이', .22, 2, .14], 하이킥: ['목', .2, 2, .126], 콤파수: ['관자놀이', .2, 2, .126], '540도 차기': ['턱', .22, 2, .175], '플라잉 니': ['턱', .25, 2, .126], 박치기: ['인중', .25, 1.8, .028], 등주먹: ['인중', .2, 1.8, .021], 촌경: ['명치', .25, 1.8, .021], '정권 지르기': ['명치', .3, 1.9, .028], 뒤차기: ['명치', .25, 1.8, .042], 니킥: ['명치', .25, 1.7, .014], '백스핀 블로': ['관자놀이', .22, 1.9, .084], 어퍼컷: ['턱', .25, 1.9, .042], 오버핸드: ['관자놀이', .2, 1.9, .056], 호조수: ['목', .2, 1.9, .035], '찍어 차기': ['정수리', .2, 1.9, .07], 돌개차기: ['턱', .2, 1.9, .098], '그라운드 엘보': ['관자놀이', .16, 1.9, .042], 해머피스트: ['인중', .15, 1.8, .021] };
  const ix = {}; Mv.forEach((m, i) => { ix[m[0]] = i; }); const cl = (v, a, b) => Math.max(a, Math.min(b, v));
  /* 지금 자세에서 쓸 수 있나. pos: -1 서 있음, 0~5 엉킴 */
  const can = (i, pos, top, down) => { const m = Mv[i]; if (!m) return false; const o = m[8]; if (m[1] === 'd') return o.g ? pos > 0 : pos < 0 || pos === 0 && ['가드', '언더훅', '숨 고르기', '되돌려 던지기'].includes(m[0]); if (m[1] === 'g') { if (pos < 0) return false; if (!o.at.includes(pos)) return false; if (pos === 0) return true; if (o.only && o.only[pos] !== undefined) return o.only[pos] === (top ? 1 : 0); return o.r === 2 || o.r === (top ? 1 : 0); } if (pos < 0) return true; return pos === 0 && !!o.cl; };
  /* 한 판. h.pos(id) → [x, y, z], h.send(배열), h.now() , h.rnd() */
  /* 누운 사람한테 닿는 발: 밟기, 아래로 찍기, 낮은 차기뿐이다. 나머지 발은 위로 지나간다 */
  const LOWK = ['low', 'calf', 'inlow', 'oblique', 'stomp', 'axe'], low = (i) => Mv[i][1] === 'k' && LOWK.includes(Mv[i][7]), lying = (q, now) => q.g ? q.g.pos > 0 : q.down > now;
  const HF = 3.2;
  class Match {
    constructor(id, A, B, bet, h, sec) { this.id = id; this.T = [A, B]; this.bet = bet; this.h = h; this.F = new Map(); this.end = 0; this.t0 = h.now() + 4000; this.t1 = this.t0 + sec * 1000; this.lt = 0; this.ls = 0; A.forEach((i) => this.add(i, 0)); B.forEach((i) => this.add(i, 1)); this.t = h.now(); }
    add(i, t) { this.F.set(i, { id: i, t, hp: 100, st: 100, leg: 0, eye: 0, stun: 0, down: 0, cd: 0, d: -1, dT: 0, dS: 0, act: null, g: null, ko: 0, arm: 0, cnt: 0, fb: 0, far: 0, tap: 0, hy: [], bl: 0, fn: 0, out: 0, oT: 1, fc: 0, fr: 0, tr: null }); }
    /* 기절: 머리를 많이 맞으면 게이지가 찬다. 다 차면 정신을 잃고, 마구 누르면 빨리 깬다 */
    fa(b, n, f, now) { if (b.ko || b.out > now || n <= 0 || this.end) return; b.fn += n * (b.fr > now ? .45 : 1); if (b.fn < 100) return; if (b.tr && b.tr.ir && !b.fc) { b.fc = 1; b.fn = 35; b.fr = now + 6000; return; } b.oT = 4200 + Math.min(3, b.fc) * 700; b.fc++; b.fn = 0; b.act = null; b.d = -1; b.dT = 0; b.out = b.stun = now + b.oT; if (!b.g) b.down = b.out; this.s(['o', b.id, b.oT, f ? f.id : 0]); }
    wake(b, now) { b.out = 0; b.fn = 0; b.fr = now + 9000; b.stun = now + 250; if (!b.g) b.down = now; b.st = Math.max(b.st, 50); this.s(['o', b.id, 0, 0]); }
    s(a) { this.h.send(['Y', ...a]); }
    foes(f) { return [...this.F.values()].filter((q) => q.t !== f.t && !q.ko); }
    /* 오래 끌수록 더 아프다: 3분부터 */ heat(now) { return 1 + Math.max(0, (now - this.t0) / 1000 - 180) / 120; }
    dist(a, b) { const p = this.h.pos(a.id), q = this.h.pos(b.id); return !p || !q || Math.abs(p[1] - q[1]) > 2 ? 99 : Math.hypot(p[0] - q[0], p[2] - q[2]); }
    near(f, R) { let b = null, bd = R; for (const q of this.foes(f)) { const d = this.dist(f, q); if (d < bd) { bd = d; b = q; } } return b; }
    pos(f) { return f.g ? f.g.pos : -1; } top(f) { return !!f.g && f.g.a === f; }
    /* 기술 쓰기 */
    act(id, i, tg) { const now = this.h.now(), f = this.F.get(id); let m = Mv[i]; if (!f || !m || this.end || now < this.t0 || f.ko || f.cd > now || f.stun > now || f.act) return 'wait'; const pos = this.pos(f); if (f.g && f.g.sub) return 'sub';
      const e = f.g ? (this.top(f) ? f.g.b : f.g.a) : (() => { const q = this.F.get(tg); return q && q.t !== f.t && !q.ko ? q : this.near(f, 6); })();
      /* 상대가 누워 있으면 주먹은 저절로 파운딩이 된다. 남과 엉켜 누운 사람은 밟는다 */ if (!f.g && e && m[1] === 'p' && lying(e, now) && this.dist(f, e) < 2.4) { i = ix[e.g ? '발 밟기' : '파운딩']; m = Mv[i]; } const o = m[8];
      const jump = m[0] === '파운딩' && !f.g && e && e.down > now && !e.g && this.dist(f, e) < 2.2; if (!jump && !can(i, pos, this.top(f))) return 'pos'; if (f.st < m[3] * .7) return 'tired'; if (f.down > now) return 'wait'; if (f.fight) return 'wait';
      f.st = Math.max(0, f.st - m[3]);
      if (m[1] === 'd') { f.d = i; f.dS = now; f.dT = now + o.on; f.cd = now + o.on * .55 + m[5]; if (m[0] === '페인트') f.fb = now + 1100; this.s(['m', id, i, 0, o.on]); return 'ok'; }
      const w = Math.round(m[4] * (f.tr ? (m[1] === 'k' ? f.tr.kk : 1) * (f.tr.wd || 1) : 1)); f.act = { i, t: now + w, e: e ? e.id : 0, jump }; f.cd = now + w + m[5]; f.d = -1; f.dT = 0; this.s(['m', id, i, e ? e.id : 0, w]); return 'ok'; }
    dn(q, now, ...n) { return q.dT > now && q.d >= 0 && (n.includes(Mv[q.d][0]) || n.includes(Mv[q.d][8].like)); }
    link(a, b, pos) { const p = this.h.pos(b.id) || [0, 0, 0], q = this.h.pos(a.id) || p, w = Math.atan2(p[0] - q[0], p[2] - q[2]); for (const f of [a, b]) { f.act = null; f.d = -1; f.dT = 0; f.down = 0; } const g = a.g && a.g === b.g ? a.g : { x: p[0], z: p[2], w }; g.a = a; g.b = b; g.pos = pos; g.sub = null; a.g = b.g = g; const now = this.h.now(); a.cd = Math.max(a.cd, now + 350); b.cd = Math.max(b.cd, now + 500); this.s(['p', a.id, b.id, pos, r2(g.x), r2(g.z), r2(g.w)]); }
    free(f) { const g = f.g; if (!g) return; g.a.g = g.b.g = null; g.sub = null; for (const q of [g.a, g.b]) if (q.out) q.down = q.out; this.s(['p', g.a.id, g.b.id, -1]); }
    /* 맞음. res 1 맞음 2 막음 3 피함 4 반격 5 쓰러짐 6 넘어감 7 방어됨 */
    out(a, b, i, res, dmg, kb, c) { this.s(['h', a.id, b.id, i, res, Math.round(dmg), kb || 0, c || 0]); }
    /* 난이도와 특징 */ trm(f, b) { const X = f.tr, Y = b.tr; return (X ? X.at * (X.rg && f.hp < 50 ? 1.3 : 1) : 1) * (Y ? Y.df : 1); }
    /* 치명타와 급소: [배, 종류] 1 치명타 2 급소 3 즉사 */ crit(f, b, m, o, now) { if (f.tr && f.tr.nc) return [1, 0]; const R = this.h.rnd, v = VT[m[0]]; if (v && R() < v[1]) return R() < v[3] ? [1, 3] : [v[2], 2]; const p = o.h === 'B' ? .1 : o.h === 'L' ? .08 : .18, up = (f.cnt > now ? .12 : 0) + (b.stun > now || b.down > now ? .08 : 0); return R() < p + up ? [o.h === 'B' ? 1.5 : o.h === 'L' ? 1.4 : 2.3, 1] : [1, 0]; }
    /* 주먹길에 서 있는 사람: 우리 편이라도 먼저 닿으면 맞는다 */ path(f, t, m) { const p = this.h.pos(f.id), q = this.h.pos(t.id); if (!p || !q) return t; const dx = q[0] - p[0], dz = q[2] - p[2], D = Math.hypot(dx, dz) || 1, w = /spin|high|mid|compasso|hook|round|chop|over|side|double/.test(m[7]) ? .5 : .32, max = Math.max(D <= m[6] + .35 ? D : 0, m[6]) - .05; let b = null, bd = 1e9; for (const o of this.F.values()) { if (o === f || o.ko || o.g && o !== t) continue; const z = this.h.pos(o.id); if (!z || Math.abs(z[1] - p[1]) > 1.2) continue; const x = z[0] - p[0], y = z[2] - p[2], a = (x * dx + y * dz) / D, l = Math.abs(x * dz - y * dx) / D; if (a < .15 || a > max || l > w) continue; if (a < bd) { bd = a; b = o; } } return b || t; }
    dmg(b, n, by, why) { b.hp = Math.max(0, b.hp - n); if (b.hp <= 0 && !b.ko) this.kill(b, why || 'ko', by); }
    kill(f, why, by) { if (f.ko) return; f.ko = 1; this.free(f); f.act = null; this.s(['k', f.id, why, by ? by.id : 0]); this.chk(); }
    chk() { if (this.end) return; const L = [0, 1].map((t) => [...this.F.values()].filter((f) => f.t === t && !f.ko).length); if (!L[0] || !L[1]) this.fin(L[0] ? 0 : L[1] ? 1 : 2, 'ko'); }
    fin(w, why) { if (this.end) return; this.end = this.h.now(); for (const f of this.F.values()) this.free(f); this.win = w; this.s(['e', this.id, w, why, w === 2 ? this.bet : this.bet * 2]); if (this.h.done) this.h.done(this); }
    hit(f, now) { const { i, e, jump } = f.act, m = Mv[i], o = m[8]; let b = this.F.get(e); f.act = null; if (!b || f.ko) return; if (!f.g && !jump && this.F.size > 2 && 'pk'.includes(m[1])) { const q = this.path(f, b, m); if (q === b || !lying(q, now) || low(i)) b = q; } if (b.ko) return; const R = this.h.rnd; let pw = (.6 + .4 * f.st / 100) * (f.arm && m[1] === 'p' ? .7 : 1) * this.heat(now) * (f.fb > now ? 1.3 : 1) * (f.cnt > now ? 1.5 : 1) * (b.out ? 1.15 : 1) * this.trm(f, b), fb = f.fb > now && b.dS < now - 150; if (f.fb > now) f.fb = 0;
      if (f.g) { if (f.g !== b.g) return; return this.ghit(f, b, i, m, o, pw, now); } if (b.g) { if (this.dist(f, b) < m[6] + .8 && 'pk'.includes(m[1]) && (!lying(b, now) || low(i))) { this.out(f, b, i, 1, m[2] * .6 * pw); this.dmg(b, m[2] * .6 * pw, f); } else this.out(f, b, i, 0, 0); return; }
      if (jump) { if (b.down > now && this.dist(f, b) < 2.6) { this.out(f, b, i, 1, 6); this.link(f, b, R() < .5 ? 4 : 1); this.dmg(b, 6, f); } else this.out(f, b, i, 0, 0); return; }
      const X = f.tr, Y = b.tr, d = this.dist(f, b); if (d > m[6] + (o.go || 0) * .5 + .35 || b.down > now && m[1] !== 't' && !low(i)) { this.out(f, b, i, 0, 0); return; }
      if (m[1] === 't') return this.throwIt(f, b, i, m, o, now, fb);
      const T1 = (...n) => !fb && this.dn(b, now, ...n); if (o.tricky && this.dn(b, now, '가드') && R() < .5) b.dT = 0;
      if (T1('카운터') && m[1] === 'p') { this.out(f, b, i, 4, 0); this.out(b, f, ix['크로스'], 1, 13); f.stun = now + 700; this.dmg(f, 13, b); return; }
      if (T1('되치기') && m[1] === 'p' && b.st > 5) { this.out(f, b, i, 4, 0); this.out(b, f, ix['사방 던지기'], 6, 9); this.dmg(f, 9, b); if (!f.ko) this.link(b, f, 3); return; }
      if (T1('패링') && m[1] === 'p') { this.out(f, b, i, 3, 0); f.stun = now + 420; b.cnt = now + 1000; return; } if (T1('위빙', '슬립', '더킹') && o.h === 'H') { this.out(f, b, i, 3, 0); b.cnt = now + 1000; return; } if (T1('백스텝')) { this.out(f, b, i, 3, 0); return; }
      if (T1('로우킥 체크') && o.h === 'L') { this.out(f, b, i, 4, 0); this.dmg(f, 5, b); f.leg = Math.min(100, f.leg + 12); f.stun = now + 300; return; }
      let n = m[2] * pw * (this.dn(b, now, '숨 고르기') ? 1.3 : 1), res = 1, kb = o.kb || 0; if (T1('가드') && o.h !== 'L') { n *= .25; res = 2; b.st = Math.max(0, b.st - n * 1.5); kb *= .6; } else if (T1('숄더 롤') && m[1] === 'p') { n *= .15; res = 2; b.cnt = now + 700; kb = 0; }
      let cr = [1, 0]; if (res === 1) { cr = this.crit(f, b, m, o, now); n *= cr[0]; if (cr[1] === 3) { this.out(f, b, i, 1, b.hp, 0, 3); f.cnt = 0; this.dmg(b, 999, f, 'vit:' + i); return; } }
      if (res === 1) { b.act = null; b.stun = Math.max(b.stun, now + (o.st || 180 + n * 12)); if (o.tire) b.st = Math.max(0, b.st - o.tire); if (o.fx === 'eye') b.eye = now + 3500; if (o.fx === 'bleed') b.bl = now + 6000; if (o.fx && o.fx.startsWith('leg')) b.leg = Math.min(100, b.leg + (o.fx === 'leg2' ? 18 : 12)); if (o.self) this.dmg(f, o.self, b);
        if (o.kd && R() < o.kd * (b.hp < 40 ? 2 : 1) * (f.cnt > now ? 1.6 : 1) && b.hp - n > 0 && !(Y && Y.ir)) { res = 5; b.down = Math.max(b.out, now + 2000); b.stun = b.down; } else if (b.leg >= 70 && o.h === 'L' && R() < .4) { res = 5; b.down = Math.max(b.out, now + 1500); b.stun = b.down; } if (X && X.bl && R() < X.bl) b.bl = now + 5000; }
      f.cnt = 0; this.out(f, b, i, res, n, kb, cr[1]); if (kb) this.shove(b, f, now); this.dmg(b, n, f); this.fa(b, res === 2 ? n * .6 : n * (o.h === 'H' ? HF : .5) + (cr[1] ? o.h === 'H' ? 12 : 5 : 0), f, now); }
    shove(b, f, now) { b.shT = now; b.shB = f.id; }
    throwIt(f, b, i, m, o, now, fb) { const R = this.h.rnd, dn = b.down > now, st = (f.st - b.st) / 260 + (100 - b.hp) / 500, cg = f.g ? .15 : 0; let p = (o.p || .5) + st + cg + (b.leg / 400) + (b.stun > now ? .25 : 0); if (!fb && !dn) { if (this.dn(b, now, '스프롤') && ['shoot', 'shoot1', 'ankle', 'sweeplow', 'hooktrip'].includes(m[7])) { this.out(f, b, i, 7, 0); f.stun = now + 700; f.st = Math.max(0, f.st - 10); b.cnt = now + 1200; return; } if (this.dn(b, now, '언더훅')) p -= .5; if (this.dn(b, now, '되치기') && R() < .75) { this.out(f, b, i, 7, 0); this.out(b, f, ix['사방 던지기'], 6, 9); this.dmg(f, 9, b); if (!f.ko) { if (f.g) this.free(f); this.link(b, f, 3); } return; } if (this.dn(b, now, '백스텝') && !f.g) p = 0; if (b.act && Mv[b.act.i][1] === 'k') p += .2; } if (dn) p = 1;
      if (R() > p) { this.out(f, b, i, 7, 0); f.stun = now + 250; return; } const was = f.g; if (o.to === -1) { this.free(f); b.act = null; b.stun = Math.max(b.out, now + 500); const q2 = m[2] * this.trm(f, b); this.out(f, b, i, 6, q2, o.kb); this.shove(b, f, now); this.dmg(b, q2, f); return; }
      const q3 = m[2] * this.trm(f, b); this.out(f, b, i, 6, q3); this.dmg(b, q3, f); if (b.ko) return; if (o.to > 0) this.fa(b, q3 * 1.3, f, now); if (was) { was.a.g = was.b.g = null; } if (o.bot) this.link(b, f, 1); else this.link(f, b, dn && o.to > 0 ? Math.max(3, o.to) : o.to); if (o.sub) this.subGo(f, b, ix[o.sub], 38, now); }
    subGo(f, b, i, p, now) { f.g.sub = { by: f, i, p, t: now, sp: Mv[i][8].sub }; f.tap = b.tap = 0; this.s(['b', f.id, b.id, i, p]); }
    /* 엉킨 상태에서 */
    ghit(f, b, i, m, o, pw, now) { const R = this.h.rnd, base = this.dn(b, now, '버티기'), pos = f.g.pos; if (m[1] === 't') return this.throwIt(f, b, i, m, o, now, false); if (m[1] !== 'g') { let n = m[2] * pw, res = 1; if (this.dn(b, now, '가드')) { n *= .3; res = 2; } if (o.fx === 'eye' && res === 1) b.eye = now + 3000; if (o.st && res === 1) b.stun = now + o.st; if (o.tire && res === 1) b.st = Math.max(0, b.st - o.tire); const c = res === 1 ? this.crit(f, b, m, o, now) : [1, 0]; if (c[1] === 3) { this.out(f, b, i, 1, b.hp, 0, 3); return this.dmg(b, 999, f, 'vit:' + i); } n *= c[0]; this.out(f, b, i, res, n, 0, c[1]); this.dmg(b, n, f); return this.fa(b, n * (o.h === 'H' ? HF : .5) * (res === 2 ? .5 : 1), f, now); }
      if (m[2] && !o.to) { let n = m[2] * pw * [1, .8, .9, 1, 1.25, 1.1][pos], res = 1; let c = [1, 0]; if (base) { n *= .4; res = 2; } else c = this.crit(f, b, m, { h: 'H' }, now); if (c[1] === 3) { this.out(f, b, i, 1, b.hp, 0, 3); return this.dmg(b, 999, f, 'vit:' + i); } n *= c[0]; this.out(f, b, i, res, n, 0, c[1]); this.dmg(b, n, f); this.fa(b, n * HF * .9 + (c[1] ? 8 : 0), f, now); if (o.away && !b.ko && R() < o.away) this.free(f); return; }
      let p = o.p + (f.st - b.st) / 240 + (100 - b.hp) / 600 - (base ? .38 : 0); if (b.stun > now) p += .2; if (R() > p) { this.out(f, b, i, 7, 0); f.st = Math.max(0, f.st - 3); return; }
      if (o.sub) { this.out(f, b, i, 6, 0); return this.subGo(f, b, i, 40, now); } this.out(f, b, i, 6, m[2]); if (m[2]) this.dmg(b, m[2], f); if (b.ko || f.ko || !f.g) return; if (o.tire) b.st = Math.max(0, b.st - o.tire); if (o.to === -1) return this.free(f); if (o.flip) this.link(f, b, o.to); else this.top(f) ? this.link(f, b, o.to) : this.link(b, f, o.to); }
    /* 연타: 조이기와 빠져나오기 */
    tap(id, n) { const f = this.F.get(id); if (f && f.out && !f.ko) { f.out -= cl(n | 0, 0, 3) * 120; f.stun = f.out; if (!f.g) f.down = f.out; return; } if (!f || !f.g || !f.g.sub) return; f.tap = Math.min(4, f.tap + cl(n | 0, 0, 3)); }
    quit(id) { const f = this.F.get(id); if (f && !f.ko && !this.end) this.kill(f, 'quit'); }
    /* 높이가 갑자기 떨어지면 장외 */
    moved(id, y) { const f = this.F.get(id), now = this.h.now(); if (!f || f.ko || this.end || now < this.t0) return; f.hy.push([now, y]); while (f.hy.length && now - f.hy[0][0] > 1700) f.hy.shift(); if (Math.max(...f.hy.map((q) => q[1])) - y > 3.6) { const by = f.shT && now - f.shT < 5000 ? this.F.get(f.shB) : null; this.kill(f, by ? 'fall' : 'jump', by); } }
    tick() { const now = this.h.now(), dt = Math.min(.5, (now - this.t) / 1000); this.t = now; if (this.end) return; if (now < this.t0) return;
      for (const f of this.F.values()) { if (f.ko) continue; f.st = Math.min(100, f.st + dt * (this.dn(f, now, '숨 고르기') ? 30 : f.g ? 4 : 7.5)); if (f.bl > now) this.dmg(f, dt * .8, null, 'ko'); if (f.ko) continue; if (f.out && f.out <= now) this.wake(f, now); if (!f.out && f.fn > 0) f.fn = Math.max(0, f.fn - dt * 2); if (f.act && f.act.t <= now) this.hit(f, now); if (this.end) return;
        const g = f.g; if (g && g.a === f) { if (g.pos === 4 || g.pos === 3) g.b.st = Math.max(0, g.b.st - dt * 2.5); const s = g.sub; if (s) { const a = s.by, b = a === g.a ? g.b : g.a; s.p += dt * s.sp * (a.tr ? a.tr.sb : 1) * (b.out ? 1.25 : 1) * (.5 + a.st / 200) * (1.3 - b.st / 250); if (now - (s.k || 0) > 240) { s.k = now; s.p += a.tap * 1.9 * (.6 + a.st / 250) - b.tap * 2.1 * (.6 + b.st / 250); a.st = Math.max(0, a.st - a.tap * .7 - .6); b.st = Math.max(0, b.st - b.tap * .6); a.tap = b.tap = 0; this.s(['b', a.id, b.id, s.i, Math.round(cl(s.p, 0, 100))]); if (s.p >= 100) { const jn = ['arm', 'kim', 'omo', 'kbar'].includes(Mv[s.i][7]); if (!jn) this.kill(b, 'sub:' + s.i, a); else { this.s(['j', b.id, a.id, s.i]); if (Mv[s.i][7] === 'kbar') b.leg = 100; else b.arm = 1; this.free(a); b.stun = now + 1100; a.cd = now + 700; this.dmg(b, 42 * this.trm(a, b), a, 'brk:' + s.i); } if (this.end) return; } else if (s.p <= 0 || now - s.t > 9000) { g.sub = null; a.cd = now + 900; this.s(['b', a.id, b.id, s.i, -1]); const r = this.h.rnd(); if (r < .35) this.link(b, a, 1); else if (r < .6) this.free(a); } } } }
        const e = this.foes(f); if (!e.length) continue; if (Math.min(...e.map((q) => this.dist(f, q))) > 45) { f.far += dt; if (f.far > 15 && this.h.pos(f.id)) { this.kill(f, 'far'); if (this.end) return; } } else f.far = 0; }
      if (now >= this.t1) return this.fin(2, 'time');
      if (now - this.ls > 250) { this.ls = now; this.s(['s', this.id, [...this.F.values()].map((f) => [f.id, Math.round(f.hp), Math.round(f.st), (f.stun > now ? 1 : 0) | (f.eye > now ? 2 : 0) | (f.down > now ? 4 : 0) | (f.ko ? 8 : 0) | (f.bl > now ? 16 : 0) | (f.out > now ? 32 : 0), Math.round(f.leg), Math.round(f.out > now ? (f.out - now) / f.oT * 100 : cl(f.fn, 0, 100))]), Math.round((now - this.t0) / 1000)]); } }
  }
  /* 봇이 기술을 고르는 머리. lv 0 쉬움 1 보통 2 어려움. edge: 상대 뒤가 난간인가 */
  function think(m, f, b, d, lv, ar, edge) { const AS = Array.isArray(ar) ? ar : [ar]; const R = Math.random, now = m.h.now(), pos = m.pos(f), top = m.top(f), S2 = [], T0 = [1.5, .75, .45][lv]; if (pos < 0 && b.down > now && d < 2) return R() < .75 ? ix['파운딩'] : -1; if (f.st < (lv ? 26 : 14) && pos < 0 && !(b.stun > now) && !(b.hp < 18)) return R() < .7 && d > 1.5 ? ix['숨 고르기'] : -1;
    Mv.forEach((q, i) => { const o = q[8]; if (q[1] === 'd' && q[0] !== '버티기') return; if (q[1] === 'd' && (top || R() < .8)) return; if (!can(i, pos, top) || f.st < q[3]) return; if (pos < 0 && q[1] === 'k' && lying(b, now) && !low(i)) return; if (pos < 0 && (d > q[6] + (o.go || 0) * .5 + .15 || o.cl && d > 1.15)) return; if (q[0] === '떨어져 일어나기') { if (f.st > 25 || R() < .8) return; }
      const T1 = (q[4] + q[5]) / 1000, v = VT[q[0]]; let s = q[2] * (1 + (o.h === 'H' ? .23 : .05) + (v ? v[1] * (v[2] - 1) + v[1] * v[3] * 2 : 0)) / (.45 + T1); if (o.kd) s *= 1 + o.kd * .6;
      if (q[1] === 't' && o.to !== undefined) s += (o.p + (f.st - b.st) / 220 + (b.stun > now ? .3 : 0)) * [6, 7, 8, 12, 14, 12][Math.max(0, o.to)] * .9; if (q[1] === 'g') { if (o.sub) s = (4 + (100 - b.st) * .13 + (b.stun > now ? 4 : 0)) * (o.p + .3); else if (o.to !== undefined && !q[2]) s = (o.p + (f.st - b.st) / 240) * (top ? [0, 0, 0, 13, pos === 4 ? 0 : 16, 12][Math.max(0, o.to)] : 17); }
      if (lv) { if (b.leg > 35 && o.h === 'L') s *= 1.5; if (b.stun > now) s *= q[4] < 600 ? 1.35 : 1; else if (q[4] > 560 && f.cnt < now) s *= .75; if (f.cnt > now) s *= 1 + q[2] / 25; if (b.hp <= q[2] * 1.1) s *= 1.6; if (edge && o.kb >= 6) s *= 3; s *= .55 + .45 * Math.min(1, (f.st - q[3]) / 45); if (o.tire && b.st < 50) s *= 1.2; }
      s *= AS.includes(art[i]) ? 2.5 : .9; S2.push([i, Math.max(.1, s)]); }); if (!S2.length) return -1; const mx = Math.max(...S2.map((x) => x[1])); let sum = 0; for (const x of S2) sum += x[2] = Math.pow(x[1] / mx, 1.6 / T0); let u = R() * sum; for (const x of S2) if ((u -= x[2]) <= 0) return x[0]; return S2[0][0]; }
  const r2 = (v) => Math.round(v * 100) / 100;
  return { low, M: Mv, VT, think, ix, can, POS, Match, art, arts: [...Object.keys(AR), '막싸움'] };
})();

export class Room2 extends DurableObject {
  rate = new Map();
  constructor(ctx, env) { super(ctx, env); ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong')); }
  live(tag) { return this.ctx.getWebSockets(tag).filter((w) => w.readyState === 1); }
  host() { return this.live('h')[0]; }
  reject(code, why) { const [c, s] = Object.values(new WebSocketPair()); s.accept(); s.close(code, why); return new Response(null, { status: 101, webSocket: c }); }

  /* ---- 관리자 ---- 방장보다 위. 표에 관리자 도장이 찍힌 연결만 할 수 있고, 관리자에게는 아무도 못 한다 */
  tell(w, d) { try { w.send(w.deserializeAttachment().r === 'p' ? JSON.stringify(['A', ...d]) : '#A ' + JSON.stringify(d)); } catch {} }
  crowd() { return [...this.live('h'), ...this.live('g'), ...this.live('p')]; }
  sid(a) { return a.r === 'h' ? 'h' : a.id; }
  /* 직위: 관리자 > 방장 > 부방장. 부방장은 방장이 없을 때만 힘이 있다. 전부 여기서 확인한다 */
  hAt = 0;
  away() { return !this.host() || this.hAt > 0 && Date.now() - this.hAt > 8000; }
  rank(a) { return a.adm ? 3 : a.r === 'h' ? 2 : a.r === 'g' && a.dep ? 1 : 0; }
  can(a) { const k = this.rank(a); return k === 1 ? (this.away() ? 1 : 0) : k; }
  ranks() { const L = [...this.live('h'), ...this.live('g')], A = L.map((w) => w.deserializeAttachment()), s = A.filter((a) => a.adm).map((a) => this.sid(a)), d = A.find((a) => a.r === 'g' && a.dep); L.forEach((w, i) => this.tell(w, ['adm', s, A[i].adm, d ? d.id : '', this.rank(A[i])])); }
  roll(ws) { this.tell(ws, ['list', this.crowd().map((w) => w.deserializeAttachment()).map((a) => [this.sid(a), a.mute ? 1 : 0, a.sc ? 1 : 0]), this.can(ws.deserializeAttachment())]); }
  /* 방 안에서만 듣는 명령. 계정은 건드리지 않는다 */
  async chief(ws, act, t, arg) {
    const st = this.ctx.storage, me = ws.deserializeAttachment(), k = this.can(me); if (!this.rank(me)) return; if (act === 'list') return this.roll(ws); if (!k) { this.tell(ws, ['no', 1]); return this.roll(ws); }
    if (act === 'bans') return this.tell(ws, ['bans', ((await st.get('banU')) || []).map((x) => [x[1], x[2]])]);
    if (act === 'unban') { const L = (await st.get('banU')) || []; await st.put('banU', L.filter((x) => x[2] !== Number(arg))); return this.tell(ws, ['bans', L.filter((x) => x[2] !== Number(arg)).map((x) => [x[1], x[2]])]); }
    if (!t || t === ws) return; const b = t.deserializeAttachment(); if (b.r !== 'g') return; if (b.adm) return this.tell(ws, ['no']);
    if (act === 'dep' || act === 'undep') { if (k < 2) return; for (const x of this.live('g')) { const y = x.deserializeAttachment(); if (y.dep) { y.dep = 0; x.serializeAttachment(y); } } if (act === 'dep') { const c = t.deserializeAttachment(); c.dep = 1; t.serializeAttachment(c); await st.put('dep', b.uid); } else await st.delete('dep'); this.ranks(); return this.roll(ws); }
    if (act === 'mute' || act === 'unmute') { if (b.mute === 2) return this.tell(ws, ['no', 2]); b.mute = act === 'mute' ? 1 : 0; t.serializeAttachment(b); this.tell(t, ['mute', b.mute]); const G = ((await st.get('gag')) || []).filter((x) => x !== b.uid); if (b.mute) G.push(b.uid); await st.put('gag', G.slice(-50)); }
    if (act === 'kick' || act === 'ban') { if (act === 'ban') await st.put('banU', [...((await st.get('banU')) || []).filter((x) => x[0] !== b.uid), [b.uid, nameOf(arg), Date.now()]].slice(-100)); if (b.dep) await st.delete('dep'); try { t.close(act === 'ban' ? 4014 : 4013, 'host'); } catch {} await this.left(t, b); if (b.dep) this.ranks(); }
    this.roll(ws);
  }
  /* 같이 있는 사람에게 친구 신청. 상대의 아이디도 코드도 신청한 사람에게 안 알려 준다 */
  frT = new Map();
  async friend(ws, t) { const a = ws.deserializeAttachment(), b = t && t.deserializeAttachment(), now = Date.now(); if (!b || t === ws || !a.uid || !b.uid || a.tg || a.uid === b.uid) return; if (now < (this.frT.get(a.uid) || 0)) return this.tell(ws, ['fr', 'slow', '']); if (this.frT.size > 300) this.frT.clear(); this.frT.set(a.uid, now + 1500); const [A, B] = await Promise.all([frSelf(this.env, a.uid), frSelf(this.env, b.uid)]); if (!A || !B) return this.tell(ws, ['fr', 'none', '']); const r = await frMeet(this.env, A, B); this.tell(ws, ['fr', r.e || (r.now ? 'now' : 'sent'), B.n]); if (!r.e && !r.quiet) this.tell(t, ['fr', r.now ? 'now' : 'in', A.n]); }
  async boss(ws, act, t, nick) {
    if (act === 'off') { const a = ws.deserializeAttachment(); a.adm = 0; ws.serializeAttachment(a); if (a.r === 'p') { this.all(['l', a.id], ws, 1); this.all(['j', a.id, a.n, a.c, a.l, 0], ws, 1); } else this.ranks(); return; }
    if (act === 'list') return this.roll(ws); if (!t || t === ws) return; const b = t.deserializeAttachment(); if (b.adm) return; const U = b.uid ? this.env.BOARD.getByName('u:' + b.uid) : null, n = nameOf(b.n || nick);
    if (act === 'warn') this.tell(t, ['warn']);
    if (act === 'mute' || act === 'unmute') { b.mute = act === 'mute' ? 2 : 0; t.serializeAttachment(b); this.tell(t, ['mute', b.mute]); if (U) await U.flag('mute', b.mute ? 1 : 0); }
    if (act === 'scare' || act === 'calm') { b.sc = act === 'scare' ? 1 : 0; t.serializeAttachment(b); this.tell(t, ['scare', b.sc]); }
    if (act === 'kick' || act === 'ban') { if (U) { await U.flag(act, act === 'ban' ? 1 : Date.now() + 6e5); if (act === 'ban') await this.env.BOARD.getByName('admin').addBan(b.uid, n); } try { t.close(act === 'ban' ? 4010 : 4012, 'admin'); } catch {} if (b.r === 'h') await this.end(); else await this.left(t, b); }
    this.roll(ws);
  }

  /* ---- 노는 모드 (사람 40명) ---- 받은 것을 모아 0.4초마다 한 묶음으로 뿌린다 */
  pos = new Map(); dirty = new Set(); vote = new Map(); timer = 0;
  all(d, no, any) { const t = typeof d === 'string' ? d : JSON.stringify(d); for (const w of this.live('p')) if (w !== no && (any || w.deserializeAttachment().ok)) try { w.send(t); } catch {} }
  prvN() { return this.live('p').length; }
  async plaza(req, tg) {
    if (this.live('p').length >= PLAZA) return new Response('full', { status: 409 });
    const st = this.ctx.storage; let salt = await st.get('psalt'), ban = (await st.get('pban')) || [];
    if (!salt || Date.now() - salt[1] > 864e5) { salt = [crypto.randomUUID(), Date.now()]; ban = []; await st.put({ psalt: salt, pban: ban }); }
    const who = await hashIp(salt[0], req.headers.get('CF-Connecting-IP') || ''); if (req.headers.get('X-Adm') !== '1' && ban.some((b) => b[0] === who && b[1] > Date.now())) return this.reject(4003, 'ban');
    // 여기부터 자리를 잡을 때까지 기다리는 일이 없어야 한다. 위에서 기다리는 사이 다른 사람이 들어왔을 수 있어 다시 센다
    const L = this.live('p'); if (L.length >= PLAZA) return new Response('full', { status: 409 });
    const A = L.map((w) => w.deserializeAttachment()); if (A.filter((a) => a.who === who).length >= 15) return this.reject(4005, 'many');
    let id = 1; while (A.some((a) => a.id === id)) id++;
    const [c, s] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(s, ['p']); const me = tagOf(req); s.serializeAttachment({ r: 'p', id, who, tg: tg ? 1 : 0, ...me });
    s.send(JSON.stringify(['h', id, Date.now(), PLAZA, A.filter((a) => a.ok).map((a) => [a.id, a.n, a.c, a.l || null, tg ? null : this.pos.get(a.id) || a.p || null, a.adm]), me.adm, num(req.headers.get('X-Park'), 0, 6), req.headers.get('X-Priv') || ''])); if (me.mute) this.tell(s, ['mute', 1]);
    return new Response(null, { status: 101, webSocket: c });
  }
  flush() {
    this.timer = 0; if (!this.dirty.size) return; const o = [];
    for (const w of this.live('p')) { const a = w.deserializeAttachment(); if (!a.ok || !this.dirty.has(a.id)) continue; const p = this.pos.get(a.id); if (p) { o.push([a.id, ...p]); a.p = p; w.serializeAttachment(a); } }
    this.dirty.clear(); if (!o.length) return; if (this.isTag()) return this.tagSend(); this.all(['w', Date.now(), o]);
  }
  mark(id) { this.dirty.add(id); if (!this.timer) this.timer = setTimeout(() => this.flush(), PTICK); }

  /* ---- 술래잡기 ---- 잡기, 숨기, 정산은 전부 여기서 정한다. 술래에게는 가까이 있고 안 숨은 사람만 알려 준다 */
  T = { ph: 'wait', end: 0, tag: new Set(), out: new Set(), hid: new Map(), inv: new Map(), bars: [], lock: new Map(), pool: 0, n: 0, last: new Set() }; said = new Map(); tt = 0;
  tagL() { return this.live('p').map((w) => [w, w.deserializeAttachment()]).filter(([, a]) => a.ok && a.tg); }
  isTag() { const w = this.live('p')[0]; return !!w && !!w.deserializeAttachment().tg; }
  one(id) { const e = this.tagL().find(([, a]) => a.id === id); return e && e[0]; }
  to(w, d) { try { w.send(JSON.stringify(d)); } catch {} }
  runners() { const T = this.T; return this.tagL().filter(([, a]) => T.in && T.in.has(a.id) && !T.tag.has(a.id) && !T.out.has(a.id)); }
  tagState(only) { const T = this.T; for (const [w, a] of this.tagL()) if (!only || w === only) this.to(w, ['t', T.ph, T.end, [...T.tag], [...T.out], T.pool, T.n, T.in ? T.in.size : 0, T.stk && T.tag.has(a.id) ? T.stk.get(a.id) || 0 : 0, T.in && !T.in.has(a.id) ? 1 : 0]); }
  phase(ph, sec) { clearTimeout(this.tt); this.T.ph = ph; this.T.end = sec ? Date.now() + sec * 1000 : 0; if (sec) this.tt = setTimeout(() => this.tagNext(), sec * 1000); this.tagState(); }
  tagJoin(ws, a) { const T = this.T; if (T.ph === 'wait' && this.tagL().length >= 2) this.phase('count', TG.count); else this.tagState(ws); for (const b of T.bars) this.to(ws, ['b', ...b]); for (const [r, t] of T.lock) this.to(ws, ['L', r, t]); }
  tagNext() {
    const T = this.T, L = this.tagL();
    if (T.ph === 'count' || T.ph === 'end') {
      if (T.ph === 'end') { Object.assign(T, { tag: new Set(), out: new Set(), hid: new Map(), inv: new Map(), bars: [], lock: new Map(), pool: 0, in: null, stk: null }); if (L.length < 2) return this.phase('wait', 0); return this.phase('count', TG.count); }
      if (L.length < 2) return this.phase('wait', 0);
      // 술래는 무작위. 방금 술래였던 사람은 되도록 뺀다
      const ids = L.map(([, a]) => a.id), k = taggers(ids.length), sh = (x) => { for (let i = x.length - 1; i > 0; i--) { const j = Math.floor(crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296 * (i + 1)); [x[i], x[j]] = [x[j], x[i]]; } return x; }, pick = [...sh(ids.filter((i) => !T.last.has(i))), ...sh(ids.filter((i) => T.last.has(i)))].slice(0, k);
      Object.assign(T, { n: T.n + 1, in: new Set(ids), tag: new Set(pick), out: new Set(), hid: new Map(), inv: new Map(), bars: [], lock: new Map(), stk: new Map(), kc: new Map(), pool: 0, last: new Set(pick) });
      for (const [, a] of L) if (T.tag.has(a.id)) { T.stk.set(a.id, a.st || 0); T.pool += a.st || 0; }
      return this.phase('hide', TG.hide);
    }
    if (T.ph === 'hide') return this.phase('run', TG.run);
    if (T.ph === 'run') this.tagEnd(1);
  }
  /* 정산: 술래가 지면 판돈을 살아남은 사람끼리 똑같이 나눈다 */
  tagEnd(win) { const T = this.T, S = this.runners(), pay = new Map(); if (win && S.length) { const q = Math.floor(T.pool / S.length); let rest = T.pool - q * S.length; for (const [, a] of S) pay.set(a.id, q + (rest-- > 0 ? 1 : 0)); } else for (const [, a] of this.tagL()) if (T.tag.has(a.id)) pay.set(a.id, (T.stk.get(a.id) || 0) + WIN + PER * (T.kc.get(a.id) || 0)); for (const [w, a] of this.tagL()) this.to(w, ['r', win ? 1 : 0, T.pool, pay.get(a.id) || 0, S.length, T.n, T.kc && T.kc.get(a.id) || 0]); this.phase('end', TG.end); }
  tagCheck() { const T = this.T; if (T.ph !== 'run' && T.ph !== 'hide') return; if (!this.tagL().some(([, a]) => T.tag.has(a.id))) return this.tagEnd(1); if (!this.runners().length) this.tagEnd(0); }
  tagLeft(a) { const T = this.T; T.hid.delete(a.id); T.inv.delete(a.id); if (T.ph === 'count' && this.tagL().filter(([, b]) => b.id !== a.id).length < 2) { this.phase('wait', 0); return; } if (T.in) { T.in.delete(a.id); T.tag.delete(a.id); T.out.delete(a.id); this.tagState(); this.tagCheck(); } if (!this.tagL().some(([, b]) => b.id !== a.id)) { clearTimeout(this.tt); T.ph = 'wait'; T.in = null; } }
  tagSend() {
    const T = this.T, now = Date.now(), L = this.tagL(), A = L.map(([, a]) => [a, this.pos.get(a.id) || a.p]).filter(([a, p]) => p && !T.out.has(a.id) && (!T.in || T.ph === 'count' || T.in.has(a.id))), on = T.ph === 'hide' || T.ph === 'run';
    for (const [w, a] of L) { const me = this.pos.get(a.id) || a.p, tg = on && T.tag.has(a.id); let hb = 0; const o = []; for (const [b, p] of A) { if (b.id === a.id) continue; const bt = T.tag.has(b.id), h = T.hid.has(b.id), d = me ? Math.hypot(p[0] - me[0], p[2] - me[2]) + Math.abs(p[1] - me[1]) * 2 : 1e9, iv = (T.inv.get(b.id) || 0) > now; if (tg && !bt) { if (h && d < 9) hb = 1; if (T.ph === 'hide' || h || d > 42) continue; } if (on && !tg && bt && (iv || d > 70)) continue; o.push([b.id, ...p.slice(0, 5), p[5], p[6], p[7], (h ? 1 : 0) | (iv ? 2 : 0)]); } this.to(w, ['w', now, o, hb]); }
    clearTimeout(this.idle); if (on) this.idle = setTimeout(() => this.tagSend(), 900); // 아무도 안 움직여도 보이게
  }
  catchIt(a, id) { const T = this.T; T.out.add(id); T.hid.delete(id); const c = (T.kc.get(a.id) || 0) + 1; T.kc.set(a.id, c); this.all(['k', id, this.runners().length, a.id, c]); this.mark(a.id); this.tagCheck(); }
  tagMsg(ws, a, d, now, p) {
    const T = this.T, k = d[0], me = p, tg = T.ph === 'run' && T.tag.has(a.id), run = (T.ph === 'run' || T.ph === 'hide') && T.in && T.in.has(a.id) && !T.tag.has(a.id) && !T.out.has(a.id), far = (q, r) => Math.hypot(q[0] - me[0], q[2] - me[2]) > r || Math.abs(q[1] - me[1]) > 2.5, f = (v, x, y) => { v = Number(v); return Number.isFinite(v) ? Math.round(Math.max(x, Math.min(y, v)) * 100) / 100 : 0; };
    a.cd = a.cd || {}; const cool = (n, s) => { if ((a.cd[n] || 0) > now) return true; a.cd[n] = now + s * 1000; ws.serializeAttachment(a); return false; };
    if (k === 'o') { if (T.ph === 'wait' || T.ph === 'count' || T.ph === 'end') { a.st = num(d[1], 0, STAKE); ws.serializeAttachment(a); } return true; }
    if (k === 'h') { if (d[1] && run) T.hid.set(a.id, now); else T.hid.delete(a.id); this.mark(a.id); return true; }
    if (k === 'g') { if (!tg || (T.inv.get(a.id) || 0) > now || cool('g', .4)) return true; const id = num(d[1], 1, 99), e = this.runners().find(([, b]) => b.id === id); if (!e || T.hid.has(id)) return true; const q = this.pos.get(id); if (!q || q[6] >= 0 || q[5] & 2 || far(q, 3.4)) return true; this.catchIt(a, id); return true; }
    if (k === 'q') { if (!tg || (T.inv.get(a.id) || 0) > now || cool('q', 1.3)) return true; const e = this.runners().find(([, b]) => T.hid.has(b.id) && !far(this.pos.get(b.id) || [999, 0, 0], 2.3)); if (e) this.catchIt(a, e[1].id); else this.to(ws, ['n']); return true; }
    if (k === 'v') { if (tg && !cool('v', INV + INVCD)) { T.inv.set(a.id, now + INV * 1000); this.to(ws, ['v', now + INV * 1000, now + (INV + INVCD) * 1000]); this.mark(a.id); } return true; }
    if (k === 'L') { if (tg && !cool('L', 25)) { const r = num(d[1], 0, 60); T.lock.set(r, now + 60000); this.all(['L', r, now + 60000]); } return true; }
    if (k === 'b') { if (!tg && !run) return true; const q = [f(d[1], -200, 200), f(d[2], -25, 60), f(d[3], -570, 80)]; if (far(q, 4.5) || T.bars.length > 50) return true; if (cool('b', tg ? 20 : 35)) return true; const i = this.bid = (this.bid || 0) + 1, b = [i, ...q, f(d[4], -7, 7), now + 40000, tg ? 1 : 0]; T.bars = T.bars.filter((e) => e[5] > now); T.bars.push(b); this.all(['b', ...b]); return true; }
    if (k === 'B') { const b = T.bars.find((e) => e[0] === num(d[1], 1, 1e9)); if (tg && b && !far(b.slice(1, 4), 4)) { T.bars = T.bars.filter((e) => e !== b); this.all(['B', b[0]]); } return true; }
    return false;
  }
  /* 자유 모드에서 때리기, 새총, 어부바, 하수구 물. 가까이 있는지, 너무 빠르지 않은지는 여기서 확인한다 */
  cd = new Map(); sl = new Map(); swT = 0; nm = 0; nT = 0; cn = new Map();
  /* 손님 100명을 움직일 사람 하나를 정한다. 7초 동안 소식이 없으면 다음 사람에게 넘긴다 */
  npcBoss(now, out) { const L = this.live('p').map((w) => w.deserializeAttachment()).filter((b) => b.ok && b.id !== out).map((b) => b.id).sort((x, y) => x - y); if (!L.length) { this.nm = 0; return; } const has = L.includes(this.nm); if (has && now - this.nT < 7000) return; this.nm = has ? L.find((i) => i > this.nm) || L[0] : L[0]; this.nT = now; this.all(['nm', this.nm]); }
  crowd2(ws, a, d, now) {
    if (now - this.nT > 7000) this.npcBoss(now); if (!['N', 'nh', 'nq', 'nb'].includes(d[0])) return false; const boss = () => this.live('p').find((w) => w.deserializeAttachment().id === this.nm);
    if (d[0] === 'N') { if (a.id === this.nm && typeof d[1] === 'string' && d[1].length < 1200 && /^[\w-]+$/.test(d[1])) { this.nT = now; this.all(['N', d[1]], ws); } return true; }
    if (d[0] === 'nb') { if (a.id !== this.nm) return true; const t = this.live('p').find((w) => w.deserializeAttachment().id === num(d[1], 0, 99)); if (t) try { t.send(JSON.stringify(['nb', num(d[2], 0, 200)])); } catch {} return true; }
    if (now < (this.cn.get(a.id) || 0)) return true; this.cn.set(a.id, now + 420); const b = boss(); if (b && b !== ws) try { b.send(JSON.stringify(d[0] === 'nh' ? ['nh', a.id, num(d[1], 0, 200), num(d[2], 0, 3)] : ['nq', num(d[1], 0, 200)])); } catch {} return true;
  }
  fight(ws, a, d, now, p) {
    if (!['at', 'pg', 'po', 'sw', 'sh'].includes(d[0])) return false; if (this.yM.size && (this.yMat(a.id) || ['at', 'pg'].includes(d[0]) && this.yMat(num(d[d[0] === 'at' ? 2 : 1], 0, 99)))) return true; const seat = (w) => w.deserializeAttachment(), at = (id) => id > 0 && id !== a.id ? this.live('p').find((w) => { const b = seat(w); return b.ok && b.id === id; }) : null, pos = (b) => this.pos.get(b.id) || b.p, up = (q) => q && !((q[5] & 17) === 1) && !((q[5] & 24) === 8) && q[6] < 0;
    if (d[0] === 'po') { for (const w of this.live('p')) { const b = seat(w); if (b.pg === a.id) { b.pg = 0; w.serializeAttachment(b); this.all(['pg', b.id, 0]); } } return true; }
    if (d[0] === 'pg' && !num(d[1], 0, 99)) { if (a.pg) { a.pg = 0; ws.serializeAttachment(a); this.all(['pg', a.id, 0], ws); } return true; }
    if (!up(p)) return true;
    if (d[0] === 'sw') { if (now - this.swT > 28000) { this.swT = now; this.all(['sw', now]); } return true; }
    if (d[0] === 'sh') { const i = num(d[1], 0, 99); if (now - (this.sl.get(i) || 0) < 5000) { const s = at(i); if (s) try { s.send(JSON.stringify(['sh', a.id])); } catch {} } return true; }
    if (d[0] === 'at' && num(d[1], 0, 3) === 3) { if (now < (this.cd.get(a.id) || 0)) return true; const q = d.slice(4, 10).map(Number); if (q.length < 6 || !q.every(Number.isFinite) || Math.hypot(q[0] - p[0], q[2] - p[2]) > 5 || Math.abs(q[1] - p[1] - 1.5) > 4 || Math.hypot(q[3], q[4], q[5]) > 18.5) return true; this.cd.set(a.id, now + 1100); this.sl.set(a.id, now); this.all(['at', a.id, 3, 0, Math.round(Math.max(-7, Math.min(7, Number(d[3]) || 0)) * 100) / 100, ...q.map((v) => Math.round(v * 100) / 100)]); return true; }
    if (d[0] === 'at') { const t = num(d[1], 0, 3); if (now < (this.cd.get(a.id) || 0)) return true; this.cd.set(a.id, now + [450, 920, 450, 1100][t]); const w = at(num(d[2], 0, 99)), q = w && pos(seat(w)); let ok = 0; if (up(q)) { const l = Math.hypot(q[0] - p[0], q[2] - p[2]), safe = q[1] < 1 && q[1] > -4 && q[2] > 42 && Math.abs(q[0]) < 10; if (!safe && l < [4, 4.3, 4, 30][t] && Math.abs(q[1] - p[1]) < (t === 3 ? 16 : 2.5)) ok = seat(w).id; } this.all(['at', a.id, t, ok, Math.round(Math.max(-7, Math.min(7, Number(d[3]) || 0)) * 100) / 100]); return true; }
    const w = at(num(d[1], 0, 99)); if (!w || a.pg || now < (this.cd.get(a.id) || 0)) return true; const b = seat(w), q = pos(b); if (!up(q) || b.pg || this.live('p').some((x) => { const y = seat(x); return y.pg === b.id || y.pg === a.id; }) || Math.hypot(q[0] - p[0], q[2] - p[2]) > 4 || Math.abs(q[1] - p[1]) > 2) return true; this.cd.set(a.id, now + 800); a.pg = b.id; ws.serializeAttachment(a); this.all(['pg', a.id, b.id]); return true;
  }
  /* 4인용 자전거 열 대. 빈자리인지, 가까이 있는지는 여기서 정한다 */
  bks = null;
  async bkLoad() { if (this.bks) return; const z = await this.ctx.storage.get('bk2'); if (this.bks) return; this.bks = Array.from({ length: 10 }, (_, i) => ({ p: Array.isArray(z) && z[i] ? z[i] : null, s: [0, 0, 0, 0] })); for (const w of this.live('p')) { const b = w.deserializeAttachment(); if (b.bk && !b.bye && this.bks[b.bk[0]]) this.bks[b.bk[0]].s[b.bk[1]] = b.id; } }
  bkRow(i) { const b = this.bks[i]; return ['bk', i, ...(b.p || [null, null, null]), ...b.s]; }
  bkFree(a, d, p) { const o = a.bk; if (!o || !this.bks) return; a.bk = null; const b = this.bks[o[0]]; if (b.s[o[1]] === a.id) b.s[o[1]] = 0; if (o[1] === 0) { const q = d ? d.slice(3, 6).map(Number) : [], ok = q.length === 3 && q.every(Number.isFinite) && Math.hypot(q[0] - p[0], q[1] - p[2]) < 6; b.p = (ok ? q : [p[0], p[2], p[3]]).map((v) => Math.round(v * 100) / 100); this.ctx.storage.put('bk2', this.bks.map((x) => x.p)); } this.all(this.bkRow(o[0])); }
  /* 60초 동안 아무도 안 타면 대여소로 돌아간다 */
  bkBack(now) { if (!this.bks || now < (this.bkN || 0)) return; this.bkN = now + 5000; let c = 0; this.bks.forEach((b, i) => { if (!b.p || b.s.some(Boolean)) { b.at = 0; return; } if (!b.at) { b.at = now; return; } if (now - b.at > 60000) { b.p = null; b.at = 0; c = 1; this.all(this.bkRow(i)); } }); if (c) this.ctx.storage.put('bk2', this.bks.map((x) => x.p)); }
  async bike(ws, a, d, now, p) { await this.bkLoad(); if (d[1] === -1) { if (a.bk) { this.bkFree(a, d, p); ws.serializeAttachment(a); } return; } const i = num(d[1], 0, 9), k = num(d[2], 0, 3), b = this.bks[i]; if (now < (this.bt.get(a.id) || 0) || b.s[k]) return; const dr = b.s[0] && this.pos.get(b.s[0]), q = dr ? [dr[0], dr[2]] : b.p; if (q && Math.hypot(q[0] - p[0], q[1] - p[2]) > 7 || p[5] & 1 || p[6] >= 0) return; this.bt.set(a.id, now + 400); if (a.bk) this.bkFree(a, null, p); b.s[k] = a.id; a.bk = [i, k]; ws.serializeAttachment(a); this.all(this.bkRow(i)); }
  bt = new Map();
  /* ---- 야차룰 ---- 도전장, 베팅, 판정. 이기고 지는 건 전부 여기서 정한다 */
  yL = new Map(); yM = new Map(); yZ = new Map(); yT = 0;
  yLob(id) { for (const l of this.yL.values()) if (l.A.includes(id) || l.B.includes(id)) return l; return null; }
  yMat(id) { for (const m of this.yM.values()) if (m.F.has(id) && !m.end) return m; return null; }
  yAll(to) { const d = ['Y', 'l', [...this.yL.values()].map((l) => [l.id, l.sz, l.bet, l.A, l.B]), [...this.yM.values()].map((m) => [m.id, m.T[0], m.T[1], m.bet]), [...this.yZ].filter(([, z]) => Date.now() - z.t < 3e4).map(([h, z]) => [h, z.A, z.B, z.g])]; if (to) this.to(to, d); else this.all(d); }
  yOut(id) { const l = this.yLob(id); if (!l) return false; if (l.id === id) this.yL.delete(id); else { l.A = l.A.filter((i) => i !== id); l.B = l.B.filter((i) => i !== id); } this.yAll(); return true; }
  yLeft(id) { this.yOut(id); this.zOff(id); this.zX(id); const m = this.yMat(id); if (m) m.quit(id); }
  /* 봇 싸움 중계: 싸우는 사람 폰이 보내 주는 걸 보고 있는 사람한테만 넘긴다 */
  zTo(id, d) { const w = this.live('p').find((w) => w.deserializeAttachment().id === id); if (w) this.to(w, d); return !!w; }
  zOff(id) { const z = this.yZ.get(id); if (!z) return; this.yZ.delete(id); for (const v of z.v) this.zTo(v, ['Y', 'zz', id]); this.yAll(); }
  zX(id) { for (const [h, z] of this.yZ) if (z.v.delete(id)) this.zTo(h, ['Y', 'zv', z.v.size, 0]); }
  zMsg(ws, a, d) {
    const k = d[1], id = a.id, z = this.yZ.get(id);
    if (k === 'z1') { const ok = (L) => Array.isArray(L) && L.length > 0 && L.length <= 5 && L.every((i) => i === id || Number.isInteger(i) && i >= 90 && i <= 99); if (!ok(d[2]) || !ok(d[3]) || this.yMat(id)) return; if (z) { z.t = Date.now(); return; } this.yZ.set(id, { A: d[2], B: d[3], g: num(d[4], 0, 5), t: Date.now(), v: new Set() }); return this.yAll(); }
    if (k === 'z0') return this.zOff(id);
    if (k === 'zx') return this.zX(id);
    if (k === 'zw') { const h = num(d[2], 0, 99), q = this.yZ.get(h); if (!q || h === id) return this.to(ws, ['Y', 'zz', h]); this.zX(id); q.v.add(id); this.zTo(h, ['Y', 'zv', q.v.size, id]); return; }
    if (k === 'zd') { if (!z || !z.v.size) return this.to(ws, ['Y', 'zv', 0, 0]); z.t = Date.now(); const m = JSON.stringify(['Y', 'zd', id, d[2], d[3], d[4]]); for (const w of this.live('p')) if (z.v.has(w.deserializeAttachment().id)) try { w.send(m); } catch {} }
  }
  yRun() { if (this.yT) return; this.yT = setInterval(() => { for (const m of this.yM.values()) try { m.tick(); } catch { m.fin(2, 'time'); } if (!this.yM.size) { const now = Date.now(); let c = 0; for (const l of this.yL.values()) if (now - l.t > 6e5) { this.yL.delete(l.id); c = 1; } if (c) this.yAll(); if (!this.yL.size) { clearInterval(this.yT); this.yT = 0; } } }, 50); }
  yMsg(ws, a, d) {
    const k = d[1], id = a.id, busy = () => this.yLob(id) || this.yMat(id);
    if (k === 'l') return this.yAll(ws); if (typeof k === 'string' && k[0] === 'z') return this.zMsg(ws, a, d);
    if (k === 'm') { const m = this.yMat(id); if (m) { const r = m.act(id, num(d[2], 0, 199), num(d[3], 0, 99)); if (r === 'tired' || r === 'pos') this.to(ws, ['Y', 'n', r]); } return; }
    if (k === 'w') { const m = this.yM.get(num(d[2], 0, 1e9)); if (m && !m.end) for (const f of m.F.values()) { const g = f.g; if (g && g.a === f) { this.to(ws, ['Y', 'p', g.a.id, g.b.id, g.pos, g.x, g.z, g.w]); if (g.sub) this.to(ws, ['Y', 'b', g.sub.by.id, (g.sub.by === g.a ? g.b : g.a).id, g.sub.i, Math.round(g.sub.p)]); } } return; }
    if (k === 't') { const m = this.yMat(id); if (m) m.tap(id, num(d[2], 0, 3)); return; }
    if (k === 'q') { if (!this.yOut(id)) { const m = this.yMat(id); if (m) m.quit(id); } return; }
    if (k === 'o') { if (busy() || this.yL.size > 12) return; const bet = num(d[3], 0, 1000); if (![0, 50, 100, 200, 300, 500, 1000].includes(bet)) return; this.yL.set(id, { id, sz: num(d[2], 1, 5), bet, A: [id], B: [], t: Date.now() }); this.yAll(); this.yRun(); return; }
    if (k === 'j') { const l = this.yL.get(num(d[2], 0, 99)); if (!l || busy()) return; const T = d[3] === 0 ? l.A : l.B; if (T.length >= l.sz) return; T.push(id); if (l.A.length === l.sz && l.B.length === l.sz) this.yGo(l); this.yAll(); }
  }
  yGo(l) { this.yL.delete(l.id); const id = this.yn = (this.yn || 0) + 1, m = new YK.Match(id, l.A, l.B, l.bet, { pos: (i) => this.pos.get(i) || null, send: (x) => this.all(x), now: () => Date.now(), rnd: () => crypto.getRandomValues(new Uint32Array(1))[0] / 4294967296, done: () => { setTimeout(() => { this.yM.delete(id); this.yAll(); }, 3000); } }, 900); this.yM.set(id, m); this.all(['Y', 'g', id, l.sz, l.bet, l.A, l.B, m.t0, m.t1]); this.yRun(); }
  /* 바닥에 놓은 물건. 먼저 누른 한 사람만 줍는다 */
  item(ws, a, d, now, p, q, f) {
    const D = this.dr || (this.dr = new Map());
    if (d[0] === 'hd') { const k = num(d[1], 0, 5); if (a.hd === k) return; a.hd = k; ws.serializeAttachment(a); this.all(['hd', a.id, k], ws); return; }
    if (d[0] === 'dp') { if (now - (q.dp || 0) < 250) return; q.dp = now; const k = num(d[1], 1, 5); let x = f(d[2], -200, 200), y = f(d[3], -25, 60), z = f(d[4], -570, 80); if (Math.hypot(x - p[0], z - p[2]) > 4 || Math.abs(y - p[1]) > 3) { x = p[0]; y = p[1]; z = p[2]; }
      for (const [i, e] of D) if (now - e[4] > 6e5 || D.size >= 60) { D.delete(i); this.all(['dk', i, 0]); } else break;
      const id = this.di = (this.di || now % 1e9) + 1; D.set(id, [k, x, y, z, now]); this.all(['dp', id, k, x, y, z, a.id]); return; }
    const id = num(d[1], 0, 4e9), e = D.get(id); if (!e) { ws.send(JSON.stringify(['dk', id, 0])); return; } if (Math.hypot(e[1] - p[0], e[3] - p[2]) > 5) return; D.delete(id); this.all(['dk', id, a.id]);
  }
  async plazaMsg(ws, a, m) {
    if (m.length > 1400) return ws.close(4009, 'size');
    const now = Date.now(), q = this.rate.get(ws) || { t: now, n: 0, c: 0 }; if (now - q.t > 1000) { q.t = now; q.n = 0; } this.rate.set(ws, q); if (++q.n > 24) return ws.close(4008, 'rate');
    let d; try { d = JSON.parse(m); } catch { return; } if (!Array.isArray(d)) return;
    const f = (v, x, y) => { v = Number(v); return Number.isFinite(v) ? Math.round(Math.max(x, Math.min(y, v)) * 100) / 100 : 0; };
    if (d[0] === 'm' && !a.ok) { a.ok = 1; a.n = nameOf(d[1]); a.c = num(d[2], 0, 7); const l = d[3] && typeof d[3] === 'object' ? JSON.stringify(d[3]) : ''; a.l = l && l.length < 1100 ? JSON.parse(l) : null; if (a.tg) a.st = num(d[4], 0, STAKE); ws.serializeAttachment(a); this.all(['j', a.id, a.n, a.c, a.l, a.adm], ws, 1); if (a.tg) this.tagJoin(ws, a); else { this.npcBoss(now); ws.send(JSON.stringify(['dl', [...(this.dr || [])].map(([i, e]) => [i, e[0], e[1], e[2], e[3]]), this.live('p').map((x) => x.deserializeAttachment()).filter((b) => b.hd && b.id !== a.id).map((b) => [b.id, b.hd])])); if (this.nm) ws.send(JSON.stringify(['nm', this.nm])); this.yAll(ws); await this.bkLoad(); this.bks.forEach((b, i) => { if (b.p || b.s.some(Boolean)) ws.send(JSON.stringify(this.bkRow(i))); }); } return; }
    if (!a.ok) return;
    const p = this.pos.get(a.id) || a.p || [0, 0, 70, 0, 0, 0, -1, -1];
    if (d[0] === 'p') { this.pos.set(a.id, [f(d[1], -200, 200), f(d[2], -25, 60), f(d[3], -570, 80), f(d[4], -7, 7), f(d[5], 0, 9), num(d[6], 0, 255), p[6], p[7]]); this.mark(a.id); if (this.yM.size) { const m = this.yMat(a.id); if (m) m.moved(a.id, this.pos.get(a.id)[1]); } }
    if (d[0] === 'r') { const r = num(d[1], -1, 60), n = num(d[2], 1, 60); let s = -1; if (r >= 0) { const u = new Set(); for (const w of this.live('p')) { const b = w.deserializeAttachment(); if (b.id === a.id) continue; const e = this.pos.get(b.id) || b.p; if (e && e[6] === r) u.add(e[7]); } for (let i = 0; i < n; i++) if (!u.has(i)) { s = i; break; } const k = num(d[3], -1, 60); if (d[3] !== undefined && k >= 0 && k < n && !u.has(k)) s = k; } const e = p.slice(); e[6] = s < 0 ? -1 : r; e[7] = s; this.pos.set(a.id, e); a.p = e; ws.serializeAttachment(a); ws.send(JSON.stringify(['s', r, s])); this.mark(a.id); }
    if (!a.tg && (d[0] === 'dp' || d[0] === 'dg' || d[0] === 'hd')) return this.item(ws, a, d, now, p, q, f);
    if (d[0] === 'A') { if (!a.adm) return; const t = typeof d[2] === 'string' && d[2][0] === 'm' ? this.said.get(num(d[2].slice(1), 0, 1e9)) : num(d[2], 0, 99); return this.boss(ws, d[1], this.live('p').find((x) => x.deserializeAttachment().id === t)); }
    if (d[0] === 'F') return this.friend(ws, this.live('p').find((x) => { const b = x.deserializeAttachment(); return b.ok && b.id === num(d[1], 0, 99); }));
    if (d[0] === 'c' && a.mute) return this.tell(ws, ['mute', 1]);
    if (d[0] === 'c' && now - q.c > 700) { const t = (typeof d[1] === 'string' ? d[1] : '').replace(/[\u0000-\u001f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, ' ').trim().slice(0, 80); if (t) { q.c = now; if (a.tg) { const k = this.mid = (this.mid || 0) + 1; this.said.set(k, a.id); if (this.said.size > 120) this.said.delete(this.said.keys().next().value); this.all(['c', 0, t, k], ws); } else this.all(['c', a.id, t], ws); } }
    if (d[0] === 'e') this.all(['e', a.id, num(d[1], 0, 7)], ws);
    if (a.tg && this.tagMsg(ws, a, d, now, p)) return; this.bkBack(now); if (!a.tg && d[0] === 'Y') return this.yMsg(ws, a, d); if (!a.tg && d[0] === 'bk') return this.bike(ws, a, d, now, p); if (!a.tg && (this.crowd2(ws, a, d, now) || this.fight(ws, a, d, now, p))) return;
    if (d[0] === 'X' && a.tg) { const i = this.said.get(num(d[1], 0, 1e9)); if (!i) return; d = ['x', i]; }
    if (d[0] === 'x') { const t = this.live('p').find((w) => w.deserializeAttachment().id === num(d[1], 0, 99)); if (!t || t === ws) return; const b = t.deserializeAttachment(); if (b.adm) return; const v = this.vote.get(b.id) || new Set(); v.add(a.who); this.vote.set(b.id, v); if (v.size >= Math.max(3, Math.ceil(this.live('p').length * .2))) { const st = this.ctx.storage; await st.put('pban', [...((await st.get('pban')) || []), [b.who, now + 36e5]].slice(-200)); t.close(4003, 'ban'); } }
  }

  async fetch(req) {
    { const p = new URL(req.url).pathname; if (p === '/plaza' || p === '/tag') return this.plaza(req, p === '/tag'); }
    const u = new URL(req.url), key = String(u.searchParams.get('key') || '').slice(0, 40), code = u.pathname.slice(-5), ip = req.headers.get('CF-Connecting-IP') || '', st = this.ctx.storage;
    if (u.searchParams.get('host')) {
      const old = await st.get('key');
      if (key.length < 8 || (old && old !== key)) return this.reject(4001, 'taken');
      for (const w of this.live('h')) w.close(4000, 'again');
      await st.put({ key, code, salt: (await st.get('salt')) || crypto.randomUUID() }); await st.deleteAlarm();
      const [c, s] = Object.values(new WebSocketPair()); this.ctx.acceptWebSocket(s, ['h']); this.hAt = Date.now(); s.serializeAttachment({ r: 'h', ...tagOf(req) });
      s.send('#ok ' + this.live('g').map((w) => w.deserializeAttachment().id).join(',')); this.ranks(); if (tagOf(req).mute) this.tell(s, ['mute', 1]);
      return new Response(null, { status: 101, webSocket: c });
    }
    const h = this.host();
    if (!h) return this.reject(4004, 'none');
    const who = await hashIp(await st.get('salt'), ip);
    if (req.headers.get('X-Adm') !== '1' && ((await st.get('ban')) || []).includes(who)) return this.reject(4003, 'ban');
    const T = tagOf(req); if (!T.adm && ((await st.get('banU')) || []).some((x) => x[0] === T.uid)) return this.reject(4014, 'ban'); const dep = (await st.get('dep')) === T.uid && T.uid ? 1 : 0; if (!T.mute && ((await st.get('gag')) || []).includes(T.uid)) T.mute = 1;
    if (this.live('g').length >= MAX_GUEST) return this.reject(4005, 'full');
    const id = crypto.randomUUID().slice(0, 8), [c, s] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(s, ['g', id]); s.serializeAttachment({ r: 'g', id, who, ...T, dep });
    h.send('#in ' + id); s.send('#ok'); this.ranks(); if (T.mute) this.tell(s, ['mute', 1]);
    return new Response(null, { status: 101, webSocket: c });
  }

  async webSocketMessage(ws, m) {
    if (typeof m !== 'string' || m.length > MAX_MSG) return ws.close(4009, 'size');
    const a = ws.deserializeAttachment(); if (a.r === 'p') return this.plazaMsg(ws, a, m); if (a.r === 'g' && m.length > MAX_GMSG) return ws.close(4009, 'size');
    const now = Date.now(), q = this.rate.get(ws) || { t: now, n: 0 };
    if (now - q.t > 1000) { q.t = now; q.n = 0; }
    this.rate.set(ws, q); if (++q.n > MAX_RATE) return ws.close(4008, 'rate');
    if (a.r === 'h') this.hAt = now;
    if (m.startsWith('#F ')) return this.friend(ws, [...this.live('h'), ...this.live('g')].find((x) => this.sid(x.deserializeAttachment()) === m.slice(3, 20)));
    if (m.startsWith('#A ')) { if (!this.rank(a)) return; let d; try { d = JSON.parse(m.slice(3)); } catch { return; } if (!Array.isArray(d)) return; if (!a.adm || ['dep', 'undep'].includes(d[0])) await this.chief(ws, d[0], [...this.live('h'), ...this.live('g')].find((w) => this.sid(w.deserializeAttachment()) === d[1]), d[0] === 'unban' ? d[1] : d[2]); else await this.boss(ws, d[0], [...this.live('h'), ...this.live('g')].find((w) => this.sid(w.deserializeAttachment()) === d[1]), d[2]); return; }
    if (a.mute && m[0] !== '#') { let d; try { d = JSON.parse(a.r === 'g' ? m : m.slice(m.indexOf('\n') + 1)); } catch { return; } if (d && d.k === 'ch' && !(a.r === 'h' && d.f)) return this.tell(ws, ['mute', 1]); }
    if (a.r === 'g') { if (m[0] !== '#') { const h = this.host(); if (h) h.send(a.id + '\n' + m); } return; }
    if (m[0] === '#') return this.command(m);
    const i = m.indexOf('\n'), to = m.slice(0, i), d = m.slice(i + 1); if (i < 0) return;
    if (to[0] === '*') { const no = to.slice(1); for (const g of this.live('g')) if (g.deserializeAttachment().id !== no) g.send(d); } else for (const g of this.live(to)) g.send(d);
  }

  async command(m) {
    const st = this.ctx.storage, code = await st.get('code'), B = this.env.BOARD.getByName('main');
    if (m.startsWith('#pub ')) { let r; try { r = JSON.parse(m.slice(5)); } catch { return; } await B.put(code, { n: nameOf(r.n), c: num(r.c, 1, 4), m: num(r.m, 2, 4), g: r.g ? 1 : 0, d: num(r.d, 1, 3) }); }
    if (m === '#hide') await B.del(code);
    if (m.startsWith('#kick ')) for (const g of this.live(m.slice(6))) { const a = g.deserializeAttachment(); if (a.r !== 'g') continue; if (a.adm) { const h = this.host(); if (h) this.tell(h, ['no']); continue; } await st.put('ban', [...((await st.get('ban')) || []), a.who].slice(-50)); g.close(4003, 'ban'); }
    if (m.startsWith('#drop ')) for (const g of this.live(m.slice(6))) { const a = g.deserializeAttachment(); if (a.r === 'g' && !a.adm) g.close(4005, 'full'); }
    if (m === '#end') await this.end();
  }

  async webSocketClose(ws) {
    const a = ws.deserializeAttachment(); if (a.bye) return; try { ws.close(1000); } catch {} await this.left(ws, a);
  }
  async left(ws, a) {
    this.rate.delete(ws); a.bye = 1; try { ws.serializeAttachment(a); } catch {} if (a.r === 'p') { if (a.bk) { await this.bkLoad(); this.bkFree(a, null, this.pos.get(a.id) || a.p || [5, 0, 47, 0]); this.bt.delete(a.id); } this.pos.delete(a.id); this.vote.delete(a.id); this.dirty.delete(a.id); if (a.ok) this.all(['l', a.id], ws, 1); if (a.tg) this.tagLeft(a); else { this.yLeft(a.id); this.cn.delete(a.id); this.cd.delete(a.id); if (this.nm === a.id) this.npcBoss(Date.now(), a.id); } return; }
    if (a.r === 'g') { const h = this.host(); if (h) h.send('#out ' + a.id); if (a.dep) this.ranks(); } else if (!this.host()) await this.ctx.storage.setAlarm(Date.now() + GRACE);
  }
  async webSocketError(ws) { await this.webSocketClose(ws); }
  async alarm() { if (!this.host()) await this.end(); }
  async end() { const code = await this.ctx.storage.get('code'); if (code) await this.env.BOARD.getByName('main').del(code); for (const w of this.ctx.getWebSockets()) try { w.close(4004, 'none'); } catch {} await this.ctx.storage.deleteAlarm(); await this.ctx.storage.deleteAll(); }
}
