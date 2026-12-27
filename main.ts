// Server-authoritative contest service. Secret from env CONTEST_SECRET if set,
// otherwise load-or-generate a random secret persisted in Deno KV (["contest-secret"]).
// Secret is never returned by any endpoint and never leaves the server.
// Client NEVER claims a score: server generates spot-the-odd rounds (answer withheld,
// rendered as BMP image), client sends only tapped cell, server computes score and
// issues timestamped HMAC code: D<day>-<YYYYMMDDHHMM UTC>-<sessionId8>-<8 char base32 HMAC>
// HMAC input: day|score|timestampMinute|sessionId8. No /finish endpoint exists.
const ENV_SECRET = Deno.env.get("CONTEST_SECRET") ?? "";
let kvPromise: Promise<Deno.Kv> | null = null;
function getKv(): Promise<Deno.Kv> {
  if (!kvPromise) {
    const path = Deno.env.get("CONTEST_KV_PATH");
    kvPromise = path ? Deno.openKv(path) : Deno.openKv();
  }
  return kvPromise;
}
let secretPromise: Promise<{ secret: string; source: "env" | "kv" }> | null = null;
function getSecret(): Promise<{ secret: string; source: "env" | "kv" }> {
  if (!secretPromise) {
    secretPromise = (async () => {
      if (ENV_SECRET) return { secret: ENV_SECRET, source: "env" as const };
      const kv = await getKv();
      const existing = await kv.get<string>(["contest-secret"]);
      if (typeof existing.value === "string" && existing.value.length >= 32) {
        return { secret: existing.value, source: "kv" as const };
      }
      const bytes = new Uint8Array(32);
      crypto.getRandomValues(bytes);
      const generated = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
      const res = await kv.atomic().check(existing).set(["contest-secret"], generated).commit();
      if (res.ok) return { secret: generated, source: "kv" as const };
      // Lost a race with another isolate: use the winner's secret.
      const winner = await kv.get<string>(["contest-secret"]);
      if (typeof winner.value === "string" && winner.value.length >= 32) {
        return { secret: winner.value, source: "kv" as const };
      }
      throw new Error("secret_init_failed");
    })();
    // Don't cache failures forever; allow retry on next request.
    secretPromise.catch(() => { secretPromise = null; });
  }
  return secretPromise;
}
const ROUNDS = 10, MIN_ANSWER_MS = 300, MAX_ANSWER_MS = 6000, SESSION_TTL_MS = 10 * 60 * 1000;
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type" };
const json = (o: unknown, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json", ...cors } });
const enc = new TextEncoder();
async function hmacHex(secret: string, msg: string) {
  const k = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32FromHex(hex: string, len: number) {
  let out = "", bits = 0, val = 0;
  for (let i = 0; i < hex.length && out.length < len; i += 2) {
    val = (val << 8) | parseInt(hex.slice(i, i + 2), 16); bits += 8;
    while (bits >= 5 && out.length < len) { bits -= 5; out += B32[(val >>> bits) & 31]; }
  }
  return out;
}
const minuteStamp = (d: Date) => `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}${String(d.getUTCHours()).padStart(2, "0")}${String(d.getUTCMinutes()).padStart(2, "0")}`;
const rand = (n: number) => Math.floor(Math.random() * n);

// --- PNG renderer: grid of circles, one odd shade. Answer never in payload.
// PNG (deflate) instead of BMP: ~10-20KB/round vs ~230KB base64 BMP.
const CRC_TABLE = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
function crc32(buf: Uint8Array): number { let c = 0xffffffff; for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; }
function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(12 + data.length), dv = new DataView(out.buffer);
  dv.setUint32(0, data.length); out.set(enc.encode(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.length, crc32(out.subarray(4, 8 + data.length)));
  return out;
}
async function renderRound(grid: number, odd: number, round: number): Promise<string> {
  const S = 240, cell = S / grid;
  const palettes = [[40,200,220],[230,80,200],[120,230,90],[250,180,60],[150,120,255]];
  const base = palettes[rand(palettes.length)];
  const delta = Math.max(28, 90 - round * 7);
  const oddCol = base.map((c) => Math.max(0, Math.min(255, c + (Math.random() < .5 ? delta : -delta))));
  const px = new Uint8Array(S * S * 3).fill(18);
  for (let i = 0; i < grid * grid; i++) {
    const cx = (i % grid) * cell + cell / 2, cy = Math.floor(i / grid) * cell + cell / 2;
    const r = cell * 0.34 * (0.92 + Math.random() * 0.16);
    const col = (i === odd ? oddCol : base).map((c) => Math.max(0, Math.min(255, c + rand(17) - 8)));
    const x0 = Math.max(0, Math.floor(cx - r)), x1 = Math.min(S - 1, Math.ceil(cx + r));
    const y0 = Math.max(0, Math.floor(cy - r)), y1 = Math.min(S - 1, Math.ceil(cy + r));
    for (let y = y0; y <= y1; y++) for (let x = x0; x <= x1; x++) {
      const dx = x - cx, dy = y - cy;
      if (dx * dx + dy * dy <= r * r) { const o = (y * S + x) * 3; px[o] = col[0]; px[o + 1] = col[1]; px[o + 2] = col[2]; }
    }
  }
  const raw = new Uint8Array(S * (1 + S * 3));
  for (let y = 0; y < S; y++) raw.set(px.subarray(y * S * 3, (y + 1) * S * 3), y * (1 + S * 3) + 1);
  const compressed = new Uint8Array(await new Response(
    new Blob([raw]).stream().pipeThrough(new CompressionStream("deflate")),
  ).arrayBuffer());
  const ihdr = new Uint8Array(13), dv = new DataView(ihdr.buffer);
  dv.setUint32(0, S); dv.setUint32(4, S); ihdr[8] = 8; ihdr[9] = 2; // 8-bit RGB
  const png = new Uint8Array(8 + 25 + 12 + compressed.length + 12);
  png.set([137, 80, 78, 71, 13, 10, 26, 10]);
  let off = 8;
  for (const chunk of [pngChunk("IHDR", ihdr), pngChunk("IDAT", compressed), pngChunk("IEND", new Uint8Array(0))]) {
    png.set(chunk, off); off += chunk.length;
  }
  let bin = ""; for (let i = 0; i < png.length; i += 8192) bin += String.fromCharCode(...png.subarray(i, i + 8192));
  return "data:image/png;base64," + btoa(bin);
}

type Session = { day: number; round: number; score: number; odd: number; grid: number; roundAt: number; createdAt: number; flags: number; intervals: number[] };
// Sessions live in Deno KV with expiry (survives isolate routing on Deploy).
const sessionKey = (token: string) => ["session", token];
const rate = new Map<string, { n: number; reset: number }>();
function rateLimited(ip: string, limit: number) {
  const now = Date.now(), r = rate.get(ip);
  if (!r || now > r.reset) { rate.set(ip, { n: 1, reset: now + 3600e3 }); return false; }
  return ++r.n > limit;
}
async function nextRound(s: Session) {
  s.grid = Math.min(6, 4 + Math.floor(s.round / 4));
  s.odd = rand(s.grid * s.grid);
  const image = await renderRound(s.grid, s.odd, s.round);
  s.roundAt = Date.now(); // clock starts after render, not before
  return { round: s.round + 1, rounds: ROUNDS, grid: s.grid, image, score: s.score };
}

export async function handler(req: Request): Promise<Response> {
  const url = new URL(req.url);
  if (req.method === "OPTIONS") return new Response(null, { headers: cors });
  let secret: string, secretSource: string;
  try {
    ({ secret, source: secretSource } = await getSecret());
  } catch {
    return json({ ok: false, error: "secret_not_configured" }, 500);
  }
  if (url.pathname === "/health") return json({ ok: true, service: "contest-verify", mode: "server-authoritative", secretSource, time: new Date().toISOString() });
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "unknown";

  if (req.method === "POST" && url.pathname === "/session") {
    if (rateLimited("s:" + ip, 30)) return json({ ok: false, error: "rate_limited" }, 429);
    const body = await req.json().catch(() => ({}));
    const day = Number(body.day);
    if (!Number.isInteger(day) || day < 1 || day > 10000) return json({ ok: false, error: "bad_day" }, 400);
    const token = crypto.randomUUID().replace(/-/g, "") + crypto.randomUUID().replace(/-/g, "");
    const s: Session = { day, round: 0, score: 0, odd: 0, grid: 4, roundAt: 0, createdAt: Date.now(), flags: 0, intervals: [] };
    const first = await nextRound(s);
    const kv = await getKv();
    await kv.set(sessionKey(token), s, { expireIn: SESSION_TTL_MS });
    return json({ ok: true, day, token, ...first });
  }

  if (req.method === "POST" && url.pathname === "/verify") {
    if (rateLimited("v:" + ip, 120)) return json({ ok: false, error: "rate_limited" }, 429);
    const body = await req.json().catch(() => ({}));
    const day = Number(body.day), score = Number(body.score), code = String(body.code || "").trim().toUpperCase();
    const m = code.match(/^D(\d+)-(\d{12})-([0-9A-F]{8})-([A-Z2-9]{8})$/);
    if (!Number.isInteger(day) || !Number.isInteger(score) || score < 0 || score > ROUNDS * 150 || !m || Number(m[1]) !== day) {
      return json({ ok: true, valid: false });
    }
    const [, , ts, id8, mac] = m;
    const mo = Number(ts.slice(4, 6)), dd = Number(ts.slice(6, 8)), hh = Number(ts.slice(8, 10)), mi = Number(ts.slice(10, 12));
    if (mo < 1 || mo > 12 || dd < 1 || dd > 31 || hh > 23 || mi > 59) return json({ ok: true, valid: false });
    const expect = base32FromHex(await hmacHex(secret, `${day}|${score}|${ts}|${id8.toLowerCase()}`), 8);
    let diff = expect.length ^ mac.length;
    for (let i = 0; i < Math.min(expect.length, mac.length); i++) diff |= expect.charCodeAt(i) ^ mac.charCodeAt(i);
    return json({ ok: true, valid: diff === 0 });
  }

  if (req.method === "POST" && url.pathname === "/answer") {
    if (rateLimited("a:" + ip, 300)) return json({ ok: false, error: "rate_limited" }, 429);
    const body = await req.json().catch(() => ({}));
    const token = String(body.token || "");
    const kv = await getKv();
    const entry = await kv.get<Session>(sessionKey(token));
    const s = entry.value;
    if (!s) return json({ ok: false, error: "bad_or_used_token" }, 422);
    if (Date.now() - s.createdAt > SESSION_TTL_MS) { await kv.delete(sessionKey(token)); return json({ ok: false, error: "session_expired" }, 422); }
    const choice = Number(body.choice), elapsed = Date.now() - s.roundAt;
    s.intervals.push(elapsed);
    let correct = false;
    if (elapsed < MIN_ANSWER_MS) { s.flags++; } // superhuman: no points, flag
    else if (elapsed <= MAX_ANSWER_MS && choice === s.odd) {
      correct = true;
      s.score += 100 + Math.max(0, 50 - Math.floor(elapsed / 100));
    }
    s.round++;
    // Atomic check-and-write: concurrent/replayed answers with same token state lose.
    if (s.flags >= 3) {
      const res = await kv.atomic().check(entry).delete(sessionKey(token)).commit();
      if (!res.ok) return json({ ok: false, error: "bad_or_used_token" }, 422);
      return json({ ok: false, error: "timing_flags", flags: s.flags }, 422);
    }
    if (s.round < ROUNDS) {
      const next = await nextRound(s);
      const remaining = Math.max(1000, s.createdAt + SESSION_TTL_MS - Date.now());
      const res = await kv.atomic().check(entry).set(sessionKey(token), s, { expireIn: remaining }).commit();
      if (!res.ok) return json({ ok: false, error: "bad_or_used_token" }, 422);
      return json({ ok: true, correct, elapsedMs: elapsed, ...next });
    }
    // finished: server-computed score, single-use token destroyed atomically before code issued
    const uniform = s.intervals.length > 5 && Math.max(...s.intervals) - Math.min(...s.intervals) < 60;
    const now = new Date(), ts = minuteStamp(now), id8 = token.slice(0, 8);
    const mac = base32FromHex(await hmacHex(secret, `${s.day}|${s.score}|${ts}|${id8}`), 8);
    const res = await kv.atomic().check(entry).delete(sessionKey(token)).commit();
    if (!res.ok) return json({ ok: false, error: "bad_or_used_token" }, 422);
    return json({ ok: true, correct, done: true, day: s.day, score: s.score, maxScore: ROUNDS * 150,
      code: `D${s.day}-${ts}-${id8}-${mac}`, timestamp: now.toISOString(), timingSuspicious: uniform || s.flags > 0 });
  }
  return json({ ok: false, error: "not_found" }, 404);
}
if (import.meta.main) Deno.serve(handler);
