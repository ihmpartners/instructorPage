/**
 * BGA SPL training records — Cloudflare Worker + D1
 *
 * Endpoints
 *   GET  /health
 *   POST /v1/auth               who am I (checks the token)
 *   GET  /v1/changes?since=ms   everything newer than `since`
 *   POST /v1/changes            push local changes, last-write-wins
 *   GET  /admin                 CFI page for issuing and revoking tokens
 *   GET  /admin/instructors
 *   POST /admin/instructors             { caa_ref, name }  -> { token }
 *   POST /admin/instructors/:id/rotate  -> { token }
 *   POST /admin/instructors/:id/revoke
 *
 * Instructor tokens look like  1234567.K7QM2XR9WT4FJ3HB6ZND
 * The part before the dot is the CAA reference, so every change is
 * attributable and the CFI can revoke one person. The part after it is 100
 * bits of randomness — that is the actual secret. Only SHA-256 of the whole
 * token is stored, so a copy of the database does not let anyone in.
 */

const CLOCK_SLOP = 5 * 60 * 1000;   // reject timestamps further ahead than this
const AUDIT_KEEP = 400 * 24 * 3600 * 1000;
const KEEP_DAILY = 30;              // days of nightly snapshots
const KEEP_MONTHLY = 400;           // days to keep the 1st-of-month ones

const TABLES = {
  students: {
    key: ["id"],
    cols: ["id", "name", "started", "age", "number", "archived"],
  },
  marks: {
    key: ["student_id", "item_id", "kind"],
    cols: ["student_id", "item_id", "kind", "marked_on", "by", "sim", "deleted"],
    defaults: { sim: 0 },
  },
  attempts: {
    key: ["id"],
    cols: ["id", "student_id", "lesson_id", "flown_on", "at_time", "by",
           "result", "notes", "points", "pts_of", "private", "deleted"],
    defaults: { private: 0 },
  },
  videos: {
    key: ["id"],
    cols: ["id", "lesson_id", "title", "url", "deleted"],
  },
  edits: {
    key: ["id"],
    cols: ["id", "lesson_id", "orig", "text", "status", "proposal_for", "deleted"],
    defaults: { status: "pending" },
  },
  card_hidden: {
    key: ["id"],
    cols: ["id", "kind", "hidden", "status", "proposal_for"],
    defaults: { status: "pending" },
  },
  card_attempts: {
    key: ["id"],
    cols: ["id", "student_id", "item_id", "flown_on", "by", "deleted"],
  },
  solo_auth: {
    key: ["id"],
    cols: ["id", "student_id", "duration", "aircraft", "details", "granted_on", "by",
           "override", "deleted"],
    /* signed_at is deliberately absent from this list — an instructor's
       ordinary push through /v1/changes must never be able to set it,
       forge a signature, or silently un-sign one by omission. It only
       ever moves through /student/sign, a completely separate code path
       gated by the student's own token, never this one. It still needs
       to be visible to instructors, though — see readOnlyCols below,
       which pull() includes but push() never looks at. */
    readOnlyCols: ["signed_at"],
  },
  aircraft: {
    key: ["id"],
    cols: ["id", "club_id", "name", "active"],
    defaults: { active: 1 },
  },
  checkouts: {
    key: ["student_id", "club_id", "kind", "ref_id"],
    cols: ["student_id", "club_id", "kind", "ref_id", "status", "d", "by"],
    defaults: { status: "unauthorised" },
  },
  flights: {
    key: ["id"],
    cols: ["id", "student_id", "flown_on", "by", "auto", "deleted"],
    defaults: { auto: 0 },
  },
  general_notes: {
    key: ["id"],
    cols: ["id", "student_id", "text", "by", "flown_on", "deleted"],
  },
};

/* ------------------------------------------------------------------ utils */
const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...cors(), ...extra },
  });

const cors = () => ({
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "authorization,content-type,x-admin-key",
  "access-control-max-age": "86400",
});

async function sha256(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time string compare, so token checks do not leak by timing. */
function sameSecret(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Crockford-ish base32, no vowels, so tokens cannot spell anything and
 *  cannot be misread as 0/O or 1/I when copied off a bit of paper. */
function secret(len = 20) {
  const alphabet = "0123456789BCDFGHJKLMNPQRSTVWXZ";
  const bytes = crypto.getRandomValues(new Uint8Array(len));
  return [...bytes].map(b => alphabet[b % alphabet.length]).join("");
}

/** True only when the DEV_MODE binding is explicitly "true". Everything
 *  that checks this gates one thing only: whether a freshly issued or
 *  rotated credential also gets written to its table's *_plain column,
 *  purely so a developer can look it back up without regenerating it.
 *  Actual authentication NEVER reads these columns and is completely
 *  unaffected by this either way — see the warning at the top of
 *  schema.sql before ever setting this near real student data. */
function isDevMode(env) {
  return env.DEV_MODE === "true" || env.DEV_MODE === true;
}

const normaliseRef = r => String(r || "").trim().toUpperCase().replace(/\s+/g, "");
const validRef = r => /^[A-Z0-9][A-Z0-9/-]{2,19}$/.test(r);

function clamp(ts, now) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return now;
  return Math.min(n, now + CLOCK_SLOP);
}

/* ------------------------------------------------------------------- auth
 * Three distinct kinds of credential, three distinct scopes:
 *   - an instructor's token resolves to one club, via a hash lookup that
 *     needs no club context to work — see the note on caa_ref below.
 *   - a club admin key resolves to exactly that one club, the same way.
 *   - the super admin key is a single Worker secret; there is only one.
 * None of the three can be upgraded into either of the others.
 */
async function whoami(request, env) {
  const header = request.headers.get("authorization") || "";
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token || token.indexOf(".") < 1) return null;
  /* Looking this up by hash rather than by the caa_ref prefix is what lets
     the same real person hold a rating — and the same CAA reference — at
     two different clubs without a collision: the prefix is a mnemonic for
     the person reading the token, never the actual lookup key. */
  const hash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT id, club_id, caa_ref, name, active, can_edit FROM instructors WHERE token_hash = ?`
  ).bind(hash).first();
  if (!row || !row.active) return null;
  return row;
}

/** Tables only an editor may write to. Enforced here, not just hidden in the
 *  UI, because a stale app or a direct API call should not be able to bypass
 *  a CFI's decision about who can change the shared syllabus text. */
const EDITOR_ONLY = new Set(["edits", "card_hidden"]);
/** Requires can_edit, the same permission gate as EDITOR_ONLY above, but
 *  without any of the moderation-queue behaviour that set also drives
 *  (pending status, shadow rows) — aircraft is a permission question only,
 *  not something that needs review before it's live. Kept as a separate
 *  set rather than folding aircraft into EDITOR_ONLY itself, since that
 *  set's other meaning (moderated) genuinely doesn't apply here. */
const REQUIRES_EDITOR = new Set(["edits", "card_hidden", "aircraft"]);
/** Tables genuinely partitioned by club, not just attributed to one for
 *  provenance — see the note on aircraft/checkouts in schema.sql. */
const CLUB_SCOPED = new Set(["aircraft", "checkouts"]);

const isSuperAdmin = (request, env) =>
  !!env.SUPER_ADMIN_KEY && sameSecret(request.headers.get("x-admin-key") || "", env.SUPER_ADMIN_KEY);

/** Resolves a club admin key to the one club it belongs to, or null. Unlike
 *  the old single-secret ADMIN_KEY, this is per-club and database-stored —
 *  a Worker secret can only ever hold one value, and this deployment now
 *  serves many clubs. */
async function clubAdmin(request, env) {
  const key = request.headers.get("x-admin-key") || "";
  if (!key) return null;
  const hash = await sha256(key);
  return env.DB.prepare("SELECT id, name FROM clubs WHERE admin_key_hash = ? AND active = 1")
    .bind(hash).first();
}

async function audit(env, who, action, detail, clubId) {
  await env.DB.prepare(
    "INSERT INTO audit (at, club_id, instructor, caa_ref, action, detail) VALUES (?,?,?,?,?,?)"
  ).bind(Date.now(), clubId ?? who?.club_id ?? null, who?.name ?? null,
         who?.caa_ref ?? null, action, detail ?? null).run();
}

/* ------------------------------------------------------------------- pull */
async function pull(env, since, clubId) {
  const out = { since, now: Date.now() };
  for (const [table, spec] of Object.entries(TABLES)) {
    const cols = [...spec.cols, ...(spec.readOnlyCols || []), "updated_at", "updated_by"].join(", ");
    /* Instructor-submitted edits and card changes only reach the ordinary
       sync channel once approved — see push()'s note on the same tables.
       A pending row still exists in the database (the super admin needs to
       see it to review it), it just never gets sent out here. The person
       who proposed it still sees it on their own device regardless, since
       that's their own local, optimistic state from the moment they saved
       it — this only concerns what reaches everyone else. */
    const statusFilter = EDITOR_ONLY.has(table) ? "AND status = 'approved'" : "";
    /* Aircraft and checkouts never leave the club they belong to — every
       other table here is either fully global or attributed-but-shared,
       but these two are genuinely partitioned, so a plain "since" filter
       on its own would leak one club's fleet and checkout status to
       every other club's instructors. */
    const clubFilter = CLUB_SCOPED.has(table) ? "AND club_id = ?" : "";
    const binds = CLUB_SCOPED.has(table) ? [since, clubId] : [since];
    const { results } = await env.DB.prepare(
      `SELECT ${cols} FROM ${table} WHERE updated_at > ? ${statusFilter} ${clubFilter} ORDER BY updated_at LIMIT 5000`
    ).bind(...binds).all();
    out[table] = results ?? [];
  }
  return out;
}

/* ------------------------------------------------------------------- push */
/** ------------------------------------------------------------------ push
 * Rows for edits/card_hidden from someone without can_edit are dropped, not
 * errored — an editor who gets demoted mid-session, or an old queued change
 * from before a demotion, should not jam up the rest of that phone's sync.
 * The refused count comes back so the app can tell the person plainly.
 */
async function push(env, who, body) {
  const now = Date.now();
  const stmts = [];
  const counts = {};
  let refused = 0;

  for (const [table, spec] of Object.entries(TABLES)) {
    const rows = Array.isArray(body[table]) ? body[table] : [];
    if (REQUIRES_EDITOR.has(table) && !who.can_edit && rows.length) {
      refused += rows.length;
      counts[table] = 0;
      await audit(env, who, "refused-edit", `${table}: ${rows.length} row(s)`);
      continue;                       // drop silently — see push()'s docstring
    }
    counts[table] = 0;
    if (!rows.length) continue;
    if (rows.length > 2000) throw new HttpError(413, `too many ${table} rows in one push`);

    const cols = [...spec.cols, "updated_at", "updated_by"];
    const placeholders = cols.map(() => "?").join(",");
    const updates = cols
      .filter(c => !spec.key.includes(c))
      .map(c => `${c} = excluded.${c}`)
      .join(", ");
    const sql =
      `INSERT INTO ${table} (${cols.map(q).join(",")}) VALUES (${placeholders}) ` +
      `ON CONFLICT (${spec.key.map(q).join(",")}) DO UPDATE SET ${updates} ` +
      `WHERE excluded.updated_at > ${table}.updated_at`;

    for (const row of rows) {
      for (const k of spec.key) {
        if (k === "club_id" && CLUB_SCOPED.has(table)) continue;   // forced below, never sent by a client
        if (row[k] === undefined || row[k] === null || row[k] === "") {
          throw new HttpError(400, `${table} row missing ${k}`);
        }
      }

      /* Aircraft belong to exactly one club, and its id is the sole primary
         key — without this check, knowing or guessing another club's
         aircraft id would be enough to steal that row's ownership, since
         club_id is otherwise always forced from the pusher's own identity
         a few lines down. A resubmission against something already owned
         by a different club is refused outright, not silently reassigned. */
      if (table === "aircraft") {
        const existing = await env.DB.prepare("SELECT club_id FROM aircraft WHERE id = ?")
          .bind(row.id).first();
        if (existing && existing.club_id !== who.club_id) { refused++; continue; }
      }
      /* checkouts can't be hijacked the same way — club_id is part of its
         own primary key, always forced to the pusher's club below, so a
         write from another club simply lands in that club's own partition
         rather than touching this one at all. What it CAN do is create
         nonsense — a club claiming a status on an aircraft that isn't
         theirs — so an aircraft-kind checkout is checked against who
         actually owns the referenced airframe instead. */
      if (table === "checkouts" && row.kind === "aircraft") {
        const owner = await env.DB.prepare("SELECT club_id FROM aircraft WHERE id = ?")
          .bind(row.ref_id).first();
        if (!owner || owner.club_id !== who.club_id) { refused++; continue; }
      }

      /* A resubmission against an id that's already approved must not
         overwrite that live row in place — the moment it did, the
         currently-correct text would vanish for every other instructor
         until someone got round to approving the replacement. Instead it's
         stored as a shadow row under a reserved suffix, leaving the live
         row untouched; approving it copies the new content across, see
         /superadmin/edits and /superadmin/card-hidden below. */
      let targetId = row.id, proposalFor = null;
      if (EDITOR_ONLY.has(table)) {
        if (String(row.id).includes("~proposal")) {
          throw new HttpError(400, "id may not contain the reserved marker \"~proposal\"");
        }
        const existing = await env.DB.prepare(`SELECT status FROM ${table} WHERE id = ?`)
          .bind(row.id).first();
        if (existing && existing.status === "approved") {
          proposalFor = row.id;
          targetId = row.id + "~proposal";
        }
      }

      const values = cols.map(c => {
        if (c === "id" && EDITOR_ONLY.has(table)) return targetId;
        if (c === "proposal_for" && EDITOR_ONLY.has(table)) return proposalFor;
        /* Never trusted from the payload, the same reasoning as
           updated_by — an instructor's own club_id is the only value
           that can ever land here, regardless of what a client sends. */
        if (c === "club_id" && CLUB_SCOPED.has(table)) return who.club_id;
        if (c === "updated_at") return clamp(row.updated_at, now);
        if (c === "updated_by") return who.id;
        /* Instructor submissions to these two tables are proposals, not
           live changes — always pending here regardless of what a client
           sends, the same way updated_by is always the server's own idea
           of who's asking, never taken on trust from the payload. Approval
           happens only through /superadmin, a separate code path this
           function never touches. */
        if (c === "status" && EDITOR_ONLY.has(table)) return "pending";
        const v = row[c];
        if (v === undefined || v === null) {
          // A NOT NULL DEFAULT column left out of an older or partial
          // payload should fall back to its default, not crash the batch —
          // one malformed row must not take every other row in it down too.
          return spec.defaults && c in spec.defaults ? spec.defaults[c] : null;
        }
        return typeof v === "boolean" ? (v ? 1 : 0) : v;
      });
      stmts.push(env.DB.prepare(sql).bind(...values));
      counts[table]++;
    }
  }

  if (stmts.length) await env.DB.batch(stmts);
  await env.DB.prepare("UPDATE instructors SET last_seen = ? WHERE id = ?")
    .bind(now, who.id).run();
  return { now, accepted: counts, refused };
}

const q = c => `"${c}"`;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/* ----------------------------------------------------------------- backup
   D1's Time Travel already lets you rewind the database itself. What it does
   not give you is a file you can download, hand to a successor, or restore
   into something that is not Cloudflare — so the nightly job writes a plain
   JSON snapshot of every table. It goes to R2 if a bucket is bound, and to a
   table in D1 if not, so a club can deploy without setting up R2 at all. */

async function snapshot(env) {
  const out = {
    kind: "bga-spl-backup",
    version: 1,
    taken_at: new Date().toISOString(),
  };
  for (const table of [...Object.keys(TABLES), "instructors", "clubs"]) {
    const cols = table === "instructors"
      ? "id, club_id, caa_ref, name, active, created_at, last_seen"   // never the hashes
      : table === "clubs"
      ? "id, name, active, created_at"                                // never the hash
      : "*";
    const { results } = await env.DB.prepare(`SELECT ${cols} FROM ${table}`).all();
    out[table] = results ?? [];
  }
  return out;
}

const backupName = (d = new Date()) => `daily/${d.toISOString().slice(0, 10)}.json`;

async function putBackup(env, name, text) {
  if (env.BACKUPS) {
    await env.BACKUPS.put(name, text, {
      httpMetadata: { contentType: "application/json" },
    });
  } else {
    await env.DB.prepare(
      "INSERT OR REPLACE INTO backups (name, at, bytes, body) VALUES (?,?,?,?)"
    ).bind(name, Date.now(), text.length, text).run();
  }
}

async function listBackups(env) {
  if (env.BACKUPS) {
    const listing = await env.BACKUPS.list({ prefix: "daily/" });
    return listing.objects
      .map(o => ({ name: o.key, at: new Date(o.uploaded).getTime(), bytes: o.size }))
      .sort((a, b) => b.at - a.at);
  }
  const { results } = await env.DB.prepare(
    "SELECT name, at, bytes FROM backups ORDER BY at DESC"
  ).all();
  return results ?? [];
}

async function readBackup(env, name) {
  if (env.BACKUPS) {
    const obj = await env.BACKUPS.get(name);
    return obj ? obj.text() : null;
  }
  const row = await env.DB.prepare("SELECT body FROM backups WHERE name = ?")
    .bind(name).first();
  return row ? row.body : null;
}

/** Keep every night for a month, then the 1st of each month for a year. */
function expired(name, now) {
  const day = name.slice(-15, -5);                 // YYYY-MM-DD
  const age = (now - Date.parse(day + "T00:00:00Z")) / 86400000;
  if (!Number.isFinite(age)) return false;
  const monthly = day.endsWith("-01");
  return age > (monthly ? KEEP_MONTHLY : KEEP_DAILY);
}

async function runBackup(env) {
  const now = Date.now();
  const name = backupName();
  const text = JSON.stringify(await snapshot(env));
  await putBackup(env, name, text);

  let removed = 0;
  for (const b of await listBackups(env)) {
    if (!expired(b.name, now)) continue;
    if (env.BACKUPS) await env.BACKUPS.delete(b.name);
    else await env.DB.prepare("DELETE FROM backups WHERE name = ?").bind(b.name).run();
    removed++;
  }
  await audit(env, { name: "system", caa_ref: "backup" }, "backup",
              `${name} ${text.length}B, pruned ${removed}`);
  return { name, bytes: text.length, pruned: removed,
           store: env.BACKUPS ? "r2" : "d1" };
}

/* ------------------------------------------------------------- AI insights
 * The instructor never talks to Anthropic directly — the API key would have
 * to live on the phone for that, which isn't safe. Instead the app sends a
 * small structured summary (no name, no free text) and this endpoint builds
 * the actual prompt itself, so a request can't smuggle arbitrary text into
 * the model call. If the club hasn't set ANTHROPIC_API_KEY the feature is
 * simply off — this is opt-in per club, not on by default.
 */
const AI_MODEL = "claude-sonnet-5";
const AI_MAX_EXERCISE_GROUPS = 40;

function validAiSummary(s) {
  if (!s || typeof s !== "object") return "missing summary";
  if (s.ageYears != null && (typeof s.ageYears !== "number" || s.ageYears < 4 || s.ageYears > 100))
    return "ageYears out of range";
  if (typeof s.flights !== "number" || s.flights < 0 || s.flights > 5000)
    return "flights out of range";
  if (!Array.isArray(s.groups) || s.groups.length > AI_MAX_EXERCISE_GROUPS)
    return "groups missing or too many";
  for (const g of s.groups) {
    if (typeof g.name !== "string" || g.name.length > 120) return "bad group name";
    for (const k of ["total", "briefed", "taught", "sat", "attempts"]) {
      if (typeof g[k] !== "number" || g[k] < 0 || g[k] > 500) return `bad ${k}`;
    }
  }
  return null;
}

function buildAiPrompt(s) {
  const lines = [
    "You are advising a British Gliding Association flying instructor on a " +
    "student pilot's training record. Give a short, practical, encouraging " +
    "analysis (roughly 250-400 words) covering: the overall pace of progress, " +
    "any exercise groups that have taken a lot of attempts without reaching " +
    "satisfactory, and — only if an age is given — whether the flight count " +
    "looks proportionate for the student's age and stage of training. A high " +
    "flights-to-age ratio is not automatically a problem; say what it might " +
    "mean either way rather than assuming. If the data is too thin for a " +
    "judgement on something, say so plainly instead of guessing. Do not " +
    "invent facts beyond what is given below. The student is not named here " +
    "and you do not need a name to answer.",
    "",
    "Student summary:",
  ];
  if (s.ageYears) lines.push(`- Age: ${s.ageYears}`);
  if (s.startedDate) lines.push(`- Training started: ${s.startedDate}`);
  lines.push(`- Today: ${s.todayDate}`);
  lines.push(`- Total flights logged: ${s.flights}`);
  if (s.ageYears) lines.push(`- Flights \u00f7 age: ${(s.flights / s.ageYears).toFixed(1)}`);
  const totalItems = s.groups.reduce((n, g) => n + g.total, 0);
  const totalSat = s.groups.reduce((n, g) => n + g.sat, 0);
  lines.push(`- Card items satisfactory: ${totalSat} of ${totalItems}`);
  lines.push("", "Exercise groups (briefed/taught/satisfactory out of total items, attempts logged):");
  s.groups.forEach(g => lines.push(
    `  ${g.name}: ${g.briefed}/${g.taught}/${g.sat} of ${g.total}, ${g.attempts} attempt(s)`));
  return lines.join("\n");
}

async function aiDailyCount(env, caaRef, since) {
  const row = await env.DB.prepare(
    "SELECT COUNT(*) n FROM audit WHERE caa_ref = ? AND action = 'ai-insight' AND at > ?"
  ).bind(caaRef, since).first();
  return row ? row.n : 0;
}

async function aiInsight(env, who, body) {
  if (!env.ANTHROPIC_API_KEY) {
    throw new HttpError(501, "AI insights are not enabled for this club");
  }
  const problem = validAiSummary(body);
  if (problem) throw new HttpError(400, `bad request: ${problem}`);

  const limit = Number(env.AI_DAILY_LIMIT) || 20;
  const startOfDay = new Date().setUTCHours(0, 0, 0, 0);
  const used = await aiDailyCount(env, who.caa_ref, startOfDay);
  if (used >= limit) {
    throw new HttpError(429, `daily AI insight limit reached (${limit} per account) — try again tomorrow`);
  }

  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-api-key": env.ANTHROPIC_API_KEY,
      "anthropic-version": "2023-06-01",
    },
    body: JSON.stringify({
      model: AI_MODEL,
      max_tokens: 700,
      messages: [{ role: "user", content: buildAiPrompt(body) }],
    }),
  });
  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new HttpError(502, `AI service error: ${detail.slice(0, 200)}`);
  }
  const data = await res.json();
  const text = (data.content || [])
    .filter(b => b.type === "text").map(b => b.text).join("\n").trim();
  await audit(env, who, "ai-insight", `${body.groups.length} group(s), ${body.flights} flights`);
  return { text, remaining: Math.max(0, limit - used - 1) };
}

/* --------------------------------------------------------------- release
 * Distributing a new build of the app itself is a different thing from
 * syncing data, and deliberately stays manual: this never lets a phone pull
 * down and run new code on its own. All it does is let a phone notice a
 * newer build exists and show a link — the person still has to open that
 * link and replace their saved copy themselves, the same way they installed
 * it the first time. The upload side is behind the same ADMIN_KEY as
 * issuing tokens, so nothing here creates a new way in beyond what already
 * existed for that.
 *
 * The file itself goes to R2 (it runs 2+ MB, a poor fit for a D1 row); only
 * the version string and a timestamp live in D1, so a plain sync doesn't
 * have to fetch from R2 just to answer "is there anything newer".
 */
const RELEASE_KEY = "release/index.html";
const RELEASE_MAX_BYTES = 12 * 1024 * 1024;   // generous; the app itself is ~2.5MB

async function getReleaseMeta(env) {
  return env.DB.prepare("SELECT version, uploaded_at FROM release_meta WHERE id = 1").first();
}

async function putRelease(env, who, version, html) {
  if (!env.RELEASES) {
    throw new HttpError(501, "no R2 bucket bound for releases — see wrangler.toml");
  }
  if (typeof version !== "string" || !version.trim() || version.length > 100) {
    throw new HttpError(400, "version must be a short, non-empty string");
  }
  if (typeof html !== "string" || !html.trim()) {
    throw new HttpError(400, "html is required");
  }
  if (html.length > RELEASE_MAX_BYTES) {
    throw new HttpError(413, `file too large (${(html.length / 1e6).toFixed(1)} MB)`);
  }
  if (!/^\s*<!DOCTYPE html>/i.test(html)) {
    throw new HttpError(400, "doesn't look like the app's HTML file (no <!DOCTYPE html>)");
  }
  const now = Date.now();
  await env.RELEASES.put(RELEASE_KEY, html, {
    httpMetadata: { contentType: "text/html; charset=utf-8" },
    customMetadata: { version, uploadedAt: String(now) },
  });
  await env.DB.prepare(
    `INSERT INTO release_meta (id, version, uploaded_at, uploaded_by) VALUES (1,?,?,?)
     ON CONFLICT (id) DO UPDATE SET version=excluded.version,
       uploaded_at=excluded.uploaded_at, uploaded_by=excluded.uploaded_by`
  ).bind(version.trim(), now, who.name).run();
  await audit(env, who, "release", `${version} \u00b7 ${(html.length / 1e6).toFixed(2)} MB`);
  return { version: version.trim(), uploaded_at: now };
}

async function getReleaseFile(env) {
  if (!env.RELEASES) return null;
  return env.RELEASES.get(RELEASE_KEY);
}

/* -------------------------------------------------------------- students'
 * own view. A student sees only their own marks and non-private notes, read
 * only, through a separate opaque token that has no admin capability and no
 * visibility of anyone else's record. Their token never touches the same
 * table as an instructor's, and this endpoint never reuses pull() — that
 * returns the whole club's data by design, which is correct for an
 * instructor and wrong for a student.
 */
async function studentAuth(request, env) {
  const header = request.headers.get("authorization") || "";
  const token = header.replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;
  const hash = await sha256(token);
  const row = await env.DB.prepare(
    `SELECT sa.student_id, s.name, s.number, s.archived
     FROM student_access sa JOIN students s ON s.id = sa.student_id
     WHERE sa.token_hash = ?`
  ).bind(hash).first();
  if (!row || row.archived) return null;
  return { id: row.student_id, name: row.name, number: row.number };
}

async function issueStudentAccess(env, who, studentId) {
  const student = await env.DB.prepare("SELECT id, name FROM students WHERE id = ? AND archived = 0")
    .bind(studentId).first();
  if (!student) throw new HttpError(404, "no such student");
  const token = "STU-" + secret(22);
  await env.DB.prepare(
    `INSERT INTO student_access (student_id, token_hash, token_plain, created_at, created_by) VALUES (?,?,?,?,?)
     ON CONFLICT (student_id) DO UPDATE SET token_hash=excluded.token_hash, token_plain=excluded.token_plain,
       created_at=excluded.created_at, created_by=excluded.created_by`
  ).bind(studentId, await sha256(token), isDevMode(env) ? token : null, Date.now(), who.caa_ref).run();
  await audit(env, who, "student-access", `issued for ${student.name}`);
  return { student_id: studentId, name: student.name, token };
}

async function revokeStudentAccess(env, who, studentId) {
  const student = await env.DB.prepare("SELECT name FROM students WHERE id = ?").bind(studentId).first();
  await env.DB.prepare("DELETE FROM student_access WHERE student_id = ?").bind(studentId).run();
  await audit(env, who, "student-access-revoke", student ? student.name : studentId);
}

/** Every club a student has some record of activity at — derived, not
 *  stored, from whichever instructors have actually touched their marks
 *  or recorded a checkout for them. Used only to help a super admin judge
 *  whether two candidate records genuinely look like the same person
 *  before merging them; never exposed anywhere else. */
async function studentClubs(env, studentId) {
  const { results } = await env.DB.prepare(
    `SELECT DISTINCT c.name FROM clubs c WHERE c.id IN (
       SELECT DISTINCT i.club_id FROM marks m JOIN instructors i ON i.id = m.updated_by
         WHERE m.student_id = ?
       UNION
       SELECT DISTINCT i.club_id FROM general_notes n JOIN instructors i ON i.id = n.updated_by
         WHERE n.student_id = ?
       UNION
       SELECT DISTINCT club_id FROM checkouts WHERE student_id = ?
     ) ORDER BY c.name`
  ).bind(studentId, studentId, studentId).all();
  return (results ?? []).map(r => r.name);
}

/** A quick activity summary for one student — enough for a super admin to
 *  judge, alongside studentClubs() above, whether two records genuinely
 *  look like duplicates before an irreversible merge. */
async function studentSummary(env, studentId) {
  const student = await env.DB.prepare(
    "SELECT id, name, started, age, number, archived, merged_into, updated_at FROM students WHERE id = ?"
  ).bind(studentId).first();
  if (!student) return null;
  const counts = {};
  for (const t of ["marks", "attempts", "card_attempts", "flights", "general_notes", "solo_auth", "checkouts"]) {
    const row = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${t} WHERE student_id = ?`)
      .bind(studentId).first();
    counts[t] = row.n;
  }
  const access = await env.DB.prepare("SELECT token_plain FROM student_access WHERE student_id = ?")
    .bind(studentId).first();
  return { ...student, counts, clubs: await studentClubs(env, studentId),
           access_token_plain: access ? access.token_plain : null };
}

/** Merges two or more student records into one brand-new one. The
 *  originals are never edited or deleted — only archived and stamped with
 *  merged_into — because they may hold genuinely conflicting data (both
 *  clubs independently marking the same exercise satisfactory on
 *  different dates), and there is no way to fold that into one of the
 *  *existing* records without silently picking a winner and discarding
 *  the other side's history. A fresh id sidesteps that: every event from
 *  every source student is either copied across verbatim (append-only
 *  history — attempts, flights, notes, solo authorisations, each with
 *  their own row id, so nothing can collide) or resolved by whichever is
 *  more recent (marks and checkouts, which are keyed on the item or
 *  aircraft itself, not a row id — two records CAN have entries for the
 *  exact same key, and only one status is meaningful at a time). Needed
 *  because students are created locally, offline-first, on whichever
 *  instructor's phone first meets them — if the same real person is added
 *  independently at two clubs before either device has synced, nothing
 *  can catch that at creation time, only after the fact. */
async function mergeStudents(env, who, ids, name, started, number) {
  const uniqueIds = [...new Set(Array.isArray(ids) ? ids : [])];
  if (uniqueIds.length < 2) throw new HttpError(400, "need at least two distinct students to merge");
  if (!String(name || "").trim()) throw new HttpError(400, "name is required");

  const rows = await Promise.all(uniqueIds.map(id =>
    env.DB.prepare("SELECT id, name, merged_into FROM students WHERE id = ?").bind(id).first()));
  const missingAt = rows.findIndex(r => !r);
  if (missingAt !== -1) throw new HttpError(404, `no such student: ${uniqueIds[missingAt]}`);
  const alreadyMerged = rows.filter(r => r.merged_into);
  if (alreadyMerged.length) {
    throw new HttpError(409, `already merged elsewhere, cannot merge again: ${alreadyMerged.map(r => r.name).join(", ")}`);
  }

  const newId = "stu_" + secret(12).toLowerCase();
  const now = Date.now();
  const actor = who.name || "super admin";
  const placeholders = uniqueIds.map(() => "?").join(",");

  await env.DB.prepare(
    `INSERT INTO students (id, name, started, age, number, archived, updated_at, updated_by)
     VALUES (?,?,?,NULL,?,0,?,?)`
  ).bind(newId, name.trim(), started || null, number || null, now, actor).run();

  /* Append-only tables: every row has its own id, so every row from every
     source student is copied across as-is, under a fresh id, with nothing
     to reconcile — the full combined history becomes the new student's
     history. */
  const appendOnly = [
    ["attempts", ["lesson_id", "flown_on", "at_time", "by", "result", "notes", "points", "pts_of", "private", "deleted"], "att"],
    ["card_attempts", ["item_id", "flown_on", "by", "deleted"], "ca"],
    ["flights", ["flown_on", "by", "auto", "deleted"], "flt"],
    ["general_notes", ["text", "by", "flown_on", "deleted"], "note"],
    ["solo_auth", ["duration", "aircraft", "details", "granted_on", "by", "override", "signed_at", "deleted"], "solo"],
  ];
  for (const [table, cols, idPrefix] of appendOnly) {
    const { results } = await env.DB.prepare(
      `SELECT ${cols.join(", ")} FROM ${table} WHERE student_id IN (${placeholders})`
    ).bind(...uniqueIds).all();
    for (const r of results ?? []) {
      const newRowId = idPrefix + "_" + secret(10).toLowerCase();
      const vals = cols.map(c => r[c] ?? null);
      await env.DB.prepare(
        `INSERT INTO ${table} (id, student_id, ${cols.join(", ")}, updated_at, updated_by)
         VALUES (?, ?, ${cols.map(() => "?").join(",")}, ?, ?)`
      ).bind(newRowId, newId, ...vals, now, actor).run();
    }
  }

  /* Keyed tables: student_id is part of what makes a row unique, so two
     source students CAN have a row for the exact same key (the same card
     item, or the same aircraft at the same club) — only the more recently
     updated one is meaningful, the same "newest wins" rule used
     everywhere else two instructors' changes need reconciling. */
  const lww = [
    { table: "marks", key: ["item_id", "kind"], cols: ["marked_on", "by", "sim", "deleted"] },
    { table: "checkouts", key: ["club_id", "kind", "ref_id"], cols: ["status", "d", "by"] },
  ];
  for (const { table, key, cols } of lww) {
    const { results } = await env.DB.prepare(
      `SELECT ${key.join(", ")}, ${cols.join(", ")}, updated_at FROM ${table}
       WHERE student_id IN (${placeholders}) ORDER BY updated_at ASC`
    ).bind(...uniqueIds).all();
    const winners = new Map();
    for (const r of results ?? []) winners.set(key.map(k => r[k]).join("\u0000"), r);
    for (const r of winners.values()) {
      const keyVals = key.map(k => r[k]);
      const colVals = cols.map(c => r[c] ?? null);
      await env.DB.prepare(
        `INSERT INTO ${table} (student_id, ${key.join(", ")}, ${cols.join(", ")}, updated_at, updated_by)
         VALUES (?, ${key.map(() => "?").join(",")}, ${cols.map(() => "?").join(",")}, ?, ?)`
      ).bind(newId, ...keyVals, ...colVals, now, actor).run();
    }
  }

  for (const id of uniqueIds) {
    await env.DB.prepare("UPDATE students SET archived = 1, merged_into = ?, updated_at = ? WHERE id = ?")
      .bind(newId, now, id).run();
    await revokeStudentAccess(env, who, id);
  }
  const access = await issueStudentAccess(env, who, newId);
  await audit(env, who, "student-merge",
    `${rows.map(r => r.name).join(" + ")} \u2192 ${name.trim()} (${newId})`);
  return { id: newId, name: name.trim(), accessToken: access.token };
}

/** Merge the base card structure with the club's live customisations —
 *  hidden lines, hidden checkboxes, corrected wording — so a student sees
 *  exactly the same card their instructors do, never the unmodified BGA
 *  original underneath it. */
async function mergedCardStructure(env) {
  const base = await env.DB.prepare("SELECT json FROM card_structure WHERE id = 1").first();
  if (!base) return null;
  const stored = JSON.parse(base.json);
  const groups = stored.groups || stored;   // tolerate the older items-only shape
  const lessons = stored.lessons || {};

  const { results: hidden } = await env.DB.prepare(
    "SELECT id, kind, hidden FROM card_hidden WHERE hidden = 1"
  ).all();
  const hiddenGroups = new Set(hidden.filter(h => h.kind === "group").map(h => h.id));
  const hiddenItems = new Set(hidden.filter(h => h.kind === "item").map(h => h.id));
  const hiddenBoxes = new Set(
    hidden.filter(h => h.kind === "boxes").map(h => h.id.replace(/!boxes$/, ""))
  );

  const { results: edits } = await env.DB.prepare(
    "SELECT id, text FROM edits WHERE deleted = 0"
  ).all();
  const editMap = new Map(edits.map(e => [e.id, e.text]));

  const mergedGroups = groups
    .filter(g => !hiddenGroups.has(g.id))
    .map(g => ({
      ...g,
      title: editMap.has(g.id) ? editMap.get(g.id) : g.title,
      items: g.items
        .filter(it => !hiddenItems.has(it.id))
        .map(it => ({
          ...it,
          t: editMap.has(it.id) ? editMap.get(it.id) : it.t,
          hiddenBoxes: BOX_KINDS.filter(k => hiddenBoxes.has(`${it.id}#${k}`)),
        })),
    }))
    .filter(g => g.items.length);
  return { groups: mergedGroups, lessons };
}
const BOX_KINDS = ["brief", "taught", "attempt", "sat"];
/** Fixed, universal launch methods — not club property the way an
 *  airframe is, so there's no table of these to manage, just this shared
 *  vocabulary both server and client agree on. Keys only; display labels
 *  live in the client, the same split as CHECKOUT_STATUSES below. */
const LAUNCH_TYPES = ["aerotow", "winch", "autotow", "bungy"];
const CHECKOUT_STATUSES = ["unauthorised", "on_checks", "off_checks", "local", "xc", "self_briefing"];

async function studentData(env, student) {
  const [marks, cardAttempts, flights, attempts, structure, solo, checkouts] = await Promise.all([
    env.DB.prepare("SELECT item_id, kind, marked_on, by FROM marks WHERE student_id = ? AND deleted = 0")
      .bind(student.id).all(),
    env.DB.prepare("SELECT item_id, flown_on FROM card_attempts WHERE student_id = ? AND deleted = 0")
      .bind(student.id).all(),
    env.DB.prepare("SELECT flown_on FROM flights WHERE student_id = ? AND deleted = 0")
      .bind(student.id).all(),
    env.DB.prepare(
      `SELECT lesson_id, flown_on, result, notes, private FROM attempts
       WHERE student_id = ? AND deleted = 0 ORDER BY flown_on DESC`
    ).bind(student.id).all(),
    mergedCardStructure(env),
    latestSoloAuth(env, student.id),
    studentCheckouts(env, student.id),
  ]);
  return {
    name: student.name,
    number: student.number || null,
    marks: marks.results ?? [],
    card_attempts: cardAttempts.results ?? [],
    flights: (flights.results ?? []).length,
    attempts: (attempts.results ?? []).map(a => ({
      lesson_id: a.lesson_id, flown_on: a.flown_on, result: a.result,
      notes: a.private ? null : a.notes,
    })),
    card: structure ? structure.groups : [],
    lessons: structure ? structure.lessons : {},
    solo_auth: solo,
    checkouts,
  };
}

/** Every checkout status for a student, across every club they've trained
 *  at — a student is global, so their own view shows the whole picture,
 *  unlike an instructor's, which only ever sees their own club's slice.
 *  Aircraft names are resolved here so the page doesn't need a second
 *  round trip; launch-type rows carry their fixed key straight through,
 *  since there's no table row behind those to look up. */
async function studentCheckouts(env, studentId) {
  const { results } = await env.DB.prepare(
    `SELECT c.club_id, c.kind, c.ref_id, c.status, c.d, c.by, cl.name AS club_name,
            a.name AS aircraft_name
     FROM checkouts c
     JOIN clubs cl ON cl.id = c.club_id
     LEFT JOIN aircraft a ON a.id = c.ref_id AND c.kind = 'aircraft'
     WHERE c.student_id = ? AND c.status != 'unauthorised'
     ORDER BY cl.name, c.kind, a.name, c.ref_id`
  ).bind(studentId).all();
  return results ?? [];
}

/** The single most recent, non-deleted solo authorisation for a student, or
 *  null if none exists — the one thing both the instructor app and the
 *  student page ever show, deliberately never a history of past ones. */
async function latestSoloAuth(env, studentId) {
  const row = await env.DB.prepare(
    `SELECT id, duration, aircraft, details, granted_on, by, signed_at, updated_at
     FROM solo_auth WHERE student_id = ? AND deleted = 0
     ORDER BY updated_at DESC LIMIT 1`
  ).bind(studentId).first();
  return row || null;
}

/* ------------------------------------------------------------------ admin */
async function adminRoutes(request, env, path) {
  const club = await clubAdmin(request, env);
  if (!club) return json({ error: "bad admin key" }, 401);
  const acting = { name: "CFI", caa_ref: "admin", club_id: club.id };

  if (path === "/admin/instructors" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, caa_ref, name, active, can_edit, created_at, last_seen, token_plain FROM instructors WHERE club_id = ? ORDER BY name"
    ).bind(club.id).all();
    return json({ club: { id: club.id, name: club.name }, instructors: results ?? [] });
  }

  if (path === "/admin/instructors" && request.method === "POST") {
    const { caa_ref, name, can_edit } = await request.json();
    const ref = normaliseRef(caa_ref);
    if (!validRef(ref)) return json({ error: "CAA reference looks wrong" }, 400);
    if (!String(name || "").trim()) return json({ error: "name is required" }, 400);

    const token = `${ref}.${secret()}`;
    const id = "ins_" + secret(10).toLowerCase();
    try {
      await env.DB.prepare(
        `INSERT INTO instructors (id, club_id, caa_ref, name, token_hash, token_plain, active, can_edit, created_at)
         VALUES (?,?,?,?,?,?,1,?,?)`
      ).bind(id, club.id, ref, String(name).trim(), await sha256(token), isDevMode(env) ? token : null,
             can_edit ? 1 : 0, Date.now()).run();
    } catch (e) {
      return json({ error: `${ref} already has a token at ${club.name} — rotate it instead` }, 409);
    }
    await audit(env, acting, "issue", `${ref}${can_edit ? " (editor)" : ""}`);
    return json({ id, caa_ref: ref, name, can_edit: !!can_edit, token });
  }

  let m = path.match(/^\/admin\/instructors\/([\w]+)\/(rotate|revoke|restore|editor|noeditor)$/);
  if (m && request.method === "POST") {
    const [, id, action] = m;
    /* club_id in this WHERE clause is what stops one club's admin key from
       reaching into another club's roster, even by guessing or reusing an
       instructor id seen elsewhere — the id alone is never enough. */
    const row = await env.DB.prepare("SELECT caa_ref, name FROM instructors WHERE id = ? AND club_id = ?")
      .bind(id, club.id).first();
    if (!row) return json({ error: "no such instructor at this club" }, 404);

    if (action === "rotate") {
      const token = `${row.caa_ref}.${secret()}`;
      await env.DB.prepare(
        "UPDATE instructors SET token_hash = ?, token_plain = ?, active = 1 WHERE id = ?"
      ).bind(await sha256(token), isDevMode(env) ? token : null, id).run();
      await audit(env, acting, "rotate", row.caa_ref);
      return json({ id, caa_ref: row.caa_ref, name: row.name, token });
    }
    if (action === "editor" || action === "noeditor") {
      await env.DB.prepare("UPDATE instructors SET can_edit = ? WHERE id = ?")
        .bind(action === "editor" ? 1 : 0, id).run();
      await audit(env, acting, action, row.caa_ref);
      return json({ id, can_edit: action === "editor" });
    }
    await env.DB.prepare("UPDATE instructors SET active = ? WHERE id = ?")
      .bind(action === "restore" ? 1 : 0, id).run();
    await audit(env, acting, action, row.caa_ref);
    return json({ id, active: action === "restore" });
  }

  /* ------------------------------------------------ student access requests
   * Reviewed by this club's own admin, unlike the instructor version
   * super admins review — see the note on student_access_requests in
   * schema.sql. The actual safety property: nothing is issued until a
   * human holding this club's real admin key recognises the name and
   * picks the matching existing student themselves.
   */
  if (path === "/admin/student-access-requests" && request.method === "GET") {
    const status = new URL(request.url).searchParams.get("status") || "pending";
    const { results } = await env.DB.prepare(
      `SELECT id, caa_ref, name, message, status, created_at, resolved_at, matched_student_id
       FROM student_access_requests WHERE club_id = ? AND status = ? ORDER BY created_at ASC`
    ).bind(club.id, status).all();
    return json({ requests: results ?? [] });
  }
  if (path === "/admin/student-access-requests/search-students" && request.method === "GET") {
    const q = (new URL(request.url).searchParams.get("q") || "").trim();
    if (!q) return json({ error: "a name to search for is required" }, 400);
    const { results } = await env.DB.prepare(
      `SELECT id, name, started, number FROM students
       WHERE name LIKE ? AND archived = 0 ORDER BY name LIMIT 20`
    ).bind(`%${q}%`).all();
    const students = [];
    for (const s of results ?? []) students.push({ ...s, clubs: await studentClubs(env, s.id) });
    return json({ students });
  }
  let sareqMatch = path.match(/^\/admin\/student-access-requests\/([\w]+)\/(issue|decline)$/);
  if (sareqMatch && request.method === "POST") {
    const [, reqId, action] = sareqMatch;
    const sareq = await env.DB.prepare("SELECT * FROM student_access_requests WHERE id = ? AND club_id = ?")
      .bind(reqId, club.id).first();
    if (!sareq) return json({ error: "no such request" }, 404);
    if (sareq.status !== "pending") return json({ error: `already ${sareq.status}` }, 409);

    if (action === "decline") {
      await env.DB.prepare("UPDATE student_access_requests SET status = 'declined', resolved_at = ? WHERE id = ?")
        .bind(Date.now(), reqId).run();
      await audit(env, acting, "student-access-request-decline", sareq.name);
      return json({ ok: true });
    }

    const { student_id } = await request.json();
    if (!String(student_id || "").trim()) return json({ error: "student_id is required" }, 400);
    let access;
    try {
      access = await issueStudentAccess(env, acting, String(student_id).trim());
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      throw e;
    }
    await env.DB.prepare(
      `UPDATE student_access_requests SET status = 'issued', resolved_at = ?,
         matched_student_id = ?, delivery_token = ? WHERE id = ?`
    ).bind(Date.now(), access.student_id, access.token, reqId).run();
    await audit(env, acting, "student-access-request-issue", `${sareq.name} \u2192 ${access.name}`);
    return json({ ok: true, studentName: access.name });
  }

  if (path === "/admin/audit" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      /* id DESC as a tiebreaker: at is millisecond resolution, and two
         actions can genuinely land in the same millisecond, at which
         point ORDER BY at DESC alone doesn't guarantee which comes first.
         id is a real AUTOINCREMENT column, strictly ordered by insertion,
         so it's a fully deterministic tiebreaker rather than leaving ties
         to however SQLite happens to have stored the rows. */
      "SELECT at, instructor, caa_ref, action, detail FROM audit WHERE club_id = ? ORDER BY at DESC, id DESC LIMIT 200"
    ).bind(club.id).all();
    return json({ audit: results ?? [] });
  }

  return json({ error: "not found" }, 404);
}

/* --------------------------------------------------------------- superadmin
 * Everything here needs SUPER_ADMIN_KEY, never a club admin key: creating
 * clubs, and anything that is genuinely system-wide rather than one club's
 * own business — the app build, the shared syllabus structure, and backups,
 * since a full-database backup necessarily contains every club's instructor
 * roster and shouldn't be reachable with just one club's key.
 */
async function superAdminRoutes(request, env, path) {
  if (!isSuperAdmin(request, env)) return json({ error: "bad admin key" }, 401);
  const acting = { name: "super admin", caa_ref: "super", club_id: null };

  if (path === "/superadmin/clubs" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT c.id, c.name, c.active, c.created_at, c.admin_key_plain,
              (SELECT COUNT(*) FROM instructors i WHERE i.club_id = c.id AND i.active = 1) AS instructors
       FROM clubs c ORDER BY c.name`
    ).all();
    return json({ clubs: results ?? [] });
  }
  /* Every instructor key across every club, for oversight — never the token
     itself, the same as /admin/instructors never returns it for a single
     club. Read-only: rotating or revoking one still happens at that club's
     own /admin, keeping club boundaries intact for anything that actually
     changes an instructor's access, not just views it. */
  if (path === "/superadmin/instructors" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT i.id, i.caa_ref, i.name, i.active, i.can_edit, i.created_at, i.last_seen, i.token_plain,
              c.id AS club_id, c.name AS club_name
       FROM instructors i JOIN clubs c ON c.id = i.club_id
       ORDER BY c.name, i.name`
    ).all();
    return json({ instructors: results ?? [] });
  }

  /* --------------------------------------------------------- student merge
   * Students are created locally, offline-first, on whichever instructor's
   * phone first meets them — if the same real person is added
   * independently at two clubs before either device has synced, nothing
   * can catch that at creation time. This lets a super admin find and fix
   * it after the fact. See mergeStudents()'s own comment for why merging
   * creates a new record rather than picking one of the existing two.
   */
  if (path === "/superadmin/students" && request.method === "GET") {
    const q = (new URL(request.url).searchParams.get("q") || "").trim();
    if (!q) return json({ error: "a name to search for is required" }, 400);
    const { results } = await env.DB.prepare(
      `SELECT id, name, started, number, archived, merged_into, updated_at
       FROM students WHERE name LIKE ? ORDER BY name LIMIT 50`
    ).bind(`%${q}%`).all();
    return json({ students: results ?? [] });
  }
  let stuMatch = path.match(/^\/superadmin\/students\/([\w]+)$/);
  if (stuMatch && request.method === "GET") {
    const summary = await studentSummary(env, stuMatch[1]);
    if (!summary) return json({ error: "no such student" }, 404);
    return json(summary);
  }
  if (path === "/superadmin/students/merge" && request.method === "POST") {
    const { ids, name, started, number } = await request.json();
    const result = await mergeStudents(env, acting, ids, name, started, number);
    return json(result);
  }

  /* ------------------------------------------------------- access requests
   * An instructor asking for a token from inside the app itself. Reviewed
   * here rather than at any one club's own /admin, since by definition
   * nobody's vouched for them at a specific club yet — that's the whole
   * point of the Unassociated club as a default landing spot, and of
   * super-admin-level review being the thing that actually grants them
   * real access, mirroring exactly what /admin/instructors already does
   * for a club-initiated token, just initiated from the request queue
   * instead of a blank form. */
  if (path === "/superadmin/access-requests" && request.method === "GET") {
    const status = new URL(request.url).searchParams.get("status") || "pending";
    const { results } = await env.DB.prepare(
      `SELECT ar.id, ar.caa_ref, ar.name, ar.message, ar.status, ar.created_at, ar.resolved_at,
              c.name AS club_name, i.name AS instructor_name
       FROM access_requests ar
       LEFT JOIN clubs c ON c.id = ar.club_id
       LEFT JOIN instructors i ON i.id = ar.instructor_id
       WHERE ar.status = ? ORDER BY ar.created_at ASC`
    ).bind(status).all();
    return json({ requests: results ?? [] });
  }
  let reqMatch = path.match(/^\/superadmin\/access-requests\/([\w]+)\/(issue|decline)$/);
  if (reqMatch && request.method === "POST") {
    const [, reqId, action] = reqMatch;
    const areq = await env.DB.prepare("SELECT * FROM access_requests WHERE id = ?").bind(reqId).first();
    if (!areq) return json({ error: "no such request" }, 404);
    if (areq.status !== "pending") return json({ error: `already ${areq.status}` }, 409);

    if (action === "decline") {
      await env.DB.prepare("UPDATE access_requests SET status = 'declined', resolved_at = ? WHERE id = ?")
        .bind(Date.now(), reqId).run();
      await audit(env, acting, "access-request-decline", areq.name);
      return json({ ok: true });
    }

    const { club_id, can_edit } = await request.json();
    const targetClubId = club_id || "club_unassociated";
    const club = await env.DB.prepare("SELECT id, name FROM clubs WHERE id = ? AND active = 1")
      .bind(targetClubId).first();
    if (!club) return json({ error: "no such active club" }, 400);

    const token = `${areq.caa_ref}.${secret()}`;
    const instructorId = "ins_" + secret(10).toLowerCase();
    try {
      await env.DB.prepare(
        `INSERT INTO instructors (id, club_id, caa_ref, name, token_hash, token_plain, active, can_edit, created_at)
         VALUES (?,?,?,?,?,?,1,?,?)`
      ).bind(instructorId, club.id, areq.caa_ref, areq.name, await sha256(token),
             isDevMode(env) ? token : null, can_edit ? 1 : 0, Date.now()).run();
    } catch (e) {
      return json({ error: `${areq.caa_ref} already has a token at ${club.name} — ` +
                            `decline this request and ask them to rotate their existing one instead` }, 409);
    }
    await env.DB.prepare(
      `UPDATE access_requests SET status = 'issued', resolved_at = ?, club_id = ?,
         instructor_id = ?, delivery_token = ? WHERE id = ?`
    ).bind(Date.now(), club.id, instructorId, token, reqId).run();
    await audit(env, acting, "access-request-issue", `${areq.name} \u2192 ${club.name}`, club.id);
    return json({ ok: true, instructorId, clubName: club.name });
  }

  if (path === "/superadmin/clubs" && request.method === "POST") {
    const { name } = await request.json();
    if (!String(name || "").trim()) return json({ error: "name is required" }, 400);
    const id = "club_" + secret(10).toLowerCase();
    const adminKey = "CLUB-" + secret(24);
    await env.DB.prepare(
      "INSERT INTO clubs (id, name, admin_key_hash, admin_key_plain, active, created_at) VALUES (?,?,?,?,1,?)"
    ).bind(id, String(name).trim(), await sha256(adminKey), isDevMode(env) ? adminKey : null, Date.now()).run();
    await audit(env, acting, "club-create", name, id);
    return json({ id, name, adminKey });
  }
  let cm = path.match(/^\/superadmin\/clubs\/([\w]+)\/(rotate|deactivate|reactivate)$/);
  if (cm && request.method === "POST") {
    const [, id, action] = cm;
    const club = await env.DB.prepare("SELECT name FROM clubs WHERE id = ?").bind(id).first();
    if (!club) return json({ error: "no such club" }, 404);
    if (action === "rotate") {
      const adminKey = "CLUB-" + secret(24);
      await env.DB.prepare("UPDATE clubs SET admin_key_hash = ?, admin_key_plain = ?, active = 1 WHERE id = ?")
        .bind(await sha256(adminKey), isDevMode(env) ? adminKey : null, id).run();
      await audit(env, acting, "club-rotate", club.name, id);
      return json({ id, name: club.name, adminKey });
    }
    await env.DB.prepare("UPDATE clubs SET active = ? WHERE id = ?")
      .bind(action === "reactivate" ? 1 : 0, id).run();
    await audit(env, acting, action, club.name, id);
    return json({ id, active: action === "reactivate" });
  }

  /* One-time helper for a deployment that had exactly one club before this
     feature existed: creates that club and adopts every orphaned instructor
     (club_id still null from before the column existed) into it. Safe to
     call more than once — the second call simply finds nothing to adopt. */
  if (path === "/superadmin/bootstrap" && request.method === "POST") {
    const { name } = await request.json();
    if (!String(name || "").trim()) return json({ error: "name is required" }, 400);
    const { results: orphans } = await env.DB.prepare(
      "SELECT id FROM instructors WHERE club_id IS NULL"
    ).all();
    const id = "club_" + secret(10).toLowerCase();
    const adminKey = "CLUB-" + secret(24);
    await env.DB.prepare(
      "INSERT INTO clubs (id, name, admin_key_hash, admin_key_plain, active, created_at) VALUES (?,?,?,?,1,?)"
    ).bind(id, String(name).trim(), await sha256(adminKey), isDevMode(env) ? adminKey : null, Date.now()).run();
    await env.DB.prepare("UPDATE instructors SET club_id = ? WHERE club_id IS NULL")
      .bind(id).run();
    await audit(env, acting, "bootstrap", `${name}: adopted ${orphans.length} instructor(s)`, id);
    return json({ id, name, adminKey, adopted: orphans.length });
  }

  if (path === "/superadmin/audit" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT at, club_id, instructor, caa_ref, action, detail FROM audit ORDER BY at DESC, id DESC LIMIT 300"
    ).all();
    return json({ audit: results ?? [] });
  }

  /* --------------------------------------------------------------- review
   * Text corrections and card changes from instructors land here as
   * proposals, not live changes — see the note on EDITOR_ONLY in push() and
   * pull(). Approving is itself an edit act available to the super admin:
   * the text can be adjusted before it goes live, not just accepted as
   * submitted.
   */
  if (path === "/superadmin/edits" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT id, lesson_id, orig, text, proposal_for, updated_at, updated_by FROM edits
       WHERE status = 'pending' AND deleted = 0 ORDER BY updated_at`
    ).all();
    /* A shadow proposal's own "orig" column is its submitter's snapshot of
       what the manual said, not what's currently live — for review, what
       actually matters is the text this would replace, so look that up
       from the canonical row it targets. */
    for (const r of results ?? []) {
      if (r.proposal_for) {
        const live = await env.DB.prepare("SELECT text FROM edits WHERE id = ?")
          .bind(r.proposal_for).first();
        r.currently_live = live ? live.text : null;
      }
    }
    return json({ pending: results ?? [] });
  }
  let em = path.match(/^\/superadmin\/edits\/([\w.~]+)\/(approve|reject)$/);
  if (em && request.method === "POST") {
    const [, id, action] = em;
    const row = await env.DB.prepare("SELECT lesson_id, orig, text, proposal_for FROM edits WHERE id = ?")
      .bind(id).first();
    if (!row) return json({ error: "no such edit" }, 404);
    if (action === "reject") {
      /* A first-time proposal (never approved before) is tombstoned, the
         same as any delete elsewhere in this app. A shadow proposal against
         something already live is just removed outright — the canonical
         row it was proposing to change was never touched, so there's
         nothing to revert. */
      if (row.proposal_for) await env.DB.prepare("DELETE FROM edits WHERE id = ?").bind(id).run();
      else await env.DB.prepare("UPDATE edits SET deleted = 1, updated_at = ? WHERE id = ?")
        .bind(Date.now(), id).run();
      await audit(env, acting, "edit-reject", id, null);
      return json({ id, rejected: true });
    }
    const body = await request.json().catch(() => ({}));
    const finalText = (typeof body.text === "string" && body.text.trim()) ? body.text.trim() : row.text;
    const now = Date.now();
    if (row.proposal_for) {
      /* Copy the approved content onto the canonical row — this is the
         step that actually makes it live — then remove the shadow. */
      await env.DB.prepare(
        `INSERT INTO edits (id, lesson_id, orig, text, status, deleted, updated_at, updated_by)
         VALUES (?,?,?,?,'approved',0,?,?)
         ON CONFLICT (id) DO UPDATE SET text=excluded.text, status='approved',
           deleted=0, updated_at=excluded.updated_at, updated_by=excluded.updated_by`
      ).bind(row.proposal_for, row.lesson_id, row.orig, finalText, now, "super admin").run();
      await env.DB.prepare("DELETE FROM edits WHERE id = ?").bind(id).run();
    } else {
      await env.DB.prepare("UPDATE edits SET status = 'approved', text = ?, updated_at = ? WHERE id = ?")
        .bind(finalText, now, id).run();
    }
    await audit(env, acting, "edit-approve", row.proposal_for || id, null);
    return json({ id: row.proposal_for || id, approved: true });
  }

  if (path === "/superadmin/card-hidden" && request.method === "GET") {
    const { results } = await env.DB.prepare(
      `SELECT id, kind, hidden, proposal_for, updated_at, updated_by FROM card_hidden
       WHERE status = 'pending' ORDER BY updated_at`
    ).all();
    return json({ pending: results ?? [] });
  }
  let cm2 = path.match(/^\/superadmin\/card-hidden\/([\w#!~]+)\/(approve|reject)$/);
  if (cm2 && request.method === "POST") {
    const [, id, action] = cm2;
    const row = await env.DB.prepare("SELECT kind, hidden, proposal_for FROM card_hidden WHERE id = ?")
      .bind(id).first();
    if (!row) return json({ error: "no such card change" }, 404);
    if (action === "reject") {
      /* card_hidden has no delete flag of its own — "hidden" IS the row's
         whole content, so rejecting just means it never goes live; a
         first-time proposal is removed outright rather than left pending
         forever, and a shadow proposal is removed the same way, leaving
         whatever's already approved for that id untouched. Approving
         something that turns out wrong is still one tap away in the app:
         change it again, which is a fresh proposal. */
      await env.DB.prepare("DELETE FROM card_hidden WHERE id = ?").bind(id).run();
      await audit(env, acting, "card-hidden-reject", id, null);
      return json({ id, rejected: true });
    }
    const now = Date.now();
    if (row.proposal_for) {
      await env.DB.prepare(
        `INSERT INTO card_hidden (id, kind, hidden, status, updated_at, updated_by)
         VALUES (?,?,?,'approved',?,?)
         ON CONFLICT (id) DO UPDATE SET hidden=excluded.hidden, status='approved',
           updated_at=excluded.updated_at, updated_by=excluded.updated_by`
      ).bind(row.proposal_for, row.kind, row.hidden, now, "super admin").run();
      await env.DB.prepare("DELETE FROM card_hidden WHERE id = ?").bind(id).run();
    } else {
      await env.DB.prepare("UPDATE card_hidden SET status = 'approved', updated_at = ? WHERE id = ?")
        .bind(now, id).run();
    }
    await audit(env, acting, "card-hidden-approve", row.proposal_for || id, null);
    return json({ id: row.proposal_for || id, approved: true });
  }

  if (path === "/superadmin/backups" && request.method === "GET") {
    return json({ store: env.BACKUPS ? "r2" : "d1", backups: await listBackups(env) });
  }
  if (path === "/superadmin/backups/run" && request.method === "POST") {
    return json(await runBackup(env));
  }
  if (path.startsWith("/superadmin/backups/") && request.method === "GET") {
    const name = decodeURIComponent(path.slice("/superadmin/backups/".length));
    if (!/^daily\/\d{4}-\d{2}-\d{2}\.json$/.test(name)) {
      return json({ error: "bad backup name" }, 400);
    }
    const body = await readBackup(env, name);
    if (!body) return json({ error: "no such backup" }, 404);
    return new Response(body, { headers: {
      "content-type": "application/json",
      "content-disposition": `attachment; filename="spl-${name.slice(6)}"`,
      ...cors() } });
  }

  if (path === "/superadmin/release" && request.method === "GET") {
    const meta = await getReleaseMeta(env);
    return json({ release: meta || null, r2_bound: !!env.RELEASES });
  }
  if (path === "/superadmin/release" && request.method === "POST") {
    const { version, html } = await request.json();
    const meta = await putRelease(env, acting, version, html);
    return json({ ok: true, ...meta });
  }

  if (path === "/superadmin/card-structure" && request.method === "GET") {
    const row = await env.DB.prepare(
      "SELECT json, updated_at FROM card_structure WHERE id = 1"
    ).first();
    if (!row) return json({ error: "nothing uploaded yet" }, 404);
    const stored = JSON.parse(row.json);
    const groups = (stored.groups || stored).length;
    return json({ groups, updated_at: row.updated_at });
  }
  if (path === "/superadmin/card-structure" && request.method === "POST") {
    const { items, lessons } = await request.json();
    if (!Array.isArray(items) || !items.length) {
      return json({ error: "items must be the card's array of groups" }, 400);
    }
    const now = Date.now();
    await env.DB.prepare(
      `INSERT INTO card_structure (id, json, updated_at, updated_by) VALUES (1,?,?,?)
       ON CONFLICT (id) DO UPDATE SET json=excluded.json,
         updated_at=excluded.updated_at, updated_by=excluded.updated_by`
    ).bind(JSON.stringify({ groups: items, lessons: lessons || {} }), now, "super admin").run();
    await audit(env, acting, "card-structure", `${items.length} group(s)`);
    return json({ ok: true, groups: items.length, updated_at: now });
  }

  return json({ error: "not found" }, 404);
}

/* ----------------------------------------------------------------- router */
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors() });

    try {
      if (path === "/health") return json({ ok: true, now: Date.now() });
      if (path === "/app" && request.method === "GET") {
        const obj = await getReleaseFile(env);
        if (!obj) return json({ error: "no release uploaded yet" }, 404);
        return new Response(obj.body, {
          headers: { "content-type": "text/html; charset=utf-8", ...cors() },
        });
      }
      if (path === "/admin" && request.method === "GET") {
        return new Response(ADMIN_HTML, {
          headers: { "content-type": "text/html; charset=utf-8", ...cors() },
        });
      }
      if (path === "/superadmin" && request.method === "GET") {
        return new Response(SUPERADMIN_HTML, {
          headers: { "content-type": "text/html; charset=utf-8", ...cors() },
        });
      }
      if (path.startsWith("/superadmin")) return await superAdminRoutes(request, env, path);
      if (path.startsWith("/admin")) return await adminRoutes(request, env, path);

      if (path === "/student" && request.method === "GET") {
        return new Response(STUDENT_HTML, {
          headers: { "content-type": "text/html; charset=utf-8", ...cors() },
        });
      }
      if (path === "/student/auth" && request.method === "POST") {
        const st = await studentAuth(request, env);
        if (!st) return json({ error: "unknown or revoked code" }, 401);
        return json({ id: st.id, name: st.name });
      }
      if (path === "/student/data" && request.method === "GET") {
        const st = await studentAuth(request, env);
        if (!st) return json({ error: "unknown or revoked code" }, 401);
        return json(await studentData(env, st));
      }
      /* The one write a student can make anywhere in this app: signing
         their own current solo authorisation, nothing else. Always the
         latest entry for their own id, looked up fresh here rather than
         trusted from anything the client sends — there is no request body
         to manipulate, no entry id to guess or substitute. Idempotent: a
         second sign attempt after the first leaves the original timestamp
         untouched rather than overwriting a real signature with a later
         one. */
      if (path === "/student/sign" && request.method === "POST") {
        const st = await studentAuth(request, env);
        if (!st) return json({ error: "unknown or revoked code" }, 401);
        const row = await env.DB.prepare(
          `SELECT id, signed_at FROM solo_auth WHERE student_id = ? AND deleted = 0
           ORDER BY updated_at DESC LIMIT 1`
        ).bind(st.id).first();
        if (!row) return json({ error: "no current authorisation to sign" }, 404);
        if (!row.signed_at) {
          await env.DB.prepare("UPDATE solo_auth SET signed_at = ?, updated_at = ? WHERE id = ?")
            .bind(Date.now(), Date.now(), row.id).run();
          await audit(env, { name: st.name, caa_ref: null, club_id: null }, "solo-sign", st.name);
        }
        return json(await latestSoloAuth(env, st.id));
      }

      /* --------------------------------------------------- access requests
       * An instructor asking for a real token from inside the app itself,
       * rather than getting one out of band from a club's own admin —
       * both public, since by definition nobody has a token yet at this
       * point. Looked up by a hash of a random token the device holds,
       * the same reasoning as every other credential check in this file:
       * a request id alone (sequential, guessable) would let anyone poke
       * at anyone else's pending request.
       */
      if (path === "/v1/request-access" && request.method === "POST") {
        const { caa_ref, name, message } = await request.json();
        const ref = normaliseRef(caa_ref);
        if (!validRef(ref)) return json({ error: "CAA reference looks wrong" }, 400);
        if (!String(name || "").trim()) return json({ error: "name is required" }, 400);
        const requestToken = "REQ-" + secret(22);
        const id = "areq_" + secret(10).toLowerCase();
        await env.DB.prepare(
          `INSERT INTO access_requests (id, request_hash, request_plain, caa_ref, name, message, status, created_at)
           VALUES (?,?,?,?,?,?,'pending',?)`
        ).bind(id, await sha256(requestToken), isDevMode(env) ? requestToken : null,
               ref, String(name).trim(), String(message || "").trim() || null, Date.now()).run();
        await audit(env, { name: "unaccredited", caa_ref: ref, club_id: null },
                    "access-request", String(name).trim());
        return json({ requestToken });
      }
      if (path === "/v1/request-access/status" && request.method === "GET") {
        const header = request.headers.get("authorization") || "";
        const token = header.replace(/^Bearer\s+/i, "").trim();
        if (!token) return json({ error: "missing request token" }, 401);
        const row = await env.DB.prepare(
          `SELECT ar.id, ar.status, ar.delivery_token, c.name AS club_name
           FROM access_requests ar LEFT JOIN clubs c ON c.id = ar.club_id
           WHERE ar.request_hash = ?`
        ).bind(await sha256(token)).first();
        if (!row) return json({ error: "unknown request" }, 404);
        if (row.status !== "issued") return json({ status: row.status });
        /* One-time pickup: the freshly issued instructor token has to sit
           somewhere retrievable for however long it takes this device to
           next check in, since there's no live connection between the
           super admin's browser and this device at the moment of
           issuing. Cleared the instant it's collected, the same "shown
           once" property every other credential in this app has, just
           spread across two separate requests instead of one response. */
        if (row.delivery_token) {
          await env.DB.prepare("UPDATE access_requests SET delivery_token = NULL WHERE id = ?")
            .bind(row.id).run();
        }
        return json({ status: "issued", club_name: row.club_name, instructorToken: row.delivery_token });
      }

      /* ----------------------------------------------- student access requests
       * The same shape as the instructor request flow just above, but
       * deliberately its own separate table and endpoints — see the note
       * on student_access_requests in schema.sql for why. Both public,
       * for the same reason: nobody has a token yet at this point.
       */
      if (path === "/v1/student-request-access" && request.method === "POST") {
        const { club_id, caa_ref, name, message } = await request.json();
        if (!String(name || "").trim()) return json({ error: "name is required" }, 400);
        const club = await env.DB.prepare("SELECT id FROM clubs WHERE id = ? AND active = 1")
          .bind(String(club_id || "")).first();
        if (!club) return json({ error: "unknown or inactive club" }, 400);
        let ref = null;
        if (String(caa_ref || "").trim()) {
          ref = normaliseRef(caa_ref);
          if (!validRef(ref)) return json({ error: "CAA reference looks wrong" }, 400);
        }
        /* A simple ceiling against a public, unauthenticated endpoint being
           used to flood a club with junk rows — deliberately coarse (no
           per-IP tracking, which Workers can't do cheaply without another
           service) rather than no protection at all. A real club reviewing
           requests regularly will never come close to this; it exists for
           the abuse case, not the normal one. */
        const pendingCount = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM student_access_requests WHERE club_id = ? AND status = 'pending'"
        ).bind(club.id).first();
        if (pendingCount.n >= 100) {
          return json({ error: "This club has a lot of pending requests right now — try again later, " +
                                "or ask an instructor directly." }, 429);
        }
        const requestToken = "REQ-" + secret(22);
        const id = "sareq_" + secret(10).toLowerCase();
        await env.DB.prepare(
          `INSERT INTO student_access_requests (id, club_id, request_hash, request_plain, caa_ref, name, message, status, created_at)
           VALUES (?,?,?,?,?,?,?,'pending',?)`
        ).bind(id, club.id, await sha256(requestToken), isDevMode(env) ? requestToken : null,
               ref, String(name).trim(), String(message || "").trim() || null, Date.now()).run();
        await audit(env, { name: "unaccredited", caa_ref: ref, club_id: club.id },
                    "student-access-request", String(name).trim());
        return json({ requestToken });
      }
      if (path === "/v1/student-request-access/status" && request.method === "GET") {
        const header = request.headers.get("authorization") || "";
        const token = header.replace(/^Bearer\s+/i, "").trim();
        if (!token) return json({ error: "missing request token" }, 401);
        const row = await env.DB.prepare(
          `SELECT sar.id, sar.status, sar.delivery_token, c.name AS club_name
           FROM student_access_requests sar LEFT JOIN clubs c ON c.id = sar.club_id
           WHERE sar.request_hash = ?`
        ).bind(await sha256(token)).first();
        if (!row) return json({ error: "unknown request" }, 404);
        if (row.status !== "issued") return json({ status: row.status });
        if (row.delivery_token) {
          await env.DB.prepare("UPDATE student_access_requests SET delivery_token = NULL WHERE id = ?")
            .bind(row.id).run();
        }
        return json({ status: "issued", club_name: row.club_name, studentToken: row.delivery_token });
      }

      if (path.startsWith("/v1/")) {
        const who = await whoami(request, env);
        if (!who) return json({ error: "unknown or revoked token" }, 401);

        if (path === "/v1/auth") {
          await env.DB.prepare("UPDATE instructors SET last_seen = ? WHERE id = ?")
            .bind(Date.now(), who.id).run();
          const rel = await getReleaseMeta(env);
          const club = await env.DB.prepare("SELECT name FROM clubs WHERE id = ?")
            .bind(who.club_id).first();
          return json({ id: who.id, name: who.name, caa_ref: who.caa_ref,
                        club_name: club ? club.name : null,
                        can_edit: !!who.can_edit, ai_enabled: !!env.ANTHROPIC_API_KEY,
                        release_version: rel ? rel.version : null,
                        now: Date.now() });
        }
        if (path === "/v1/changes" && request.method === "GET") {
          return json(await pull(env, Number(url.searchParams.get("since")) || 0, who.club_id));
        }
        if (path === "/v1/changes" && request.method === "POST") {
          const body = await request.json();
          const result = await push(env, who, body);
          const since = Number(body.since) || 0;
          const rel = await getReleaseMeta(env);
          return json({ ...result, ...(await pull(env, since, who.club_id)),
                        instructor_id: who.id, can_edit: !!who.can_edit, ai_enabled: !!env.ANTHROPIC_API_KEY,
                        release_version: rel ? rel.version : null });
        }
        if (path === "/v1/analyse" && request.method === "POST") {
          const body = await request.json();
          return json(await aiInsight(env, who, body));
        }
        let sm = path.match(/^\/v1\/students\/([\w]+)\/access(\/revoke)?$/);
        if (sm && request.method === "POST") {
          const [, studentId, revoke] = sm;
          if (revoke) {
            await revokeStudentAccess(env, who, studentId);
            return json({ ok: true, revoked: true });
          }
          return json(await issueStudentAccess(env, who, studentId));
        }
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      return json({ error: "server error", detail: String(e && e.message) }, 500);
    }
  },

  /** Nightly: snapshot everything, then trim the audit log. */
  async scheduled(event, env) {
    await runBackup(env);
    await env.DB.prepare("DELETE FROM audit WHERE at < ?")
      .bind(Date.now() - AUDIT_KEEP).run();
  },
};

/* ------------------------------------------------------------- admin page */
const ADMIN_HTML = `<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IMSOARING \u2014 Instructor tokens</title><style>
:root{--ink:#16202b;--ink2:#4a5a6a;--rule:#d9d5cb;--mag:#c0006b;--green:#1f6b4c;
--mono:ui-monospace,"SF Mono","Roboto Mono",Menlo,monospace}
body{margin:0;padding:24px 16px;background:#faf8f3;color:var(--ink);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:720px;margin:0 auto}
h1{font-size:1.2rem;margin:0 0 4px}p.sub{color:var(--ink2);font-size:.9rem;margin:0 0 22px}
label{display:block;font:600 .7rem/1 var(--mono);letter-spacing:.07em;
text-transform:uppercase;color:var(--ink2);margin:14px 0 6px}
input{width:100%;box-sizing:border-box;font:inherit;padding:11px 12px;
border:1px solid var(--rule);border-radius:3px;background:#fff}
button{font:600 .78rem var(--mono);letter-spacing:.04em;text-transform:uppercase;
padding:11px 16px;border:0;border-radius:3px;background:var(--mag);color:#fff;cursor:pointer}
button.g{background:transparent;color:var(--ink);border:1px solid var(--rule);padding:8px 11px}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:.9rem}
th{text-align:left;font:600 .64rem var(--mono);letter-spacing:.06em;text-transform:uppercase;
color:var(--ink2);border-bottom:1px solid var(--rule);padding:8px 6px}
td{padding:9px 6px;border-bottom:1px solid #ece8de;vertical-align:middle}
td.off{color:var(--ink2);text-decoration:line-through}
.tok{margin:16px 0;padding:14px;border:2px solid var(--green);border-radius:3px;background:#e2f1ea}
.tok code{display:block;font:600 1.05rem var(--mono);word-break:break-all;margin:8px 0}
.badge{display:inline-block;font:600 .6rem var(--mono);letter-spacing:.05em;
text-transform:uppercase;padding:3px 6px;border-radius:3px;background:var(--green);color:#fff;
vertical-align:middle;margin-left:6px}
.chkrow{display:flex;align-items:center;gap:8px;margin:14px 0 0}
.chkrow input{width:18px;height:18px}
.chkrow label{font:600 .78rem var(--mono);color:var(--ink)}
.err{color:var(--mag);font-size:.9rem;margin-top:10px}
code{font:600 .82rem var(--mono);word-break:break-all}
</style></head><body><main>
<h1>Instructor tokens</h1>
<p id=clubinfo class="sub">Enter your club's admin key below, then press
Refresh list to confirm which club this is.</p>
<label>Admin key</label><input id=k type=password placeholder="from your club's CFI, not the super admin's">
<label>CAA reference</label><input id=r placeholder="e.g. 1234567">
<label>Name</label><input id=n placeholder="e.g. Jo Bloggs">
<div class=chkrow><input type=checkbox id=ce><label for=ce>Can edit manual text and the record card</label></div>
<p class="sub" style="margin:6px 0 0">Most instructors don't need this — leave it
unchecked. Editors can correct typos in the manual and hide lines or lessons
from the SPL card; both changes apply to every club, not just this one.</p>
<p><button onclick=issue()>Issue token</button>
<button class=g onclick=list()>Refresh list</button></p>
<div id=out></div><table id=t></table>
<h1 style="margin-top:32px">Student access requests</h1>
<p class="sub">Share this link with your students — anyone who has it can ask
for access to their own record, but nothing is issued until you personally
recognise the name here and pick the matching student yourself.</p>
<p id=reqlink class="sub muted">Refresh the instructor list above first, so this page
knows which club it's showing a link for.</p>
<p><button class=g onclick="loadRequests()">Refresh requests</button></p>
<div id=reqout></div>
<h1 style="margin-top:32px">This club's activity</h1>
<p class="sub">Token issues, rotations and revocations for this club only.</p>
<p><button class=g onclick=showAudit()>Show activity</button></p>
<table id=au></table>
<script>
let myClubId=null;
const $=i=>document.getElementById(i);
const key=()=>({'x-admin-key':$('k').value,'content-type':'application/json'});
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const show=t=>$('out').innerHTML='<div class=tok><b>'+t.name+' &middot; '+t.caa_ref+
 '</b><code>'+t.token+'</code>Paste this into Settings &rarr; Club sync on their phone.</div>';
const err=m=>$('out').innerHTML='<p class=err>'+m+'</p>';
async function issue(){
  const res=await fetch('/admin/instructors',{method:'POST',headers:key(),
    body:JSON.stringify({caa_ref:$('r').value,name:$('n').value,can_edit:$('ce').checked})});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  show(d); $('r').value=$('n').value=''; $('ce').checked=false; list();
}
async function act(id,a){
  const res=await fetch('/admin/instructors/'+id+'/'+a,{method:'POST',headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  if(d.token) show(d); list();
}
async function loadRequests(){
  if(myClubId) $('reqlink').innerHTML='Share this link: <code>'+
    location.origin+'/student?request='+myClubId+'</code>';
  const res=await fetch('/admin/student-access-requests',{headers:key()});
  const d=await res.json();
  if(!res.ok) return $('reqout').innerHTML='<p class=err>'+d.error+'</p>';
  $('reqout').innerHTML=d.requests.length?d.requests.map(r=>
    '<div class=tok style="border-color:#d9d5cb;background:#fff">'+
    '<b>'+esc(r.name)+'</b>'+(r.caa_ref?' <code>'+esc(r.caa_ref)+'</code>':'')+
    (r.message?'<p class="sub" style="margin:4px 0 0">'+esc(r.message)+'</p>':'')+
    '<p class="sub" style="margin:4px 0 10px">Requested '+
    new Date(r.created_at).toLocaleString('en-GB')+'</p>'+
    '<input id="rq_'+r.id+'" placeholder="Search your students by name" '+
    'style="width:100%;box-sizing:border-box">'+
    '<p><button class=g onclick="searchFor(\\''+r.id+'\\')">Search</button> '+
    '<button class=g onclick="declineRequest(\\''+r.id+'\\')" style="color:#a33">Decline</button></p>'+
    '<div id="rr_'+r.id+'"></div></div>').join('')
    : '<p class="sub">Nothing pending.</p>';
}
async function searchFor(reqId){
  const q=$('rq_'+reqId).value.trim();
  const out=$('rr_'+reqId);
  if(!q) return out.innerHTML='';
  const res=await fetch('/admin/student-access-requests/search-students?q='+encodeURIComponent(q),{headers:key()});
  const d=await res.json();
  if(!res.ok) return out.innerHTML='<p class=err>'+d.error+'</p>';
  out.innerHTML=d.students.length?d.students.map(s=>
    '<div style="display:flex;align-items:center;justify-content:space-between;'+
    'padding:8px 0;border-top:1px solid #ece8de"><div><b>'+esc(s.name)+'</b>'+
    '<p class="sub" style="margin:2px 0 0">'+(s.started?'started '+esc(s.started):'')+
    (s.number?' &middot; #'+esc(s.number):'')+
    (s.clubs&&s.clubs.length?' &middot; seen at '+esc(s.clubs.join(', ')):' &middot; no recorded activity yet')+
    '</p></div><button onclick="issueTo(\\''+reqId+'\\',\\''+s.id+'\\')">Issue to this student</button></div>'
  ).join('') : '<p class="sub">No matching students found.</p>';
}
async function issueTo(reqId,studentId){
  const res=await fetch('/admin/student-access-requests/'+reqId+'/issue',{method:'POST',headers:key(),
    body:JSON.stringify({student_id:studentId})});
  const d=await res.json();
  if(!res.ok) return alert(d.error);
  loadRequests();
}
async function declineRequest(reqId){
  if(!confirm('Decline this request? The student would need to send a new one.')) return;
  const res=await fetch('/admin/student-access-requests/'+reqId+'/decline',{method:'POST',headers:key()});
  const d=await res.json();
  if(!res.ok) return alert(d.error);
  loadRequests();
}
async function list(){
  const res=await fetch('/admin/instructors',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  myClubId=d.club.id;
  $('clubinfo').innerHTML='Managing instructors for <b>'+d.club.name+'</b>.';
  $('t').innerHTML='<tr><th>Name<th>CAA ref<th>Created<th>Last sync<th>Token (dev)<th></tr>'+d.instructors.map(i=>
    '<tr><td class="'+(i.active?'':'off')+'">'+i.name+(i.can_edit?'<span class=badge>editor</span>':'')+
    '<td>'+i.caa_ref+
    '<td>'+new Date(i.created_at).toLocaleDateString('en-GB')+
    '<td>'+(i.last_seen?new Date(i.last_seen).toLocaleDateString('en-GB'):'never')+
    '<td>'+(i.token_plain?'<span class="mono" style="color:#a33">'+esc(i.token_plain)+'</span>':'\u2014')+
    '<td><button class=g onclick="act(\\''+i.id+'\\',\\'rotate\\')">Rotate</button> '+
    '<button class=g onclick="act(\\''+i.id+'\\',\\''+(i.can_edit?'noeditor':'editor')+
    '\\')">'+(i.can_edit?'Remove editor':'Make editor')+'</button> '+
    '<button class=g onclick="act(\\''+i.id+'\\',\\''+(i.active?'revoke':'restore')+
    '\\')">'+(i.active?'Revoke':'Restore')+'</button>').join('');
}
async function showAudit(){
  const res=await fetch('/admin/audit',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('au').innerHTML='<tr><th>When<th>Action<th>Detail<th>By</tr>'+(d.audit.length?
    d.audit.map(a=>'<tr><td>'+new Date(a.at).toLocaleString('en-GB')+'<td>'+a.action+
    '<td>'+(a.detail||'')+'<td>'+(a.caa_ref||'')).join(''):
    '<tr><td colspan=4 style="color:#4a5a6a">Nothing yet.</td>');
}
</script></main></body></html>`;

/* -------------------------------------------------------------- student page
 * Deliberately its own small page, not a mode bolted onto the instructor
 * app: a student has no reason to download the instructor manual, and
 * keeping this separate means there is no code path where a student's
 * session could accidentally reach an instructor-only screen. Read-only
 * throughout — every write action a person could take lives only in the
 * instructor app.
 */
const SUPERADMIN_HTML = `<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>IMSOARING \u2014 Clubs</title><style>
:root{--ink:#16202b;--ink2:#4a5a6a;--rule:#d9d5cb;--mag:#c0006b;--green:#1f6b4c;
--mono:ui-monospace,"SF Mono","Roboto Mono",Menlo,monospace}
body{margin:0;padding:24px 16px;background:#faf8f3;color:var(--ink);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:720px;margin:0 auto}
h1{font-size:1.2rem;margin:0 0 4px}p.sub{color:var(--ink2);font-size:.9rem;margin:0 0 22px}
label{display:block;font:600 .7rem/1 var(--mono);letter-spacing:.07em;
text-transform:uppercase;color:var(--ink2);margin:14px 0 6px}
input{width:100%;box-sizing:border-box;font:inherit;padding:11px 12px;
border:1px solid var(--rule);border-radius:3px;background:#fff}
button{font:600 .78rem var(--mono);letter-spacing:.04em;text-transform:uppercase;
padding:11px 16px;border:0;border-radius:3px;background:var(--mag);color:#fff;cursor:pointer}
button.g{background:transparent;color:var(--ink);border:1px solid var(--rule);padding:8px 11px}
table{width:100%;border-collapse:collapse;margin-top:12px;font-size:.9rem}
th{text-align:left;font:600 .64rem var(--mono);letter-spacing:.06em;text-transform:uppercase;
color:var(--ink2);border-bottom:1px solid var(--rule);padding:8px 6px}
td{padding:9px 6px;border-bottom:1px solid #ece8de;vertical-align:middle}
td.off{color:var(--ink2);text-decoration:line-through}
.tok{margin:16px 0;padding:14px;border:2px solid var(--green);border-radius:3px;background:#e2f1ea}
.tok code{display:block;font:600 1.05rem var(--mono);word-break:break-all;margin:8px 0}
.err{color:var(--mag);font-size:.9rem;margin-top:10px}
.review{border:1px solid var(--rule);border-radius:3px;padding:12px 14px;margin:10px 0}
.review .m{font:.72rem var(--mono);color:var(--ink2);margin:0 0 8px}
.review .orig{font-size:.85rem;color:var(--ink2);margin:0 0 8px;text-decoration:line-through}
.review textarea{width:100%;box-sizing:border-box;font:inherit;padding:10px 11px;
border:1px solid var(--rule);border-radius:3px;background:#fff;min-height:70px;margin-bottom:10px}
.review .btnrow button{margin-right:8px}
.mono{font:600 .82rem var(--mono);word-break:break-all}
</style></head><body><main>
<h1>Pending edits</h1>
<p class="sub">Text corrections and card changes an instructor submits land
here first, not live — nobody but the person who proposed it sees it until
you approve it here. Approving text lets you adjust it before it goes out;
approving a card change (a hidden line, a hidden checkbox) applies it
exactly as proposed. Once approved, every instructor at every club picks it
up on their next sync — including a fresh copy of the app, since this is
the same data a new download syncs against, not something baked into the
file itself.</p>
<p><button class=g onclick="showPending()">Refresh</button></p>
<div id=pend></div>

<h1>Clubs</h1>
<p class="sub">One admin key per club, generated here and shown once — pass
it to that club's own CFI, who uses it at <span class="mono">/admin</span>
to manage their own instructors. This key never appears again after this
page is closed, the same as an instructor token.</p>
<label>Super admin key</label><input id=k type=password placeholder="from wrangler secret">
<label>Club name</label><input id=cn placeholder="e.g. Riverside Gliding Club">
<p><button onclick=createClub()>Create club</button>
<button class=g onclick=listClubs()>Refresh list</button></p>
<div id=out></div><table id=ct></table>

<h1 style="margin-top:32px">All instructor keys</h1>
<p class="sub">Every instructor across every club, for oversight — never the
key itself, only who holds one, whether it's active, and when it was created
and last used. Rotating or revoking a specific one still happens at that
club's own <span class="mono">/admin</span>, not here, so this stays a view
rather than another way to change access.</p>
<p><button class=g onclick=listAllInstructors()>Refresh list</button></p>
<table id=ai></table>

<h1 style="margin-top:32px">Access requests</h1>
<p class="sub">An instructor can ask for a token from inside the app
itself, without needing to already know a club's admin — this is where
those requests land. <b>Issue</b> creates a real instructor account and
token, the same as a club's own <span class="mono">/admin</span> would,
just assigned here instead — pick a club, or leave it as Unassociated if
you're not ready to assign one yet; it can always be sorted out properly
later. The token itself is never shown here — the requester's own device
collects it automatically the next time it checks in.</p>
<p><button class=g onclick=listAccessRequests()>Refresh list</button></p>
<div id=arout></div><table id=ar></table>

<h1 style="margin-top:32px">Merge duplicate students</h1>
<p class="sub">Students are created locally, offline-first, on whichever
instructor's phone first meets them. If the same real person is added
independently at two clubs before either device syncs, nothing catches
that at creation time — this is how to fix it afterwards. Search by name,
tick two or more records that look like the same person, and review what
each one actually holds before doing anything irreversible.</p>
<label>Search by name</label>
<input id=mergeq placeholder="e.g. George">
<p><button class=g onclick=mergeSearch()>Search</button></p>
<div id=mergeresults></div>
<div id=mergereview style="display:none"></div>

<h1 style="margin-top:32px">First-time setup</h1>
<p class="sub">If this deployment had instructors before clubs existed,
they have no club yet. This creates one club and adopts every one of them
into it — safe to run once; running it again finds nothing left to adopt.</p>
<label>Club name for the existing instructors</label>
<input id=bn placeholder="e.g. Riverside Gliding Club">
<p><button class=g onclick=bootstrap()>Create and adopt</button></p>

<h1 style="margin-top:32px">App version</h1>
<p class="sub">Instructors' phones get notified when a newer copy of the app
itself is uploaded here — a small "update available" note with a link, never
anything that installs itself. This applies to every club at once.</p>
<p id=relinfo class="sub">Enter the super admin key above, then press Check.</p>
<p><button class=g onclick="checkRelease()">Check</button></p>
<label>Version label</label><input id=relver placeholder="e.g. 2026-08-26 or v1.4">
<label>File</label><input id=relfile type=file accept=".html,text/html">
<p><button onclick="uploadRelease()">Upload new version</button></p>

<h1 style="margin-top:32px">Student view — card structure</h1>
<p class="sub">The SPL card is shared by every club, so it's uploaded once
here rather than per club. Each club's own hidden lines and corrections
still apply on top of it.</p>
<p id=cardinfo class="sub">Enter the super admin key above, then press Check.</p>
<p><button class=g onclick="checkCardStructure()">Check</button></p>
<label>Card data file</label>
<input id=cardfile type=file accept=".json,application/json">
<p class="sub" style="margin-top:4px">Produced by
<span class="mono">python3 export_student_data.py</span> in the app's build
folder.</p>
<p><button onclick="uploadCardStructure()">Upload card data</button></p>

<h1 style="margin-top:32px">Backups</h1>
<p class="sub">A snapshot of every club's data is taken automatically each
night and kept for a month, plus the first of each month for a year. This
covers everything, which is exactly why it needs the super admin key rather
than any one club's — it necessarily contains every club's instructor list.</p>
<p><button class=g onclick=backups()>Show backups</button>
<button class=g onclick=runBackup()>Back up now</button></p>
<table id=b></table>

<h1 style="margin-top:32px">Activity, every club</h1>
<p><button class=g onclick=showAudit()>Show activity</button></p>
<table id=au></table>
<script>
const $=i=>document.getElementById(i);
const key=()=>({'x-admin-key':$('k').value,'content-type':'application/json'});
const err=m=>$('out').innerHTML='<p class=err>'+m+'</p>';
const esc=s=>String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function showPending(){
  const [er, cr] = await Promise.all([
    fetch('/superadmin/edits',{headers:key()}),
    fetch('/superadmin/card-hidden',{headers:key()}),
  ]);
  const ed = await er.json(), cd = await cr.json();
  if(!er.ok) return err(ed.error);
  if(!cr.ok) return err(cd.error);
  let html = '';
  ed.pending.forEach(e=>{
    const eid = e.id.replace(/'/g,"\\\\'");
    html += '<div class=review><p class=m>'+(e.lesson_id||'')+' &middot; '+
      (e.updated_by||'')+' &middot; '+new Date(e.updated_at).toLocaleString('en-GB')+'</p>'+
      (e.orig?'<p class=orig>'+e.orig+'</p>':'')+
      '<textarea id="et_'+eid+'">'+(e.text||'')+'</textarea>'+
      '<div class=btnrow><button onclick="approveEdit(\\''+eid+'\\')">Approve</button>'+
      '<button class=g onclick="rejectEdit(\\''+eid+'\\')">Reject</button></div></div>';
  });
  cd.pending.forEach(c=>{
    const cid = c.id.replace(/'/g,"\\\\'");
    html += '<div class=review><p class=m>'+c.id+' ('+c.kind+') &middot; '+
      (c.hidden?'proposes hiding it':'proposes showing it again')+' &middot; '+
      (c.updated_by||'')+' &middot; '+new Date(c.updated_at).toLocaleString('en-GB')+'</p>'+
      '<div class=btnrow><button onclick="approveCardHidden(\\''+cid+'\\')">Approve</button>'+
      '<button class=g onclick="rejectCardHidden(\\''+cid+'\\')">Reject</button></div></div>';
  });
  $('pend').innerHTML = html || '<p class="sub" style="color:#4a5a6a">Nothing pending.</p>';
}
async function approveEdit(id){
  const text = $('et_'+id.replace(/'/g,"\\\\'")).value;
  const res = await fetch('/superadmin/edits/'+encodeURIComponent(id)+'/approve',
    {method:'POST',headers:key(),body:JSON.stringify({text})});
  const d = await res.json();
  if(!res.ok) return err(d.error);
  showPending();
}
async function rejectEdit(id){
  const res = await fetch('/superadmin/edits/'+encodeURIComponent(id)+'/reject',
    {method:'POST',headers:key()});
  const d = await res.json();
  if(!res.ok) return err(d.error);
  showPending();
}
async function approveCardHidden(id){
  const res = await fetch('/superadmin/card-hidden/'+encodeURIComponent(id)+'/approve',
    {method:'POST',headers:key()});
  const d = await res.json();
  if(!res.ok) return err(d.error);
  showPending();
}
async function rejectCardHidden(id){
  const res = await fetch('/superadmin/card-hidden/'+encodeURIComponent(id)+'/reject',
    {method:'POST',headers:key()});
  const d = await res.json();
  if(!res.ok) return err(d.error);
  showPending();
}
async function createClub(){
  const res=await fetch('/superadmin/clubs',{method:'POST',headers:key(),
    body:JSON.stringify({name:$('cn').value})});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('out').innerHTML='<div class=tok><b>'+d.name+'</b><code>'+d.adminKey+
    '</code>Give this to that club\\'s CFI \u2014 they use it at /admin.</div>';
  $('cn').value=''; listClubs();
}
async function clubAct(id,a){
  const res=await fetch('/superadmin/clubs/'+id+'/'+a,{method:'POST',headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  if(d.adminKey) $('out').innerHTML='<div class=tok><b>'+d.name+'</b><code>'+d.adminKey+
    '</code>The old key stopped working the moment this one was issued.</div>';
  listClubs();
}
async function listClubs(){
  const res=await fetch('/superadmin/clubs',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('ct').innerHTML='<tr><th>Club<th>Instructors<th>Created<th>Admin key (dev)<th></tr>'+d.clubs.map(c=>
    '<tr><td class="'+(c.active?'':'off')+'">'+c.name+'<td>'+c.instructors+
    '<td>'+new Date(c.created_at).toLocaleDateString('en-GB')+
    '<td>'+(c.admin_key_plain?'<span class="mono" style="color:#a33">'+esc(c.admin_key_plain)+'</span>':'\u2014')+
    '<td><button class=g onclick="clubAct(\\''+c.id+'\\',\\'rotate\\')">Rotate key</button> '+
    '<button class=g onclick="clubAct(\\''+c.id+'\\',\\''+(c.active?'deactivate':'reactivate')+
    '\\')">'+(c.active?'Deactivate':'Reactivate')+'</button>').join('');
}
async function listAllInstructors(){
  const res=await fetch('/superadmin/instructors',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('ai').innerHTML='<tr><th>Club<th>Name<th>CAA ref<th>Created<th>Last sync<th>Token (dev)<th></tr>'+(d.instructors.length?
    d.instructors.map(i=>
      '<tr><td class="'+(i.active?'':'off')+'">'+i.club_name+
      '<td class="'+(i.active?'':'off')+'">'+i.name+(i.can_edit?'<span class=badge>editor</span>':'')+
      '<td>'+i.caa_ref+
      '<td>'+new Date(i.created_at).toLocaleDateString('en-GB')+
      '<td>'+(i.last_seen?new Date(i.last_seen).toLocaleDateString('en-GB'):'never')+
      '<td>'+(i.token_plain?'<span class="mono" style="color:#a33">'+esc(i.token_plain)+'</span>':'\u2014')).join(''):
    '<tr><td colspan=6 style="color:#4a5a6a">None yet.</td>');
}
let arClubs = null;
async function listAccessRequests(){
  const [reqRes, clubRes] = await Promise.all([
    fetch('/superadmin/access-requests?status=pending', { headers:key() }),
    fetch('/superadmin/clubs', { headers:key() }),
  ]);
  const d = await reqRes.json();
  if(!reqRes.ok) return err(d.error);
  const cd = await clubRes.json();
  arClubs = clubRes.ok ? cd.clubs : [];
  $('ar').innerHTML = '<tr><th>Name<th>CAA ref<th>Requested<th>Message<th>Assign to<th></tr>'+(d.requests.length?
    d.requests.map(r=>
      '<tr><td>'+esc(r.name)+'<td>'+esc(r.caa_ref)+
      '<td>'+new Date(r.created_at).toLocaleDateString('en-GB')+
      '<td class=sub>'+(r.message?esc(r.message):'\u2014')+
      '<td><select id="arclub_'+r.id+'">'+
        arClubs.map(c=>'<option value="'+c.id+'"'+(c.id==='club_unassociated'?' selected':'')+'>'+esc(c.name)+'</option>').join('')+
      '</select>'+
      '<td><button class=g onclick="issueAccessRequest(\\''+r.id+'\\')">Issue</button> '+
      '<button class=g onclick="declineAccessRequest(\\''+r.id+'\\')">Decline</button>').join(''):
    '<tr><td colspan=6 style="color:#4a5a6a">No pending requests.</td>');
}
async function issueAccessRequest(id){
  const sel = $('arclub_'+id);
  const club_id = sel ? sel.value : 'club_unassociated';
  const res = await fetch('/superadmin/access-requests/'+id+'/issue', { method:'POST', headers:key(),
    body: JSON.stringify({ club_id }) });
  const d = await res.json();
  if(!res.ok) return err(d.error);
  $('arout').innerHTML = '<div class=tok><b>Issued</b>'+
    'Assigned to '+esc(d.clubName)+'. The requester\\'s own device collects the token '+
    'automatically the next time it checks its request status \u2014 nothing to copy or send.</div>';
  listAccessRequests();
}
async function declineAccessRequest(id){
  if(!confirm('Decline this request? The requester will see it was declined, and can submit a new one.')) return;
  const res = await fetch('/superadmin/access-requests/'+id+'/decline', { method:'POST', headers:key() });
  const d = await res.json();
  if(!res.ok) return err(d.error);
  listAccessRequests();
}
async function mergeSearch(){
  const q=$('mergeq').value.trim();
  if(!q) return err('Enter at least part of a name to search for.');
  $('mergereview').style.display='none';
  const res=await fetch('/superadmin/students?q='+encodeURIComponent(q),{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  const live=d.students.filter(s=>!s.merged_into);
  $('mergeresults').innerHTML = live.length
    ? '<table id=mergetable><tr><th></th><th>Name<th>Started<th>Number<th>Status</tr>'+
      live.map(s=>
        '<tr><td><input type=checkbox value="'+esc(s.id)+'" class=mergepick></td>'+
        '<td class="'+(s.archived?'off':'')+'">'+esc(s.name)+
        '<td>'+esc(s.started||'')+'<td>'+esc(s.number||'')+
        '<td>'+(s.archived?'archived':'active')).join('')+
      '</table><p><button onclick="mergeReview()">Review selected</button></p>'
    : '<p class="sub">No matching, not-already-merged students found.</p>';
}
async function mergeReview(){
  const ids=[...document.querySelectorAll('.mergepick:checked')].map(c=>c.value);
  if(ids.length<2) return err('Tick at least two students to merge.');
  const summaries=[];
  for(const id of ids){
    const res=await fetch('/superadmin/students/'+id,{headers:key()});
    const d=await res.json();
    if(!res.ok) return err(d.error);
    summaries.push(d);
  }
  const totalCounts=k=>summaries.reduce((n,s)=>n+(s.counts[k]||0),0);
  $('mergereview').style.display='block';
  $('mergereview').innerHTML =
    '<h3 style="margin-top:0">Review before merging</h3>'+
    '<p class="sub">Nothing here is committed until you press Merge below. '+
    'Both original records stay exactly as they are afterwards — archived and '+
    'marked where they went, never edited or deleted.</p>'+
    summaries.map(s=>
      '<div class=tok style="border-color:#d9d5cb;background:#fff"><b>'+esc(s.name)+'</b>'+
      '<div class=sub style="margin:6px 0 0">Started '+esc(s.started||'unknown')+
      (s.number?' &middot; #'+esc(s.number):'')+
      (s.clubs.length?' &middot; seen at '+esc(s.clubs.join(', ')):' &middot; no recorded activity yet')+
      '<br>'+s.counts.marks+' marks, '+s.counts.attempts+' attempts, '+s.counts.flights+
      ' flights, '+s.counts.general_notes+' notes, '+s.counts.solo_auth+
      ' solo authorisation(s), '+s.counts.checkouts+' checkout(s)</div></div>').join('')+
    '<label>Name for the merged record</label>'+
    '<input id=mergename value="'+esc(summaries[0].name)+'">'+
    '<label>Started (optional)</label>'+
    '<input id=mergestarted value="'+esc(summaries[0].started||'')+'">'+
    '<label>Student number (optional)</label>'+
    '<input id=mergenumber value="'+esc(summaries[0].number||'')+'">'+
    '<p class="sub">Combined this becomes '+totalCounts('marks')+' marks, '+
    totalCounts('attempts')+' attempts, '+totalCounts('flights')+' flights \u2014 '+
    'where the same exercise was marked by both, whichever is more recently '+
    'dated wins; nothing is averaged or guessed.</p>'+
    '<button onclick="mergeCommit('+JSON.stringify(ids)+')">Merge these '+ids.length+' records</button>';
}
async function mergeCommit(ids){
  const name=$('mergename').value.trim();
  if(!name) return err('The merged record needs a name.');
  if(!confirm('Merge '+ids.length+' student records into one new record called \u201c'+name+
    '\u201d? The originals will be archived, not deleted, but this cannot be undone from here.')) return;
  const res=await fetch('/superadmin/students/merge',{method:'POST',headers:key(),body:JSON.stringify({
    ids, name, started:$('mergestarted').value.trim()||null, number:$('mergenumber').value.trim()||null})});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('mergereview').style.display='none';
  $('mergeresults').innerHTML='';
  $('out').innerHTML='<div class=tok><b>Merged into '+d.name+'</b>'+
    '<code>'+d.accessToken+'</code>'+
    'Give this code to the student \u2014 their old codes, if they had any, no longer work. '+
    'The new record is id <span class=mono>'+d.id+'</span>.</div>';
}
async function bootstrap(){
  const res=await fetch('/superadmin/bootstrap',{method:'POST',headers:key(),
    body:JSON.stringify({name:$('bn').value})});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('out').innerHTML='<div class=tok><b>'+d.name+'</b><code>'+d.adminKey+'</code>'+
    'Adopted '+d.adopted+' existing instructor(s).</div>';
  $('bn').value=''; listClubs();
}
async function checkRelease(){
  const res=await fetch('/superadmin/release',{headers:key()});
  const d=await res.json();
  if(!res.ok) return $('relinfo').textContent='Enter the super admin key above to check.';
  if(!d.r2_bound){
    $('relinfo').innerHTML='This deployment has no RELEASES bucket bound &mdash; '+
      'check wrangler.toml has a [[r2_buckets]] block with binding = "RELEASES" '+
      'and a real bucket_name, and that you\\'ve redeployed since adding it '+
      '(npx wrangler deploy). Uncommenting the block locally only changes the '+
      'file; the live Worker only picks it up on the next deploy.';
    return;
  }
  $('relinfo').textContent=d.release
    ? 'Current release: '+d.release.version+', uploaded '+
      new Date(d.release.uploaded_at).toLocaleString('en-GB')
    : 'Nothing uploaded yet.';
}
async function uploadRelease(){
  const f=$('relfile').files[0];
  const version=$('relver').value.trim();
  if(!f) return err('Choose the index.html file first.');
  if(!version) return err('Give this version a short label.');
  const html=await f.text();
  const res=await fetch('/superadmin/release',{method:'POST',headers:key(),
    body:JSON.stringify({version,html})});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('out').innerHTML='<div class=tok><b>Uploaded</b><code>'+d.version+'</code>'+
    'Every club\\'s instructors will see an update notice next time they sync.</div>';
  $('relver').value=''; $('relfile').value='';
  checkRelease();
}
async function checkCardStructure(){
  const res=await fetch('/superadmin/card-structure',{headers:key()});
  if(res.status===404){ $('cardinfo').textContent='Nothing uploaded yet.'; return; }
  if(!res.ok) return $('cardinfo').textContent='Enter the super admin key above to check.';
  const d=await res.json();
  $('cardinfo').textContent=d.groups+' group(s), uploaded '+
    new Date(d.updated_at).toLocaleString('en-GB');
}
async function uploadCardStructure(){
  const f=$('cardfile').files[0];
  if(!f) return err('Choose the exported JSON file first.');
  let body;
  try{ body=JSON.parse(await f.text()); }
  catch(e){ return err('That is not valid JSON.'); }
  const res=await fetch('/superadmin/card-structure',{method:'POST',headers:key(),
    body:JSON.stringify(body)});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('out').innerHTML='<div class=tok><b>Uploaded</b><code>'+d.groups+
    ' group(s)</code>Every club\\'s student view now matches this card.</div>';
  $('cardfile').value='';
  checkCardStructure();
}
async function backups(){
  const res=await fetch('/superadmin/backups',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('b').innerHTML='<tr><th>Date<th>Size<th>Stored in<th></tr>'+(d.backups.length?
    d.backups.map(x=>'<tr><td>'+x.name.slice(6,16)+'<td>'+Math.round(x.bytes/1024)+
    ' KB<td>'+d.store.toUpperCase()+'<td><button class=g onclick="dl(\\''+x.name+
    '\\')">Download</button>').join(''):
    '<tr><td colspan=4 style="color:#4a5a6a">None yet. The first one runs tonight.</td>');
}
async function dl(name){
  const res=await fetch('/superadmin/backups/'+encodeURIComponent(name),{headers:key()});
  if(!res.ok) return err('Download failed');
  const url=URL.createObjectURL(await res.blob());
  const a=document.createElement('a');
  a.href=url; a.download='spl-'+name.slice(6); a.click(); URL.revokeObjectURL(url);
}
async function runBackup(){
  const res=await fetch('/superadmin/backups/run',{method:'POST',headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('out').innerHTML='<div class=tok><b>Backup taken</b><code>'+d.name+' &middot; '+
    Math.round(d.bytes/1024)+' KB in '+d.store.toUpperCase()+'</code></div>';
  backups();
}
async function showAudit(){
  const res=await fetch('/superadmin/audit',{headers:key()});
  const d=await res.json();
  if(!res.ok) return err(d.error);
  $('au').innerHTML='<tr><th>When<th>Club<th>Action<th>Detail</tr>'+(d.audit.length?
    d.audit.map(a=>'<tr><td>'+new Date(a.at).toLocaleString('en-GB')+'<td>'+(a.club_id||'\u2014')+
    '<td>'+a.action+'<td>'+(a.detail||'')).join(''):
    '<tr><td colspan=4 style="color:#4a5a6a">Nothing yet.</td>');
}
</script></main></body></html>`;

const STUDENT_HTML = `<!DOCTYPE html><html lang="en-GB"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#16202b">
<title>IMSOARING \u2014 My SPL record</title><style>
:root{--paper:#faf8f3;--card:#fff;--ink:#16202b;--ink2:#4a5a6a;--rule:#d9d5cb;
--rule2:#ece8de;--mag:#c0006b;--green:#1f6b4c;--greensoft:#e2f1ea;
--mono:ui-monospace,"SF Mono","Roboto Mono",Menlo,monospace;
--sans:system-ui,-apple-system,"Segoe UI",sans-serif}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.5 var(--sans);
padding:calc(env(safe-area-inset-top) + 16px) 14px calc(env(safe-area-inset-bottom) + 30px)}
.wrap{max-width:520px;margin:0 auto}
h1{font:600 1.1rem/1.3 var(--sans);margin:0 0 3px}
p.sub{color:var(--ink2);font-size:.85rem;margin:0 0 18px}
label{display:block;font:600 .7rem var(--mono);letter-spacing:.07em;text-transform:uppercase;
color:var(--ink2);margin:14px 0 6px}
input{width:100%;font:1rem inherit;padding:12px 13px;border:1px solid var(--rule);
border-radius:3px;background:var(--card)}
button{font:600 .8rem var(--mono);letter-spacing:.04em;text-transform:uppercase;
padding:12px 16px;border:0;border-radius:3px;background:var(--mag);color:#fff;
min-height:46px;width:100%;margin-top:14px}
button.g{background:transparent;color:var(--ink);border:1px solid var(--rule)}
.err{color:var(--mag);font-size:.85rem;margin-top:10px}
.strip{background:var(--card);border:1px solid var(--rule);border-left:6px solid var(--mag);
border-radius:3px;padding:12px 14px;margin-bottom:16px}
.strip h2{margin:0 0 8px;font:600 1.15rem var(--sans)}
.strip .f{display:inline-block;margin-right:20px;font:.74rem var(--mono);color:var(--ink2)}
.strip .f b{display:block;font-size:.95rem;color:var(--ink);font-weight:600}
.grp{margin-bottom:14px}
.grp h3{font:600 .74rem var(--mono);letter-spacing:.06em;text-transform:uppercase;
background:var(--rule2);color:var(--ink);padding:9px 12px;margin:0;border-radius:3px 3px 0 0}
.item{background:var(--card);border:1px solid var(--rule);border-top:0;
padding:10px 12px;display:flex;gap:10px;align-items:center}
.item:first-of-type{border-top:1px solid var(--rule)}
.item .t{flex:1;font-size:.9rem}
.item .t em{font-style:normal;color:var(--ink2);font:.7rem var(--mono)}
.badges{display:flex;gap:4px}
.b{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;
font:700 .68rem var(--mono);border:1px solid var(--rule);color:var(--rule);background:var(--paper)}
.b.on{background:var(--greensoft);border-color:var(--green);color:var(--green)}
.hist{background:var(--card);border:1px solid var(--rule);border-left:4px solid var(--mag);
border-radius:3px;padding:11px 13px;margin-bottom:8px}
.hist .m{font:.74rem var(--mono);color:var(--ink2)}
.hist p{margin:8px 0 0;font-size:.9rem}
.pill{display:inline-block;font:600 .64rem var(--mono);text-transform:uppercase;
padding:3px 6px;border-radius:3px;background:var(--rule2);color:var(--ink2)}
.pill.ok{background:var(--greensoft);color:var(--green)}
.solo{background:var(--card);border:1px solid var(--rule);border-left:6px solid var(--green);
border-radius:3px;padding:14px;margin-bottom:16px}
.solo.unsigned{border-left-color:var(--mag)}
.solo h3{margin:0 0 8px;font:600 .95rem var(--sans)}
.solo .m{font:.74rem var(--mono);color:var(--ink2);margin:0 0 8px}
.solo p{margin:0 0 4px;font-size:.9rem}
.solo label{display:flex;gap:10px;align-items:flex-start;margin-top:12px;
font-size:.9rem;cursor:pointer;padding:10px;background:var(--paper);
border:1px solid var(--rule);border-radius:3px}
.solo input[type=checkbox]{width:20px;height:20px;flex-shrink:0;margin-top:1px}
h2.sec{font:600 .74rem var(--mono);letter-spacing:.08em;text-transform:uppercase;
color:var(--ink2);margin:26px 0 10px}
.muted{color:var(--ink2);font-size:.88rem}
a{color:var(--mag)}
</style></head><body><div class="wrap" id="app"></div>
<script>
const $=s=>document.querySelector(s);
const esc=s=>String(s==null?"":s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const fmt=d=>{ if(!d) return ""; const [y,m,dd]=d.split("-"); return dd&&m&&y?dd+"/"+m+"/"+y.slice(2):d; };
const TOK="bga-student-token";

async function boot(){
  const tok=localStorage.getItem(TOK);
  if(!tok) return showLogin();
  try{
    const res=await fetch("/student/data",{headers:{authorization:"Bearer "+tok}});
    if(!res.ok) throw new Error((await res.json()).error||"could not load");
    render(await res.json());
  }catch(e){
    localStorage.removeItem(TOK);
    showLogin("That code no longer works — ask your instructor for a new one.");
  }
}
const PENDING="bga-student-pending-request";
function showLogin(err){
  const pending=JSON.parse(localStorage.getItem(PENDING)||"null");
  if(pending) return showRequestStatus(pending);
  const requestClub=new URLSearchParams(location.search).get("request");
  $("#app").innerHTML='<h1>My SPL record</h1>'+
    '<p class="sub">Enter the access code your instructor gave you.</p>'+
    '<label>Access code</label><input id="code" autocapitalize="characters" autocorrect="off"'+
    ' placeholder="STU-XXXXXXXXXXXXXXXXXXXXXX">'+
    (err?'<p class="err">'+esc(err)+'</p>':'')+
    '<button id="go">Continue</button>'+
    (requestClub?'<button class="g" id="reqlink">Don’t have a code? Request one</button>':'');
  $("#go").onclick=async()=>{
    const code=$("#code").value.trim();
    if(!code) return;
    const res=await fetch("/student/auth",{method:"POST",
      headers:{authorization:"Bearer "+code}});
    const d=await res.json();
    if(!res.ok) return showLogin(d.error||"That code did not work.");
    localStorage.setItem(TOK,code);
    await boot();
  };
  const reqBtn=$("#reqlink");
  if(reqBtn) reqBtn.onclick=()=>showRequestForm(requestClub);
}
function showRequestForm(clubId,err){
  $("#app").innerHTML='<h1>Request access</h1>'+
    '<p class="sub">Ask your club for access to your own SPL record. An instructor '+
    'checks this before anything is issued, so it can take a little while \u2014 this '+
    'isn’t instant.</p>'+
    '<label>Your name</label><input id="rname" placeholder="However your instructor knows you">'+
    '<label>CAA reference (optional)</label><input id="rcaa" autocapitalize="characters" '+
    'autocorrect="off" placeholder="If you already have one">'+
    '<label>Anything else? (optional)</label><input id="rmsg" '+
    'placeholder="e.g. which instructor you usually fly with">'+
    (err?'<p class="err">'+esc(err)+'</p>':'')+
    '<button id="rsend">Send request</button>'+
    '<button class="g" id="rback">Back to entering a code</button>';
  $("#rback").onclick=()=>showLogin();
  $("#rsend").onclick=async()=>{
    const name=$("#rname").value.trim();
    if(!name) return showRequestForm(clubId,"Enter your name");
    const res=await fetch("/v1/student-request-access",{method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify({club_id:clubId,caa_ref:$("#rcaa").value.trim(),
        name,message:$("#rmsg").value.trim()})});
    const d=await res.json();
    if(!res.ok) return showRequestForm(clubId,d.error||"Could not send that request.");
    const pending={requestToken:d.requestToken,name,submittedAt:Date.now()};
    localStorage.setItem(PENDING,JSON.stringify(pending));
    showRequestStatus(pending);
  };
}
function showRequestStatus(pending){
  $("#app").innerHTML='<h1>Request sent</h1>'+
    '<p class="sub">Submitted as <b>'+esc(pending.name)+'</b>. This page remembers your '+
    'request — come back here any time to check on it.</p>'+
    '<p id="rstatus" class="muted">Checking…</p>'+
    '<button id="rcheck">Check now</button>'+
    '<button class="g" id="rnew">Start a different request</button>';
  $("#rnew").onclick=()=>{ localStorage.removeItem(PENDING); showLogin(); };
  const doCheck=async()=>{
    $("#rstatus").textContent="Checking…";
    try{
      const res=await fetch("/v1/student-request-access/status",
        {headers:{authorization:"Bearer "+pending.requestToken}});
      const d=await res.json();
      if(!res.ok) throw new Error(d.error||"could not check");
      if(d.status==="pending"){
        $("#rstatus").textContent="Still waiting for your club to review this.";
      }else if(d.status==="declined"){
        localStorage.removeItem(PENDING);
        $("#rstatus").innerHTML="This request wasn’t approved. Ask an instructor "+
          "directly, or <a href=\\"#\\" id=\\"rretry\\">send a new request</a>.";
        $("#rretry").onclick=e=>{ e.preventDefault(); showLogin(); };
      }else if(d.status==="issued"&&d.studentToken){
        localStorage.removeItem(PENDING);
        localStorage.setItem(TOK,d.studentToken);
        await boot();
      }
    }catch(e){
      $("#rstatus").textContent="Could not check right now — try again in a moment.";
    }
  };
  $("#rcheck").onclick=doCheck;
  doCheck();
}
function markOf(marks,itemId,kind){
  return marks.find(m=>m.item_id===itemId&&m.kind===kind);
}
function render(d){
  const countsFor=g=>g.items.filter(it=>!it.hiddenBoxes.includes("sat"));
  const allChecked=[].concat(...d.card.map(countsFor));
  const total=allChecked.length;
  const sat=allChecked.filter(it=>markOf(d.marks,it.id,"sat")).length;

  let h='<h1>'+esc(d.name)+(d.number?' <span class="pill">#'+esc(d.number)+'</span>':'')+'</h1>'+
    '<p class="sub">Your training record — view only. Talk to your instructor about anything here.</p>'+
    '<div class="strip"><div class="f">Satisfactory<b>'+sat+' / '+total+'</b></div>'+
    '<div class="f">Flights<b>'+d.flights+'</b></div></div>';

  if(d.solo_auth){
    const sa=d.solo_auth;
    const durLabel={"1":"1 launch","2":"2 launches","3":"3 launches","day":"For the day"}[sa.duration]||sa.duration;
    h+='<div class="solo'+(sa.signed_at?'':' unsigned')+'"><h3>Solo authorisation</h3>'+
      '<p class="m">'+fmt(sa.granted_on)+(sa.by?' \u00b7 '+esc(sa.by):'')+
      ' \u00b7 '+esc(durLabel)+(sa.aircraft?' \u00b7 '+esc(sa.aircraft):'')+'</p>'+
      (sa.details?'<p>'+esc(sa.details)+'</p>':'')+
      (sa.signed_at
        ? '<p class="muted" style="margin-top:8px">Signed '+
          fmt(new Date(sa.signed_at).toISOString().slice(0,10))+'</p>'
        : '<label id="signsolo"><input type="checkbox">'+
          'I have read this authorisation and accept its conditions</label>')+
      '</div>';
  }

  if(d.checkouts && d.checkouts.length){
    const STATUS_LABEL={unauthorised:"Unauthorised",on_checks:"On checks",off_checks:"Off checks",
      local:"Local",xc:"Cross country",self_briefing:"Self-briefing"};
    const GOOD_STATUS=new Set(["off_checks","local","xc","self_briefing"]);
    const LAUNCH_LABEL={aerotow:"Aerotow",winch:"Winch",autotow:"Autotow",bungy:"Bungy"};
    const byClub={};
    d.checkouts.forEach(c=>{ (byClub[c.club_name]=byClub[c.club_name]||[]).push(c); });
    h+='<div class="grp"><h3>Aircraft &amp; launch authorisations</h3>';
    Object.entries(byClub).forEach(([clubName,rows])=>{
      h+='<div class="item" style="display:block"><div class="t" style="font-weight:600;margin-bottom:6px">'+
        esc(clubName)+'</div>'+rows.map(c=>{
          const label=c.kind==="aircraft" ? esc(c.aircraft_name||"(retired aircraft)")
                                           : esc(LAUNCH_LABEL[c.ref_id]||c.ref_id);
          return '<p style="margin:4px 0;font-size:.9rem">'+label+' \u2014 <span class="pill'+
            (GOOD_STATUS.has(c.status)?" ok":"")+'">'+esc(STATUS_LABEL[c.status]||c.status)+'</span>'+
            (c.d?' <span class="muted" style="font-size:.82rem">'+fmt(c.d)+
              (c.by?' \u00b7 '+esc(c.by):'')+'</span>':'')+'</p>';
        }).join('')+'</div>';
    });
    h+='</div>';
  }

  d.card.forEach(g=>{
    h+='<div class="grp"><h3>'+esc(g.title)+'</h3>';
    g.items.forEach(it=>{
      const kinds=["brief","taught","attempt","sat"].filter(k=>!it.hiddenBoxes.includes(k));
      if(!kinds.length){
        h+='<div class="item"><div class="t" style="font-weight:600">'+esc(it.t)+'</div></div>';
        return;
      }
      const atts=d.card_attempts.filter(a=>a.item_id===it.id).length;
      h+='<div class="item"><div class="t">'+esc(it.t)+
        (it.who?' <em>'+esc(it.who)+'</em>':'')+'</div><div class="badges">'+
        kinds.map(k=>{
          if(k==="attempt") return '<div class="b'+(atts?' on':'')+'">'+(atts||"A")+'</div>';
          const on=!!markOf(d.marks,it.id,k);
          return '<div class="b'+(on?' on':'')+'">'+({brief:"B",taught:"T",sat:"S"}[k])+'</div>';
        }).join('')+'</div></div>';
    });
    h+='</div>';
  });

  if(d.attempts.length){
    h+='<h2 class="sec">Attempts &amp; notes</h2>';
    d.attempts.forEach(a=>{
      const lesson=d.lessons[a.lesson_id];
      const label=lesson?lesson.ref+' \u00b7 '+lesson.name:a.lesson_id;
      h+='<div class="hist"><div class="m">'+fmt(a.flown_on)+' \u00b7 '+esc(label)+
        (a.result?' <span class="pill'+(a.result==="Satisfactory"?" ok":"")+'">'+esc(a.result)+'</span>':'')+
        '</div>'+(a.notes?'<p>'+esc(a.notes)+'</p>':'')+'</div>';
    });
  }

  h+='<button class="g" id="signout" style="margin-top:24px">Sign out of this device</button>';
  $("#app").innerHTML=h;
  $("#signout").onclick=()=>{ localStorage.removeItem(TOK); boot(); };
  const signBox=$("#signsolo");
  if(signBox) signBox.querySelector("input").onchange=async e=>{
    if(!e.target.checked) return;   // a signature can't be un-ticked, only given
    e.target.disabled=true;
    const tok=localStorage.getItem(TOK);
    const res=await fetch("/student/sign",{method:"POST",headers:{authorization:"Bearer "+tok}});
    if(!res.ok){ e.target.checked=false; e.target.disabled=false; return; }
    d.solo_auth=await res.json();
    render(d);
  };
}
boot();
</script></body></html>`;

