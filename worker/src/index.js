const JSON_HEADERS = { "content-type": "application/json; charset=utf-8" };
const INVITE_TTL_SECONDS = 24 * 60 * 60;
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function json(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...JSON_HEADERS, ...headers },
  });
}

function randomToken(byteLength = 32) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLength));
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function randomActivationCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  return `POS-${Array.from(bytes, (byte) => CODE_ALPHABET[byte % CODE_ALPHABET.length]).join("")}`;
}

async function hash(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function constantTimeEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let mismatch = 0;
  for (let i = 0; i < left.length; i++) mismatch |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return mismatch === 0;
}

function validDate(value) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value) &&
    !Number.isNaN(Date.parse(`${value}T00:00:00Z`));
}

function publicMember(row) {
  return {
    id: row.member_id,
    ownerName: row.owner_name,
    storeName: row.store_name,
    expiryDate: row.expiry_date,
    status: row.status,
  };
}

function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  if (origin && origin !== env.ALLOWED_ORIGIN) return null;
  return {
    "access-control-allow-origin": env.ALLOWED_ORIGIN,
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type, authorization",
    "access-control-max-age": "86400",
    vary: "Origin",
  };
}

async function ownerAuthorized(request, env) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  const parts = token.split(".");
  if (parts.length !== 2 || !env.OWNER_API_KEY) return false;
  const [payload, signature] = parts;
  const expected = await sign(payload, env.OWNER_API_KEY);
  if (!constantTimeEqual(signature, expected)) return false;
  try {
    const claims = JSON.parse(new TextDecoder().decode(decodeBase64Url(payload)));
    return claims.role === "owner" && claims.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function encodeBase64Url(bytes) {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function decodeBase64Url(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - value.length % 4) % 4);
  return Uint8Array.from(atob(padded), char => char.charCodeAt(0));
}

async function sign(value, key) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(value));
  return encodeBase64Url(new Uint8Array(signature));
}

async function ownerLogin(request, env) {
  if (!env.OWNER_PASSWORD || !env.OWNER_API_KEY) {
    return json({ error: "owner_auth_not_configured" }, 503);
  }
  const input = await request.json().catch(() => null);
  if (!input || !constantTimeEqual(input.password, env.OWNER_PASSWORD)) {
    return json({ error: "invalid_owner_password" }, 401);
  }
  const payload = encodeBase64Url(new TextEncoder().encode(JSON.stringify({
    role: "owner",
    exp: Math.floor(Date.now() / 1000) + 60 * 60 * 8,
  })));
  return json({ accessToken: `${payload}.${await sign(payload, env.OWNER_API_KEY)}` });
}

async function createInvite(request, env) {
  if (!(await ownerAuthorized(request, env))) return json({ error: "unauthorized" }, 401);
  const input = await request.json().catch(() => null);
  if (!input || typeof input.id !== "string" || !input.id || typeof input.ownerName !== "string" ||
      !validDate(input.expiryDate)) {
    return json({ error: "invalid_member_data" }, 400);
  }

  const token = randomToken();
  const activationCode = randomActivationCode();
  const now = Math.floor(Date.now() / 1000);
  const inviteExpiresAt = now + INVITE_TTL_SECONDS;
  const tokenHash = await hash(token);
  const codeHash = await hash(activationCode.trim().toUpperCase());

  await env.DB.prepare(`
    INSERT INTO members (
      member_id, owner_name, store_name, whatsapp, expiry_date, status,
      invite_token_hash, activation_code_hash, invite_expires_at,
      activated_device_hash, session_token_hash, activated_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, NULL, NULL, NULL, ?, ?)
    ON CONFLICT(member_id) DO UPDATE SET
      owner_name = excluded.owner_name,
      store_name = excluded.store_name,
      whatsapp = excluded.whatsapp,
      expiry_date = excluded.expiry_date,
      status = 'active',
      invite_token_hash = excluded.invite_token_hash,
      activation_code_hash = excluded.activation_code_hash,
      invite_expires_at = excluded.invite_expires_at,
      activated_device_hash = NULL,
      session_token_hash = NULL,
      activated_at = NULL,
      updated_at = excluded.updated_at
  `).bind(
    input.id,
    input.ownerName.trim(),
    typeof input.storeName === "string" ? input.storeName.trim() : "",
    typeof input.whatsapp === "string" ? input.whatsapp.trim() : "",
    input.expiryDate,
    tokenHash,
    codeHash,
    inviteExpiresAt,
    now,
    now,
  ).run();

  return json({ token, activationCode, inviteExpiresAt });
}

async function getInvite(request, env) {
  const token = new URL(request.url).searchParams.get("token") || "";
  if (token.length < 20) return json({ error: "invalid_invite" }, 400);
  const row = await env.DB.prepare(`
    SELECT member_id, owner_name, store_name, expiry_date, status, invite_expires_at,
      activated_device_hash
    FROM members WHERE invite_token_hash = ?
  `).bind(await hash(token)).first();
  if (!row || row.status !== "active" || row.expiry_date < new Date().toISOString().slice(0, 10) ||
      row.invite_expires_at < Math.floor(Date.now() / 1000) || row.activated_device_hash) {
    return json({ error: "invite_unavailable" }, 410);
  }
  return json(publicMember(row));
}

async function activate(request, env) {
  const input = await request.json().catch(() => null);
  if (!input || typeof input.token !== "string" || typeof input.activationCode !== "string" ||
      typeof input.deviceId !== "string" || input.deviceId.length < 20 ||
      typeof input.storeName !== "string" || !input.storeName.trim()) {
    return json({ error: "invalid_activation_data" }, 400);
  }

  const tokenHash = await hash(input.token);
  const codeHash = await hash(input.activationCode.trim().toUpperCase());
  const deviceHash = await hash(input.deviceId);
  const row = await env.DB.prepare(`
    SELECT member_id, owner_name, store_name, expiry_date, status,
      activation_code_hash, invite_expires_at, activated_device_hash
    FROM members WHERE invite_token_hash = ?
  `).bind(tokenHash).first();

  if (!row || row.status !== "active" || row.expiry_date < new Date().toISOString().slice(0, 10) ||
      row.invite_expires_at < Math.floor(Date.now() / 1000) || row.activated_device_hash ||
      !constantTimeEqual(row.activation_code_hash, codeHash)) {
    return json({ error: "activation_denied" }, 403);
  }

  const sessionToken = randomToken();
  const sessionHash = await hash(sessionToken);
  const now = Math.floor(Date.now() / 1000);
  const claimed = await env.DB.prepare(`
    UPDATE members
    SET store_name = ?, activated_device_hash = ?, session_token_hash = ?,
      activated_at = ?, updated_at = ?
    WHERE member_id = ? AND invite_token_hash = ? AND activation_code_hash = ?
      AND activated_device_hash IS NULL AND status = 'active'
      AND expiry_date >= ? AND invite_expires_at >= ?
    RETURNING member_id, owner_name, store_name, expiry_date, status
  `).bind(
    input.storeName.trim(),
    deviceHash,
    sessionHash,
    now,
    now,
    row.member_id,
    tokenHash,
    codeHash,
    new Date().toISOString().slice(0, 10),
    now,
  ).first();

  if (!claimed) return json({ error: "invite_already_used" }, 409);
  return json({ sessionToken, member: publicMember(claimed) });
}

async function validateSession(request, env) {
  const input = await request.json().catch(() => null);
  if (!input || typeof input.sessionToken !== "string" || typeof input.deviceId !== "string") {
    return json({ error: "invalid_session_data" }, 400);
  }
  const row = await env.DB.prepare(`
    SELECT member_id, owner_name, store_name, expiry_date, status,
      activated_device_hash, session_token_hash
    FROM members WHERE session_token_hash = ?
  `).bind(await hash(input.sessionToken)).first();
  const deviceHash = await hash(input.deviceId);
  if (!row || row.status !== "active" || row.expiry_date < new Date().toISOString().slice(0, 10) ||
      !constantTimeEqual(row.activated_device_hash, deviceHash)) {
    return json({ error: "session_invalid" }, 401);
  }
  return json({ member: publicMember(row) });
}

async function updateMemberStatus(request, env) {
  if (!(await ownerAuthorized(request, env))) return json({ error: "unauthorized" }, 401);
  const input = await request.json().catch(() => null);
  if (!input || typeof input.id !== "string" || !input.id ||
      !["active", "suspended"].includes(input.status)) {
    return json({ error: "invalid_member_status" }, 400);
  }
  const result = await env.DB.prepare(`
    UPDATE members SET status = ?, invite_token_hash = NULL, activation_code_hash = NULL,
      invite_expires_at = NULL, activated_device_hash = NULL, session_token_hash = NULL,
      activated_at = NULL, updated_at = ?
    WHERE member_id = ?
  `).bind(input.status, Math.floor(Date.now() / 1000), input.id).run();
  if (!result.meta.changes) return json({ error: "member_not_found" }, 404);
  return json({ ok: true });
}

export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (!cors) return json({ error: "origin_not_allowed" }, 403);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const url = new URL(request.url);
    let response;
    try {
      if (request.method === "POST" && url.pathname === "/api/owner/login") response = await ownerLogin(request, env);
      else if (request.method === "POST" && url.pathname === "/api/owner/invites") response = await createInvite(request, env);
      else if (request.method === "POST" && url.pathname === "/api/owner/status") response = await updateMemberStatus(request, env);
      else if (request.method === "GET" && url.pathname === "/api/invites") response = await getInvite(request, env);
      else if (request.method === "POST" && url.pathname === "/api/activate") response = await activate(request, env);
      else if (request.method === "POST" && url.pathname === "/api/session") response = await validateSession(request, env);
      else response = json({ error: "not_found" }, 404);
    } catch (error) {
      console.error("Access API error", error);
      response = json({ error: "internal_error" }, 500);
    }
    return new Response(response.body, {
      status: response.status,
      headers: { ...Object.fromEntries(response.headers), ...cors },
    });
  },
};
