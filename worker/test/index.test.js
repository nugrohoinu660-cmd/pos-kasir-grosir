import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

class MockD1 {
  constructor() {
    this.members = new Map();
  }

  prepare(query) {
    let values = [];
    const db = this;
    return {
      bind(...args) {
        values = args;
        return this;
      },
      async run() {
        if (query.includes("INSERT INTO members")) {
          const [id, ownerName, storeName, whatsapp, expiryDate, tokenHash, codeHash, inviteExpiresAt, createdAt, updatedAt] = values;
          db.members.set(id, {
            member_id: id,
            owner_name: ownerName,
            store_name: storeName,
            whatsapp,
            expiry_date: expiryDate,
            status: "active",
            invite_token_hash: tokenHash,
            activation_code_hash: codeHash,
            invite_expires_at: inviteExpiresAt,
            activated_device_hash: null,
            session_token_hash: null,
            activated_at: null,
            created_at: createdAt,
            updated_at: updatedAt,
          });
          return { meta: { changes: 1 } };
        }
        if (query.includes("UPDATE members SET status")) {
          const [status, updatedAt, id] = values;
          const member = db.members.get(id);
          if (!member) return { meta: { changes: 0 } };
          Object.assign(member, {
            status,
            invite_token_hash: null,
            activation_code_hash: null,
            invite_expires_at: null,
            activated_device_hash: null,
            session_token_hash: null,
            activated_at: null,
            updated_at: updatedAt,
          });
          return { meta: { changes: 1 } };
        }
        throw new Error(`Unexpected mock run query: ${query}`);
      },
      async first() {
        if (query.includes("UPDATE members") && query.includes("RETURNING")) {
          const [storeName, deviceHash, sessionHash, activatedAt, updatedAt, id, tokenHash, codeHash, expiryDate, inviteExpiresAt] = values;
          const member = db.members.get(id);
          if (!member || member.invite_token_hash !== tokenHash ||
              member.activation_code_hash !== codeHash || member.activated_device_hash ||
              member.status !== "active" || member.expiry_date < expiryDate ||
              member.invite_expires_at < inviteExpiresAt) return null;
          Object.assign(member, {
            store_name: storeName,
            activated_device_hash: deviceHash,
            session_token_hash: sessionHash,
            activated_at: activatedAt,
            updated_at: updatedAt,
          });
          return member;
        }
        if (query.includes("WHERE invite_token_hash = ?")) {
          const member = [...db.members.values()].find((item) => item.invite_token_hash === values[0]);
          if (!member) return null;
          if (query.includes("activated_device_hash")) {
            return {
              member_id: member.member_id,
              owner_name: member.owner_name,
              store_name: member.store_name,
              expiry_date: member.expiry_date,
              status: member.status,
              invite_expires_at: member.invite_expires_at,
              activated_device_hash: member.activated_device_hash,
              activation_code_hash: member.activation_code_hash,
            };
          }
          return member;
        }
        if (query.includes("WHERE session_token_hash = ?")) {
          return [...db.members.values()].find((item) => item.session_token_hash === values[0]) || null;
        }
        throw new Error(`Unexpected mock first query: ${query}`);
      },
    };
  }
}

const env = {
  DB: new MockD1(),
  OWNER_PASSWORD: "test-owner-password",
  OWNER_API_KEY: "test-signing-key",
  ALLOWED_ORIGIN: "https://example.pages.dev",
};

async function call(path, { method = "GET", body, token, origin = env.ALLOWED_ORIGIN } = {}) {
  return worker.fetch(new Request(`https://access.example.workers.dev${path}`, {
    method,
    headers: {
      Origin: origin,
      ...(body ? { "content-type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
  }), env);
}

test("invite activates exactly once and session is bound to the first device", async () => {
  const loginResponse = await call("/api/owner/login", {
    method: "POST",
    body: { password: env.OWNER_PASSWORD },
  });
  assert.equal(loginResponse.status, 200);
  const { accessToken } = await loginResponse.json();

  const inviteResponse = await call("/api/owner/invites", {
    method: "POST",
    token: accessToken,
    body: {
      id: "member-test",
      ownerName: "Test Member",
      expiryDate: "2099-12-31",
    },
  });
  assert.equal(inviteResponse.status, 200);
  const { token, activationCode } = await inviteResponse.json();
  assert.equal((await call(`/api/invites?token=${encodeURIComponent(token)}`)).status, 200);

  const activationAttempts = await Promise.all([
    call("/api/activate", {
      method: "POST",
      body: { token, activationCode, deviceId: "device-id-a-which-is-long-enough", storeName: "Toko A" },
    }),
    call("/api/activate", {
      method: "POST",
      body: { token, activationCode, deviceId: "device-id-b-which-is-long-enough", storeName: "Toko B" },
    }),
  ]);
  assert.deepEqual(activationAttempts.map(response => response.status).sort(), [200, 409]);
  const winningIndex = activationAttempts.findIndex(response => response.status === 200);
  const winningDevice = winningIndex === 0 ? "device-id-a-which-is-long-enough" : "device-id-b-which-is-long-enough";
  const losingDevice = winningIndex === 0 ? "device-id-b-which-is-long-enough" : "device-id-a-which-is-long-enough";
  const { sessionToken } = await activationAttempts[winningIndex].json();
  assert.equal((await call(`/api/invites?token=${encodeURIComponent(token)}`)).status, 410);
  assert.equal((await call("/api/activate", {
    method: "POST",
    body: { token, activationCode, deviceId: "device-id-b-which-is-long-enough", storeName: "Toko B" },
  })).status, 403);

  assert.equal((await call("/api/session", {
    method: "POST",
    body: { sessionToken, deviceId: winningDevice },
  })).status, 200);
  assert.equal((await call("/api/session", {
    method: "POST",
    body: { sessionToken, deviceId: losingDevice },
  })).status, 401);
});

test("wrong origins and unauthenticated owner requests are rejected", async () => {
  assert.equal((await call("/api/owner/invites", {
    method: "POST",
    body: { id: "nope", ownerName: "Test", expiryDate: "2099-12-31" },
  })).status, 401);
  assert.equal((await call("/api/owner/login", {
    method: "POST",
    origin: "https://attacker.example",
    body: { password: env.OWNER_PASSWORD },
  })).status, 403);
});
