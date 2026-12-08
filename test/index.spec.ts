import { afterEach, describe, expect, it, vi } from "vitest";
import { DEFAULT_ADDITIONAL_VERIFIED_ROLE_ID } from "../src/lib/constants";
import {
  createTestEnv,
  fetchApp,
  findPowNonce,
  generateEd25519KeyPair,
  makeToken,
  signedInteractionRequest,
} from "./helpers";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("verify page and security headers", () => {
  it("serves /verify and static assets with strict security headers", async () => {
    const env = createTestEnv();
    const res = await fetchApp(new Request("http://example.com/verify"), env);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.headers.get("referrer-policy")).toBe("no-referrer");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("permissions-policy")).toContain("camera=()");
    expect(res.headers.get("content-security-policy")).toContain("worker-src 'self'");

    const html = await res.text();
    expect(html).toContain("PoW 認証");
    expect(html).toContain("実行ログ");
    expect(html).not.toContain("Botの権限（Manage Roles）");

    const cssRes = await fetchApp(new Request("http://example.com/verify.css"), env);
    expect(cssRes.status).toBe(200);
    expect(cssRes.headers.get("content-type")).toContain("text/css");

    const jsRes = await fetchApp(new Request("http://example.com/verify.js"), env);
    expect(jsRes.status).toBe(200);
    expect(await jsRes.text()).toContain("SUBMIT_TIMEOUT_MS = 30000");

    const workerRes = await fetchApp(new Request("http://example.com/verify-worker.js"), env);
    expect(workerRes.status).toBe(200);
    const workerSrc = await workerRes.text();
    expect(workerSrc).toContain('data.type === "stop"');
    expect(workerSrc).toContain("tried % 5000 === 0");
  });
});

describe("/api/submit", () => {
  it("rejects the second submit with the same token nonce", async () => {
    const testEnv = createTestEnv();

    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://discord.com/api/v10/")) {
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const diff = 1;
    const exp = Math.floor(Date.now() / 1000) + 600;
    const token = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, exp, diff);
    const powNonce = await findPowNonce(token, diff);

    const body = JSON.stringify({ token, nonce: powNonce, user_id: "user", guild_id: "guild" });
    const res1 = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body,
      }),
      testEnv
    );
    expect(res1.status).toBe(200);
    expect(await res1.json()).toEqual({ ok: true });

    const res2 = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body,
      }),
      testEnv
    );
    expect(res2.status).toBe(409);
  });

  it("allows a retry after a retryable role grant failure", async () => {
    const testEnv = createTestEnv();
    const diff = 1;
    const exp = Math.floor(Date.now() / 1000) + 600;
    const token = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, exp, diff);
    const powNonce = await findPowNonce(token, diff);
    let discordCalls = 0;

    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://discord.com/api/v10/")) {
        discordCalls += 1;
        return new Response(null, { status: discordCalls <= 3 ? 500 : 204 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const makeRequest = () =>
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token, nonce: powNonce, user_id: "user", guild_id: "guild" }),
      });

    const firstResponse = await fetchApp(makeRequest(), testEnv);
    expect(firstResponse.status).toBe(503);

    const secondResponse = await fetchApp(makeRequest(), testEnv);
    expect(secondResponse.status).toBe(200);
    expect(discordCalls).toBe(5);
  });

  it("grants student role + default additional role when ADDITIONAL_VERIFIED_ROLE_IDS is unset", async () => {
    const testEnv = createTestEnv({ ADDITIONAL_VERIFIED_ROLE_IDS: undefined });
    const grantedRoleIds: string[] = [];

    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://discord.com/api/v10/")) {
        grantedRoleIds.push(url.split("/").pop() ?? "");
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const exp = Math.floor(Date.now() / 1000) + 600;
    const token = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, exp, 1);
    const powNonce = await findPowNonce(token, 1);

    const res = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token, nonce: powNonce, user_id: "user", guild_id: "guild" }),
      }),
      testEnv
    );
    expect(res.status).toBe(200);
    expect(grantedRoleIds).toEqual([testEnv.VERIFIED_ROLE_ID, DEFAULT_ADDITIONAL_VERIFIED_ROLE_ID]);
  });

  it("completes full end-to-end flow from pow_start button to granting student + 3rd-gen role (1504117815333093426)", async () => {
    const keyPair = await generateEd25519KeyPair();
    const testEnv = createTestEnv({
      DISCORD_PUBLIC_KEY: keyPair.publicKeyHex,
      POW_DIFFICULTY_DEFAULT: "1",
    });
    const grantedUrls: string[] = [];

    vi.stubGlobal("fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://discord.com/api/v10/")) {
        expect(init?.method).toBe("PUT");
        grantedUrls.push(url);
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    // 1. User clicks #verify button
    const interactReq = await signedInteractionRequest(
      {
        id: "e2e-3rd-gen-1",
        type: 3,
        data: { custom_id: "pow_start" },
        guild_id: "guild-123",
        member: { user: { id: "user-456" } },
      },
      keyPair
    );
    const interactRes = await fetchApp(interactReq, testEnv);
    expect(interactRes.status).toBe(200);
    const interactJson = (await interactRes.json()) as any;
    const verifyUrl: string = interactJson.data.components[0].components[0].url;
    const token = decodeURIComponent(verifyUrl.split("#token=")[1]);

    // 2. Client solves PoW and submits
    const nonce = await findPowNonce(token, 1);
    const submitRes = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          token,
          nonce,
          user_id: "user-456",
          guild_id: "guild-123",
        }),
      }),
      testEnv
    );
    expect(submitRes.status).toBe(200);
    expect(await submitRes.json()).toEqual({ ok: true });

    // 3. Both student role and 3rd-gen role (1504117815333093426) were granted
    expect(grantedUrls).toEqual([
      "https://discord.com/api/v10/guilds/guild-123/members/user-456/roles/role-id",
      "https://discord.com/api/v10/guilds/guild-123/members/user-456/roles/1504117815333093426",
    ]);
  });

  it("supports custom ADDITIONAL_VERIFIED_ROLE_IDS and disabling with 'none'", async () => {
    const grantedCustom: string[] = [];
    vi.stubGlobal("fetch", async (input: RequestInfo | URL) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://discord.com/api/v10/")) {
        grantedCustom.push(url.split("/").pop() ?? "");
        return new Response(null, { status: 204 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const exp = Math.floor(Date.now() / 1000) + 600;
    const customEnv = createTestEnv({ ADDITIONAL_VERIFIED_ROLE_IDS: "extra-1, extra-2" });
    const token1 = await makeToken(customEnv.POW_SECRET, "guild", "user", customEnv.VERIFIED_ROLE_ID, exp, 1);
    const nonce1 = await findPowNonce(token1, 1);

    const res1 = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: token1, nonce: nonce1, user_id: "user", guild_id: "guild" }),
      }),
      customEnv
    );
    expect(res1.status).toBe(200);
    expect(grantedCustom).toEqual(["role-id", "extra-1", "extra-2"]);

    grantedCustom.length = 0;
    const noneEnv = createTestEnv({ ADDITIONAL_VERIFIED_ROLE_IDS: "none" });
    const token2 = await makeToken(noneEnv.POW_SECRET, "guild", "user", noneEnv.VERIFIED_ROLE_ID, exp, 1);
    const nonce2 = await findPowNonce(token2, 1);

    const res2 = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: token2, nonce: nonce2, user_id: "user", guild_id: "guild" }),
      }),
      noneEnv
    );
    expect(res2.status).toBe(200);
    expect(grantedCustom).toEqual(["role-id"]);
  });

  it("rejects expired token, invalid PoW (without debug field), and oversized bodies", async () => {
    const testEnv = createTestEnv();
    const now = Math.floor(Date.now() / 1000);

    // Exact expiry
    const expiredToken = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, now, 1);
    const expiredNonce = await findPowNonce(expiredToken, 1);
    const expiredRes = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: expiredToken, nonce: expiredNonce, user_id: "user", guild_id: "guild" }),
      }),
      testEnv
    );
    expect(expiredRes.status).toBe(400);

    // Invalid PoW does not expose debug details
    const validToken = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, now + 600, 24);
    const badPowRes = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: validToken, nonce: "0", user_id: "user", guild_id: "guild" }),
      }),
      testEnv
    );
    expect(badPowRes.status).toBe(400);
    const badPowJson = (await badPowRes.json()) as Record<string, unknown>;
    expect(badPowJson.ok).toBe(false);
    expect(badPowJson).not.toHaveProperty("debug");

    // Oversized body
    const bigRes = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "x".repeat(20 * 1024),
      }),
      testEnv
    );
    expect(bigRes.status).toBe(413);
  });

  it("rejects guild outside allowlist and mismatched user/guild/role/difficulty", async () => {
    const exp = Math.floor(Date.now() / 1000) + 600;

    // Guild outside allowlist
    const allowEnv = createTestEnv({ ALLOWED_GUILD_IDS: "other-guild" });
    const allowTok = await makeToken(allowEnv.POW_SECRET, "guild", "user", allowEnv.VERIFIED_ROLE_ID, exp, 1);
    const allowNonce = await findPowNonce(allowTok, 1);
    const allowRes = await fetchApp(
      new Request("http://example.com/api/submit", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: allowTok, nonce: allowNonce, user_id: "user", guild_id: "guild" }),
      }),
      allowEnv
    );
    expect(allowRes.status).toBe(403);

    const testEnv = createTestEnv();
    const tok = await makeToken(testEnv.POW_SECRET, "guild", "user", testEnv.VERIFIED_ROLE_ID, exp, 1);
    const nonce = await findPowNonce(tok, 1);

    // Mismatched user_id
    expect(
      (
        await fetchApp(
          new Request("http://example.com/api/submit", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ token: tok, nonce, user_id: "other", guild_id: "guild" }),
          }),
          testEnv
        )
      ).status
    ).toBe(400);

    // Mismatched guild_id
    expect(
      (
        await fetchApp(
          new Request("http://example.com/api/submit", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ token: tok, nonce, user_id: "user", guild_id: "other" }),
          }),
          testEnv
        )
      ).status
    ).toBe(400);

    // Mismatched role_id
    const wrongRoleTok = await makeToken(testEnv.POW_SECRET, "guild", "user", "other-role", exp, 1);
    const wrongRoleNonce = await findPowNonce(wrongRoleTok, 1);
    expect(
      (
        await fetchApp(
          new Request("http://example.com/api/submit", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ token: wrongRoleTok, nonce: wrongRoleNonce, user_id: "user", guild_id: "guild" }),
          }),
          testEnv
        )
      ).status
    ).toBe(400);

    // Tampered difficulty
    const parts = tok.split(".");
    parts[7] = "2";
    expect(
      (
        await fetchApp(
          new Request("http://example.com/api/submit", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ token: parts.join("."), nonce: "0", user_id: "user", guild_id: "guild" }),
          }),
          testEnv
        )
      ).status
    ).toBe(400);
  });
});

describe("/interactions", () => {
  it("verifies Ed25519 signature, rejects stale/duplicate interactions, and enforces body limit", async () => {
    const keyPair = await generateEd25519KeyPair();
    const testEnv = createTestEnv({ DISCORD_PUBLIC_KEY: keyPair.publicKeyHex });
    const interaction = { id: "interaction-1", type: 1 };
    const body = JSON.stringify(interaction);
    const now = Math.floor(Date.now() / 1000);

    // Malformed signature
    const malformed = new Request("http://example.com/interactions", {
      method: "POST",
      headers: {
        "x-signature-ed25519": "00",
        "x-signature-timestamp": String(now),
      },
      body,
    });
    expect((await fetchApp(malformed, testEnv)).status).toBe(401);

    // Stale timestamp
    const stale = await signedInteractionRequest(interaction, keyPair, now - 301);
    expect((await fetchApp(stale, testEnv)).status).toBe(401);

    // Valid PING & duplicate rejection
    const valid = await signedInteractionRequest(interaction, keyPair, now);
    expect((await fetchApp(valid, testEnv)).status).toBe(200);

    const duplicate = await signedInteractionRequest(interaction, keyPair, now);
    expect((await fetchApp(duplicate, testEnv)).status).toBe(409);

    // Oversized body
    const big = new Request("http://example.com/interactions", {
      method: "POST",
      body: "a".repeat(70 * 1024),
    });
    expect((await fetchApp(big, testEnv)).status).toBe(413);
  });

  it("rate-limits interactions per Discord user rather than blocking other users", async () => {
    const keyPair = await generateEd25519KeyPair();
    const testEnv = createTestEnv({
      DISCORD_PUBLIC_KEY: keyPair.publicKeyHex,
      INTERACTIONS_RATE_LIMIT_PER_MIN: "1",
    });

    // User A first button click succeeds
    const reqA1 = await signedInteractionRequest(
      { id: "rl-a-1", type: 3, data: { custom_id: "pow_start" }, guild_id: "g1", member: { user: { id: "user-a" } } },
      keyPair
    );
    const resA1 = await fetchApp(reqA1, testEnv);
    expect(resA1.status).toBe(200);
    expect(((await resA1.json()) as any).data.components).toBeDefined();

    // User A second click hits per-user rate limit with ephemeral notice
    const reqA2 = await signedInteractionRequest(
      { id: "rl-a-2", type: 3, data: { custom_id: "pow_start" }, guild_id: "g1", member: { user: { id: "user-a" } } },
      keyPair
    );
    const resA2 = await fetchApp(reqA2, testEnv);
    expect(resA2.status).toBe(200);
    expect(((await resA2.json()) as any).data.content).toContain("短時間にリクエストが集中しています");

    // User B on the same request IP is unaffected
    const reqB1 = await signedInteractionRequest(
      { id: "rl-b-1", type: 3, data: { custom_id: "pow_start" }, guild_id: "g1", member: { user: { id: "user-b" } } },
      keyPair
    );
    const resB1 = await fetchApp(reqB1, testEnv);
    expect(resB1.status).toBe(200);
    expect(((await resB1.json()) as any).data.components).toBeDefined();
  });

  it("disables pow_submit unless explicitly enabled and respects configured difficulty", async () => {
    const keyPair = await generateEd25519KeyPair();
    const testEnv = createTestEnv({
      DISCORD_PUBLIC_KEY: keyPair.publicKeyHex,
      POW_DIFFICULTY_DEFAULT: "22",
    });

    const disabledReq = await signedInteractionRequest(
      { id: "pow-submit-disabled", type: 2, data: { name: "pow_submit" }, guild_id: "guild", member: { user: { id: "user-1" } } },
      keyPair
    );
    const disabledRes = await fetchApp(disabledReq, testEnv);
    expect(disabledRes.status).toBe(200);
    expect(((await disabledRes.json()) as any).data.content).toBe("pow_submit is disabled.");

    const powReq = await signedInteractionRequest(
      { id: "pow-cmd-diff", type: 2, data: { name: "pow" }, guild_id: "guild", member: { user: { id: "user-2" } } },
      keyPair
    );
    const powRes = await fetchApp(powReq, testEnv);
    expect(powRes.status).toBe(200);
    expect(((await powRes.json()) as any).data.content).toContain("difficulty=22");
  });
});
