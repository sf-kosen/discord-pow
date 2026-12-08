import { runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { NonceStore } from "../src/nonce-store";

describe("NonceStore Durable Object (SQLite + RPC + Alarm)", () => {
  it("isolates state across distinct object names", async () => {
    const stubA = env.NONCE_STORE.getByName("iso-nonce-a");
    const stubB = env.NONCE_STORE.getByName("iso-nonce-b");
    const expiresAt = Math.floor(Date.now() / 1000) + 600;

    expect(await stubA.claim(expiresAt, "claim-1")).toEqual({ ok: true });
    expect(await stubA.claim(expiresAt, "claim-2")).toMatchObject({ ok: false, status: 409 });
    expect(await stubB.claim(expiresAt, "claim-2")).toEqual({ ok: true });
  });

  it("rejects completion from a claim replaced after its lease expires", async () => {
    const stub = env.NONCE_STORE.getByName("lease-replace-test");
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + 600;

    expect(await stub.claim(expiresAt, "claim-a")).toEqual({ ok: true });

    // Expire claim-a's lease in SQLite without waiting 30s
    await runInDurableObject(stub, async (_instance: NonceStore, state) => {
      state.storage.sql.exec("UPDATE nonce_state SET lease_until = ? WHERE id = 1", now - 1);
    });

    expect(await stub.claim(expiresAt, "claim-b")).toEqual({ ok: true });
    expect(await stub.complete("claim-a")).toMatchObject({ ok: false, status: 409 });
    expect(await stub.complete("claim-b")).toEqual({ ok: true });
    // Idempotent retry by the winning claim
    expect(await stub.complete("claim-b")).toEqual({ ok: true });
  });

  it("allows late completion if no newer claim replaced it", async () => {
    const stub = env.NONCE_STORE.getByName("late-complete-test");
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + 600;

    expect(await stub.claim(expiresAt, "claim-a")).toEqual({ ok: true });
    await runInDurableObject(stub, async (_instance: NonceStore, state) => {
      state.storage.sql.exec("UPDATE nonce_state SET lease_until = ? WHERE id = 1", now - 1);
    });

    expect(await stub.complete("claim-a")).toEqual({ ok: true });
    expect(await stub.claim(expiresAt, "claim-b")).toMatchObject({ ok: false, status: 409 });
  });

  it("rejects mark/claim at exact expiry second", async () => {
    const stub = env.NONCE_STORE.getByName("exact-expiry-test");
    const now = Math.floor(Date.now() / 1000);

    expect(await stub.mark(now)).toMatchObject({ ok: false, status: 400 });
    expect(await stub.claim(now, "claim-1")).toMatchObject({ ok: false, status: 400 });
  });

  it("releases a processing claim and clears storage immediately", async () => {
    const stub = env.NONCE_STORE.getByName("release-cleanup-test");
    const expiresAt = Math.floor(Date.now() / 1000) + 600;

    expect(await stub.claim(expiresAt, "claim-a")).toEqual({ ok: true });
    expect(await stub.release("wrong-claim")).toMatchObject({ ok: false, status: 409 });
    expect(await stub.release("claim-a")).toEqual({ ok: true });

    // Can claim again after release (even after deleteAll wiped SQLite tables)
    expect(await stub.claim(expiresAt, "claim-b")).toEqual({ ok: true });
  });

  it("cleans up expired storage via alarm and supports reuse afterward", async () => {
    const stub = env.NONCE_STORE.getByName("alarm-cleanup-test");
    const now = Math.floor(Date.now() / 1000);
    const expiresAt = now + 600;

    expect(await stub.mark(expiresAt)).toEqual({ ok: true });

    // Alarm is scheduled while active; running it while unexpired keeps the row and reschedules
    const ranEarly = await runDurableObjectAlarm(stub);
    expect(ranEarly).toBe(true);
    expect(await stub.mark(expiresAt)).toMatchObject({ ok: false, status: 409 });

    // Backdate expiry in SQLite so the next alarm triggers full deleteAll()
    await runInDurableObject(stub, async (_instance: NonceStore, state) => {
      state.storage.sql.exec("UPDATE nonce_state SET expires_at = ? WHERE id = 1", now - 1);
    });
    const ranExpired = await runDurableObjectAlarm(stub);
    expect(ranExpired).toBe(true);

    // Storage is empty, and reusing the same DO recreates schema seamlessly
    expect(await stub.mark(now + 600)).toEqual({ ok: true });
  });

  it("enforces fixed-window rate limits and cleans up after reset via alarm", async () => {
    const stub = env.NONCE_STORE.getByName("rate-limit-do-test");
    expect(await stub.rateLimit(2, 60)).toEqual({ ok: true });
    expect(await stub.rateLimit(2, 60)).toEqual({ ok: true });

    const blocked = await stub.rateLimit(2, 60);
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) {
      expect(blocked.retryAfterSec).toBeGreaterThanOrEqual(1);
    }

    // Expire rate window and verify alarm clears storage
    const now = Math.floor(Date.now() / 1000);
    await runInDurableObject(stub, async (_instance: NonceStore, state) => {
      state.storage.sql.exec("UPDATE rate_bucket SET reset_at = ? WHERE id = 1", now - 1);
    });
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await stub.rateLimit(2, 60)).toEqual({ ok: true });
  });

  it("keeps fetch() handler working for rolling-deploy compatibility", async () => {
    const stub = env.NONCE_STORE.getByName("compat-fetch-test");
    const expiresAt = Math.floor(Date.now() / 1000) + 600;

    const claimRes = await stub.fetch("https://nonce-store/claim", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ expiresAt, claimId: "c1" }),
    });
    expect(claimRes.status).toBe(200);

    const completeRes = await stub.fetch("https://nonce-store/complete", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ claimId: "c1" }),
    });
    expect(completeRes.status).toBe(200);
  });
});
