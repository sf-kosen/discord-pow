import { DurableObject } from "cloudflare:workers";
import { NONCE_CLAIM_LEASE_SEC, RATE_LIMIT_WINDOW_SEC } from "./lib/constants";
import { sha256Base64Url, u8ToBase64Url } from "./lib/crypto";
import type { Env } from "./lib/env";

export type RateLimitResult = { ok: true } | { ok: false; retryAfterSec: number };
export type NonceOpResult = { ok: true } | { ok: false; status: number; msg: string };

interface NonceStateRow {
  [key: string]: SqlStorageValue;
  status: string;
  claim_id: string | null;
  claimed_at: number | null;
  lease_until: number | null;
  used_at: number | null;
  expires_at: number;
}

interface RateBucketRow {
  [key: string]: SqlStorageValue;
  count: number;
  reset_at: number;
}

const ALARM_CLEANUP_BUFFER_SEC = 5;

// -------------------- client helpers (repositories call these) --------------------

export async function checkRateLimit(
  env: Env,
  key: string,
  limit: number,
  windowSec = RATE_LIMIT_WINDOW_SEC
): Promise<RateLimitResult> {
  if (limit <= 0) return { ok: true };
  const keyHash = await sha256Base64Url(key);
  const stub = env.NONCE_STORE.getByName(`rate:${keyHash}`);
  return stub.rateLimit(limit, windowSec);
}

export async function claimNonce(
  env: Env,
  tokenNonce: string,
  expiresAt: number
): Promise<{ ok: true; claimId: string; nonceHash: string } | { ok: false; status: number; msg: string }> {
  const nonceHash = await sha256Base64Url(tokenNonce);
  const stub = env.NONCE_STORE.getByName(nonceHash);
  const claimId = u8ToBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const res = await stub.claim(expiresAt, claimId);
  if (!res.ok) return res;
  return { ok: true, claimId, nonceHash };
}

export async function completeNonce(
  env: Env,
  tokenNonce: string,
  claimId: string
): Promise<NonceOpResult> {
  const nonceHash = await sha256Base64Url(tokenNonce);
  const stub = env.NONCE_STORE.getByName(nonceHash);
  return stub.complete(claimId);
}

export async function releaseNonce(
  env: Env,
  tokenNonce: string,
  claimId: string
): Promise<NonceOpResult> {
  const nonceHash = await sha256Base64Url(tokenNonce);
  const stub = env.NONCE_STORE.getByName(nonceHash);
  return stub.release(claimId);
}

export async function markInteraction(
  env: Env,
  interactionId: string,
  expiresAt: number
): Promise<NonceOpResult> {
  const interactionHash = await sha256Base64Url(interactionId);
  const stub = env.NONCE_STORE.getByName(`interaction:${interactionHash}`);
  return stub.mark(expiresAt);
}

// -------------------- Durable Object --------------------

export class NonceStore extends DurableObject<Env> {
  private schemaReady = false;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ensureSchema();
    });
  }

  private ensureSchema(): void {
    if (this.schemaReady) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS nonce_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        status TEXT NOT NULL,
        claim_id TEXT,
        claimed_at INTEGER,
        lease_until INTEGER,
        used_at INTEGER,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rate_bucket (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        count INTEGER NOT NULL,
        reset_at INTEGER NOT NULL
      );
    `);
    this.schemaReady = true;
  }

  private async scheduleCleanup(expiresAtSec: number): Promise<void> {
    const targetMs = (expiresAtSec + ALARM_CLEANUP_BUFFER_SEC) * 1000;
    const existing = await this.ctx.storage.getAlarm();
    if (existing === null || targetMs > existing) {
      await this.ctx.storage.setAlarm(targetMs);
    }
  }

  private getNonceRow(): NonceStateRow | null {
    const rows = this.ctx.storage.sql
      .exec<NonceStateRow>(
        "SELECT status, claim_id, claimed_at, lease_until, used_at, expires_at FROM nonce_state WHERE id = 1"
      )
      .toArray();
    return rows[0] ?? null;
  }

  private getRateRow(): RateBucketRow | null {
    const rows = this.ctx.storage.sql
      .exec<RateBucketRow>("SELECT count, reset_at FROM rate_bucket WHERE id = 1")
      .toArray();
    return rows[0] ?? null;
  }

  async claim(expiresAt: number, claimId: string): Promise<NonceOpResult> {
    if (!Number.isFinite(expiresAt) || expiresAt <= 0 || !claimId) {
      return { ok: false, status: 400, msg: "invalid claim" };
    }

    this.ensureSchema();
    const now = Math.floor(Date.now() / 1000);
    if (now >= expiresAt) {
      return { ok: false, status: 400, msg: "expired" };
    }

    const existing = this.getNonceRow();
    if (existing && existing.expires_at > now) {
      const processing = existing.status === "processing";
      const leaseUntil = existing.lease_until ?? 0;
      if (!processing || leaseUntil > now) {
        return { ok: false, status: 409, msg: "nonce already used or processing" };
      }
    }

    const leaseUntil = Math.min(expiresAt, now + NONCE_CLAIM_LEASE_SEC);
    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO nonce_state (id, status, claim_id, claimed_at, lease_until, used_at, expires_at)
       VALUES (1, 'processing', ?, ?, ?, NULL, ?)`,
      claimId,
      now,
      leaseUntil,
      expiresAt
    );
    await this.scheduleCleanup(expiresAt);
    return { ok: true };
  }

  async complete(claimId: string): Promise<NonceOpResult> {
    if (!claimId) {
      return { ok: false, status: 400, msg: "invalid claim" };
    }

    this.ensureSchema();
    const now = Math.floor(Date.now() / 1000);
    const existing = this.getNonceRow();

    if (existing?.status === "used" && existing.expires_at > now) {
      return existing.claim_id === claimId
        ? { ok: true }
        : { ok: false, status: 409, msg: "claim mismatch" };
    }
    if (!existing || existing.status !== "processing" || existing.claim_id !== claimId) {
      return { ok: false, status: 409, msg: "claim mismatch" };
    }
    if (now >= existing.expires_at) {
      return { ok: false, status: 400, msg: "expired" };
    }

    // A late completion is safe while no newer claim has replaced this owner.
    this.ctx.storage.sql.exec(
      `UPDATE nonce_state SET status = 'used', used_at = ?, lease_until = NULL WHERE id = 1`,
      now
    );
    await this.scheduleCleanup(existing.expires_at);
    return { ok: true };
  }

  async release(claimId: string): Promise<NonceOpResult> {
    if (!claimId) {
      return { ok: false, status: 400, msg: "invalid claim" };
    }

    this.ensureSchema();
    const existing = this.getNonceRow();
    if (!existing) return { ok: true };
    if (existing.status !== "processing" || existing.claim_id !== claimId) {
      return { ok: false, status: 409, msg: "claim mismatch" };
    }

    this.ctx.storage.sql.exec("DELETE FROM nonce_state WHERE id = 1");
    const rateRow = this.getRateRow();
    const now = Math.floor(Date.now() / 1000);
    if (!rateRow || rateRow.reset_at <= now) {
      await this.ctx.storage.deleteAlarm();
      await this.ctx.storage.deleteAll();
      this.schemaReady = false;
    }
    return { ok: true };
  }

  async mark(expiresAt: number): Promise<NonceOpResult> {
    if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
      return { ok: false, status: 400, msg: "invalid expiresAt" };
    }

    this.ensureSchema();
    const now = Math.floor(Date.now() / 1000);
    if (now >= expiresAt) {
      return { ok: false, status: 400, msg: "expired" };
    }

    const existing = this.getNonceRow();
    if (existing && existing.expires_at > now) {
      return { ok: false, status: 409, msg: "interaction already processed" };
    }

    this.ctx.storage.sql.exec(
      `INSERT OR REPLACE INTO nonce_state (id, status, claim_id, claimed_at, lease_until, used_at, expires_at)
       VALUES (1, 'used', NULL, NULL, NULL, ?, ?)`,
      now,
      expiresAt
    );
    await this.scheduleCleanup(expiresAt);
    return { ok: true };
  }

  async rateLimit(limit: number, windowSec = RATE_LIMIT_WINDOW_SEC): Promise<RateLimitResult> {
    if (!Number.isFinite(limit) || limit <= 0) return { ok: true };
    const safeWindow = Number.isFinite(windowSec) && windowSec > 0 ? Math.floor(windowSec) : RATE_LIMIT_WINDOW_SEC;

    this.ensureSchema();
    const now = Math.floor(Date.now() / 1000);
    const existing = this.getRateRow();
    const current =
      existing && existing.reset_at > now
        ? { count: existing.count, resetAt: existing.reset_at }
        : { count: 0, resetAt: now + safeWindow };

    if (current.count >= limit) {
      return { ok: false, retryAfterSec: Math.max(1, current.resetAt - now) };
    }

    const nextCount = current.count + 1;
    this.ctx.storage.sql.exec(
      "INSERT OR REPLACE INTO rate_bucket (id, count, reset_at) VALUES (1, ?, ?)",
      nextCount,
      current.resetAt
    );
    await this.scheduleCleanup(current.resetAt);
    return { ok: true };
  }

  async alarm(): Promise<void> {
    this.ensureSchema();
    const now = Math.floor(Date.now() / 1000);
    const nonceRow = this.getNonceRow();
    const rateRow = this.getRateRow();

    const activeExpiries: number[] = [];
    if (nonceRow && nonceRow.expires_at > now) {
      activeExpiries.push(nonceRow.expires_at);
    }
    if (rateRow && rateRow.reset_at > now) {
      activeExpiries.push(rateRow.reset_at);
    }

    if (activeExpiries.length > 0) {
      await this.scheduleCleanup(Math.max(...activeExpiries));
      return;
    }

    await this.ctx.storage.deleteAll();
    this.schemaReady = false;
  }

  // Rolling-deploy compatibility for older Worker isolates still invoking stub.fetch().
  async fetch(req: Request): Promise<Response> {
    if (req.method !== "POST") return new Response("method not allowed", { status: 405 });
    const url = new URL(req.url);

    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return new Response("invalid json", { status: 400 });
    }

    if (url.pathname === "/rate") {
      const res = await this.rateLimit(Number(body?.limit ?? 0), Number(body?.windowSec ?? RATE_LIMIT_WINDOW_SEC));
      if (!res.ok) {
        return new Response("rate limited", {
          status: 429,
          headers: { "retry-after": String(res.retryAfterSec) },
        });
      }
      return new Response("ok");
    }

    if (url.pathname === "/claim" || (url.pathname === "/check" && body?.claimId)) {
      const res = await this.claim(Number(body?.expiresAt ?? 0), String(body?.claimId ?? ""));
      return res.ok ? new Response("ok") : new Response(res.msg, { status: res.status });
    }
    if (url.pathname === "/complete") {
      const res = await this.complete(String(body?.claimId ?? ""));
      return res.ok ? new Response("ok") : new Response(res.msg, { status: res.status });
    }
    if (url.pathname === "/release") {
      const res = await this.release(String(body?.claimId ?? ""));
      return res.ok ? new Response("ok") : new Response(res.msg, { status: res.status });
    }
    if (url.pathname === "/mark" || url.pathname === "/check") {
      const res = await this.mark(Number(body?.expiresAt ?? 0));
      return res.ok ? new Response("ok") : new Response(res.msg, { status: res.status });
    }

    return new Response("not found", { status: 404 });
  }
}
