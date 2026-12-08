import { env as runtimeEnv } from "cloudflare:workers";
import worker from "../src/index";
import {
  hasLeadingZeroBits,
  hmacSha256Base64Url,
  sha256Utf8,
  u8ToBase64Url,
} from "../src/lib/crypto";
import type { Env } from "../src/lib/env";

export interface Ed25519KeyPair {
  publicKeyHex: string;
  privateKey: CryptoKey;
}

export function createTestEnv(overrides: Partial<Env> = {}): Env {
  return {
    ...runtimeEnv,
    POW_SECRET: "test-secret",
    DISCORD_BOT_TOKEN: "test-bot-token",
    DISCORD_PUBLIC_KEY: "00".repeat(32),
    VERIFIED_ROLE_ID: "role-id",
    NONCE_STORE: runtimeEnv.NONCE_STORE,
    ...overrides,
  };
}

export async function fetchApp(request: Request, env: Env): Promise<Response> {
  return worker.fetch(request, env);
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

export async function generateEd25519KeyPair(): Promise<Ed25519KeyPair> {
  const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  return {
    publicKeyHex: bytesToHex(rawPub),
    privateKey: pair.privateKey,
  };
}

export async function signedInteractionRequest(
  interaction: Record<string, unknown>,
  keyPair: Ed25519KeyPair,
  timestamp = Math.floor(Date.now() / 1000)
): Promise<Request> {
  const body = JSON.stringify(interaction);
  const sig = await crypto.subtle.sign(
    "Ed25519",
    keyPair.privateKey,
    new TextEncoder().encode(String(timestamp) + body)
  );
  return new Request("http://example.com/interactions", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-signature-ed25519": bytesToHex(new Uint8Array(sig)),
      "x-signature-timestamp": String(timestamp),
    },
    body,
  });
}

export async function findPowNonce(token: string, diff: number): Promise<string> {
  let nonce = 0;
  while (true) {
    const h = await sha256Utf8(`${token}.${nonce}`);
    if (hasLeadingZeroBits(h, diff)) return String(nonce);
    nonce += 1;
    if (nonce > 1_000_000) throw new Error("nonce search exceeded");
  }
}

export async function makeToken(
  secret: string,
  guildId: string,
  userId: string,
  roleId: string,
  exp: number,
  diff: number
): Promise<string> {
  const tokenNonce = crypto.getRandomValues(new Uint8Array(16));
  const nonceB64u = u8ToBase64Url(tokenNonce);
  const payload = `pow.v1.${nonceB64u}.${guildId}.${userId}.${roleId}.${exp}.${diff}`;
  const sig = await hmacSha256Base64Url(secret, payload);
  return `${payload}.${sig}`;
}
