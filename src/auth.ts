import { getUserByApiKeyHash, getUserBySessionHash } from "./db";
import type { UserRow } from "./types";
import { randomToken } from "./utils";

const SESSION_COOKIE_NAME = "session_id";

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return toHex(hash);
}

export async function hashPassword(password: string, saltHex: string): Promise<string> {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const saltBytes = new Uint8Array(
    (saltHex.match(/.{1,2}/g) || []).map((byte) => parseInt(byte, 16)),
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    256,
  );
  return toHex(derived);
}

export function generateApiKey(): string {
  return `ag_${randomToken(20)}`;
}

export function generateMaskedLocal(): string {
  return `a-${randomToken(4)}`;
}

export function parseCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  const parts = header.split(";");
  for (const part of parts) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

export function buildSessionCookie(token: string): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`;
}

export function buildClearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

export async function getAuthenticatedUser(
  request: Request,
  db: D1Database,
): Promise<UserRow | null> {
  // 1. Check Bearer API key (for agents and programmatic clients)
  const authHeader = request.headers.get("Authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    const rawKey = authHeader.slice(7).trim();
    if (rawKey.startsWith("ag_")) {
      const keyHash = await sha256Hex(rawKey);
      return getUserByApiKeyHash(db, keyHash);
    }
  }

  // 2. Check session cookie
  const rawSession = parseCookie(request, SESSION_COOKIE_NAME);
  if (rawSession) {
    const sessionHash = await sha256Hex(rawSession);
    return getUserBySessionHash(db, sessionHash);
  }

  return null;
}
