/**
 * Cryptographic verification for:
 * 1. Web Bot Auth (RFC 9421 HTTP Message Signatures + /.well-known/http-message-signatures-directory)
 * 2. Poppy / Personal Agent Protocol v1.0 (Poppy-Session JWT + poppy_dlg delegation + CIMD/JWKS)
 *
 * Pure Web Crypto API implementation for Cloudflare Workers.
 */

export interface WebBotAuthResult {
  status: "none" | "valid" | "invalid";
  operatorOrigin?: string;
  keyid?: string;
  label?: string;
  algorithm?: string;
  coveredComponents?: string[];
  error?: string;
}

export interface PoppySessionResult {
  status: "none" | "valid" | "invalid" | "version_unsupported";
  clientId?: string;
  clientName?: string;
  sub?: string;
  sid?: string;
  delegationJti?: string;
  poppyVersion?: string;
  error?: string;
}

function base64UrlToBytes(b64u: string): Uint8Array {
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeJwtPart<T>(part: string): T {
  const bytes = base64UrlToBytes(part);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

export function isSafePublicHttpsUrl(rawUrl: string): URL | null {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== "https:") return null;
  const host = u.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "[::1]" ||
    /^127\./.test(host) ||
    /^10\./.test(host) ||
    /^192\.168\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[0-1])\./.test(host)
  ) {
    return null;
  }
  return u;
}

async function computeJwkThumbprint(jwk: JsonWebKey): Promise<string> {
  // RFC 7638 canonical JSON members sorted lexicographically
  let canonical: string;
  if (jwk.kty === "OKP" && jwk.crv && jwk.x) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  } else if (jwk.kty === "EC" && jwk.crv && jwk.x && jwk.y) {
    canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  } else if (jwk.kty === "RSA" && jwk.e && jwk.n) {
    canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  } else {
    throw new Error("Unsupported JWK type for thumbprint");
  }
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return bytesToBase64Url(new Uint8Array(digest));
}

async function findJwkByKeyId(keys: JsonWebKey[], keyid: string): Promise<JsonWebKey | null> {
  for (const key of keys) {
    if ((key as { kid?: string }).kid === keyid) return key;
  }
  for (const key of keys) {
    try {
      const tp = await computeJwkThumbprint(key);
      if (tp === keyid) return key;
    } catch {
      // skip unsupported key
    }
  }
  return null;
}

async function verifyBytesWithJwk(
  jwk: JsonWebKey,
  algHint: string | undefined,
  data: Uint8Array,
  signature: Uint8Array,
): Promise<{ valid: boolean; algorithm: string }> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"]);
    const valid = await crypto.subtle.verify({ name: "Ed25519" }, key, signature, data);
    return { valid, algorithm: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      signature,
      data,
    );
    return { valid, algorithm: "ES256" };
  }
  if (jwk.kty === "RSA") {
    const usePs384 = algHint === "PS384";
    const hash = usePs384 ? "SHA-384" : "SHA-256";
    const algo = usePs384 ? "RSA-PSS" : "RSASSA-PKCS1-v1_5";
    const key = await crypto.subtle.importKey("jwk", jwk, { name: algo, hash }, false, ["verify"]);
    const verifyParams = usePs384 ? { name: "RSA-PSS", saltLength: 48 } : { name: algo };
    const valid = await crypto.subtle.verify(verifyParams, key, signature, data);
    return { valid, algorithm: usePs384 ? "PS384" : "RS256" };
  }
  throw new Error(`Unsupported JWK kty=${jwk.kty}`);
}

// ==================== 1. WEB BOT AUTH (RFC 9421) ====================

function parseSignatureInputEntry(headerValue: string): {
  label: string;
  components: string[];
  paramsRaw: string;
  keyid?: string;
  tag?: string;
  created?: number;
  expires?: number;
} | null {
  // Match label=(...);params
  const m = headerValue.match(/([a-z0-9_.-]+)=(\(([^)]*)\)(?:;[^,]*)?)/i);
  if (!m) return null;
  const label = m[1];
  const paramsRaw = m[2];
  const compListRaw = m[3].trim();
  const components: string[] = [];
  const compRe = /"([^"]+)"/g;
  let cm: RegExpExecArray | null;
  while ((cm = compRe.exec(compListRaw)) !== null) {
    components.push(cm[1]);
  }
  const keyidMatch = paramsRaw.match(/;keyid="([^"]+)"/i);
  const tagMatch = paramsRaw.match(/;tag="([^"]+)"/i);
  const createdMatch = paramsRaw.match(/;created=(\d+)/i);
  const expiresMatch = paramsRaw.match(/;expires=(\d+)/i);
  return {
    label,
    components,
    paramsRaw,
    keyid: keyidMatch?.[1],
    tag: tagMatch?.[1],
    created: createdMatch ? Number(createdMatch[1]) : undefined,
    expires: expiresMatch ? Number(expiresMatch[1]) : undefined,
  };
}

function extractSignatureBytes(signatureHeader: string, label: string): Uint8Array | null {
  const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`${escaped}=:([A-Za-z0-9+/=]+):`);
  const m = signatureHeader.match(re);
  if (!m) return null;
  return base64ToBytes(m[1]);
}

function parseSignatureAgentUrl(headerValue: string): string | null {
  // Supports RFC 8941 String ("https://...") or dictionary item (sig1="https://...")
  const m = headerValue.match(/"(https:\/\/[^"]+)"/i);
  if (m) return m[1];
  if (headerValue.trim().startsWith("https://")) return headerValue.trim();
  return null;
}

function buildRfc9421SignatureBase(
  request: Request,
  components: string[],
  paramsRaw: string,
): string {
  const u = new URL(request.url);
  const lines: string[] = [];
  for (const comp of components) {
    const lc = comp.toLowerCase();
    let val: string | null = null;
    if (lc === "@authority") val = u.host.toLowerCase();
    else if (lc === "@method") val = request.method.toUpperCase();
    else if (lc === "@path") val = u.pathname;
    else if (lc === "@query") val = u.search || "?";
    else if (lc === "@scheme") val = u.protocol.replace(/:$/, "").toLowerCase();
    else if (lc === "@target-uri") val = u.href;
    else val = request.headers.get(lc);

    if (val === null) {
      throw new Error(`Missing signed component: ${comp}`);
    }
    lines.push(`"${comp}": ${val}`);
  }
  lines.push(`"@signature-params": ${paramsRaw}`);
  return lines.join("\n");
}

export async function verifyWebBotAuth(request: Request): Promise<WebBotAuthResult> {
  const sigHeader = request.headers.get("Signature");
  const sigInput = request.headers.get("Signature-Input");
  const sigAgent = request.headers.get("Signature-Agent");

  if (!sigHeader && !sigInput) {
    return { status: "none" };
  }
  if (!sigHeader || !sigInput) {
    return { status: "invalid", error: "Both Signature and Signature-Input headers are required" };
  }

  try {
    const entry = parseSignatureInputEntry(sigInput);
    if (!entry) {
      return { status: "invalid", error: "Malformed Signature-Input header" };
    }
    if (entry.tag !== "web-bot-auth") {
      return { status: "invalid", error: `Unsupported tag: ${entry.tag || "(missing)"}` };
    }
    if (!entry.keyid) {
      return { status: "invalid", error: "Missing keyid parameter" };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (entry.expires !== undefined && nowSec > entry.expires + 30) {
      return { status: "invalid", keyid: entry.keyid, error: "Signature expired" };
    }
    if (entry.created !== undefined && entry.created > nowSec + 60) {
      return { status: "invalid", keyid: entry.keyid, error: "Signature created timestamp in future" };
    }

    if (!sigAgent) {
      return { status: "invalid", keyid: entry.keyid, error: "Missing Signature-Agent header" };
    }
    const agentUrlStr = parseSignatureAgentUrl(sigAgent);
    const agentUrl = agentUrlStr ? isSafePublicHttpsUrl(agentUrlStr) : null;
    if (!agentUrl) {
      return { status: "invalid", keyid: entry.keyid, error: "Invalid or unsafe Signature-Agent URL" };
    }

    const sigBytes = extractSignatureBytes(sigHeader, entry.label);
    if (!sigBytes) {
      return { status: "invalid", keyid: entry.keyid, error: `Missing signature bytes for label ${entry.label}` };
    }

    // Fetch JWKS directory at /.well-known/http-message-signatures-directory
    const dirUrl = new URL(agentUrl.href);
    if (dirUrl.pathname === "/" || dirUrl.pathname === "") {
      dirUrl.pathname = "/.well-known/http-message-signatures-directory";
      dirUrl.search = "";
    }

    const dirResp = await fetch(dirUrl.href, {
      headers: { Accept: "application/http-message-signatures-directory+json, application/json" },
      cf: { cacheTtl: 300 },
    });
    if (!dirResp.ok) {
      return {
        status: "invalid",
        operatorOrigin: agentUrl.origin,
        keyid: entry.keyid,
        error: `Directory fetch failed with HTTP ${dirResp.status}`,
      };
    }

    const jwksDoc = (await dirResp.json()) as { keys?: JsonWebKey[] };
    if (!Array.isArray(jwksDoc.keys) || jwksDoc.keys.length === 0) {
      return {
        status: "invalid",
        operatorOrigin: agentUrl.origin,
        keyid: entry.keyid,
        error: "Directory returned no keys",
      };
    }

    const jwk = await findJwkByKeyId(jwksDoc.keys, entry.keyid);
    if (!jwk) {
      return {
        status: "invalid",
        operatorOrigin: agentUrl.origin,
        keyid: entry.keyid,
        error: `No matching key for keyid=${entry.keyid}`,
      };
    }

    const baseStr = buildRfc9421SignatureBase(request, entry.components, entry.paramsRaw);
    const { valid, algorithm } = await verifyBytesWithJwk(
      jwk,
      undefined,
      new TextEncoder().encode(baseStr),
      sigBytes,
    );

    if (!valid) {
      return {
        status: "invalid",
        operatorOrigin: agentUrl.origin,
        keyid: entry.keyid,
        label: entry.label,
        algorithm,
        coveredComponents: entry.components,
        error: "Cryptographic signature verification failed",
      };
    }

    return {
      status: "valid",
      operatorOrigin: agentUrl.origin,
      keyid: entry.keyid,
      label: entry.label,
      algorithm,
      coveredComponents: entry.components,
    };
  } catch (err) {
    return {
      status: "invalid",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ==================== 2. POPPY (PERSONAL AGENT PROTOCOL v1.0) ====================

interface PoppySessionHeader {
  alg?: string;
  typ?: string;
  kid?: string;
  poppy_dlg?: string;
}

interface PoppySessionPayload {
  iss?: string;
  sub?: string;
  sid?: string;
  aud?: string;
  htm?: string;
  htu?: string;
  iat?: number;
  exp?: number;
  jti?: string;
}

interface PoppyDelegationHeader {
  alg?: string;
  typ?: string;
  kid?: string;
}

interface PoppyDelegationPayload {
  iss?: string;
  iat?: number;
  exp?: number;
  jti?: string;
  cnf?: { jwk?: JsonWebKey };
}

export async function verifyPoppySession(
  request: Request,
  companyIdentifier: string,
): Promise<PoppySessionResult> {
  const sessionJwt = request.headers.get("Poppy-Session");
  if (!sessionJwt) {
    return { status: "none" };
  }

  // Spec §3.4: Check Poppy-Version header (must be 1.x)
  const poppyVersion = (request.headers.get("Poppy-Version") || "").trim();
  if (!/^1\.\d+$/.test(poppyVersion)) {
    return {
      status: "version_unsupported",
      poppyVersion,
      error: "Poppy-Version header missing or incompatible with 1.0",
    };
  }

  try {
    const parts = sessionJwt.trim().split(".");
    if (parts.length !== 3) {
      return { status: "invalid", error: "Malformed Poppy-Session JWT" };
    }
    const sHeader = decodeJwtPart<PoppySessionHeader>(parts[0]);
    const sPayload = decodeJwtPart<PoppySessionPayload>(parts[1]);
    const sSig = base64UrlToBytes(parts[2]);

    if (sHeader.typ !== "poppy-session+jwt") {
      return { status: "invalid", error: "Invalid Session JWT typ" };
    }
    if (sHeader.alg !== "ES256") {
      return { status: "invalid", error: "Session JWT alg must be ES256" };
    }
    if (!sHeader.poppy_dlg || !sHeader.kid) {
      return { status: "invalid", error: "Session JWT missing poppy_dlg or kid" };
    }

    // Parse delegation JWT
    const dParts = sHeader.poppy_dlg.trim().split(".");
    if (dParts.length !== 3) {
      return { status: "invalid", error: "Malformed poppy_dlg delegation JWT" };
    }
    const dHeader = decodeJwtPart<PoppyDelegationHeader>(dParts[0]);
    const dPayload = decodeJwtPart<PoppyDelegationPayload>(dParts[1]);
    const dSig = base64UrlToBytes(dParts[2]);

    if (dHeader.typ !== "poppy-delegation+jwt") {
      return { status: "invalid", error: "Invalid delegation typ" };
    }
    if (dHeader.alg !== "ES256" && dHeader.alg !== "PS384") {
      return { status: "invalid", error: "Delegation alg must be ES256 or PS384" };
    }
    if (!dHeader.kid || !dPayload.iss || !dPayload.cnf?.jwk) {
      return { status: "invalid", error: "Delegation missing kid, iss, or cnf.jwk" };
    }
    if (dPayload.iss !== sPayload.iss) {
      return { status: "invalid", error: "Delegation iss does not match Session JWT iss" };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    if (!dPayload.iat || !dPayload.exp) {
      return { status: "invalid", error: "Delegation missing iat or exp" };
    }
    if (dPayload.exp - dPayload.iat > 86400) {
      return { status: "invalid", error: "Delegation lifetime exceeds 24h limit" };
    }
    if (nowSec > dPayload.exp + 30) {
      return { status: "invalid", error: "Delegation expired" };
    }

    // Validate client_id (iss) and fetch CIMD + jwks_uri
    const clientUrl = isSafePublicHttpsUrl(dPayload.iss);
    if (!clientUrl) {
      return { status: "invalid", error: "Unsafe or non-HTTPS client_id" };
    }
    const cimdResp = await fetch(clientUrl.href, {
      headers: { Accept: "application/json" },
      cf: { cacheTtl: 300 },
    });
    if (!cimdResp.ok) {
      return { status: "invalid", error: `Failed to fetch client metadata (${cimdResp.status})` };
    }
    const cimd = (await cimdResp.json()) as {
      client_id?: string;
      client_name?: string;
      jwks_uri?: string;
    };
    if (cimd.client_id !== dPayload.iss || !cimd.jwks_uri) {
      return { status: "invalid", error: "Client metadata client_id mismatch or missing jwks_uri" };
    }
    const jwksUrl = isSafePublicHttpsUrl(cimd.jwks_uri);
    if (!jwksUrl || jwksUrl.hostname.toLowerCase() !== clientUrl.hostname.toLowerCase()) {
      return { status: "invalid", error: "jwks_uri must be HTTPS on same domain as client_id" };
    }

    const jwksResp = await fetch(jwksUrl.href, {
      headers: { Accept: "application/json" },
      cf: { cacheTtl: 300 },
    });
    if (!jwksResp.ok) {
      return { status: "invalid", error: `Failed to fetch jwks_uri (${jwksResp.status})` };
    }
    const jwksDoc = (await jwksResp.json()) as { keys?: JsonWebKey[] };
    const operatorJwk = Array.isArray(jwksDoc.keys)
      ? await findJwkByKeyId(jwksDoc.keys, dHeader.kid)
      : null;
    if (!operatorJwk) {
      return { status: "invalid", error: `Delegation signing key kid=${dHeader.kid} not found` };
    }

    // 1. Verify delegation signature with operator key from jwks_uri
    const dSigningInput = new TextEncoder().encode(`${dParts[0]}.${dParts[1]}`);
    const dCheck = await verifyBytesWithJwk(operatorJwk, dHeader.alg, dSigningInput, dSig);
    if (!dCheck.valid) {
      return { status: "invalid", error: "Delegation signature verification failed" };
    }

    // 2. Verify Session JWT kid matches cnf.jwk thumbprint and verify Session JWT signature
    const delegatedJwk = dPayload.cnf.jwk;
    const delegatedTp = await computeJwkThumbprint(delegatedJwk);
    if (sHeader.kid !== delegatedTp) {
      return { status: "invalid", error: "Session JWT kid does not match delegated cnf.jwk thumbprint" };
    }
    const sSigningInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sCheck = await verifyBytesWithJwk(delegatedJwk, "ES256", sSigningInput, sSig);
    if (!sCheck.valid) {
      return { status: "invalid", error: "Session JWT signature verification failed" };
    }

    // 3. Verify Session JWT claims: aud, htm, htu, iat, sub, sid
    if (sPayload.aud !== companyIdentifier) {
      return {
        status: "invalid",
        error: `Audience mismatch: expected ${companyIdentifier}, got ${sPayload.aud || "(missing)"}`,
      };
    }
    if ((sPayload.htm || "").toUpperCase() !== request.method.toUpperCase()) {
      return { status: "invalid", error: "HTTP method (htm) mismatch" };
    }
    const reqUrl = new URL(request.url);
    const expectedHtu = `${reqUrl.protocol}//${reqUrl.host}${reqUrl.pathname}`;
    if (sPayload.htu !== expectedHtu) {
      return { status: "invalid", error: `HTTP URI (htu) mismatch: expected ${expectedHtu}` };
    }
    if (!sPayload.iat || Math.abs(nowSec - sPayload.iat) > 120) {
      return { status: "invalid", error: "Session JWT iat outside 120s acceptance window" };
    }
    if (!sPayload.sub || !sPayload.sid) {
      return { status: "invalid", error: "Session JWT missing sub or sid" };
    }

    return {
      status: "valid",
      clientId: dPayload.iss,
      clientName: cimd.client_name || clientUrl.hostname,
      sub: sPayload.sub,
      sid: sPayload.sid,
      delegationJti: dPayload.jti,
      poppyVersion,
    };
  } catch (err) {
    return {
      status: "invalid",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
