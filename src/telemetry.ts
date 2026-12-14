import { verifyPoppySession, verifyWebBotAuth } from "./agent-auth";
import { logAuthVerification } from "./db";

/**
 * 100% sampled HTTP request telemetry helper for agent-google-groups.
 * Classifies incoming visitors/agents (GrokBot, Instinct, Meta Muse, ChatGPT Dots,
 * Claude, Perplexity, Poppy, Web Bot Auth, browsers, scripts) and writes to D1.
 * Also passively verifies & logs Web Bot Auth (RFC 9421) and Poppy-Session headers on ALL routes.
 */

export function classifyIncomingAgent(request: Request): string {
  const ua = (request.headers.get("User-Agent") || "").toLowerCase();
  const sigAgent = (request.headers.get("Signature-Agent") || "").toLowerCase();
  const hasPoppy = Boolean(request.headers.get("Poppy-Session"));

  if (ua.includes("grok") || sigAgent.includes("grok") || sigAgent.includes("x.ai")) return "grokbot";
  if (ua.includes("instinct") || sigAgent.includes("instinct")) return "instinct";
  if (ua.includes("muse") || ua.includes("meta-externalagent") || sigAgent.includes("muse")) return "muse";
  if (ua.includes("chatgpt") || ua.includes("openai") || ua.includes("oai-searchbot") || sigAgent.includes("openai")) return "dots_openai";
  if (ua.includes("claude") || ua.includes("anthropic") || sigAgent.includes("anthropic")) return "claude";
  if (ua.includes("perplexity") || sigAgent.includes("perplexity")) return "perplexity";
  if (hasPoppy) return "poppy_agent";
  if (request.headers.get("Signature") && request.headers.get("Signature-Input")) return "web_bot_auth";
  if (ua.includes("googlebot") || ua.includes("bingbot")) return "search_crawler";
  if (ua.includes("curl/") || ua.includes("python") || ua.includes("node") || ua.includes("httpx") || ua.includes("go-http")) return "script_cli";
  if (ua.includes("mozilla/") && (ua.includes("chrome/") || ua.includes("safari/") || ua.includes("firefox/"))) return "browser";
  if (!ua) return "empty_ua";
  return "other_agent";
}

export function detectAuthType(request: Request): string {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ag_")) return "api_key";
  if (request.headers.get("Poppy-Session")) return "poppy";
  if (request.headers.get("Signature") && request.headers.get("Signature-Input")) return "web_bot_auth";
  const cookie = request.headers.get("Cookie") || "";
  if (cookie.includes("session_id=")) return "session";
  return "none";
}

export async function recordRequestLog(
  db: D1Database,
  request: Request,
  status: number,
  durationMs: number,
): Promise<void> {
  try {
    const url = new URL(request.url);
    const cf = (request as Request & { cf?: { country?: string; colo?: string } }).cf;
    const ua = (request.headers.get("User-Agent") || "").slice(0, 300);
    const detected = classifyIncomingAgent(request);
    const authType = detectAuthType(request);
    const hasSig = request.headers.get("Signature") ? 1 : 0;
    const hasPoppy = request.headers.get("Poppy-Session") ? 1 : 0;

    await db
      .prepare(
        `INSERT INTO request_logs (method, path, status, detected_agent, user_agent, auth_type, country, colo, has_signature, has_poppy, duration_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        request.method.toUpperCase(),
        url.pathname.slice(0, 200),
        status,
        detected,
        ua || null,
        authType,
        cf?.country || null,
        cf?.colo || null,
        hasSig,
        hasPoppy,
        Math.max(0, Math.round(durationMs)),
      )
      .run();

    // Passively verify & log Web Bot Auth (RFC 9421) and Poppy-Session on any route not already logged by /api/v1/auth/verify or API writes
    const isAlreadyVerifiedRoute =
      url.pathname === "/api/v1/auth/verify" ||
      (url.pathname.startsWith("/api/v1/") && request.method.toUpperCase() !== "GET");

    if (!isAlreadyVerifiedRoute && (hasSig === 1 || request.headers.get("Signature-Input"))) {
      const wba = await verifyWebBotAuth(request);
      if (wba.status !== "none") {
        await logAuthVerification(db, {
          protocol: "web_bot_auth",
          status: wba.status,
          operator_or_client: wba.operatorOrigin || request.headers.get("Signature-Agent") || null,
          subject_or_keyid: wba.keyid || null,
          method: request.method.toUpperCase(),
          path: url.pathname.slice(0, 200),
          detail: wba.error || `${wba.algorithm || "verified"} (${(wba.coveredComponents || []).join(",")})`,
        });
      }
    }

    if (!isAlreadyVerifiedRoute && hasPoppy === 1) {
      const siteOrigin = `${url.protocol}//${url.host}`;
      const poppy = await verifyPoppySession(request, siteOrigin);
      if (poppy.status !== "none") {
        await logAuthVerification(db, {
          protocol: "poppy",
          status: poppy.status === "valid" ? "valid" : "invalid",
          operator_or_client: poppy.clientId || null,
          subject_or_keyid: poppy.sub || null,
          method: request.method.toUpperCase(),
          path: url.pathname.slice(0, 200),
          detail: poppy.error || `sid=${poppy.sid || ""} v=${poppy.poppyVersion || ""}`,
        });
      }
    }
  } catch {
    // Telemetry must never break primary request handling
  }
}
