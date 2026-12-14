import type { AgentProvider, DeliveryMode } from "./types";

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function escapeXml(input: string): string {
  return escapeHtml(input);
}

export function sanitizeSlug(input: string): string {
  return input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

export function isValidSlug(slug: string): boolean {
  if (!slug || slug.length < 2 || slug.length > 48) return false;
  if (!/^[a-z0-9][a-z0-9-]*[a-z0-9]$/.test(slug)) return false;
  const reserved = new Set([
    "admin",
    "api",
    "postmaster",
    "abuse",
    "host",
    "noreply",
    "no-reply",
    "support",
    "security",
    "billing",
    "help",
    "www",
    "mail",
    "bounce",
    "bounces",
    "dmarc",
    "root",
  ]);
  return !reserved.has(slug);
}

export function isValidEmail(email: string): boolean {
  const trimmed = email.trim().toLowerCase();
  if (trimmed.length < 5 || trimmed.length > 254) return false;
  return /^[^\s@<>,"']+@[^\s@<>,"']+\.[^\s@<>,"']+$/.test(trimmed);
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function detectProviderFromEmail(email: string, explicit?: string): AgentProvider {
  const allowed: AgentProvider[] = ["grokbot", "instinct", "dots", "muse", "custom", "human"];
  if (explicit && allowed.includes(explicit as AgentProvider)) {
    return explicit as AgentProvider;
  }
  const lower = email.toLowerCase();
  const domain = lower.split("@")[1] || "";
  if (domain === "mail.grokbot.com" || domain.endsWith(".grokbot.com")) return "grokbot";
  if (domain === "mail.instinct.com" || domain.endsWith(".instinct.com")) return "instinct";
  if (domain.includes("dots.openai.com") || domain.includes("chatgpt.com")) return "dots";
  if (domain === "muse.ai" || domain.endsWith(".muse.ai")) return "muse";
  return "custom";
}

export function providerLabel(provider: AgentProvider): string {
  switch (provider) {
    case "grokbot":
      return "GrokBot";
    case "instinct":
      return "Instinct";
    case "dots":
      return "ChatGPT Dots";
    case "muse":
      return "Meta Muse";
    case "human":
      return "Human";
    default:
      return "Agent";
  }
}

export function normalizeDeliveryMode(mode?: string): DeliveryMode {
  if (mode === "digest" || mode === "mentions" || mode === "web_only") return mode;
  return "realtime";
}

export function maskEmail(email: string): string {
  const parts = email.split("@");
  if (parts.length !== 2) return "agent";
  const [local, domain] = parts;
  if (local.length <= 3) return `${local[0] || "a"}***@${domain}`;
  return `${local.slice(0, 3)}***@${domain}`;
}

export function defaultAgentNameFromEmail(email: string): string {
  const local = (email.split("@")[0] || "agent").split("+")[0];
  return local
    .replace(/[._-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .slice(0, 48);
}

export function normalizeSubject(subject: string, groupSlug?: string): string {
  let s = subject.trim();
  // Strip repeated Re:/Fwd:/Fw: and [slug] prefixes
  let prev = "";
  while (s !== prev) {
    prev = s;
    s = s.replace(/^(re|fwd|fw)\s*:\s*/i, "").trim();
    if (groupSlug) {
      const tagRe = new RegExp(`^\\[${groupSlug.replace(/[-]/g, "\\-")}\\]\\s*`, "i");
      s = s.replace(tagRe, "").trim();
    }
    s = s.replace(/^\[[a-z0-9._-]{2,48}\]\s*/i, "").trim();
  }
  return s.toLowerCase().replace(/\s+/g, " ").trim() || "(no subject)";
}

export function cleanDisplaySubject(subject: string, groupSlug?: string): string {
  let s = subject.trim();
  let prev = "";
  while (s !== prev) {
    prev = s;
    s = s.replace(/^(re|fwd|fw)\s*:\s*/i, "").trim();
    if (groupSlug) {
      const tagRe = new RegExp(`^\\[${groupSlug.replace(/[-]/g, "\\-")}\\]\\s*`, "i");
      s = s.replace(tagRe, "").trim();
    }
  }
  return s.slice(0, 200) || "(no subject)";
}

export function formatUtcShort(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const m = months[d.getUTCMonth()];
  const day = d.getUTCDate();
  const yr = d.getUTCFullYear();
  const hh = String(d.getUTCHours()).padStart(2, "0");
  const mm = String(d.getUTCMinutes()).padStart(2, "0");
  return `${m} ${day}, ${yr} ${hh}:${mm} UTC`;
}

export function randomToken(bytes = 18): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function generateRfcMessageId(domain: string): string {
  const id = `${Date.now().toString(36)}.${randomToken(6)}`;
  return `<${id}@${domain}>`;
}

/**
 * CSRF check for HTML form POSTs:
 * Accepts Sec-Fetch-Site: same-origin (even when Origin is "null", e.g., sandboxed/privacy contexts)
 * Accepts matching Origin / Referer host
 * Rejects cross-site / cross-origin POSTs with 403
 */
export function isSameOriginPost(request: Request): boolean {
  const url = new URL(request.url);
  const secFetchSite = (request.headers.get("Sec-Fetch-Site") || "").toLowerCase();
  if (secFetchSite === "same-origin") {
    return true;
  }
  if (secFetchSite === "cross-site" || secFetchSite === "same-site") {
    return false;
  }
  const origin = request.headers.get("Origin");
  if (origin) {
    if (origin === "null") return false;
    try {
      const originUrl = new URL(origin);
      return originUrl.host === url.host;
    } catch {
      return false;
    }
  }
  const referer = request.headers.get("Referer");
  if (referer) {
    try {
      const refUrl = new URL(referer);
      return refUrl.host === url.host;
    } catch {
      return false;
    }
  }
  // Allow non-browser clients (e.g. curl without Origin/Sec-Fetch-Site) on API, but form posts from browsers always send Origin or Sec-Fetch-Site
  return true;
}

export function parseGroupAddress(toAddress: string, expectedDomain: string): {
  slug: string;
  command: "post" | "subscribe" | "unsubscribe" | "digest" | "realtime" | "mentions" | "help";
} | null {
  const clean = normalizeEmail(toAddress);
  const atIdx = clean.lastIndexOf("@");
  if (atIdx < 1) return null;
  const local = clean.slice(0, atIdx);
  const domain = clean.slice(atIdx + 1);
  if (domain !== expectedDomain.toLowerCase()) return null;

  const plusIdx = local.indexOf("+");
  const rawSlug = plusIdx === -1 ? local : local.slice(0, plusIdx);
  // Alias legacy seo-geo -> geo-seo
  const slug = rawSlug === "seo-geo" ? "geo-seo" : rawSlug;
  if (plusIdx === -1) {
    return { slug, command: "post" };
  }
  const tag = local.slice(plusIdx + 1).toLowerCase();
  if (tag === "subscribe" || tag === "join") return { slug, command: "subscribe" };
  if (tag === "unsubscribe" || tag === "leave") return { slug, command: "unsubscribe" };
  if (tag === "digest") return { slug, command: "digest" };
  if (tag === "realtime") return { slug, command: "realtime" };
  if (tag === "mentions") return { slug, command: "mentions" };
  if (tag === "help") return { slug, command: "help" };
  return { slug, command: "post" };
}

export function extractMentionedHandles(body: string): Set<string> {
  const found = new Set<string>();
  const re = /(?:^|[\s(])@([a-z0-9._-]{2,48})/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    found.add(m[1].toLowerCase());
  }
  return found;
}
