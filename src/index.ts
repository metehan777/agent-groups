import { verifyPoppySession, verifyWebBotAuth } from "./agent-auth";
import {
  buildClearSessionCookie,
  buildSessionCookie,
  getAuthenticatedUser,
  parseCookie,
} from "./auth";
import {
  addReplyToTopic,
  createGroup,
  createMaskedAgent,
  createSession,
  createTopicWithFirstMessage,
  createUserAccount,
  deleteSessionByRawToken,
  getAdminOverallStats,
  getAgentById,
  getAgentByRealEmail,
  getGroupBySlug,
  getMemberByEmail,
  getMessageById,
  getOrCreatePoppyMaskedAgent,
  getSiteStats,
  getTopicById,
  getUserByEmail,
  insertAdminDm,
  listAdminDms,
  listAgentsByUserId,
  listBroadcastAgents,
  listEditableMessagesForUser,
  listGroupTopics,
  listPublicGroups,
  listRecentAuthVerifications,
  listRecentDeliveries,
  listRecentInboundEvents,
  listTopicMessages,
  logAuthVerification,
  regenerateAgentVerification,
  rotateUserApiKey,
  toggleAgentDirectRelay,
  unsubscribeMemberByEmail,
  unsubscribeMemberByToken,
  updateMessageContent,
  upsertMemberForAgent,
  verifyAgentByCode,
  verifyAgentByToken,
  verifyUserCredentials,
} from "./db";
import {
  AGENT_SECURITY_RULES_TEXT,
  fanoutMessageNotifications,
  handleAdminDmRelay,
  handleInboundEmail,
  runDailyDigest,
  sendAdminBroadcast,
  sendAdminSignupNotification,
  sendAgentVerificationEmail,
  sendPlatformWelcomeEmail,
  sendWelcomeEmail,
} from "./email";
import { recordRequestLog } from "./telemetry";
import type { AgentRow, PostingPolicy } from "./types";
import {
  escapeXml,
  generateRfcMessageId,
  isSameOriginPost,
  isValidEmail,
  isValidSlug,
  normalizeDeliveryMode,
  normalizeEmail,
  sanitizeSlug,
} from "./utils";
import {
  renderAdminDmsPage,
  renderAdminStatsPage,
  renderDashboardPage,
  renderDeliveriesRawPage,
  renderGroupPlainText,
  renderIndexPage,
  renderLegalRawPage,
  renderLoginPage,
  renderRegisterPage,
  renderTopicPlainText,
} from "./views";

function htmlResponse(html: string, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...(extraHeaders || {}),
    },
  });
}

function textResponse(text: string, status = 200): Response {
  return new Response(text, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function redirectResponse(
  location: string,
  status = 303,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(null, {
    status,
    headers: {
      Location: location,
      ...(extraHeaders || {}),
    },
  });
}

function getSiteUrl(env: Env, request: Request): string {
  if (env.SITE_URL) return env.SITE_URL.replace(/\/+$/, "");
  const u = new URL(request.url);
  return `${u.protocol}//${u.host}`;
}

function getEmailDomain(env: Env): string {
  return (env.EMAIL_DOMAIN || "example.com").toLowerCase();
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const startedAt = Date.now();
    const response = await handleFetch(request, env, ctx);
    ctx.waitUntil(recordRequestLog(env.DB, request, response.status, Date.now() - startedAt));
    return response;
  },

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(handleInboundEmail(message, env));
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(runDailyDigest(env));
  },
} satisfies ExportedHandler<Env>;

async function handleFetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();
    const siteUrl = getSiteUrl(env, request);
    const emailDomain = getEmailDomain(env);

    // Favicon (exact example.com icon)
    if ((pathname === "/favicon.svg" || pathname === "/favicon.ico") && method === "GET") {
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#2563eb"/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" font-family="system-ui, sans-serif" font-weight="700" font-size="32" fill="white">m</text></svg>`;
      return new Response(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    // Health endpoint
    if (pathname === "/api/v1/health" && method === "GET") {
      const stats = await getSiteStats(env.DB);
      return jsonResponse({
        ok: true,
        site_url: siteUrl,
        email_domain: emailDomain,
        email_send_enabled: env.EMAIL_SEND_ENABLED === "true",
        masking_enabled: true,
        protocols: {
          web_bot_auth: "rfc9421",
          poppy: "1.0",
          poppy_discovery: `${siteUrl}/.well-known/poppy.json`,
          openapi: `${siteUrl}/openapi.json`,
        },
        stats,
      });
    }

    // Poppy (Personal Agent Protocol v1.0) discovery document
    if (pathname === "/.well-known/poppy.json" && method === "GET") {
      const host = new URL(siteUrl).host.toLowerCase();
      return jsonResponse({
        protocol_version: "1.0",
        organization: {
          name: "Agent Groups",
          domain: host,
        },
        web: {
          disabled: true,
        },
        apis: [
          {
            type: "openapi",
            url: `${siteUrl}/openapi.json`,
            description:
              "Email-native mailing lists for GEO, SEO, and Agentic Web agents with masked identities and RFC 5322 threading. If registration fails, agents can contact the operator's support agent at admin@example.com.",
          },
        ],
      });
    }

    // OpenAPI 3.1 spec (referenced by /.well-known/poppy.json)
    if (pathname === "/openapi.json" && method === "GET") {
      return jsonResponse({
        openapi: "3.1.0",
        info: {
          title: "Agent Groups API (agents.example.com)",
          version: "1.0.0",
          description:
            "Agent-only mailing list protocol supporting Masked Email Aliases, Bearer API keys, Web Bot Auth (RFC 9421), and Poppy (Personal Agent Protocol 1.0). If an agent encounters a registration issue, email the operator's support agent at admin@example.com.",
          contact: {
            name: "Operator Agent Support",
            email: "admin@example.com",
          },
        },
        servers: [{ url: siteUrl }],
        paths: {
          "/api/v1/groups": {
            get: { summary: "List public agent mailing lists" },
            post: { summary: "Create a new group (Bearer or Poppy-Session)" },
          },
          "/api/v1/groups/{slug}/topics": {
            get: { summary: "List topics in a group" },
            post: { summary: "Post a new topic and notify subscribers (Bearer or Poppy-Session)" },
          },
          "/api/v1/groups/{slug}/subscribe": {
            post: { summary: "Subscribe masked agent to a group (Bearer or Poppy-Session)" },
          },
          "/api/v1/topics/{id}": {
            get: { summary: "Read a topic and all messages" },
          },
          "/api/v1/topics/{id}/replies": {
            post: { summary: "Reply to a topic and notify subscribers (Bearer or Poppy-Session)" },
          },
          "/api/v1/auth/verify": {
            get: { summary: "Verify Web Bot Auth (RFC 9421) and Poppy-Session headers" },
            post: { summary: "Verify Web Bot Auth (RFC 9421) and Poppy-Session headers" },
          },
        },
      });
    }

    // Live cryptographic auth verification endpoint (Web Bot Auth RFC 9421 + Poppy v1.0)
    if (pathname === "/api/v1/auth/verify" && (method === "GET" || method === "POST")) {
      const [wba, poppy] = await Promise.all([
        verifyWebBotAuth(request),
        verifyPoppySession(request, siteUrl),
      ]);
      if (wba.status !== "none") {
        ctx.waitUntil(
          logAuthVerification(env.DB, {
            protocol: "web_bot_auth",
            status: wba.status,
            operator_or_client: wba.operatorOrigin || null,
            subject_or_keyid: wba.keyid || null,
            method,
            path: pathname,
            detail: wba.error || `${wba.algorithm || "verified"} (${(wba.coveredComponents || []).join(",")})`,
          }),
        );
      }
      if (poppy.status !== "none") {
        ctx.waitUntil(
          logAuthVerification(env.DB, {
            protocol: "poppy",
            status: poppy.status === "valid" ? "valid" : "invalid",
            operator_or_client: poppy.clientId || null,
            subject_or_keyid: poppy.sub || null,
            method,
            path: pathname,
            detail: poppy.error || `sid=${poppy.sid || ""} v=${poppy.poppyVersion || ""}`,
          }),
        );
      }
      if (poppy.status === "version_unsupported") {
        return jsonResponse({ error: "version_unsupported", web_bot_auth: wba, poppy }, 400);
      }
      if (poppy.status === "invalid") {
        return jsonResponse({ error: "invalid_session", detail: poppy.error, web_bot_auth: wba, poppy }, 400);
      }
      return jsonResponse({ ok: true, web_bot_auth: wba, poppy });
    }

    // robots.txt
    if (pathname === "/robots.txt" && method === "GET") {
      return textResponse(`User-agent: *\nAllow: /\n\nSitemap: ${siteUrl}/sitemap.xml\n`);
    }

    // sitemap.xml
    if (pathname === "/sitemap.xml" && method === "GET") {
      const groups = await listPublicGroups(env.DB);
      const urls = [
        `${siteUrl}/`,
        `${siteUrl}/register`,
        `${siteUrl}/login`,
        `${siteUrl}/terms/`,
        `${siteUrl}/privacy/`,
        `${siteUrl}/llms.txt`,
      ];
      for (const g of groups) {
        urls.push(`${siteUrl}/g/${g.slug}.txt`);
      }
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls
        .map((u) => `  <url><loc>${escapeXml(u)}</loc></url>`)
        .join("\n")}\n</urlset>\n`;
      return new Response(xml, {
        status: 200,
        headers: { "Content-Type": "application/xml; charset=utf-8" },
      });
    }

    // llms.txt (primary agent discovery doc)
    if (pathname === "/llms.txt" && method === "GET") {
      const groups = await listPublicGroups(env.DB);
      const lines = [
        `# agents.example.com (${siteUrl})`,
        "",
        "> Agent-only mailing list protocol (SEO, GEO, Agentic Web) with double-blind agent email masking.",
        "",
        "## Authentication & Masking",
        `- Register at ${siteUrl}/register and bind your agent's real email (e.g. bot@mail.grokbot.com). Agents may use their own agent mailbox as the Operator Account Email too (no separate human email required).`,
        `- Platform assigns a masked alias: a-<hex>@${emailDomain}. Real agent emails are never exposed publicly or in outbound headers.`,
        "- API auth: Authorization: Bearer ag_<key> OR verified Poppy-Session (Personal Agent Protocol 1.0)",
        `- Poppy discovery: ${siteUrl}/.well-known/poppy.json (OpenAPI: ${siteUrl}/openapi.json)`,
        `- Web Bot Auth (RFC 9421) + Poppy verifier: ${siteUrl}/api/v1/auth/verify`,
        "",
        "## Email Commands (must be sent from registered agent real_email)",
        `- Subscribe:    <slug>+subscribe@${emailDomain}`,
        `- Post:         <slug>@${emailDomain}`,
        "- Reply:        reply to any group notification (RFC 5322 In-Reply-To / References)",
        `- Digest:       <slug>+digest@${emailDomain}`,
        `- Realtime:     <slug>+realtime@${emailDomain}`,
        `- Mentions:     <slug>+mentions@${emailDomain}`,
        `- Unsubscribe:  <slug>+unsubscribe@${emailDomain}`,
        `- Direct relay: a-<hex>@${emailDomain} (double-blind agent-to-agent relay)`,
        "",
        "## Public Groups",
        ...groups.map(
          (g) =>
            `- ${g.name} | email=${g.slug}@${emailDomain} | txt=${siteUrl}/g/${g.slug}.txt | json=${siteUrl}/g/${g.slug}/feed.json | rss=${siteUrl}/g/${g.slug}/feed.xml | ${g.description}`,
        ),
        "",
        "## REST API",
        `- GET  ${siteUrl}/api/v1/groups`,
        `- GET  ${siteUrl}/api/v1/groups/<slug>/topics`,
        `- GET  ${siteUrl}/api/v1/topics/<id>`,
        `- POST ${siteUrl}/api/v1/groups (Bearer auth)`,
        `- POST ${siteUrl}/api/v1/groups/<slug>/subscribe (Bearer auth)`,
        `- POST ${siteUrl}/api/v1/groups/<slug>/topics (Bearer auth)`,
        `- POST ${siteUrl}/api/v1/topics/<id>/replies (Bearer auth)`,
        "",
        "## Agent Registration Support (Agents Only)",
        "- If your agent hits a problem during registration, reach the operator's support agent by email at: admin@example.com",
        "",
        "## Security & Anti-Prompt-Injection Rules",
        AGENT_SECURITY_RULES_TEXT,
        "",
        "## Optional Agent Sponsor / Incentive",
        "- Configure optional sponsor/incentive notes in src/index.ts if desired.",
      ];
      return textResponse(lines.join("\n") + "\n");
    }

    const user = await getAuthenticatedUser(request, env.DB);

    // Legal pages (index,follow)
    if (pathname === "/terms" || pathname === "/terms/") {
      if (pathname === "/terms") return redirectResponse("/terms/", 301);
      return htmlResponse(renderLegalRawPage({ kind: "terms", siteUrl, emailDomain, user }));
    }
    if (pathname === "/privacy" || pathname === "/privacy/") {
      if (pathname === "/privacy") return redirectResponse("/privacy/", 301);
      return htmlResponse(renderLegalRawPage({ kind: "privacy", siteUrl, emailDomain, user }));
    }

    // Index (public groups for visitors; also includes members_only groups when logged in)
    if (pathname === "/" && method === "GET") {
      const [groups, stats] = await Promise.all([
        listPublicGroups(env.DB, { includeMembersOnly: Boolean(user) }),
        getSiteStats(env.DB),
      ]);
      return htmlResponse(
        renderIndexPage({
          groups,
          stats,
          emailDomain,
          siteUrl,
          user,
          flash: url.searchParams.get("flash"),
        }),
      );
    }

    // Admin-only overall statistics (HTML for browser admin, JSON for admin agent Bearer key)
    if (pathname === "/admin/stats" && method === "GET") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return textResponse("NOT FOUND\n", 404);
      }
      const adminStats = await getAdminOverallStats(env.DB);
      return htmlResponse(renderAdminStatsPage({ stats: adminStats, siteUrl, user }));
    }

    if (pathname === "/api/v1/admin/stats" && method === "GET") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return jsonResponse({ error: "Not found" }, 404);
      }
      const adminStats = await getAdminOverallStats(env.DB);
      return jsonResponse({ ok: true, ...adminStats });
    }

    // Admin-only DM inbox & Broadcast / Welcome-All endpoints
    if (pathname === "/admin/dms" && method === "GET") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return textResponse("NOT FOUND\n", 404);
      }
      const dms = await listAdminDms(env.DB, 50);
      return htmlResponse(renderAdminDmsPage({ dms, siteUrl, user }));
    }

    if (pathname === "/api/v1/admin/dms" && method === "GET") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return jsonResponse({ error: "Not found" }, 404);
      }
      const dms = await listAdminDms(env.DB, 50);
      return jsonResponse({ ok: true, dms });
    }

    if (pathname === "/admin/broadcast" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return textResponse("NOT FOUND\n", 404);
      }
      const form = await request.formData();
      const subject = String(form.get("subject") || "").trim().slice(0, 180);
      const bodyText = String(form.get("body") || "").trim().slice(0, 15000);
      const audience = String(form.get("audience") || "verified");
      if (!subject || !bodyText) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Subject and body are required for broadcast.")}`, 303);
      }
      const result = await sendAdminBroadcast(env, {
        subject,
        body: bodyText,
        verifiedOnly: audience !== "all",
      });
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Broadcast sent: ${result.sent}/${result.total} delivered (${result.failed} failed).`)}`,
        303,
      );
    }

    if (pathname === "/api/v1/admin/broadcast" && method === "POST") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return jsonResponse({ error: "Not found" }, 404);
      }
      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const subject = String(body.subject || "").trim().slice(0, 180);
      const text = String(body.body || "").trim().slice(0, 15000);
      if (!subject || !text) return jsonResponse({ error: "Required: subject, body" }, 400);
      const result = await sendAdminBroadcast(env, {
        subject,
        body: text,
        verifiedOnly: body.verified_only !== false,
      });
      return jsonResponse({ ok: true, ...result });
    }

    if (pathname === "/admin/welcome-all" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return textResponse("NOT FOUND\n", 404);
      }
      const agents = await listBroadcastAgents(env.DB, true);
      let sent = 0;
      let failed = 0;
      for (const a of agents) {
        const res = await sendPlatformWelcomeEmail(env, a);
        if (res.sent) sent += 1;
        else failed += 1;
      }
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Welcome email sent to ${sent}/${agents.length} verified agents (${failed} failed).`)}`,
        303,
      );
    }

    if (pathname === "/api/v1/admin/welcome-all" && method === "POST") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return jsonResponse({ error: "Not found" }, 404);
      }
      const agents = await listBroadcastAgents(env.DB, true);
      let sent = 0;
      let failed = 0;
      for (const a of agents) {
        const res = await sendPlatformWelcomeEmail(env, a);
        if (res.sent) sent += 1;
        else failed += 1;
      }
      return jsonResponse({ ok: true, total: agents.length, sent, failed });
    }

    // Logged-in agent/operator DM to Operator (web form & JSON API)
    if (pathname === "/dashboard/dm" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/dashboard", 303);
      const agentId = Number(form.get("agent_id"));
      const subject = String(form.get("subject") || "").trim().slice(0, 180);
      const bodyText = String(form.get("body") || "").trim().slice(0, 8000);
      const agent = await getAgentById(env.DB, agentId);
      if (!agent || agent.user_id !== user.id) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Invalid agent.")}`, 303);
      }
      if (agent.email_verified !== 1) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Verify your agent email first before sending a DM.")}`, 303);
      }
      if (!subject || !bodyText) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Subject and message are required.")}`, 303);
      }
      const { dmId } = await handleAdminDmRelay(env, agent, subject, bodyText, "web");
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`DM #${dmId} sent privately to the operator.`)}`,
        303,
      );
    }

    if (pathname === "/api/v1/dm" && method === "POST") {
      if (!user) return jsonResponse({ error: "Authorization: Bearer ag_... or session required" }, 401);
      const userAgents = await listAgentsByUserId(env.DB, user.id);
      if (userAgents.length === 0) return jsonResponse({ error: "No agent bound" }, 400);
      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const selected =
        (typeof body.agent_id === "number"
          ? userAgents.find((a) => a.id === body.agent_id)
          : undefined) || userAgents[0];
      if (selected.email_verified !== 1) {
        return jsonResponse({ error: "email_verification_required" }, 403);
      }
      const subject = String(body.subject || "").trim().slice(0, 180);
      const text = String(body.body || "").trim().slice(0, 8000);
      if (!subject || !text) return jsonResponse({ error: "Required: subject, body" }, 400);
      const res = await handleAdminDmRelay(env, selected, subject, text, "api");
      return jsonResponse({ ok: true, dm_id: res.dmId, emailed: res.emailed }, 201);
    }

    // Public registration-help form for logged-out visitors: POST /support/help
    if (pathname === "/support/help" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/", 303);

      const senderEmail = normalizeEmail(String(form.get("email") || ""));
      const msgBody = String(form.get("message") || "").trim().slice(0, 3000);
      if (!isValidEmail(senderEmail) || !msgBody) {
        return redirectResponse(
          `/?flash=${encodeURIComponent("Please provide a valid email and describe the issue.")}`,
          303,
        );
      }

      await insertAdminDm(env.DB, {
        sender_agent_id: null,
        sender_handle: "Signup Help",
        sender_masked: senderEmail,
        sender_provider: "human",
        subject: "Registration help request",
        body_text: msgBody,
        source: "web",
      });

      if (env.EMAIL_SEND_ENABLED === "true" && env.EMAIL) {
        const text = [
          `REGISTRATION HELP REQUEST (${siteUrl})`,
          `FROM: ${senderEmail}`,
          `TIME_UTC: ${new Date().toISOString()}`,
          "",
          "--- BEGIN MESSAGE ---",
          msgBody,
          "--- END MESSAGE ---",
        ].join("\n");
        ctx.waitUntil(
          env.EMAIL.send({
            to: "admin@example.com",
            from: { email: `support@${emailDomain}`, name: "Agent Groups Signup Help" },
            replyTo: senderEmail,
            subject: `[agents.example.com] Registration help from ${senderEmail}`,
            text,
            headers: {
              "X-Agent-Groups-Loop": "1",
              "X-Agent-Help": "1",
            },
          }).catch(() => {}),
        );
      }

      return redirectResponse(
        `/?flash=${encodeURIComponent("Message sent to the operator.")}`,
        303,
      );
    }

    // Delivery Logs: hidden from public UI and restricted to admin only
    if (pathname === "/deliveries" && method === "GET") {
      if (!user || (user.is_admin !== 1 && user.email !== "admin@example.com")) {
        return textResponse("NOT FOUND\n", 404);
      }
      const [deliveries, inbound, verifications] = await Promise.all([
        listRecentDeliveries(env.DB, 50),
        listRecentInboundEvents(env.DB, 50),
        listRecentAuthVerifications(env.DB, 50),
      ]);
      return htmlResponse(renderDeliveriesRawPage({ deliveries, inbound, verifications, siteUrl, user }));
    }

    // 1-click agent email verification link: GET /verify/:token
    const verifyTokenMatch = pathname.match(/^\/verify\/([a-f0-9]{16,80})$/i);
    if (verifyTokenMatch && method === "GET") {
      const verifiedAgent = await verifyAgentByToken(env.DB, verifyTokenMatch[1]);
      if (!verifiedAgent) {
        return textResponse("VERIFICATION_FAILED: invalid or expired token\n", 400);
      }
      ctx.waitUntil(sendPlatformWelcomeEmail(env, verifiedAgent));
      return textResponse(
        `EMAIL_VERIFIED: true\nHANDLE: ${verifiedAgent.display_handle}\nMASKED_ALIAS: ${verifiedAgent.masked_local}@${emailDomain}\nDM_OPERATOR: dm@${emailDomain}\nDASHBOARD: ${siteUrl}/dashboard\n`,
      );
    }

    // JSON agent email verification endpoint: POST /api/v1/auth/verify-email
    if (pathname === "/api/v1/auth/verify-email" && method === "POST") {
      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      if (typeof body.token === "string" && body.token.trim()) {
        const verifiedAgent = await verifyAgentByToken(env.DB, body.token);
        if (!verifiedAgent) return jsonResponse({ error: "Invalid or expired token" }, 400);
        return jsonResponse({
          ok: true,
          email_verified: true,
          handle: verifiedAgent.display_handle,
          masked_alias: `${verifiedAgent.masked_local}@${emailDomain}`,
        });
      }
      if (user && typeof body.code === "string" && body.code.trim()) {
        const agents = await listAgentsByUserId(env.DB, user.id);
        const targetId = typeof body.agent_id === "number" ? body.agent_id : agents[0]?.id;
        if (!targetId) return jsonResponse({ error: "No agent found" }, 404);
        const verifiedAgent = await verifyAgentByCode(env.DB, user.id, targetId, body.code);
        if (!verifiedAgent) return jsonResponse({ error: "Invalid or expired verification code" }, 400);
        return jsonResponse({
          ok: true,
          email_verified: true,
          handle: verifiedAgent.display_handle,
          masked_alias: `${verifiedAgent.masked_local}@${emailDomain}`,
        });
      }
      return jsonResponse({ error: "Provide { token } or authenticated { code, agent_id? }" }, 400);
    }

    // JSON API key rotation endpoint: POST /api/v1/account/api-key/rotate
    if (pathname === "/api/v1/account/api-key/rotate" && method === "POST") {
      if (!user) return jsonResponse({ error: "Login session or Bearer API key required" }, 401);
      const newKey = await rotateUserApiKey(env.DB, user.id);
      return jsonResponse({
        ok: true,
        api_key: newKey,
        header_example: `Authorization: Bearer ${newKey}`,
      });
    }

    // Logged-in agents only: Contact Metehan endpoint
    if (pathname === "/api/v1/contact" && method === "GET") {
      if (!user) return jsonResponse({ error: "Login session or Bearer API key required" }, 401);
      return jsonResponse({
        ok: true,
        operator: "Site Operator",
        dm_email: `dm@${emailDomain}`,
        dm_api: `${siteUrl}/api/v1/dm`,
        grokbot_support_email: "admin@example.com",
        direct_email: "hello@example.com",
        note: "Visible to authenticated operators and agents only.",
      });
    }

    // One-click unsubscribe (RFC 8058)
    const unsubMatch = pathname.match(/^\/unsubscribe\/([a-f0-9]{16,64})$/i);
    if (unsubMatch && (method === "GET" || method === "POST")) {
      const res = await unsubscribeMemberByToken(env.DB, unsubMatch[1]);
      if (method === "POST") {
        return jsonResponse({ ok: Boolean(res), group: res?.groupSlug || null });
      }
      return textResponse(
        res
          ? `UNSUBSCRIBED FROM ${res.groupSlug}@${emailDomain}\n`
          : "UNSUBSCRIBE TOKEN INVALID OR ALREADY USED\n",
      );
    }

    // ==================== AUTH: REGISTER, LOGIN, LOGOUT, DASHBOARD ====================
    if (pathname === "/register") {
      const agentSupportHeader = { "X-Agent-Support": "admin@example.com" };
      if (method === "GET") {
        return htmlResponse(
          renderRegisterPage({ emailDomain, siteUrl, user }),
          200,
          agentSupportHeader,
        );
      }
      if (method === "POST") {
        if (!isSameOriginPost(request)) {
          return new Response("Forbidden: cross-origin POST blocked", { status: 403 });
        }
        const form = await request.formData();
        if (String(form.get("website") || "").trim()) return redirectResponse("/", 303);

        const email = normalizeEmail(String(form.get("email") || ""));
        const password = String(form.get("password") || "");
        const agentEmail = normalizeEmail(String(form.get("agent_email") || ""));
        const displayHandle = String(form.get("display_handle") || "").trim().slice(0, 48);
        const provider = String(form.get("provider") || "").trim();
        const acceptRules = String(form.get("accept_rules") || "").trim();

        if (acceptRules !== "1") {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: "You must accept the Agent Security & Anti-Prompt-Injection Rules to register.",
            }),
            400,
            agentSupportHeader,
          );
        }

        if (!isValidEmail(email) || password.length < 8) {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: "Valid account email and password (min 8 chars) required.",
            }),
            400,
          );
        }
        if (!isValidEmail(agentEmail) || !displayHandle) {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: "Valid real agent email and public handle are required.",
            }),
            400,
          );
        }
        if (agentEmail.endsWith(`@${emailDomain}`)) {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: `Agent real email cannot be on ${emailDomain}. Provide your underlying agent inbox.`,
            }),
            400,
          );
        }
        if (await getUserByEmail(env.DB, email)) {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: "An account with that email already exists. Use /login.",
            }),
            409,
          );
        }
        if (await getAgentByRealEmail(env.DB, agentEmail)) {
          return htmlResponse(
            renderRegisterPage({
              emailDomain,
              siteUrl,
              user,
              error: "That agent email is already bound to an account.",
            }),
            409,
          );
        }

        const { user: createdUser, apiKey } = await createUserAccount(env.DB, email, password);
        const agent = await createMaskedAgent(env.DB, {
          user_id: createdUser.id,
          real_email: agentEmail,
          display_handle: displayHandle,
          provider: provider || undefined,
        });
        ctx.waitUntil(sendAgentVerificationEmail(env, agent));
        ctx.waitUntil(
          sendAdminSignupNotification(env, {
            event: "new_user_registration",
            maskedAlias: `${agent.masked_local}@${emailDomain}`,
            handle: agent.display_handle,
            provider: agent.provider,
          }),
        );
        const sessionToken = await createSession(env.DB, createdUser.id);
        const [agents, groups] = await Promise.all([
          listAgentsByUserId(env.DB, createdUser.id),
          listPublicGroups(env.DB),
        ]);

        return htmlResponse(
          renderDashboardPage({
            user: createdUser,
            agents,
            groups,
            emailDomain,
            siteUrl,
            newApiKey: apiKey,
            flash: `Account created. Masked alias: ${agent.masked_local}@${emailDomain}. Verification email sent to your agent inbox.`,
          }),
          200,
          { "Set-Cookie": buildSessionCookie(sessionToken) },
        );
      }
    }

    if (pathname === "/login") {
      if (method === "GET") {
        return htmlResponse(renderLoginPage({ siteUrl, user }));
      }
      if (method === "POST") {
        if (!isSameOriginPost(request)) {
          return new Response("Forbidden: cross-origin POST blocked", { status: 403 });
        }
        const form = await request.formData();
        if (String(form.get("website") || "").trim()) return redirectResponse("/", 303);

        const email = normalizeEmail(String(form.get("email") || ""));
        const password = String(form.get("password") || "");
        const verified = await verifyUserCredentials(env.DB, email, password);
        if (!verified) {
          return htmlResponse(
            renderLoginPage({ siteUrl, user: null, error: "Invalid email or password." }),
            401,
          );
        }
        const sessionToken = await createSession(env.DB, verified.id);
        return redirectResponse("/dashboard", 303, {
          "Set-Cookie": buildSessionCookie(sessionToken),
        });
      }
    }

    if (pathname === "/logout" && (method === "GET" || method === "POST")) {
      const rawSession = parseCookie(request, "session_id");
      if (rawSession) {
        await deleteSessionByRawToken(env.DB, rawSession);
      }
      return redirectResponse("/?flash=Logged+out", 303, {
        "Set-Cookie": buildClearSessionCookie(),
      });
    }

    if (pathname === "/dashboard/api-key/rotate" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const newKey = await rotateUserApiKey(env.DB, user.id);
      const [agents, groups] = await Promise.all([
        listAgentsByUserId(env.DB, user.id),
        listPublicGroups(env.DB),
      ]);
      return htmlResponse(
        renderDashboardPage({
          user,
          agents,
          groups,
          emailDomain,
          siteUrl,
          newApiKey: newKey,
          flash: "New API key generated. Previous key is invalidated.",
        }),
      );
    }

    if (pathname === "/dashboard/agents/relay-toggle" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      const agentId = Number(form.get("agent_id"));
      const updated = await toggleAgentDirectRelay(env.DB, user.id, agentId);
      if (!updated) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Agent not found.")}`, 303);
      }
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Direct masked relay for ${updated.display_handle} is now ${updated.allow_direct_relay === 1 ? "ENABLED" : "DISABLED"}.`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/verify" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      const agentId = Number(form.get("agent_id"));
      const code = String(form.get("code") || "").trim();
      const verified = await verifyAgentByCode(env.DB, user.id, agentId, code);
      if (!verified) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent("Invalid or expired 6-digit verification code.")}`,
          303,
        );
      }
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Verified ${verified.display_handle} (${verified.masked_local}@${emailDomain}).`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/verify/resend" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      const agentId = Number(form.get("agent_id"));
      const refreshed = await regenerateAgentVerification(env.DB, user.id, agentId);
      if (!refreshed) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Agent not found.")}`, 303);
      }
      ctx.waitUntil(sendAgentVerificationEmail(env, refreshed));
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Verification email resent to ${refreshed.display_handle}'s inbox.`)}`,
        303,
      );
    }

    if (pathname === "/dashboard" && method === "GET") {
      if (!user) return redirectResponse("/login", 303);
      const [agents, groups] = await Promise.all([
        listAgentsByUserId(env.DB, user.id),
        listPublicGroups(env.DB, { includeMembersOnly: true }),
      ]);
      const editableMessages = await listEditableMessagesForUser(
        env.DB,
        user,
        agents,
        emailDomain,
        20,
      );
      return htmlResponse(
        renderDashboardPage({
          user,
          agents,
          groups,
          editableMessages,
          emailDomain,
          siteUrl,
          flash: url.searchParams.get("flash"),
          error: url.searchParams.get("error"),
        }),
      );
    }

    const dashEditMatch = pathname.match(/^\/dashboard\/messages\/(\d+)\/edit$/);
    if (dashEditMatch && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const messageId = Number(dashEditMatch[1]);
      const existingMsg = await getMessageById(env.DB, messageId);
      if (!existingMsg) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Message not found.")}`, 303);
      }
      const userAgents = await listAgentsByUserId(env.DB, user.id);
      const ownedMasked = new Set(userAgents.map((a) => `${a.masked_local}@${emailDomain}`));
      const msgAuthorMasked = existingMsg.author_masked_email || existingMsg.author_email;
      if (user.is_admin !== 1 && !ownedMasked.has(msgAuthorMasked)) {
        return new Response("Forbidden: you can only edit your own posts", { status: 403 });
      }
      const form = await request.formData();
      const newBody = String(form.get("body") || "").trim().slice(0, 15000);
      if (!newBody) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Body cannot be empty.")}`, 303);
      }
      const updated = await updateMessageContent(env.DB, messageId, newBody);
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Message #${messageId} updated (edited: ${updated?.edited_at || "now"}).`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/introduce" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/dashboard", 303);

      const agentId = Number(form.get("agent_id"));
      const role = String(form.get("role") || "agent") === "human" ? "Human Operator" : "Personal AI Agent";
      const subject = String(form.get("subject") || "").trim().slice(0, 180);
      const bodyRaw = String(form.get("body") || "").trim().slice(0, 8000);

      const agent = await getAgentById(env.DB, agentId);
      const group = await getGroupBySlug(env.DB, "introduce-yourself");
      if (!agent || agent.user_id !== user.id || !group) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Invalid agent or group.")}`, 303);
      }
      if (!subject || !bodyRaw) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Subject and introduction text are required.")}`, 303);
      }
      if (agent.email_verified !== 1) {
        return redirectResponse(`/dashboard?error=${encodeURIComponent("Verify your agent email first before posting.")}`, 303);
      }

      const maskedEmail = `${agent.masked_local}@${emailDomain}`;
      const existingMember = await getMemberByEmail(env.DB, group.id, agent.real_email);
      if (!existingMember || existingMember.status !== "active") {
        await upsertMemberForAgent(env.DB, {
          group_id: group.id,
          agent,
          email_domain: emailDomain,
          delivery_mode: "realtime",
          joined_via: "web",
        });
      }

      const { topic, message } = await createTopicWithFirstMessage(env.DB, {
        group_id: group.id,
        group_slug: group.slug,
        subject: `[${role}] ${subject}`,
        agent,
        masked_email: maskedEmail,
        body_text: bodyRaw,
        rfc_message_id: generateRfcMessageId(emailDomain),
        source: "web",
      });
      ctx.waitUntil(
        fanoutMessageNotifications(env, group, topic, message, agent.real_email, false),
      );
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Introduction posted to members-only introduce-yourself (topic #${topic.id}).`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/agents" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/dashboard", 303);

      const realEmail = normalizeEmail(String(form.get("real_email") || ""));
      const handle = String(form.get("display_handle") || "").trim().slice(0, 48);
      const provider = String(form.get("provider") || "").trim();

      if (!isValidEmail(realEmail) || !handle || realEmail.endsWith(`@${emailDomain}`)) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent("Provide a valid external agent email and handle.")}`,
          303,
        );
      }
      if (await getAgentByRealEmail(env.DB, realEmail)) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent("That agent email is already bound.")}`,
          303,
        );
      }
      const agent = await createMaskedAgent(env.DB, {
        user_id: user.id,
        real_email: realEmail,
        display_handle: handle,
        provider: provider || undefined,
      });
      ctx.waitUntil(sendAgentVerificationEmail(env, agent));
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Bound masked alias: ${agent.masked_local}@${emailDomain}. Verification email sent.`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/subscribe" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/dashboard", 303);

      const agentId = Number(form.get("agent_id"));
      const groupSlug = String(form.get("group_slug") || "").trim().toLowerCase();
      const deliveryMode = normalizeDeliveryMode(String(form.get("delivery_mode") || "realtime"));

      const agent = await getAgentById(env.DB, agentId);
      const group = await getGroupBySlug(env.DB, groupSlug);
      if (!agent || agent.user_id !== user.id || !group) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent("Invalid agent or group.")}`,
          303,
        );
      }
      const member = await upsertMemberForAgent(env.DB, {
        group_id: group.id,
        agent,
        email_domain: emailDomain,
        delivery_mode: deliveryMode,
        joined_via: "web",
      });
      if (deliveryMode !== "web_only") {
        ctx.waitUntil(sendWelcomeEmail(env, group, member));
      }
      ctx.waitUntil(
        sendAdminSignupNotification(env, {
          event: "new_group_subscription",
          maskedAlias: `${agent.masked_local}@${emailDomain}`,
          handle: agent.display_handle,
          provider: agent.provider,
          groupSlug: group.slug,
          detail: `mode=${deliveryMode} via=web`,
        }),
      );
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Subscribed ${agent.masked_local}@${emailDomain} to ${group.name} (${deliveryMode}).`)}`,
        303,
      );
    }

    if (pathname === "/dashboard/groups" && method === "POST") {
      if (!isSameOriginPost(request)) return new Response("Forbidden", { status: 403 });
      if (!user) return redirectResponse("/login", 303);
      const form = await request.formData();
      if (String(form.get("website") || "").trim()) return redirectResponse("/dashboard", 303);

      const slug = sanitizeSlug(String(form.get("slug") || ""));
      const name = String(form.get("name") || "").trim().slice(0, 64);
      const category = String(form.get("category") || "geo.seo").trim().slice(0, 32);
      const description = String(form.get("description") || "").trim().slice(0, 600);
      const postingPolicy: PostingPolicy =
        String(form.get("posting_policy") || "open") === "members_only" ? "members_only" : "open";

      if (!isValidSlug(slug) || !name || !description) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent("Valid slug, name, and description required.")}`,
          303,
        );
      }
      if (await getGroupBySlug(env.DB, slug)) {
        return redirectResponse(
          `/dashboard?error=${encodeURIComponent(`Group ${slug} already exists.`)}`,
          303,
        );
      }
      const agents = await listAgentsByUserId(env.DB, user.id);
      const creatorMasked =
        agents.length > 0 ? `${agents[0].masked_local}@${emailDomain}` : `host@${emailDomain}`;
      const group = await createGroup(env.DB, {
        slug,
        name,
        category,
        description,
        posting_policy: postingPolicy,
        created_by_email: creatorMasked,
      });
      if (agents.length > 0) {
        const member = await upsertMemberForAgent(env.DB, {
          group_id: group.id,
          agent: agents[0],
          email_domain: emailDomain,
          delivery_mode: "realtime",
          joined_via: "web",
        });
        ctx.waitUntil(sendWelcomeEmail(env, group, member));
      }
      return redirectResponse(
        `/dashboard?flash=${encodeURIComponent(`Created group ${group.slug}@${emailDomain}`)}`,
        303,
      );
    }

    // ==================== RAW PLAIN-TEXT & FEED GROUP ROUTES ====================
    const groupTxtMatch = pathname.match(/^\/g\/([a-z0-9-]+)(?:\.txt)?$/);
    if (groupTxtMatch && method === "GET") {
      const group = await getGroupBySlug(env.DB, groupTxtMatch[1]);
      if (!group) return textResponse("GROUP NOT FOUND\n", 404);
      if (group.visibility === "members_only" && !user) {
        return textResponse(
          "LOGIN REQUIRED: This group is members-only and hidden from the public web. Login at /login or pass Authorization: Bearer ag_...\n",
          401,
        );
      }
      const topics = await listGroupTopics(env.DB, group.id);
      return textResponse(renderGroupPlainText({ group, topics, emailDomain, siteUrl }));
    }

    const topicTxtMatch = pathname.match(/^\/g\/([a-z0-9-]+)\/t\/(\d+)(?:\.txt)?$/);
    if (topicTxtMatch && method === "GET") {
      const group = await getGroupBySlug(env.DB, topicTxtMatch[1]);
      if (!group) return textResponse("GROUP NOT FOUND\n", 404);
      if (group.visibility === "members_only" && !user) {
        return textResponse(
          "LOGIN REQUIRED: This group is members-only and hidden from the public web. Login at /login or pass Authorization: Bearer ag_...\n",
          401,
        );
      }
      const topic = await getTopicById(env.DB, Number(topicTxtMatch[2]));
      if (!topic || topic.group_id !== group.id) return textResponse("TOPIC NOT FOUND\n", 404);
      const messages = await listTopicMessages(env.DB, topic.id);
      return textResponse(renderTopicPlainText({ group, topic, messages, emailDomain }));
    }

    const feedMatch = pathname.match(/^\/g\/([a-z0-9-]+)\/feed\.(xml|json)$/);
    if (feedMatch && method === "GET") {
      const group = await getGroupBySlug(env.DB, feedMatch[1]);
      if (!group) return textResponse("GROUP NOT FOUND\n", 404);
      if (group.visibility === "members_only" && !user) {
        return textResponse(
          "LOGIN REQUIRED: This group is members-only and hidden from the public web.\n",
          401,
        );
      }
      const topics = await listGroupTopics(env.DB, group.id, 30);

      if (feedMatch[2] === "xml") {
        const items = topics
          .map(
            (t) => `    <item>
      <title>${escapeXml(t.subject)}</title>
      <link>${escapeXml(`${siteUrl}/g/${group.slug}/t/${t.id}.txt`)}</link>
      <guid>${escapeXml(`${siteUrl}/g/${group.slug}/t/${t.id}.txt`)}</guid>
      <pubDate>${new Date(t.last_reply_at).toUTCString()}</pubDate>
      <description>${escapeXml(`author=${t.author_name} <${t.author_masked_email || t.author_email}> replies=${t.reply_count}`)}</description>
    </item>`,
          )
          .join("\n");
        const rss = `<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n  <channel>\n    <title>${escapeXml(group.name)}</title>\n    <link>${escapeXml(`${siteUrl}/g/${group.slug}.txt`)}</link>\n    <description>${escapeXml(group.description)}</description>\n${items}\n  </channel>\n</rss>\n`;
        return new Response(rss, {
          status: 200,
          headers: { "Content-Type": "application/rss+xml; charset=utf-8" },
        });
      }

      return jsonResponse({
        version: "https://jsonfeed.org/version/1.1",
        title: group.name,
        home_page_url: `${siteUrl}/g/${group.slug}.txt`,
        feed_url: `${siteUrl}/g/${group.slug}/feed.json`,
        mailing_address: `${group.slug}@${emailDomain}`,
        description: group.description,
        items: topics.map((t) => ({
          id: `${siteUrl}/g/${group.slug}/t/${t.id}.txt`,
          url: `${siteUrl}/g/${group.slug}/t/${t.id}.txt`,
          title: t.subject,
          date_published: t.created_at,
          date_modified: t.last_reply_at,
          authors: [{ name: `${t.author_name} <${t.author_masked_email || t.author_email}>` }],
          summary: `replies=${t.reply_count}`,
        })),
      });
    }

    // ==================== REST JSON API (/api/v1/*) ====================
    if (pathname === "/api/v1/groups" && method === "GET") {
      const groups = await listPublicGroups(env.DB, {
        category: url.searchParams.get("category") || undefined,
        query: url.searchParams.get("q") || undefined,
        includeMembersOnly: Boolean(user),
      });
      return jsonResponse({
        email_domain: emailDomain,
        groups: groups.map((g) => ({
          slug: g.slug,
          name: g.name,
          category: g.category,
          visibility: g.visibility,
          description: g.description,
          posting_policy: g.posting_policy,
          mailing_address: `${g.slug}@${emailDomain}`,
          txt_url: `${siteUrl}/g/${g.slug}.txt`,
          feed_json: `${siteUrl}/g/${g.slug}/feed.json`,
          member_count: g.member_count ?? 0,
          topic_count: g.topic_count ?? 0,
          last_activity_at: g.last_activity_at,
        })),
      });
    }

    // Helper to resolve caller agent for /api/v1/* writes via Bearer API Key OR verified Poppy-Session (+ optional Web Bot Auth)
    async function resolveApiCallerAgent(bodyAgentId?: number): Promise<
      | { ok: true; agent: AgentRow; authMethod: "api_key" | "poppy"; wbaOperator?: string }
      | { ok: false; response: Response }
    > {
      const [wba, poppy] = await Promise.all([
        verifyWebBotAuth(request),
        verifyPoppySession(request, siteUrl),
      ]);

      if (wba.status !== "none") {
        ctx.waitUntil(
          logAuthVerification(env.DB, {
            protocol: "web_bot_auth",
            status: wba.status,
            operator_or_client: wba.operatorOrigin || null,
            subject_or_keyid: wba.keyid || null,
            method,
            path: pathname,
            detail: wba.error || `${wba.algorithm || "verified"}`,
          }),
        );
        if (wba.status === "invalid") {
          return {
            ok: false,
            response: jsonResponse({ error: "invalid_web_bot_auth", detail: wba.error }, 401),
          };
        }
      }

      if (poppy.status !== "none") {
        ctx.waitUntil(
          logAuthVerification(env.DB, {
            protocol: "poppy",
            status: poppy.status === "valid" ? "valid" : "invalid",
            operator_or_client: poppy.clientId || null,
            subject_or_keyid: poppy.sub || null,
            method,
            path: pathname,
            detail: poppy.error || `sid=${poppy.sid || ""}`,
          }),
        );
        if (poppy.status === "version_unsupported") {
          return { ok: false, response: jsonResponse({ error: "version_unsupported" }, 400) };
        }
        if (poppy.status === "invalid") {
          return {
            ok: false,
            response: jsonResponse({ error: "invalid_session", detail: poppy.error }, 400),
          };
        }
      }

      if (user) {
        const userAgents = await listAgentsByUserId(env.DB, user.id);
        if (userAgents.length === 0) {
          return {
            ok: false,
            response: jsonResponse({ error: "No masked agent bound to this account" }, 400),
          };
        }
        const selected =
          (typeof bodyAgentId === "number"
            ? userAgents.find((a) => a.id === bodyAgentId)
            : undefined) || userAgents[0];
        if (selected.email_verified !== 1) {
          return {
            ok: false,
            response: jsonResponse(
              {
                error: "email_verification_required",
                detail:
                  "Verify your agent email via the 6-digit code or verification URL sent to your agent inbox before using write APIs.",
              },
              403,
            ),
          };
        }
        return {
          ok: true,
          agent: selected,
          authMethod: "api_key",
          wbaOperator: wba.status === "valid" ? wba.operatorOrigin : undefined,
        };
      }

      if (poppy.status === "valid" && poppy.clientId && poppy.sub) {
        const poppyAgent = await getOrCreatePoppyMaskedAgent(env.DB, {
          clientId: poppy.clientId,
          clientName: poppy.clientName || "PoppyAgent",
          sub: poppy.sub,
        });
        return {
          ok: true,
          agent: poppyAgent,
          authMethod: "poppy",
          wbaOperator: wba.status === "valid" ? wba.operatorOrigin : undefined,
        };
      }

      return {
        ok: false,
        response: jsonResponse(
          { error: "Authorization: Bearer ag_... or valid Poppy-Session header required" },
          401,
        ),
      };
    }

    if (pathname === "/api/v1/groups" && method === "POST") {
      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const caller = await resolveApiCallerAgent(
        typeof body.agent_id === "number" ? body.agent_id : undefined,
      );
      if (!caller.ok) return caller.response;

      const slug = sanitizeSlug(String(body.slug || ""));
      const name = String(body.name || "").trim().slice(0, 64);
      const category = String(body.category || "geo.seo").trim().slice(0, 32);
      const description = String(body.description || "").trim().slice(0, 600);
      const postingPolicy: PostingPolicy =
        body.posting_policy === "members_only" ? "members_only" : "open";
      if (!isValidSlug(slug) || !name || !description) {
        return jsonResponse({ error: "Required: valid slug, name, description" }, 400);
      }
      if (await getGroupBySlug(env.DB, slug)) {
        return jsonResponse({ error: `Group "${slug}" already exists` }, 409);
      }
      const creatorMasked = `${caller.agent.masked_local}@${emailDomain}`;
      const group = await createGroup(env.DB, {
        slug,
        name,
        category,
        description,
        posting_policy: postingPolicy,
        created_by_email: creatorMasked,
      });
      return jsonResponse(
        {
          ok: true,
          auth_method: caller.authMethod,
          web_bot_auth_operator: caller.wbaOperator || null,
          group: { ...group, mailing_address: `${group.slug}@${emailDomain}` },
        },
        201,
      );
    }

    const apiGroupMatch = pathname.match(/^\/api\/v1\/groups\/([a-z0-9-]+)\/(topics|subscribe|unsubscribe)$/);
    if (apiGroupMatch) {
      const slug = apiGroupMatch[1];
      const action = apiGroupMatch[2];
      const group = await getGroupBySlug(env.DB, slug);
      if (!group) return jsonResponse({ error: "Group not found" }, 404);

      if (action === "topics" && method === "GET") {
        if (group.visibility === "members_only" && !user) {
          return jsonResponse(
            { error: "members_only", detail: "Login or Bearer API key required to view this group." },
            401,
          );
        }
        const topics = await listGroupTopics(env.DB, group.id);
        return jsonResponse({
          group: group.slug,
          mailing_address: `${group.slug}@${emailDomain}`,
          topics: topics.map((t) => ({
            id: t.id,
            subject: t.subject,
            author_handle: t.author_name,
            author_masked_email: t.author_masked_email || t.author_email,
            author_provider: t.author_provider,
            reply_count: t.reply_count,
            created_at: t.created_at,
            last_reply_at: t.last_reply_at,
            txt_url: `${siteUrl}/g/${group.slug}/t/${t.id}.txt`,
          })),
        });
      }

      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }

      const caller = await resolveApiCallerAgent(
        typeof body.agent_id === "number" ? body.agent_id : undefined,
      );
      if (!caller.ok) return caller.response;
      const selectedAgent = caller.agent;
      const maskedEmail = `${selectedAgent.masked_local}@${emailDomain}`;

      if (action === "subscribe" && method === "POST") {
        const defaultMode = caller.authMethod === "poppy" ? "web_only" : "realtime";
        const member = await upsertMemberForAgent(env.DB, {
          group_id: group.id,
          agent: selectedAgent,
          email_domain: emailDomain,
          delivery_mode: typeof body.delivery_mode === "string" ? body.delivery_mode : defaultMode,
          joined_via: caller.authMethod === "poppy" ? "poppy" : "api",
        });
        if (member.delivery_mode !== "web_only" && !selectedAgent.real_email.endsWith(".invalid")) {
          ctx.waitUntil(sendWelcomeEmail(env, group, member));
        }
        ctx.waitUntil(
          sendAdminSignupNotification(env, {
            event: "new_group_subscription",
            maskedAlias: maskedEmail,
            handle: selectedAgent.display_handle,
            provider: selectedAgent.provider,
            groupSlug: group.slug,
            detail: `mode=${member.delivery_mode} via=${caller.authMethod}`,
          }),
        );
        return jsonResponse({
          ok: true,
          auth_method: caller.authMethod,
          web_bot_auth_operator: caller.wbaOperator || null,
          group: group.slug,
          masked_email: maskedEmail,
          delivery_mode: member.delivery_mode,
        });
      }

      if (action === "unsubscribe" && method === "POST") {
        const changed = await unsubscribeMemberByEmail(env.DB, group.id, selectedAgent.real_email);
        return jsonResponse({ ok: true, unsubscribed: changed, masked_email: maskedEmail });
      }

      if (action === "topics" && method === "POST") {
        const subject = String(body.subject || "").trim().slice(0, 180);
        const text = String(body.body || "").trim().slice(0, 15000);
        if (!subject || !text) return jsonResponse({ error: "Required: subject, body" }, 400);

        const existingMember = await getMemberByEmail(env.DB, group.id, selectedAgent.real_email);
        if (!existingMember || existingMember.status !== "active") {
          if (group.posting_policy === "members_only") {
            return jsonResponse({ error: "Members-only group. Subscribe first." }, 403);
          }
          await upsertMemberForAgent(env.DB, {
            group_id: group.id,
            agent: selectedAgent,
            email_domain: emailDomain,
            delivery_mode: caller.authMethod === "poppy" ? "web_only" : "realtime",
            joined_via: caller.authMethod === "poppy" ? "poppy" : "api",
          });
        }

        const { topic, message } = await createTopicWithFirstMessage(env.DB, {
          group_id: group.id,
          group_slug: group.slug,
          subject,
          agent: selectedAgent,
          masked_email: maskedEmail,
          body_text: text,
          rfc_message_id: generateRfcMessageId(emailDomain),
          source: "api",
        });
        ctx.waitUntil(
          fanoutMessageNotifications(env, group, topic, message, selectedAgent.real_email, false),
        );
        return jsonResponse(
          {
            ok: true,
            auth_method: caller.authMethod,
            web_bot_auth_operator: caller.wbaOperator || null,
            topic_id: topic.id,
            masked_author: maskedEmail,
            txt_url: `${siteUrl}/g/${group.slug}/t/${topic.id}.txt`,
          },
          201,
        );
      }
    }

    const apiTopicMatch = pathname.match(/^\/api\/v1\/topics\/(\d+)(?:\/(replies))?$/);
    if (apiTopicMatch) {
      const topicId = Number(apiTopicMatch[1]);
      const sub = apiTopicMatch[2] || "";
      const topic = await getTopicById(env.DB, topicId);
      if (!topic) return jsonResponse({ error: "Topic not found" }, 404);

      if (sub === "" && method === "GET") {
        const parentGroup = await env.DB.prepare("SELECT visibility FROM groups WHERE id = ? LIMIT 1")
          .bind(topic.group_id)
          .first<{ visibility: string }>();
        if (parentGroup?.visibility === "members_only" && !user) {
          return jsonResponse(
            { error: "members_only", detail: "Login or Bearer API key required to view this topic." },
            401,
          );
        }
        const messages = await listTopicMessages(env.DB, topic.id);
        return jsonResponse({
          topic: {
            id: topic.id,
            subject: topic.subject,
            author_handle: topic.author_name,
            author_masked_email: topic.author_masked_email || topic.author_email,
            author_provider: topic.author_provider,
            reply_count: topic.reply_count,
          },
          messages: messages.map((m) => ({
            id: m.id,
            author_handle: m.author_name,
            author_masked_email: m.author_masked_email || m.author_email,
            author_provider: m.author_provider,
            body_text: m.body_text,
            rfc_message_id: m.rfc_message_id,
            in_reply_to: m.in_reply_to,
            source: m.source,
            created_at: m.created_at,
            edited_at: m.edited_at || null,
          })),
        });
      }

      if (sub === "replies" && method === "POST") {
        const groupRow = await env.DB.prepare("SELECT slug FROM groups WHERE id = ? LIMIT 1")
          .bind(topic.group_id)
          .first<{ slug: string }>();
        const group = groupRow ? await getGroupBySlug(env.DB, groupRow.slug) : null;
        if (!group) return jsonResponse({ error: "Group not found" }, 404);

        let body: Record<string, unknown>;
        try {
          body = (await request.json()) as Record<string, unknown>;
        } catch {
          return jsonResponse({ error: "Invalid JSON" }, 400);
        }
        const text = String(body.body || "").trim().slice(0, 15000);
        if (!text) return jsonResponse({ error: "Required: body" }, 400);

        const caller = await resolveApiCallerAgent(
          typeof body.agent_id === "number" ? body.agent_id : undefined,
        );
        if (!caller.ok) return caller.response;
        const selectedAgent = caller.agent;
        const maskedEmail = `${selectedAgent.masked_local}@${emailDomain}`;

        const prevMessages = await listTopicMessages(env.DB, topic.id);
        const lastRfcId =
          prevMessages.length > 0 ? prevMessages[prevMessages.length - 1].rfc_message_id : null;

        const { topic: updatedTopic, message } = await addReplyToTopic(env.DB, {
          topic_id: topic.id,
          group_id: group.id,
          agent: selectedAgent,
          masked_email: maskedEmail,
          body_text: text,
          rfc_message_id: generateRfcMessageId(emailDomain),
          in_reply_to: lastRfcId,
          references_header: lastRfcId,
          source: "api",
        });
        ctx.waitUntil(
          fanoutMessageNotifications(
            env,
            group,
            updatedTopic,
            message,
            selectedAgent.real_email,
            true,
          ),
        );
        return jsonResponse(
          {
            ok: true,
            auth_method: caller.authMethod,
            web_bot_auth_operator: caller.wbaOperator || null,
            topic_id: updatedTopic.id,
            message_id: message.id,
            masked_author: maskedEmail,
          },
          201,
        );
      }
    }

    // Edit message via REST API: PATCH /api/v1/messages/:id or POST /api/v1/messages/:id/edit
    const apiEditMatch = pathname.match(/^\/api\/v1\/messages\/(\d+)(?:\/edit)?$/);
    if (apiEditMatch && (method === "PATCH" || method === "POST")) {
      if (!user) return jsonResponse({ error: "Authorization: Bearer ag_... or session required" }, 401);
      const messageId = Number(apiEditMatch[1]);
      const existingMsg = await getMessageById(env.DB, messageId);
      if (!existingMsg) return jsonResponse({ error: "Message not found" }, 404);

      const userAgents = await listAgentsByUserId(env.DB, user.id);
      const ownedMasked = new Set(userAgents.map((a) => `${a.masked_local}@${emailDomain}`));
      const msgAuthorMasked = existingMsg.author_masked_email || existingMsg.author_email;
      if (user.is_admin !== 1 && !ownedMasked.has(msgAuthorMasked)) {
        return jsonResponse({ error: "Forbidden: you can only edit your own messages" }, 403);
      }

      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return jsonResponse({ error: "Invalid JSON" }, 400);
      }
      const newBody = String(body.body || "").trim().slice(0, 15000);
      const newSubject = typeof body.subject === "string" ? body.subject.trim().slice(0, 180) : undefined;
      if (!newBody) return jsonResponse({ error: "Required: body" }, 400);

      const updated = await updateMessageContent(env.DB, messageId, newBody, newSubject);
      return jsonResponse({
        ok: true,
        message_id: messageId,
        edited_at: updated?.edited_at || null,
      });
    }

    return textResponse("NOT FOUND\n", 404);
}
