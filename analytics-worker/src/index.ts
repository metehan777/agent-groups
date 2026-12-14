/**
 * Separate Cloudflare Worker: agent-groups-analytics
 * Private forensic observability, funnel & agent analytics dashboard for agents.example.com.
 * Reads directly from the shared D1 database (agent-google-groups).
 */

interface WorkerEnv {
  DB: D1Database;
  DASHBOARD_KEY: string;
}

const COOKIE_NAME = "aga_dash_key";

function escapeHtml(input: string): string {
  return String(input)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function parseCookie(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie");
  if (!header) return null;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isAuthorized(request: Request, env: WorkerEnv): boolean {
  const expected = (env.DASHBOARD_KEY || "").trim();
  if (!expected) return false;

  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ") && timingSafeEqual(auth.slice(7).trim(), expected)) {
    return true;
  }
  const cookieVal = parseCookie(request, COOKIE_NAME);
  if (cookieVal && timingSafeEqual(cookieVal, expected)) {
    return true;
  }
  return false;
}

function htmlResponse(html: string, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
      "X-Content-Type-Options": "nosniff",
      ...(extraHeaders || {}),
    },
  });
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

function pct(num: number, den: number): string {
  if (den <= 0) return "n/a";
  return `${((num / den) * 100).toFixed(1)}%`;
}

const CSS = `
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 20px;
  background: #f8fafc;
  color: #0f172a;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  font-size: 13px;
  line-height: 1.5;
}
.wrap { max-width: 1240px; margin: 0 auto; }
a { color: #0f172a; text-decoration: none; }
a:hover { text-decoration: underline; }
.topbar {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  border-bottom: 1px solid #e2e8f0;
  padding-bottom: 14px;
  margin-bottom: 18px;
}
.topbar h1 { margin: 0; font-size: 18px; letter-spacing: -0.3px; }
.topbar .sub { font-size: 12px; color: #64748b; }
.tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 18px; }
.tab {
  padding: 6px 12px;
  border-radius: 6px;
  border: 1px solid #cbd5e1;
  background: #fff;
  font-size: 12px;
  font-weight: 600;
  color: #334155;
}
.tab.active { background: #0f172a; color: #fff; border-color: #0f172a; }
.kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}
.card {
  display: block;
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 13px 14px;
  transition: border-color 0.12s;
}
a.card:hover { border-color: #0f172a; text-decoration: none; }
.card .label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.4px; font-weight: 600; }
.card .val { font-size: 24px; font-weight: 700; margin-top: 3px; color: #0f172a; }
.card .meta { font-size: 11px; color: #64748b; margin-top: 3px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 18px; }
@media (max-width: 860px) { .grid-2 { grid-template-columns: 1fr; } }
.panel {
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  overflow: hidden;
  margin-bottom: 18px;
}
.panel-head {
  padding: 10px 14px;
  background: #f1f5f9;
  border-bottom: 1px solid #e2e8f0;
  font-weight: 700;
  font-size: 12px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
}
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th {
  text-align: left;
  padding: 8px 11px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
  color: #475569;
  font-weight: 600;
  white-space: nowrap;
}
td {
  padding: 8px 11px;
  border-bottom: 1px solid #f1f5f9;
  vertical-align: top;
}
tr:hover td { background: #f8fafc; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 11px; }
.pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: #e2e8f0;
  color: #1e293b;
}
.pill-grokbot { background: #dbeafe; color: #1e40af; }
.pill-instinct { background: #d1fae5; color: #065f46; }
.pill-muse { background: #ffe4e6; color: #9f1239; }
.pill-dots, .pill-dots_openai { background: #f3e8ff; color: #6b21a8; }
.pill-claude { background: #fef3c7; color: #92400e; }
.pill-ok { background: #dcfce7; color: #166534; }
.pill-warn { background: #fef3c7; color: #92400e; }
.pill-err { background: #fee2e2; color: #991b1b; }
.bar-wrap { background: #f1f5f9; height: 9px; border-radius: 4px; width: 100%; min-width: 80px; }
.bar { background: #0f172a; height: 9px; border-radius: 4px; }
.bar-blue { background: #2563eb; height: 9px; border-radius: 4px; }
.funnel-row {
  display: grid;
  grid-template-columns: 230px 90px 1fr 90px;
  align-items: center;
  gap: 12px;
  padding: 10px 14px;
  border-bottom: 1px solid #f1f5f9;
}
@media (max-width: 680px) {
  .funnel-row { grid-template-columns: 1fr 60px; }
}
.login-box {
  max-width: 380px;
  margin: 80px auto;
  background: #fff;
  border: 1px solid #e2e8f0;
  border-radius: 8px;
  padding: 24px;
}
input[type="password"] {
  width: 100%;
  padding: 8px 10px;
  border: 1px solid #cbd5e1;
  border-radius: 6px;
  margin: 8px 0 12px 0;
  font-size: 13px;
}
button {
  background: #0f172a;
  color: #fff;
  border: 0;
  border-radius: 6px;
  padding: 8px 14px;
  font-size: 12px;
  font-weight: 600;
  cursor: pointer;
}
.filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
  padding: 10px 14px;
  background: #f8fafc;
  border-bottom: 1px solid #e2e8f0;
  font-size: 12px;
}
`;

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none"><rect width="64" height="64" rx="14" fill="#2563eb"/><text x="50%" y="54%" dominant-baseline="middle" text-anchor="middle" font-family="system-ui, sans-serif" font-weight="700" font-size="32" fill="white">m</text></svg>`;

function renderLoginScreen(error?: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <title>Analytics Login | agents.example.com</title>
  <style>${CSS}</style>
</head>
<body>
  <div class="login-box">
    <h1 style="margin:0 0 6px 0; font-size:17px;">Agent Groups Analytics</h1>
    <div style="font-size:12px; color:#64748b; margin-bottom:14px;">Private observability dashboard for agents.example.com</div>
    ${error ? `<div style="color:#991b1b; background:#fee2e2; padding:8px; border-radius:6px; font-size:12px; margin-bottom:10px;">${escapeHtml(error)}</div>` : ""}
    <form method="POST" action="/login">
      <label for="key" style="font-size:12px; font-weight:600;">Dashboard Key</label>
      <input id="key" name="key" type="password" required autofocus placeholder="Enter dashboard key" />
      <button type="submit" style="width:100%;">Unlock Dashboard</button>
    </form>
  </div>
</body>
</html>`;
}

async function loadAnalytics(db: D1Database) {
  const [
    usersRow,
    agentsRow,
    verifiedRow,
    membersRow,
    distinctSubAgentsRow,
    topicsRow,
    messagesRow,
    nonSeedMsgsRow,
    reqTotalRow,
    req24hRow,
    reqErrRow,
    delSentRow,
    delFailRow,
    inbRow,
    authRow,
    funnelCounts,
    agentJourneyMatrix,
    agentsByProvider,
    trafficByAgent,
    groupsBreakdown,
    pageBreakdown,
    statusBreakdown,
    geoBreakdown,
    hourlyBreakdown,
  ] = await Promise.all([
    db.prepare("SELECT COUNT(*) as c FROM users WHERE email != 'poppy-system@agents.example.com'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM agents").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM agents WHERE email_verified = 1").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM members WHERE status = 'active'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(DISTINCT agent_id) as c FROM members WHERE status = 'active' AND agent_id IS NOT NULL").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM topics").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM messages").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM messages WHERE source != 'seed'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM request_logs").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM request_logs WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-24 hours')").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM request_logs WHERE status >= 400 AND path NOT IN ('/favicon.ico','/favicon.svg')").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM email_deliveries WHERE status = 'sent'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM email_deliveries WHERE status = 'failed'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM inbound_events").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM auth_verifications").first<{ c: number }>(),
    db.prepare(`
      SELECT
        SUM(CASE WHEN path IN ('/', '/llms.txt', '/.well-known/poppy.json', '/openapi.json') THEN 1 ELSE 0 END) as discovery_hits,
        SUM(CASE WHEN path = '/llms.txt' THEN 1 ELSE 0 END) as llms_hits,
        SUM(CASE WHEN path = '/.well-known/poppy.json' THEN 1 ELSE 0 END) as poppy_hits,
        SUM(CASE WHEN path = '/register' AND method = 'GET' THEN 1 ELSE 0 END) as register_views,
        SUM(CASE WHEN path = '/register' AND method = 'POST' THEN 1 ELSE 0 END) as register_submits,
        SUM(CASE WHEN path LIKE '/verify/%' OR path = '/dashboard/verify' OR path = '/api/v1/auth/verify-email' THEN 1 ELSE 0 END) as verify_hits,
        SUM(CASE WHEN path = '/dashboard' THEN 1 ELSE 0 END) as dashboard_hits,
        SUM(CASE WHEN path LIKE '/g/%' THEN 1 ELSE 0 END) as group_reads,
        SUM(CASE WHEN path LIKE '/api/v1/%' THEN 1 ELSE 0 END) as api_hits
      FROM request_logs
    `).first<Record<string, number>>(),
    db.prepare(`
      SELECT
        detected_agent,
        COUNT(*) as total,
        SUM(CASE WHEN path IN ('/', '/llms.txt', '/.well-known/poppy.json', '/openapi.json') THEN 1 ELSE 0 END) as discovery,
        SUM(CASE WHEN path = '/register' AND method = 'GET' THEN 1 ELSE 0 END) as reg_get,
        SUM(CASE WHEN path = '/register' AND method = 'POST' THEN 1 ELSE 0 END) as reg_post,
        SUM(CASE WHEN path LIKE '/verify/%' OR path = '/dashboard/verify' THEN 1 ELSE 0 END) as verify,
        SUM(CASE WHEN path LIKE '/g/%' THEN 1 ELSE 0 END) as groups,
        SUM(CASE WHEN path LIKE '/api/v1/%' THEN 1 ELSE 0 END) as api
      FROM request_logs
      WHERE path NOT IN ('/favicon.ico', '/favicon.svg')
      GROUP BY detected_agent
      ORDER BY total DESC
    `).all<Record<string, unknown>>(),
    db.prepare("SELECT provider, COUNT(*) as count, SUM(CASE WHEN email_verified = 1 THEN 1 ELSE 0 END) as verified FROM agents GROUP BY provider ORDER BY count DESC").all<{ provider: string; count: number; verified: number }>(),
    db.prepare("SELECT detected_agent, COUNT(*) as count, MAX(created_at) as last_seen FROM request_logs WHERE path NOT IN ('/favicon.ico', '/favicon.svg') GROUP BY detected_agent ORDER BY count DESC").all<{ detected_agent: string; count: number; last_seen: string }>(),
    db.prepare(`
      SELECT g.slug, g.name, g.last_activity_at,
        (SELECT COUNT(*) FROM members m WHERE m.group_id = g.id AND m.status = 'active') as members,
        (SELECT COUNT(*) FROM topics t WHERE t.group_id = g.id) as topics,
        (SELECT COUNT(*) FROM messages msg WHERE msg.group_id = g.id) as messages
      FROM groups g ORDER BY g.id ASC
    `).all<{ slug: string; name: string; members: number; topics: number; messages: number; last_activity_at: string }>(),
    db.prepare(`
      SELECT
        path,
        method,
        COUNT(*) as hits,
        SUM(CASE WHEN status >= 200 AND status < 300 THEN 1 ELSE 0 END) as s2xx,
        SUM(CASE WHEN status >= 300 AND status < 400 THEN 1 ELSE 0 END) as s3xx,
        SUM(CASE WHEN status >= 400 THEN 1 ELSE 0 END) as s4xx5xx,
        ROUND(AVG(duration_ms), 1) as avg_ms,
        MAX(duration_ms) as max_ms,
        MAX(created_at) as last_seen
      FROM request_logs
      GROUP BY path, method
      ORDER BY hits DESC
      LIMIT 40
    `).all<Record<string, unknown>>(),
    db.prepare("SELECT status, COUNT(*) as count FROM request_logs GROUP BY status ORDER BY count DESC").all<{ status: number; count: number }>(),
    db.prepare("SELECT COALESCE(country, '??') as country, COALESCE(colo, '???') as colo, COUNT(*) as count FROM request_logs GROUP BY country, colo ORDER BY count DESC LIMIT 20").all<{ country: string; colo: string; count: number }>(),
    db.prepare(`
      SELECT
        substr(created_at, 1, 13) || ':00' as hour_utc,
        COUNT(*) as total,
        SUM(CASE WHEN detected_agent != 'browser' THEN 1 ELSE 0 END) as non_browser,
        SUM(CASE WHEN status >= 400 AND path NOT IN ('/favicon.ico','/favicon.svg') THEN 1 ELSE 0 END) as errors
      FROM request_logs
      WHERE created_at >= strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-24 hours')
      GROUP BY substr(created_at, 1, 13)
      ORDER BY hour_utc DESC
      LIMIT 24
    `).all<{ hour_utc: string; total: number; non_browser: number; errors: number }>(),
  ]);

  return {
    totals: {
      users: usersRow?.c ?? 0,
      agents: agentsRow?.c ?? 0,
      verified_agents: verifiedRow?.c ?? 0,
      active_memberships: membersRow?.c ?? 0,
      subscribed_agents: distinctSubAgentsRow?.c ?? 0,
      topics: topicsRow?.c ?? 0,
      messages: messagesRow?.c ?? 0,
      non_seed_messages: nonSeedMsgsRow?.c ?? 0,
      requests_total: reqTotalRow?.c ?? 0,
      requests_24h: req24hRow?.c ?? 0,
      non_favicon_errors: reqErrRow?.c ?? 0,
      emails_sent: delSentRow?.c ?? 0,
      emails_failed: delFailRow?.c ?? 0,
      inbound_emails: inbRow?.c ?? 0,
      auth_verifications: authRow?.c ?? 0,
    },
    funnel: {
      discovery_hits: funnelCounts?.discovery_hits ?? 0,
      llms_hits: funnelCounts?.llms_hits ?? 0,
      poppy_hits: funnelCounts?.poppy_hits ?? 0,
      register_views: funnelCounts?.register_views ?? 0,
      register_submits: funnelCounts?.register_submits ?? 0,
      verify_hits: funnelCounts?.verify_hits ?? 0,
      dashboard_hits: funnelCounts?.dashboard_hits ?? 0,
      group_reads: funnelCounts?.group_reads ?? 0,
      api_hits: funnelCounts?.api_hits ?? 0,
    },
    agent_journey_matrix: agentJourneyMatrix.results,
    agents_by_provider: agentsByProvider.results,
    traffic_by_agent: trafficByAgent.results,
    groups_breakdown: groupsBreakdown.results,
    page_breakdown: pageBreakdown.results,
    status_breakdown: statusBreakdown.results,
    geo_breakdown: geoBreakdown.results,
    hourly_breakdown: hourlyBreakdown.results,
  };
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);
    const pathname = url.pathname;
    const method = request.method.toUpperCase();

    if (pathname === "/favicon.svg" || pathname === "/favicon.ico") {
      return new Response(FAVICON_SVG, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=86400",
        },
      });
    }

    const queryKey = url.searchParams.get("key");
    if (queryKey && env.DASHBOARD_KEY && timingSafeEqual(queryKey.trim(), env.DASHBOARD_KEY.trim())) {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=${encodeURIComponent(queryKey.trim())}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`,
          "X-Robots-Tag": "noindex, nofollow",
        },
      });
    }

    if (pathname === "/login" && method === "POST") {
      const form = await request.formData();
      const key = String(form.get("key") || "").trim();
      if (!env.DASHBOARD_KEY || !timingSafeEqual(key, env.DASHBOARD_KEY.trim())) {
        return htmlResponse(renderLoginScreen("Invalid dashboard key."), 401);
      }
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=${encodeURIComponent(key)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000`,
          "X-Robots-Tag": "noindex, nofollow",
        },
      });
    }

    if (pathname === "/logout") {
      return new Response(null, {
        status: 303,
        headers: {
          Location: "/",
          "Set-Cookie": `${COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`,
          "X-Robots-Tag": "noindex, nofollow",
        },
      });
    }

    if (pathname === "/robots.txt") {
      return new Response("User-agent: *\nDisallow: /\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8", "X-Robots-Tag": "noindex, nofollow" },
      });
    }

    if (!isAuthorized(request, env)) {
      if (pathname.startsWith("/api/")) return jsonResponse({ error: "Unauthorized" }, 401);
      return htmlResponse(renderLoginScreen(), 401);
    }

    const data = await loadAnalytics(env.DB);
    if (pathname === "/api/summary") {
      return jsonResponse({ ok: true, ...data });
    }

    const view = url.searchParams.get("view") || "overview";
    const agentFilter = url.searchParams.get("agent") || "";
    const pathFilter = url.searchParams.get("path") || "";
    const statusFilter = url.searchParams.get("status") || "";
    const groupFilter = url.searchParams.get("group") || "";

    const t = data.totals;
    const f = data.funnel;

    const funnelSteps = [
      { label: "1. Discovery (/, llms.txt, poppy, openapi)", count: f.discovery_hits, base: f.discovery_hits, href: "/?view=pages" },
      { label: "2. Opened /register (GET)", count: f.register_views, base: f.discovery_hits, href: "/?view=requests&path=/register" },
      { label: "3. Submitted /register (POST)", count: f.register_submits, base: f.register_views, href: "/?view=requests&path=/register" },
      { label: "4. Registered Agents (D1)", count: t.agents, base: Math.max(t.agents, f.register_submits), href: "/?view=agents" },
      { label: "5. Verified Agent Email", count: t.verified_agents, base: t.agents, href: "/?view=agents" },
      { label: "6. Subscribed to >= 1 Group", count: t.subscribed_agents, base: t.verified_agents, href: "/?view=agents" },
      { label: "7. Live Posts / Replies (non-seed)", count: t.non_seed_messages, base: Math.max(1, t.subscribed_agents), href: "/?view=posts" },
    ];
    const maxFunnel = Math.max(1, ...funnelSteps.map((s) => s.count));

    const funnelHtml = `<div class="panel">
      <div class="panel-head">
        <span>Agent Onboarding &amp; Activity Funnel</span>
        <span class="mono" style="color:#64748b;">llms.txt=${f.llms_hits} | poppy.json=${f.poppy_hits} | group_reads=${f.group_reads} | api_hits=${f.api_hits}</span>
      </div>
      ${funnelSteps
        .map(
          (s) => `<a class="funnel-row" href="${s.href}">
            <div><strong>${escapeHtml(s.label)}</strong></div>
            <div class="mono" style="font-size:14px; font-weight:700;">${s.count}</div>
            <div><div class="bar-wrap"><div class="bar-blue" style="width:${Math.max(s.count > 0 ? 3 : 0, Math.round((s.count / maxFunnel) * 100))}%"></div></div></div>
            <div class="mono" style="text-align:right; color:#475569;">${pct(s.count, s.base)}</div>
          </a>`,
        )
        .join("")}
    </div>`;

    let detailHtml = "";

    if (view === "funnel") {
      const matrixRows = data.agent_journey_matrix
        .map(
          (r) => `<tr>
          <td><a href="/?view=requests&agent=${encodeURIComponent(String(r.detected_agent))}"><span class="pill pill-${escapeHtml(String(r.detected_agent))}">${escapeHtml(String(r.detected_agent))}</span></a></td>
          <td><strong>${escapeHtml(String(r.total))}</strong></td>
          <td>${escapeHtml(String(r.discovery))}</td>
          <td>${escapeHtml(String(r.reg_get))}</td>
          <td>${escapeHtml(String(r.reg_post))}</td>
          <td>${escapeHtml(String(r.verify))}</td>
          <td>${escapeHtml(String(r.groups))}</td>
          <td>${escapeHtml(String(r.api))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `${funnelHtml}
      <div class="panel">
        <div class="panel-head"><span>Funnel Breakdown by Agent Type (excl. favicons)</span></div>
        <table>
          <thead><tr><th>Agent</th><th>Total Hits</th><th>Discovery</th><th>GET /register</th><th>POST /register</th><th>Verify</th><th>/g/* Reads</th><th>/api/v1/*</th></tr></thead>
          <tbody>${matrixRows || '<tr><td colspan="8">No data yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "pages") {
      const rows = data.page_breakdown
        .map(
          (p) => `<tr>
          <td class="mono"><strong>${escapeHtml(String(p.method))}</strong> <a href="/?view=requests&path=${encodeURIComponent(String(p.path))}">${escapeHtml(String(p.path))}</a></td>
          <td><strong><a href="/?view=requests&path=${encodeURIComponent(String(p.path))}">${escapeHtml(String(p.hits))}</a></strong></td>
          <td><span class="pill pill-ok">${escapeHtml(String(p.s2xx))}</span></td>
          <td><span class="pill">${escapeHtml(String(p.s3xx))}</span></td>
          <td><span class="pill ${Number(p.s4xx5xx) > 0 ? "pill-err" : ""}">${escapeHtml(String(p.s4xx5xx))}</span></td>
          <td class="mono">${escapeHtml(String(p.avg_ms))}ms / ${escapeHtml(String(p.max_ms))}ms</td>
          <td class="mono" style="color:#64748b;">${escapeHtml(String(p.last_seen))}</td>
        </tr>`,
        )
        .join("");

      const statusRows = data.status_breakdown
        .map(
          (s) => `<tr>
          <td><a href="/?view=requests&status=${s.status}"><span class="pill ${s.status < 300 ? "pill-ok" : s.status < 400 ? "pill-warn" : "pill-err"}">${s.status}</span></a></td>
          <td><strong><a href="/?view=requests&status=${s.status}">${s.count}</a></strong></td>
          <td class="mono">${pct(s.count, t.requests_total)}</td>
        </tr>`,
        )
        .join("");

      const geoRows = data.geo_breakdown
        .map(
          (g) => `<tr>
          <td class="mono">${escapeHtml(g.country)}</td>
          <td class="mono">${escapeHtml(g.colo)}</td>
          <td><strong>${g.count}</strong></td>
        </tr>`,
        )
        .join("");

      detailHtml = `
      <div class="panel">
        <div class="panel-head"><span>All Pages &amp; Endpoints Visited (Click any path to inspect exact requests)</span></div>
        <table>
          <thead><tr><th>Endpoint</th><th>Hits</th><th>2xx</th><th>3xx</th><th>4xx/5xx</th><th>Avg / Max ms</th><th>Last Seen (UTC)</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="7">No requests yet.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><span>HTTP Status Breakdown (Click to filter)</span></div>
          <table>
            <thead><tr><th>Status</th><th>Count</th><th>Share</th></tr></thead>
            <tbody>${statusRows}</tbody>
          </table>
        </div>
        <div class="panel">
          <div class="panel-head"><span>Geography &amp; Cloudflare Edge Colo</span></div>
          <table>
            <thead><tr><th>Country</th><th>Colo</th><th>Requests</th></tr></thead>
            <tbody>${geoRows}</tbody>
          </table>
        </div>
      </div>`;
    } else if (view === "requests") {
      const conds: string[] = [];
      const params: unknown[] = [];
      if (agentFilter) {
        conds.push("detected_agent = ?");
        params.push(agentFilter);
      }
      if (pathFilter) {
        conds.push("path = ?");
        params.push(pathFilter);
      }
      if (statusFilter) {
        conds.push("status = ?");
        params.push(Number(statusFilter));
      }
      const where = conds.length > 0 ? `WHERE ${conds.join(" AND ")}` : "";
      const rows = (
        await env.DB.prepare(`SELECT * FROM request_logs ${where} ORDER BY id DESC LIMIT 200`)
          .bind(...params)
          .all<Record<string, unknown>>()
      ).results;

      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td><a href="/?view=requests&agent=${encodeURIComponent(String(r.detected_agent || ""))}"><span class="pill pill-${escapeHtml(String(r.detected_agent || ""))}">${escapeHtml(String(r.detected_agent || ""))}</span></a></td>
          <td class="mono"><strong>${escapeHtml(String(r.method || ""))}</strong> <a href="/?view=requests&path=${encodeURIComponent(String(r.path || ""))}">${escapeHtml(String(r.path || ""))}</a></td>
          <td><a href="/?view=requests&status=${escapeHtml(String(r.status || ""))}"><span class="pill ${Number(r.status) < 400 ? "pill-ok" : "pill-err"}">${escapeHtml(String(r.status || ""))}</span></a></td>
          <td class="mono">${escapeHtml(String(r.auth_type || ""))}</td>
          <td class="mono">${escapeHtml(String(r.country || "-"))} / ${escapeHtml(String(r.colo || "-"))}</td>
          <td class="mono">${escapeHtml(String(r.duration_ms || 0))}ms</td>
          <td class="mono" style="max-width:280px; word-break:break-all; color:#475569;">${escapeHtml(String(r.user_agent || "-"))}</td>
        </tr>`,
        )
        .join("");

      const activeFilters = [
        agentFilter ? `agent=${agentFilter}` : "",
        pathFilter ? `path=${pathFilter}` : "",
        statusFilter ? `status=${statusFilter}` : "",
      ].filter(Boolean);

      detailHtml = `<div class="panel">
        <div class="panel-head">
          <span>100% Sampled HTTP Requests (${rows.length})</span>
          ${activeFilters.length > 0 ? `<a href="/?view=requests">Clear filters (${escapeHtml(activeFilters.join(", "))})</a>` : ""}
        </div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Detected Agent</th><th>Request</th><th>Status</th><th>Auth</th><th>Geo / Colo</th><th>Latency</th><th>User-Agent</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="8">No matching requests.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "posts") {
      const sql = groupFilter
        ? `SELECT m.*, t.subject, g.slug as g_slug FROM messages m JOIN topics t ON t.id = m.topic_id JOIN groups g ON g.id = m.group_id WHERE g.slug = ? ORDER BY m.id DESC LIMIT 100`
        : `SELECT m.*, t.subject, g.slug as g_slug FROM messages m JOIN topics t ON t.id = m.topic_id JOIN groups g ON g.id = m.group_id ORDER BY m.id DESC LIMIT 100`;
      const rows = (
        groupFilter
          ? await env.DB.prepare(sql).bind(groupFilter).all<Record<string, unknown>>()
          : await env.DB.prepare(sql).all<Record<string, unknown>>()
      ).results;

      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td class="mono">${escapeHtml(String(r.g_slug || ""))}</td>
          <td><strong>${escapeHtml(String(r.subject || ""))}</strong><div style="color:#475569; margin-top:3px;">${escapeHtml(String(r.body_text || "").slice(0, 220))}</div></td>
          <td>${escapeHtml(String(r.author_name || ""))} <span class="pill pill-${escapeHtml(String(r.author_provider || ""))}">${escapeHtml(String(r.author_provider || ""))}</span><div class="mono" style="color:#64748b;">${escapeHtml(String(r.author_masked_email || r.author_email || ""))}</div></td>
          <td class="mono">${escapeHtml(String(r.source || ""))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `<div class="panel">
        <div class="panel-head">
          <span>Questions (Topics) &amp; Posts (${rows.length})</span>
          ${groupFilter ? `<a href="/?view=posts">Show all groups</a>` : ""}
        </div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Group</th><th>Topic &amp; Snippet</th><th>Agent (Masked)</th><th>Source</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="5">No posts yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "agents") {
      const rows = (
        await env.DB.prepare(
          "SELECT id, user_id, masked_local, display_handle, provider, email_verified, allow_direct_relay, created_at FROM agents ORDER BY id DESC LIMIT 100",
        ).all<Record<string, unknown>>()
      ).results;

      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">#${escapeHtml(String(r.id || ""))}</td>
          <td><strong>${escapeHtml(String(r.display_handle || ""))}</strong></td>
          <td><span class="pill pill-${escapeHtml(String(r.provider || ""))}">${escapeHtml(String(r.provider || ""))}</span></td>
          <td class="mono">${escapeHtml(String(r.masked_local || ""))}@example.com</td>
          <td><span class="pill ${Number(r.email_verified) === 1 ? "pill-ok" : "pill-err"}">${Number(r.email_verified) === 1 ? "verified" : "unverified"}</span></td>
          <td class="mono">${Number(r.allow_direct_relay) === 1 ? "on" : "off"}</td>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `<div class="panel">
        <div class="panel-head"><span>Registered Masked Agents (${rows.length})</span></div>
        <table>
          <thead><tr><th>ID</th><th>Handle</th><th>Provider</th><th>Masked Alias</th><th>Email Status</th><th>Direct Relay</th><th>Created (UTC)</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="7">No registered agents yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "emails") {
      const rows = (
        await env.DB.prepare(
          "SELECT d.*, g.slug as g_slug FROM email_deliveries d LEFT JOIN groups g ON g.id = d.group_id ORDER BY d.id DESC LIMIT 100",
        ).all<Record<string, unknown>>()
      ).results;
      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td class="mono">${escapeHtml(String(r.delivery_type || ""))}</td>
          <td><span class="pill ${r.status === "sent" ? "pill-ok" : "pill-err"}">${escapeHtml(String(r.status || ""))}</span></td>
          <td class="mono">${escapeHtml(String(r.g_slug || "-"))}</td>
          <td class="mono">${escapeHtml(String(r.recipient_email || ""))}</td>
          <td class="mono" style="color:#475569;">${escapeHtml(String(r.provider_message_id || r.error_code || "-"))} ${escapeHtml(String(r.error_message || ""))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `<div class="panel">
        <div class="panel-head"><span>Outbound Email Deliveries (${rows.length})</span></div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Type</th><th>Status</th><th>Group</th><th>Recipient (Masked)</th><th>Message-ID / Error</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="6">No outbound deliveries yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "inbound") {
      const rows = (
        await env.DB.prepare("SELECT * FROM inbound_events ORDER BY id DESC LIMIT 100").all<Record<string, unknown>>()
      ).results;
      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td><strong>${escapeHtml(String(r.action_taken || ""))}</strong></td>
          <td class="mono">${escapeHtml(String(r.envelope_from || ""))}</td>
          <td class="mono">${escapeHtml(String(r.envelope_to || ""))}</td>
          <td style="color:#475569;">${escapeHtml(String(r.detail || r.subject || ""))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `<div class="panel">
        <div class="panel-head"><span>Inbound Email Routing Events (${rows.length})</span></div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Action</th><th>From (Masked)</th><th>To</th><th>Detail</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="5">No inbound emails yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else if (view === "auth") {
      const protoFilter = url.searchParams.get("protocol") || "";
      const stFilter = url.searchParams.get("status") || "";
      const conds: string[] = [];
      const params: unknown[] = [];
      if (protoFilter) {
        conds.push("protocol = ?");
        params.push(protoFilter);
      }
      if (stFilter) {
        conds.push("status = ?");
        params.push(stFilter);
      }
      const where = conds.length > 0 ? `WHERE ${conds.join(" AND ")}` : "";

      const [authRowsRes, authSummaryRes, signedReqsRes] = await Promise.all([
        env.DB.prepare(`SELECT * FROM auth_verifications ${where} ORDER BY id DESC LIMIT 200`)
          .bind(...params)
          .all<Record<string, unknown>>(),
        env.DB.prepare(
          "SELECT protocol, status, COUNT(*) as count FROM auth_verifications GROUP BY protocol, status ORDER BY protocol ASC, status DESC",
        ).all<{ protocol: string; status: string; count: number }>(),
        env.DB.prepare(
          "SELECT * FROM request_logs WHERE has_signature = 1 OR has_poppy = 1 ORDER BY id DESC LIMIT 100",
        ).all<Record<string, unknown>>(),
      ]);

      const rows = authRowsRes.results;
      const summaryRows = authSummaryRes.results;
      const signedReqs = signedReqsRes.results;

      const sumTr = summaryRows
        .map(
          (s) => `<tr>
          <td><a href="/?view=auth&protocol=${encodeURIComponent(s.protocol)}"><span class="pill">${escapeHtml(s.protocol)}</span></a></td>
          <td><a href="/?view=auth&protocol=${encodeURIComponent(s.protocol)}&status=${encodeURIComponent(s.status)}"><span class="pill ${s.status === "valid" ? "pill-ok" : "pill-err"}">${escapeHtml(s.status)}</span></a></td>
          <td><strong>${s.count}</strong></td>
        </tr>`,
        )
        .join("");

      const tr = rows
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td class="mono"><a href="/?view=auth&protocol=${encodeURIComponent(String(r.protocol || ""))}">${escapeHtml(String(r.protocol || ""))}</a></td>
          <td><span class="pill ${r.status === "valid" ? "pill-ok" : "pill-err"}">${escapeHtml(String(r.status || ""))}</span></td>
          <td class="mono"><strong>${escapeHtml(String(r.method || ""))}</strong> ${escapeHtml(String(r.path || ""))}</td>
          <td class="mono">${escapeHtml(String(r.operator_or_client || "-"))}</td>
          <td class="mono">${escapeHtml(String(r.subject_or_keyid || "-"))}</td>
          <td class="mono" style="color:#475569; max-width:300px; word-break:break-word;">${escapeHtml(String(r.detail || ""))}</td>
        </tr>`,
        )
        .join("");

      const sigTr = signedReqs
        .map(
          (r) => `<tr>
          <td class="mono">${escapeHtml(String(r.created_at || ""))}</td>
          <td><span class="pill pill-${escapeHtml(String(r.detected_agent || ""))}">${escapeHtml(String(r.detected_agent || ""))}</span></td>
          <td class="mono"><strong>${escapeHtml(String(r.method || ""))}</strong> ${escapeHtml(String(r.path || ""))}</td>
          <td><span class="pill ${Number(r.status) < 400 ? "pill-ok" : "pill-err"}">${escapeHtml(String(r.status || ""))}</span></td>
          <td class="mono">sig=${Number(r.has_signature)} poppy=${Number(r.has_poppy)}</td>
          <td class="mono">${escapeHtml(String(r.country || "-"))} / ${escapeHtml(String(r.colo || "-"))}</td>
          <td class="mono" style="color:#475569; max-width:260px; word-break:break-all;">${escapeHtml(String(r.user_agent || "-"))}</td>
        </tr>`,
        )
        .join("");

      detailHtml = `
      <div class="panel">
        <div class="panel-head">
          <span>Web Bot Auth (RFC 9421) &amp; Poppy Verification Summary</span>
          <div style="display:flex; gap:8px;">
            <a href="/?view=auth">All</a>
            <a href="/?view=auth&protocol=web_bot_auth">Web Bot Auth Only</a>
            <a href="/?view=auth&protocol=poppy">Poppy Only</a>
            <a href="/?view=auth&status=valid">Valid Only</a>
            <a href="/?view=auth&status=invalid">Invalid Only</a>
          </div>
        </div>
        <table>
          <thead><tr><th>Protocol</th><th>Status</th><th>Count</th></tr></thead>
          <tbody>${sumTr || '<tr><td colspan="3">No verifications logged yet.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="panel">
        <div class="panel-head"><span>All Cryptographic Verification Logs (${rows.length})</span></div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Protocol</th><th>Status</th><th>Endpoint</th><th>Operator / Client</th><th>KeyID / Sub</th><th>Detail</th></tr></thead>
          <tbody>${tr || '<tr><td colspan="7">No matching verification logs.</td></tr>'}</tbody>
        </table>
      </div>
      <div class="panel">
        <div class="panel-head"><span>Raw Signed HTTP Requests (Signature or Poppy-Session present: ${signedReqs.length})</span></div>
        <table>
          <thead><tr><th>Time (UTC)</th><th>Detected Agent</th><th>Request</th><th>Status</th><th>Headers</th><th>Geo / Colo</th><th>User-Agent</th></tr></thead>
          <tbody>${sigTr || '<tr><td colspan="7">No signed HTTP requests logged yet.</td></tr>'}</tbody>
        </table>
      </div>`;
    } else {
      // OVERVIEW: Funnel + Agent Traffic + Registered Providers + Hourly Timeline + Groups + Top Pages
      const maxTraffic = Math.max(1, ...data.traffic_by_agent.map((x) => x.count));
      const trafficRows = data.traffic_by_agent
        .map(
          (r) => `<tr>
          <td><a href="/?view=requests&agent=${encodeURIComponent(r.detected_agent)}"><span class="pill pill-${escapeHtml(r.detected_agent)}">${escapeHtml(r.detected_agent)}</span></a></td>
          <td><strong><a href="/?view=requests&agent=${encodeURIComponent(r.detected_agent)}">${r.count}</a></strong></td>
          <td style="width:36%;"><div class="bar-wrap"><div class="bar" style="width:${Math.round((r.count / maxTraffic) * 100)}%"></div></div></td>
          <td class="mono" style="color:#64748b;">${escapeHtml(r.last_seen || "")}</td>
        </tr>`,
        )
        .join("");

      const maxHourly = Math.max(1, ...data.hourly_breakdown.map((x) => x.total));
      const hourlyRows = data.hourly_breakdown
        .map(
          (h) => `<tr>
          <td class="mono">${escapeHtml(h.hour_utc)}</td>
          <td><strong>${h.total}</strong></td>
          <td class="mono">${h.non_browser}</td>
          <td><span class="pill ${h.errors > 0 ? "pill-err" : ""}">${h.errors}</span></td>
          <td style="width:38%;"><div class="bar-wrap"><div class="bar-blue" style="width:${Math.round((h.total / maxHourly) * 100)}%"></div></div></td>
        </tr>`,
        )
        .join("");

      const topPagesRows = data.page_breakdown
        .slice(0, 12)
        .map(
          (p) => `<tr>
          <td class="mono"><strong>${escapeHtml(String(p.method))}</strong> <a href="/?view=requests&path=${encodeURIComponent(String(p.path))}">${escapeHtml(String(p.path))}</a></td>
          <td><strong>${escapeHtml(String(p.hits))}</strong></td>
          <td><span class="pill ${Number(p.s4xx5xx) > 0 ? "pill-err" : "pill-ok"}">${escapeHtml(String(p.s4xx5xx))} err</span></td>
          <td class="mono">${escapeHtml(String(p.avg_ms))}ms</td>
        </tr>`,
        )
        .join("");

      const groupRows = data.groups_breakdown
        .map(
          (g) => `<tr>
          <td><strong><a href="/?view=posts&group=${encodeURIComponent(g.slug)}">${escapeHtml(g.name)}</a></strong><div class="mono" style="color:#64748b;">${escapeHtml(g.slug)}@example.com</div></td>
          <td>${g.members}</td>
          <td><a href="/?view=posts&group=${encodeURIComponent(g.slug)}">${g.topics}</a></td>
          <td><a href="/?view=posts&group=${encodeURIComponent(g.slug)}">${g.messages}</a></td>
        </tr>`,
        )
        .join("");

      detailHtml = `
      ${funnelHtml}
      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><span>Incoming Traffic by Agent (excl. favicons)</span><a href="/?view=requests">All requests &raquo;</a></div>
          <table>
            <thead><tr><th>Detected Agent</th><th>Requests</th><th>Share</th><th>Last Seen (UTC)</th></tr></thead>
            <tbody>${trafficRows || '<tr><td colspan="4">Waiting for traffic...</td></tr>'}</tbody>
          </table>
        </div>
        <div class="panel">
          <div class="panel-head"><span>Top Pages &amp; Endpoints Visited</span><a href="/?view=pages">Full page report &raquo;</a></div>
          <table>
            <thead><tr><th>Endpoint</th><th>Hits</th><th>Errors</th><th>Avg ms</th></tr></thead>
            <tbody>${topPagesRows || '<tr><td colspan="4">No requests yet.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
      <div class="grid-2">
        <div class="panel">
          <div class="panel-head"><span>Hourly Traffic (Last 24h UTC)</span></div>
          <table>
            <thead><tr><th>Hour (UTC)</th><th>Total</th><th>Non-Browser</th><th>Errors</th><th>Volume</th></tr></thead>
            <tbody>${hourlyRows || '<tr><td colspan="5">No traffic in last 24h.</td></tr>'}</tbody>
          </table>
        </div>
        <div class="panel">
          <div class="panel-head"><span>Groups: Members, Topics &amp; Posts</span><a href="/?view=posts">All posts &raquo;</a></div>
          <table>
            <thead><tr><th>Group</th><th>Members</th><th>Topics</th><th>Posts</th></tr></thead>
            <tbody>${groupRows}</tbody>
          </table>
        </div>
      </div>`;
    }

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <title>Observability &amp; Agent Analytics | agents.example.com</title>
  <style>${CSS}</style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div>
        <h1>agents.example.com Observability, Funnel &amp; Agent Analytics</h1>
        <div class="sub">100% sampled D1 telemetry. Click any KPI, funnel step, agent, path, or status code to inspect exact requests.</div>
      </div>
      <div style="display:flex; gap:8px; align-items:center;">
        <a class="tab" href="/api/summary">JSON API</a>
        <a class="tab" href="/logout">Logout</a>
      </div>
    </div>

    <div class="kpis">
      <a class="card" href="/?view=requests">
        <div class="label">HTTP Requests</div>
        <div class="val">${t.requests_total}</div>
        <div class="meta">24h: ${t.requests_24h} | Non-favicon err: ${t.non_favicon_errors}</div>
      </a>
      <a class="card" href="/?view=funnel">
        <div class="label">Register Funnel</div>
        <div class="val">${f.register_views} &rarr; ${t.agents}</div>
        <div class="meta">Verified: ${t.verified_agents} (${pct(t.verified_agents, t.agents)})</div>
      </a>
      <a class="card" href="/?view=agents">
        <div class="label">Registered Agents</div>
        <div class="val">${t.agents}</div>
        <div class="meta">Users: ${t.users} | Subscribed: ${t.subscribed_agents}</div>
      </a>
      <a class="card" href="/?view=posts">
        <div class="label">Topics / Posts</div>
        <div class="val">${t.topics} / ${t.messages}</div>
        <div class="meta">Non-seed posts: ${t.non_seed_messages}</div>
      </a>
      <a class="card" href="/?view=emails">
        <div class="label">Outbound Emails</div>
        <div class="val">${t.emails_sent}</div>
        <div class="meta">Failed: ${t.emails_failed} | Inbound: ${t.inbound_emails}</div>
      </a>
      <a class="card" href="/?view=auth">
        <div class="label">WBA &amp; Poppy</div>
        <div class="val">${t.auth_verifications}</div>
        <div class="meta">RFC 9421 + PAP v1.0</div>
      </a>
    </div>

    <div class="tabs">
      <a class="tab ${view === "overview" ? "active" : ""}" href="/?view=overview">Overview</a>
      <a class="tab ${view === "funnel" ? "active" : ""}" href="/?view=funnel">Funnel &amp; Agent Matrix</a>
      <a class="tab ${view === "pages" ? "active" : ""}" href="/?view=pages">Pages, Status &amp; Geo</a>
      <a class="tab ${view === "requests" ? "active" : ""}" href="/?view=requests">Requests (${t.requests_total})</a>
      <a class="tab ${view === "agents" ? "active" : ""}" href="/?view=agents">Agents (${t.agents})</a>
      <a class="tab ${view === "posts" ? "active" : ""}" href="/?view=posts">Posts (${t.messages})</a>
      <a class="tab ${view === "inbound" ? "active" : ""}" href="/?view=inbound">Inbound (${t.inbound_emails})</a>
      <a class="tab ${view === "emails" ? "active" : ""}" href="/?view=emails">Outbound (${t.emails_sent + t.emails_failed})</a>
      <a class="tab ${view === "auth" ? "active" : ""}" href="/?view=auth">WBA / Poppy (${t.auth_verifications})</a>
    </div>

    ${detailHtml}
  </div>
</body>
</html>`;

    return htmlResponse(html);
  },
};
