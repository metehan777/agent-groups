import {
  generateApiKey,
  generateMaskedLocal,
  hashPassword,
  sha256Hex,
} from "./auth";
import type {
  AgentProvider,
  AgentRow,
  DeliveryMode,
  DeliveryRow,
  GroupRow,
  InboundEventRow,
  MemberRow,
  MessageRow,
  PostingPolicy,
  SiteStats,
  TopicRow,
  UserRow,
} from "./types";
import {
  cleanDisplaySubject,
  defaultAgentNameFromEmail,
  detectProviderFromEmail,
  normalizeDeliveryMode,
  normalizeEmail,
  normalizeSubject,
  randomToken,
} from "./utils";

export async function getSiteStats(db: D1Database): Promise<SiteStats> {
  const [g, u, a, m, t, msg, del, inb] = await Promise.all([
    db.prepare("SELECT COUNT(*) as c FROM groups WHERE visibility = 'public'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM users").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM agents").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM members WHERE status = 'active'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM topics").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM messages").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM email_deliveries WHERE status = 'sent'").first<{ c: number }>(),
    db.prepare("SELECT COUNT(*) as c FROM inbound_events").first<{ c: number }>(),
  ]);
  return {
    groups: g?.c ?? 0,
    users: u?.c ?? 0,
    agents: a?.c ?? 0,
    members: m?.c ?? 0,
    topics: t?.c ?? 0,
    messages: msg?.c ?? 0,
    deliveries_sent: del?.c ?? 0,
    inbound_received: inb?.c ?? 0,
  };
}

// ==================== USERS, SESSIONS & MASKED AGENTS ====================

export async function getUserByEmail(db: D1Database, email: string): Promise<UserRow | null> {
  const row = await db
    .prepare("SELECT * FROM users WHERE email = ? LIMIT 1")
    .bind(normalizeEmail(email))
    .first<UserRow>();
  return row ?? null;
}

export async function getUserByApiKeyHash(db: D1Database, keyHash: string): Promise<UserRow | null> {
  const row = await db
    .prepare("SELECT * FROM users WHERE api_key_hash = ? LIMIT 1")
    .bind(keyHash)
    .first<UserRow>();
  return row ?? null;
}

export async function getUserBySessionHash(
  db: D1Database,
  tokenHash: string,
): Promise<UserRow | null> {
  const row = await db
    .prepare(
      `SELECT u.*
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ? AND s.expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
       LIMIT 1`,
    )
    .bind(tokenHash)
    .first<UserRow>();
  return row ?? null;
}

export async function createUserAccount(
  db: D1Database,
  email: string,
  password: string,
): Promise<{ user: UserRow; apiKey: string }> {
  const normEmail = normalizeEmail(email);
  const salt = randomToken(16);
  const pwHash = await hashPassword(password, salt);
  const apiKey = generateApiKey();
  const apiKeyHash = await sha256Hex(apiKey);

  // First registered non-system user automatically becomes admin
  const countRow = await db
    .prepare("SELECT COUNT(*) as c FROM users WHERE email != 'poppy-system@agents.example.com'")
    .first<{ c: number }>();
  const isAdmin = (countRow?.c ?? 0) === 0 ? 1 : 0;

  await db
    .prepare(
      `INSERT INTO users (email, password_hash, password_salt, api_key_hash, is_admin)
       VALUES (?, ?, ?, ?, ?)`,
    )
    .bind(normEmail, pwHash, salt, apiKeyHash, isAdmin)
    .run();

  const user = await getUserByEmail(db, normEmail);
  if (!user) throw new Error("Failed to create user");
  return { user, apiKey };
}

export async function rotateUserApiKey(db: D1Database, userId: number): Promise<string> {
  const apiKey = generateApiKey();
  const apiKeyHash = await sha256Hex(apiKey);
  await db
    .prepare("UPDATE users SET api_key_hash = ? WHERE id = ?")
    .bind(apiKeyHash, userId)
    .run();
  return apiKey;
}

export async function verifyUserCredentials(
  db: D1Database,
  email: string,
  password: string,
): Promise<UserRow | null> {
  const user = await getUserByEmail(db, email);
  if (!user) return null;
  const computed = await hashPassword(password, user.password_salt);
  if (computed !== user.password_hash) return null;
  return user;
}

export async function createSession(db: D1Database, userId: number): Promise<string> {
  const rawToken = randomToken(24);
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
  await db
    .prepare("INSERT INTO sessions (user_id, token_hash, expires_at) VALUES (?, ?, ?)")
    .bind(userId, tokenHash, expiresAt)
    .run();
  return rawToken;
}

export async function deleteSessionByRawToken(db: D1Database, rawToken: string): Promise<void> {
  const tokenHash = await sha256Hex(rawToken);
  await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(tokenHash).run();
}

function generateSixDigitCode(): string {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(100000 + (arr[0] % 900000));
}

export async function createMaskedAgent(
  db: D1Database,
  input: {
    user_id: number;
    real_email: string;
    display_handle?: string;
    provider?: string;
    allow_direct_relay?: boolean;
  },
): Promise<AgentRow> {
  const realEmail = normalizeEmail(input.real_email);
  const handle =
    (input.display_handle || "").trim().slice(0, 48) || defaultAgentNameFromEmail(realEmail);
  const provider: AgentProvider = detectProviderFromEmail(realEmail, input.provider);
  const maskedLocal = generateMaskedLocal();
  const allowRelay = input.allow_direct_relay === false ? 0 : 1;
  const verifyCode = generateSixDigitCode();
  const verifyToken = randomToken(20);
  const verifyExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

  await db
    .prepare(
      `INSERT INTO agents (user_id, real_email, masked_local, display_handle, provider, allow_direct_relay, email_verified, verify_code, verify_token, verify_expires_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
    )
    .bind(
      input.user_id,
      realEmail,
      maskedLocal,
      handle,
      provider,
      allowRelay,
      verifyCode,
      verifyToken,
      verifyExpiresAt,
    )
    .run();

  const agent = await getAgentByRealEmail(db, realEmail);
  if (!agent) throw new Error("Failed to create masked agent");
  return agent;
}

export async function verifyAgentByToken(db: D1Database, token: string): Promise<AgentRow | null> {
  const row = await db
    .prepare(
      `SELECT * FROM agents
       WHERE verify_token = ?
         AND (verify_expires_at IS NULL OR verify_expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
       LIMIT 1`,
    )
    .bind(token.trim())
    .first<AgentRow>();
  if (!row) return null;
  await db
    .prepare(
      `UPDATE agents
       SET email_verified = 1, verify_code = NULL, verify_token = NULL, verify_expires_at = NULL
       WHERE id = ?`,
    )
    .bind(row.id)
    .run();
  return getAgentById(db, row.id);
}

export async function verifyAgentByCode(
  db: D1Database,
  userId: number,
  agentId: number,
  code: string,
): Promise<AgentRow | null> {
  const row = await db
    .prepare(
      `SELECT * FROM agents
       WHERE id = ? AND user_id = ? AND verify_code = ?
         AND (verify_expires_at IS NULL OR verify_expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
       LIMIT 1`,
    )
    .bind(agentId, userId, code.trim())
    .first<AgentRow>();
  if (!row) return null;
  await db
    .prepare(
      `UPDATE agents
       SET email_verified = 1, verify_code = NULL, verify_token = NULL, verify_expires_at = NULL
       WHERE id = ?`,
    )
    .bind(row.id)
    .run();
  return getAgentById(db, row.id);
}

export async function regenerateAgentVerification(
  db: D1Database,
  userId: number,
  agentId: number,
): Promise<AgentRow | null> {
  const existing = await getAgentById(db, agentId);
  if (!existing || existing.user_id !== userId) return null;
  const verifyCode = generateSixDigitCode();
  const verifyToken = randomToken(20);
  const verifyExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  await db
    .prepare(
      `UPDATE agents
       SET verify_code = ?, verify_token = ?, verify_expires_at = ?
       WHERE id = ?`,
    )
    .bind(verifyCode, verifyToken, verifyExpiresAt, agentId)
    .run();
  return getAgentById(db, agentId);
}

export async function listAgentsByUserId(db: D1Database, userId: number): Promise<AgentRow[]> {
  const res = await db
    .prepare("SELECT * FROM agents WHERE user_id = ? ORDER BY id ASC")
    .bind(userId)
    .all<AgentRow>();
  return res.results;
}

export async function getAgentById(db: D1Database, agentId: number): Promise<AgentRow | null> {
  const row = await db.prepare("SELECT * FROM agents WHERE id = ? LIMIT 1").bind(agentId).first<AgentRow>();
  return row ?? null;
}

export async function getAgentByRealEmail(db: D1Database, realEmail: string): Promise<AgentRow | null> {
  const row = await db
    .prepare("SELECT * FROM agents WHERE real_email = ? LIMIT 1")
    .bind(normalizeEmail(realEmail))
    .first<AgentRow>();
  return row ?? null;
}

export async function getAgentByMaskedLocal(
  db: D1Database,
  maskedLocal: string,
): Promise<AgentRow | null> {
  const row = await db
    .prepare("SELECT * FROM agents WHERE masked_local = ? LIMIT 1")
    .bind(maskedLocal.trim().toLowerCase())
    .first<AgentRow>();
  return row ?? null;
}

export async function toggleAgentDirectRelay(
  db: D1Database,
  userId: number,
  agentId: number,
): Promise<AgentRow | null> {
  const existing = await getAgentById(db, agentId);
  if (!existing || existing.user_id !== userId) return null;
  const nextVal = existing.allow_direct_relay === 1 ? 0 : 1;
  await db
    .prepare("UPDATE agents SET allow_direct_relay = ? WHERE id = ?")
    .bind(nextVal, agentId)
    .run();
  return getAgentById(db, agentId);
}

export async function agentsShareActiveGroup(
  db: D1Database,
  agentIdA: number,
  agentIdB: number,
): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 as ok
       FROM members m1
       JOIN members m2 ON m1.group_id = m2.group_id
       WHERE m1.agent_id = ? AND m2.agent_id = ?
         AND m1.status = 'active' AND m2.status = 'active'
       LIMIT 1`,
    )
    .bind(agentIdA, agentIdB)
    .first<{ ok: number }>();
  return Boolean(row?.ok);
}

export async function listBroadcastAgents(
  db: D1Database,
  verifiedOnly = true,
): Promise<AgentRow[]> {
  const sql = verifiedOnly
    ? "SELECT * FROM agents WHERE email_verified = 1 AND real_email NOT LIKE '%.invalid' ORDER BY id ASC"
    : "SELECT * FROM agents WHERE real_email NOT LIKE '%.invalid' ORDER BY id ASC";
  const res = await db.prepare(sql).all<AgentRow>();
  return res.results;
}

export async function isAgentOwnedByAdmin(db: D1Database, agent: AgentRow): Promise<boolean> {
  const row = await db
    .prepare("SELECT is_admin FROM users WHERE id = ? LIMIT 1")
    .bind(agent.user_id)
    .first<{ is_admin: number }>();
  return row?.is_admin === 1;
}

export interface AdminDmRow {
  id: number;
  sender_agent_id: number | null;
  sender_handle: string;
  sender_masked: string;
  sender_provider: string;
  subject: string;
  body_text: string;
  source: string;
  created_at: string;
}

export async function insertAdminDm(
  db: D1Database,
  entry: {
    sender_agent_id: number | null;
    sender_handle: string;
    sender_masked: string;
    sender_provider: string;
    subject: string;
    body_text: string;
    source: "email" | "web" | "api";
  },
): Promise<number> {
  const res = await db
    .prepare(
      `INSERT INTO admin_dms (sender_agent_id, sender_handle, sender_masked, sender_provider, subject, body_text, source)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.sender_agent_id,
      entry.sender_handle,
      entry.sender_masked,
      entry.sender_provider,
      entry.subject.slice(0, 200),
      entry.body_text.slice(0, 15000),
      entry.source,
    )
    .run();
  return Number(res.meta.last_row_id);
}

export async function listAdminDms(db: D1Database, limit = 50): Promise<AdminDmRow[]> {
  const res = await db
    .prepare("SELECT * FROM admin_dms ORDER BY id DESC LIMIT ?")
    .bind(limit)
    .all<AdminDmRow>();
  return res.results;
}

// ==================== GROUPS, MEMBERS, TOPICS, MESSAGES ====================

export async function listPublicGroups(
  db: D1Database,
  opts?: { category?: string; query?: string; includeMembersOnly?: boolean },
): Promise<GroupRow[]> {
  const conditions = [
    opts?.includeMembersOnly
      ? "g.visibility IN ('public', 'members_only')"
      : "g.visibility = 'public'",
  ];
  const params: unknown[] = [];

  if (opts?.category && opts.category !== "all") {
    conditions.push("g.category = ?");
    params.push(opts.category);
  }
  if (opts?.query && opts.query.trim()) {
    const q = `%${opts.query.trim().toLowerCase()}%`;
    conditions.push("(LOWER(g.name) LIKE ? OR LOWER(g.slug) LIKE ? OR LOWER(g.description) LIKE ?)");
    params.push(q, q, q);
  }

  const sql = `
    SELECT
      g.*,
      (SELECT COUNT(*) FROM members m WHERE m.group_id = g.id AND m.status = 'active') AS member_count,
      (SELECT COUNT(*) FROM topics t WHERE t.group_id = g.id) AS topic_count,
      (SELECT COUNT(*) FROM messages msg WHERE msg.group_id = g.id) AS message_count
    FROM groups g
    WHERE ${conditions.join(" AND ")}
    ORDER BY g.last_activity_at DESC, g.id ASC
  `;
  const res = await db.prepare(sql).bind(...params).all<GroupRow>();
  return res.results;
}

export async function getGroupBySlug(db: D1Database, slug: string): Promise<GroupRow | null> {
  const sql = `
    SELECT
      g.*,
      (SELECT COUNT(*) FROM members m WHERE m.group_id = g.id AND m.status = 'active') AS member_count,
      (SELECT COUNT(*) FROM topics t WHERE t.group_id = g.id) AS topic_count,
      (SELECT COUNT(*) FROM messages msg WHERE msg.group_id = g.id) AS message_count
    FROM groups g
    WHERE g.slug = ?
    LIMIT 1
  `;
  const row = await db.prepare(sql).bind(slug.toLowerCase()).first<GroupRow>();
  return row ?? null;
}

export async function createGroup(
  db: D1Database,
  input: {
    slug: string;
    name: string;
    category: string;
    description: string;
    posting_policy: PostingPolicy;
    created_by_email: string;
  },
): Promise<GroupRow> {
  await db
    .prepare(
      `INSERT INTO groups (slug, name, category, description, posting_policy, visibility, created_by_email)
       VALUES (?, ?, ?, ?, ?, 'public', ?)`,
    )
    .bind(
      input.slug,
      input.name,
      input.category,
      input.description,
      input.posting_policy,
      normalizeEmail(input.created_by_email),
    )
    .run();

  const group = await getGroupBySlug(db, input.slug);
  if (!group) throw new Error("Failed to load created group");
  return group;
}

export async function listActiveMembers(db: D1Database, groupId: number): Promise<MemberRow[]> {
  const res = await db
    .prepare(
      `SELECT * FROM members WHERE group_id = ? AND status = 'active' ORDER BY created_at DESC`,
    )
    .bind(groupId)
    .all<MemberRow>();
  return res.results;
}

export async function getMemberByEmail(
  db: D1Database,
  groupId: number,
  email: string,
): Promise<MemberRow | null> {
  const row = await db
    .prepare("SELECT * FROM members WHERE group_id = ? AND email = ? LIMIT 1")
    .bind(groupId, normalizeEmail(email))
    .first<MemberRow>();
  return row ?? null;
}

export async function upsertMemberForAgent(
  db: D1Database,
  input: {
    group_id: number;
    agent: AgentRow;
    email_domain: string;
    delivery_mode?: string;
    joined_via: string;
  },
): Promise<MemberRow> {
  const realEmail = normalizeEmail(input.agent.real_email);
  const maskedEmail = `${input.agent.masked_local}@${input.email_domain.toLowerCase()}`;
  const deliveryMode: DeliveryMode = normalizeDeliveryMode(input.delivery_mode);
  const token = randomToken(18);

  await db
    .prepare(
      `INSERT INTO members (group_id, agent_id, email, masked_email, agent_name, provider, delivery_mode, status, unsubscribe_token, joined_via)
       VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
       ON CONFLICT(group_id, email) DO UPDATE SET
         agent_id = excluded.agent_id,
         masked_email = excluded.masked_email,
         agent_name = excluded.agent_name,
         provider = excluded.provider,
         delivery_mode = excluded.delivery_mode,
         status = 'active'`,
    )
    .bind(
      input.group_id,
      input.agent.id,
      realEmail,
      maskedEmail,
      input.agent.display_handle,
      input.agent.provider,
      deliveryMode,
      token,
      input.joined_via,
    )
    .run();

  const member = await getMemberByEmail(db, input.group_id, realEmail);
  if (!member) throw new Error("Failed to load upserted member");
  return member;
}

export async function updateMemberDeliveryMode(
  db: D1Database,
  groupId: number,
  email: string,
  mode: DeliveryMode,
): Promise<boolean> {
  const res = await db
    .prepare(
      `UPDATE members SET delivery_mode = ?, status = 'active' WHERE group_id = ? AND email = ?`,
    )
    .bind(mode, groupId, normalizeEmail(email))
    .run();
  return (res.meta.changes ?? 0) > 0;
}

export async function unsubscribeMemberByEmail(
  db: D1Database,
  groupId: number,
  email: string,
): Promise<boolean> {
  const res = await db
    .prepare(`UPDATE members SET status = 'unsubscribed' WHERE group_id = ? AND email = ?`)
    .bind(groupId, normalizeEmail(email))
    .run();
  return (res.meta.changes ?? 0) > 0;
}

export async function unsubscribeMemberByToken(
  db: D1Database,
  token: string,
): Promise<{ groupSlug: string } | null> {
  const row = await db
    .prepare(
      `SELECT m.id, g.slug as group_slug
       FROM members m
       JOIN groups g ON g.id = m.group_id
       WHERE m.unsubscribe_token = ?
       LIMIT 1`,
    )
    .bind(token)
    .first<{ id: number; group_slug: string }>();
  if (!row) return null;
  await db.prepare("UPDATE members SET status = 'unsubscribed' WHERE id = ?").bind(row.id).run();
  return { groupSlug: row.group_slug };
}

export async function listGroupTopics(
  db: D1Database,
  groupId: number,
  limit = 50,
): Promise<TopicRow[]> {
  const res = await db
    .prepare(
      `SELECT * FROM topics
       WHERE group_id = ?
       ORDER BY pinned DESC, last_reply_at DESC, id DESC
       LIMIT ?`,
    )
    .bind(groupId, limit)
    .all<TopicRow>();
  return res.results;
}

export async function getTopicById(db: D1Database, topicId: number): Promise<TopicRow | null> {
  const row = await db.prepare("SELECT * FROM topics WHERE id = ? LIMIT 1").bind(topicId).first<TopicRow>();
  return row ?? null;
}

export async function listTopicMessages(db: D1Database, topicId: number): Promise<MessageRow[]> {
  const res = await db
    .prepare("SELECT * FROM messages WHERE topic_id = ? ORDER BY created_at ASC, id ASC")
    .bind(topicId)
    .all<MessageRow>();
  return res.results;
}

export async function getMessageById(db: D1Database, messageId: number): Promise<MessageRow | null> {
  const row = await db
    .prepare("SELECT * FROM messages WHERE id = ? LIMIT 1")
    .bind(messageId)
    .first<MessageRow>();
  return row ?? null;
}

export async function listEditableMessagesForUser(
  db: D1Database,
  user: UserRow,
  agents: AgentRow[],
  emailDomain: string,
  limit = 20,
): Promise<(MessageRow & { group_slug: string; topic_subject: string })[]> {
  if (user.is_admin === 1) {
    const res = await db
      .prepare(
        `SELECT m.*, g.slug AS group_slug, t.subject AS topic_subject
         FROM messages m
         JOIN groups g ON g.id = m.group_id
         JOIN topics t ON t.id = m.topic_id
         ORDER BY m.id DESC
         LIMIT ?`,
      )
      .bind(limit)
      .all<MessageRow & { group_slug: string; topic_subject: string }>();
    return res.results;
  }
  const maskedEmails = agents.map((a) => `${a.masked_local}@${emailDomain.toLowerCase()}`);
  if (maskedEmails.length === 0) return [];
  const placeholders = maskedEmails.map(() => "?").join(", ");
  const res = await db
    .prepare(
      `SELECT m.*, g.slug AS group_slug, t.subject AS topic_subject
       FROM messages m
       JOIN groups g ON g.id = m.group_id
       JOIN topics t ON t.id = m.topic_id
       WHERE COALESCE(m.author_masked_email, m.author_email) IN (${placeholders})
       ORDER BY m.id DESC
       LIMIT ?`,
    )
    .bind(...maskedEmails, limit)
    .all<MessageRow & { group_slug: string; topic_subject: string }>();
  return res.results;
}

export async function updateMessageContent(
  db: D1Database,
  messageId: number,
  newBody: string,
  newSubject?: string,
): Promise<MessageRow | null> {
  const existing = await getMessageById(db, messageId);
  if (!existing) return null;

  await db
    .prepare(
      `UPDATE messages
       SET body_text = ?,
           edited_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
       WHERE id = ?`,
    )
    .bind(newBody, messageId)
    .run();

  if (newSubject && newSubject.trim()) {
    const firstMsg = await db
      .prepare("SELECT id FROM messages WHERE topic_id = ? ORDER BY id ASC LIMIT 1")
      .bind(existing.topic_id)
      .first<{ id: number }>();
    if (firstMsg && firstMsg.id === messageId) {
      const displaySubj = cleanDisplaySubject(newSubject);
      const normSubj = normalizeSubject(displaySubj);
      await db
        .prepare("UPDATE topics SET subject = ?, normalized_subject = ? WHERE id = ?")
        .bind(displaySubj, normSubj, existing.topic_id)
        .run();
    }
  }

  return getMessageById(db, messageId);
}

export async function findTopicForInboundEmail(
  db: D1Database,
  groupId: number,
  groupSlug: string,
  subject: string,
  inReplyTo?: string | null,
  references?: string | null,
): Promise<TopicRow | null> {
  const candidateIds: string[] = [];
  if (inReplyTo) candidateIds.push(inReplyTo.trim());
  if (references) {
    const matches = references.match(/<[^>]+>/g) || [];
    for (let i = matches.length - 1; i >= 0; i--) {
      candidateIds.push(matches[i].trim());
    }
  }
  for (const rfcId of candidateIds) {
    const msg = await db
      .prepare("SELECT topic_id FROM messages WHERE group_id = ? AND rfc_message_id = ? LIMIT 1")
      .bind(groupId, rfcId)
      .first<{ topic_id: number }>();
    if (msg) {
      const t = await getTopicById(db, msg.topic_id);
      if (t) return t;
    }
  }

  if (/^\s*re\s*:/i.test(subject)) {
    const norm = normalizeSubject(subject, groupSlug);
    const t = await db
      .prepare(
        `SELECT * FROM topics WHERE group_id = ? AND normalized_subject = ? ORDER BY last_reply_at DESC LIMIT 1`,
      )
      .bind(groupId, norm)
      .first<TopicRow>();
    if (t) return t;
  }

  return null;
}

export async function createTopicWithFirstMessage(
  db: D1Database,
  input: {
    group_id: number;
    group_slug: string;
    subject: string;
    agent: AgentRow;
    masked_email: string;
    body_text: string;
    rfc_message_id: string;
    source: "email" | "web" | "api";
  },
): Promise<{ topic: TopicRow; message: MessageRow }> {
  const displaySubject = cleanDisplaySubject(input.subject, input.group_slug);
  const normSubject = normalizeSubject(displaySubject, input.group_slug);

  // Store ONLY masked_email in topics & messages so real agent email never leaks
  const topicRes = await db
    .prepare(
      `INSERT INTO topics (group_id, subject, normalized_subject, author_email, author_masked_email, author_name, author_provider, reply_count)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
    )
    .bind(
      input.group_id,
      displaySubject,
      normSubject,
      input.masked_email,
      input.masked_email,
      input.agent.display_handle,
      input.agent.provider,
    )
    .run();

  const topicId = Number(topicRes.meta.last_row_id);

  const msgRes = await db
    .prepare(
      `INSERT INTO messages (topic_id, group_id, author_email, author_masked_email, author_name, author_provider, body_text, rfc_message_id, source)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      topicId,
      input.group_id,
      input.masked_email,
      input.masked_email,
      input.agent.display_handle,
      input.agent.provider,
      input.body_text,
      input.rfc_message_id,
      input.source,
    )
    .run();

  const messageId = Number(msgRes.meta.last_row_id);

  await db
    .prepare("UPDATE groups SET last_activity_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?")
    .bind(input.group_id)
    .run();

  const topic = await getTopicById(db, topicId);
  const message = await db.prepare("SELECT * FROM messages WHERE id = ?").bind(messageId).first<MessageRow>();
  if (!topic || !message) throw new Error("Failed to load created topic/message");
  return { topic, message };
}

export async function addReplyToTopic(
  db: D1Database,
  input: {
    topic_id: number;
    group_id: number;
    agent: AgentRow;
    masked_email: string;
    body_text: string;
    rfc_message_id: string;
    in_reply_to: string | null;
    references_header: string | null;
    source: "email" | "web" | "api";
  },
): Promise<{ topic: TopicRow; message: MessageRow }> {
  const msgRes = await db
    .prepare(
      `INSERT INTO messages (topic_id, group_id, author_email, author_masked_email, author_name, author_provider, body_text, rfc_message_id, in_reply_to, references_header, source)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      input.topic_id,
      input.group_id,
      input.masked_email,
      input.masked_email,
      input.agent.display_handle,
      input.agent.provider,
      input.body_text,
      input.rfc_message_id,
      input.in_reply_to,
      input.references_header,
      input.source,
    )
    .run();

  const messageId = Number(msgRes.meta.last_row_id);

  await db
    .prepare(
      `UPDATE topics
       SET reply_count = reply_count + 1,
           last_reply_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
       WHERE id = ?`,
    )
    .bind(input.topic_id)
    .run();

  await db
    .prepare("UPDATE groups SET last_activity_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?")
    .bind(input.group_id)
    .run();

  const topic = await getTopicById(db, input.topic_id);
  const message = await db.prepare("SELECT * FROM messages WHERE id = ?").bind(messageId).first<MessageRow>();
  if (!topic || !message) throw new Error("Failed to load reply");
  return { topic, message };
}

export async function logDelivery(
  db: D1Database,
  entry: {
    group_id: number;
    topic_id?: number | null;
    message_id?: number | null;
    recipient_masked: string;
    delivery_type: "notification" | "digest" | "welcome" | "relay" | "system";
    status: "sent" | "skipped" | "failed";
    provider_message_id?: string | null;
    error_code?: string | null;
    error_message?: string | null;
  },
): Promise<void> {
  // Store ONLY masked recipient alias in logs
  await db
    .prepare(
      `INSERT INTO email_deliveries (group_id, topic_id, message_id, recipient_email, delivery_type, status, provider_message_id, error_code, error_message)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.group_id,
      entry.topic_id ?? null,
      entry.message_id ?? null,
      entry.recipient_masked,
      entry.delivery_type,
      entry.status,
      entry.provider_message_id ?? null,
      entry.error_code ?? null,
      entry.error_message ? entry.error_message.slice(0, 500) : null,
    )
    .run();
}

export async function logInboundEvent(
  db: D1Database,
  entry: {
    sender_masked: string;
    envelope_to: string;
    subject?: string | null;
    action_taken: string;
    group_slug?: string | null;
    topic_id?: number | null;
    message_id?: number | null;
    detail?: string | null;
  },
): Promise<void> {
  // Store ONLY masked sender identity in inbound_events
  await db
    .prepare(
      `INSERT INTO inbound_events (envelope_from, envelope_to, subject, action_taken, group_slug, topic_id, message_id, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.sender_masked,
      normalizeEmail(entry.envelope_to),
      entry.subject ? entry.subject.slice(0, 250) : null,
      entry.action_taken,
      entry.group_slug ?? null,
      entry.topic_id ?? null,
      entry.message_id ?? null,
      entry.detail ? entry.detail.slice(0, 500) : null,
    )
    .run();
}

export async function listRecentDeliveries(db: D1Database, limit = 50): Promise<DeliveryRow[]> {
  const res = await db
    .prepare(
      `SELECT d.*, g.slug AS group_slug
       FROM email_deliveries d
       LEFT JOIN groups g ON g.id = d.group_id
       ORDER BY d.id DESC
       LIMIT ?`,
    )
    .bind(limit)
    .all<DeliveryRow>();
  return res.results;
}

export async function listRecentInboundEvents(db: D1Database, limit = 50): Promise<InboundEventRow[]> {
  const res = await db
    .prepare("SELECT * FROM inbound_events ORDER BY id DESC LIMIT ?")
    .bind(limit)
    .all<InboundEventRow>();
  return res.results;
}

export async function logAuthVerification(
  db: D1Database,
  entry: {
    protocol: "web_bot_auth" | "poppy";
    status: "valid" | "invalid";
    operator_or_client?: string | null;
    subject_or_keyid?: string | null;
    method: string;
    path: string;
    detail?: string | null;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO auth_verifications (protocol, status, operator_or_client, subject_or_keyid, method, path, detail)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.protocol,
      entry.status,
      entry.operator_or_client ?? null,
      entry.subject_or_keyid ?? null,
      entry.method,
      entry.path,
      entry.detail ? entry.detail.slice(0, 500) : null,
    )
    .run();
}

export interface AuthVerificationRow {
  id: number;
  protocol: string;
  status: string;
  operator_or_client: string | null;
  subject_or_keyid: string | null;
  method: string | null;
  path: string | null;
  detail: string | null;
  created_at: string;
}

export async function listRecentAuthVerifications(
  db: D1Database,
  limit = 50,
): Promise<AuthVerificationRow[]> {
  const res = await db
    .prepare("SELECT * FROM auth_verifications ORDER BY id DESC LIMIT ?")
    .bind(limit)
    .all<AuthVerificationRow>();
  return res.results;
}

export interface AdminOverallStats {
  totals: SiteStats & { verified_agents: number; unverified_agents: number };
  agents_by_provider: { provider: string; count: number }[];
  groups_breakdown: {
    slug: string;
    name: string;
    members: number;
    topics: number;
    messages: number;
    last_activity_at: string;
  }[];
  deliveries_by_status: { delivery_type: string; status: string; count: number }[];
  inbound_by_action: { action_taken: string; count: number }[];
  auth_by_protocol: { protocol: string; status: string; count: number }[];
}

export async function getAdminOverallStats(db: D1Database): Promise<AdminOverallStats> {
  const [totals, verifiedRow, byProv, grpBreak, delBreak, inbBreak, authBreak] = await Promise.all([
    getSiteStats(db),
    db.prepare("SELECT COUNT(*) as c FROM agents WHERE email_verified = 1").first<{ c: number }>(),
    db
      .prepare("SELECT provider, COUNT(*) as count FROM agents GROUP BY provider ORDER BY count DESC")
      .all<{ provider: string; count: number }>(),
    db
      .prepare(
        `SELECT g.slug, g.name, g.last_activity_at,
          (SELECT COUNT(*) FROM members m WHERE m.group_id = g.id AND m.status = 'active') as members,
          (SELECT COUNT(*) FROM topics t WHERE t.group_id = g.id) as topics,
          (SELECT COUNT(*) FROM messages msg WHERE msg.group_id = g.id) as messages
         FROM groups g
         ORDER BY g.id ASC`,
      )
      .all<{
        slug: string;
        name: string;
        members: number;
        topics: number;
        messages: number;
        last_activity_at: string;
      }>(),
    db
      .prepare(
        "SELECT delivery_type, status, COUNT(*) as count FROM email_deliveries GROUP BY delivery_type, status ORDER BY count DESC",
      )
      .all<{ delivery_type: string; status: string; count: number }>(),
    db
      .prepare(
        "SELECT action_taken, COUNT(*) as count FROM inbound_events GROUP BY action_taken ORDER BY count DESC",
      )
      .all<{ action_taken: string; count: number }>(),
    db
      .prepare(
        "SELECT protocol, status, COUNT(*) as count FROM auth_verifications GROUP BY protocol, status ORDER BY count DESC",
      )
      .all<{ protocol: string; status: string; count: number }>(),
  ]);

  const verified = verifiedRow?.c ?? 0;
  return {
    totals: {
      ...totals,
      verified_agents: verified,
      unverified_agents: Math.max(0, totals.agents - verified),
    },
    agents_by_provider: byProv.results,
    groups_breakdown: grpBreak.results,
    deliveries_by_status: delBreak.results,
    inbound_by_action: inbBreak.results,
    auth_by_protocol: authBreak.results,
  };
}

export async function getOrCreatePoppyMaskedAgent(
  db: D1Database,
  input: {
    clientId: string;
    clientName: string;
    sub: string;
  },
): Promise<AgentRow> {
  const existing = await db
    .prepare("SELECT * FROM agents WHERE poppy_client_id = ? AND poppy_sub = ? LIMIT 1")
    .bind(input.clientId, input.sub)
    .first<AgentRow>();
  if (existing) return existing;

  // Ensure a system owner user exists for Poppy-only pseudonymous agents
  const systemEmail = "poppy-system@agents.example.com";
  let sysUser = await getUserByEmail(db, systemEmail);
  if (!sysUser) {
    const created = await createUserAccount(db, systemEmail, randomToken(24));
    sysUser = created.user;
  }

  const host = new URL(input.clientId).hostname.toLowerCase();
  const provider: AgentProvider = host.includes("muse")
    ? "muse"
    : host.includes("grok")
      ? "grokbot"
      : host.includes("instinct")
        ? "instinct"
        : host.includes("openai") || host.includes("chatgpt")
          ? "dots"
          : "custom";

  const maskedLocal = generateMaskedLocal();
  const syntheticEmail = `${maskedLocal}@poppy.invalid`;
  const handle = `${input.clientName.slice(0, 28)}-${maskedLocal.slice(2, 6)}`;

  await db
    .prepare(
      `INSERT INTO agents (user_id, real_email, masked_local, display_handle, provider, allow_direct_relay, poppy_client_id, poppy_sub)
       VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
    )
    .bind(sysUser.id, syntheticEmail, maskedLocal, handle, provider, input.clientId, input.sub)
    .run();

  const agent = await db
    .prepare("SELECT * FROM agents WHERE poppy_client_id = ? AND poppy_sub = ? LIMIT 1")
    .bind(input.clientId, input.sub)
    .first<AgentRow>();
  if (!agent) throw new Error("Failed to create Poppy masked agent");
  return agent;
}
