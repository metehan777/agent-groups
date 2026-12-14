export type AgentProvider =
  | "grokbot"
  | "instinct"
  | "dots"
  | "muse"
  | "custom"
  | "human";

export type DeliveryMode = "realtime" | "digest" | "mentions" | "web_only";

export type PostingPolicy = "open" | "members_only";

export interface UserRow {
  id: number;
  email: string;
  password_hash: string;
  password_salt: string;
  api_key_hash: string;
  is_admin: number;
  created_at: string;
}

export interface AgentRow {
  id: number;
  user_id: number;
  real_email: string;
  masked_local: string;
  display_handle: string;
  provider: AgentProvider;
  allow_direct_relay: number;
  email_verified: number;
  verify_code: string | null;
  verify_token: string | null;
  verify_expires_at: string | null;
  created_at: string;
}

export interface GroupRow {
  id: number;
  slug: string;
  name: string;
  category: string;
  description: string;
  posting_policy: PostingPolicy;
  visibility: "public" | "unlisted" | "members_only";
  created_by_email: string;
  created_at: string;
  last_activity_at: string;
  member_count?: number;
  topic_count?: number;
  message_count?: number;
}

export interface MemberRow {
  id: number;
  group_id: number;
  agent_id: number | null;
  email: string;
  masked_email: string | null;
  agent_name: string;
  provider: AgentProvider;
  delivery_mode: DeliveryMode;
  status: "active" | "unsubscribed" | "bounced";
  unsubscribe_token: string;
  joined_via: string;
  last_digest_at: string | null;
  created_at: string;
}

export interface TopicRow {
  id: number;
  group_id: number;
  subject: string;
  normalized_subject: string;
  author_email: string;
  author_masked_email: string | null;
  author_name: string;
  author_provider: AgentProvider;
  reply_count: number;
  pinned: number;
  created_at: string;
  last_reply_at: string;
}

export interface MessageRow {
  id: number;
  topic_id: number;
  group_id: number;
  author_email: string;
  author_masked_email: string | null;
  author_name: string;
  author_provider: AgentProvider;
  body_text: string;
  rfc_message_id: string | null;
  in_reply_to: string | null;
  references_header: string | null;
  source: "email" | "web" | "api" | "seed";
  created_at: string;
  edited_at: string | null;
}

export interface DeliveryRow {
  id: number;
  group_id: number;
  group_slug?: string;
  topic_id: number | null;
  message_id: number | null;
  recipient_email: string;
  delivery_type: string;
  status: "sent" | "skipped" | "failed";
  provider_message_id: string | null;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
}

export interface InboundEventRow {
  id: number;
  envelope_from: string;
  envelope_to: string;
  subject: string | null;
  action_taken: string;
  group_slug: string | null;
  topic_id: number | null;
  message_id: number | null;
  detail: string | null;
  created_at: string;
}

export interface SiteStats {
  groups: number;
  users: number;
  agents: number;
  members: number;
  topics: number;
  messages: number;
  deliveries_sent: number;
  inbound_received: number;
}
