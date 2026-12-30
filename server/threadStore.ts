import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import type {
  ChatMessage,
  ChatMessageResponseReference,
  ChatMessageRole,
  ChatMessageType,
  ChatThread,
  ChatThreadStatus,
  ChatThreadWithMessages,
  ConversationTurnContext,
} from '../src/types/veriq.js';
import {
  assertHistoryRuntimeDsnRole,
  FORBIDDEN_HISTORY_DB_ROLES,
  HISTORY_DEFAULT_REQUIRED_DB_ROLE,
  HISTORY_MAX_ENTRY_BYTES,
  HistorySqliteStore,
  resolveHistoryPostgresConnectionString,
  resolveHistoryRequiredDbRole,
  type HistoryBackend,
  type HistoryStore,
} from './historyStore.js';
import {
  DatabaseNotConfiguredError,
  resolvePhase2SqlitePath,
} from './phase2Db.js';
import {
  ManagedPostgresStoreLifecycle,
  PostgresConfigurationError,
  PostgresNodeAdapter,
} from './postgresAdapter.js';
import { deriveThreadTitle } from './services/conversationContext.js';
import { generateUuidV7, isValidUuid } from './services/idGenerator.js';

export const THREAD_DEFAULT_LIMIT = 50;
export const THREAD_MAX_LIMIT = 100;
export const THREAD_DEFAULT_MESSAGE_LIMIT = 200;
export const THREAD_MAX_MESSAGE_BYTES = HISTORY_MAX_ENTRY_BYTES; // 250 KB
export const THREAD_MAX_TITLE_LENGTH = 200;
export const THREAD_MAX_CONTENT_LENGTH = 20000;

const DEFAULT_TITLES = new Set([
  'new chat',
  'new conversation',
  'নতুন চ্যাট',
]);

export const ClientRequestIdSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9._:-]+$/);

export const CreateThreadInputSchema = z
  .object({
    title: z.string().trim().min(1).max(THREAD_MAX_TITLE_LENGTH).optional(),
  })
  .strict();

export const AppendMessageInputSchema = z
  .object({
    role: z.enum(['user', 'assistant']),
    content: z.string().trim().min(1).max(THREAD_MAX_CONTENT_LENGTH),
    messageType: z.enum(['search', 'investigation', 'followup']),
    clientRequestId: ClientRequestIdSchema.nullable().optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
    responseReference: z
      .custom<ChatMessageResponseReference>(
        (val) =>
          Boolean(
            val &&
              typeof val === 'object' &&
              ((val as Record<string, unknown>).kind === 'search' ||
                (val as Record<string, unknown>).kind === 'investigation') &&
              typeof (val as Record<string, unknown>).id === 'string' &&
              String((val as Record<string, unknown>).id).trim().length > 0
          ),
        'Invalid response reference payload.'
      )
      .nullable()
      .optional(),
  })
  .strict();

export type CreateThreadInput = z.infer<typeof CreateThreadInputSchema>;
export type AppendMessageInput = z.infer<typeof AppendMessageInputSchema>;

export interface AppendMessageResult {
  thread: ChatThread;
  message: ChatMessage;
  deduplicated: boolean;
}

export class ThreadValidationError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = 'ThreadValidationError';
    this.code = code;
    this.status = status;
  }
}

export interface ThreadStore {
  readonly backend: HistoryBackend;
  isConfigured(): boolean;
  healthCheck(): Promise<boolean>;
  listThreads(sessionId: string, limit?: number): Promise<ChatThread[]>;
  createThread(sessionId: string, input?: CreateThreadInput): Promise<ChatThread>;
  getThread(sessionId: string, threadId: string): Promise<ChatThread | null>;
  getThreadWithMessages(
    sessionId: string,
    threadId: string,
    messageLimit?: number
  ): Promise<ChatThreadWithMessages | null>;
  appendMessage(
    sessionId: string,
    threadId: string,
    input: AppendMessageInput
  ): Promise<AppendMessageResult>;
  listRecentContextTurns(
    sessionId: string,
    threadId: string,
    options?: { excludeMessageId?: string; limit?: number }
  ): Promise<ConversationTurnContext[]>;
  deleteThread(sessionId: string, threadId: string): Promise<boolean>;
  clearThreadsForSession(sessionId: string): Promise<void>;
  close(): Promise<void>;
}

function toIso(raw: unknown): string {
  if (raw instanceof Date) return raw.toISOString();
  if (typeof raw === 'string') {
    const ms = Date.parse(raw);
    if (Number.isFinite(ms)) return new Date(ms).toISOString();
  }
  return new Date().toISOString();
}

function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (raw === null || raw === undefined) return fallback;
  if (typeof raw === 'object') return raw as T;
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function serializeBoundedJson(value: unknown, code: string, label: string): string {
  const json = JSON.stringify(value ?? {});
  if (Buffer.byteLength(json, 'utf8') > THREAD_MAX_MESSAGE_BYTES) {
    throw new ThreadValidationError(
      code,
      `${label} exceeds maximum allowed size (${THREAD_MAX_MESSAGE_BYTES} bytes).`,
      413
    );
  }
  return json;
}

function normalizeTitle(raw: string | undefined): string {
  const trimmed = (raw ?? '').replace(/\s+/g, ' ').trim();
  if (!trimmed) return 'New chat';
  return trimmed.slice(0, THREAD_MAX_TITLE_LENGTH);
}

function shouldAutoTitle(currentTitle: string, messageCount: number): boolean {
  if (messageCount > 0) return false;
  return DEFAULT_TITLES.has(currentTitle.trim().toLowerCase());
}

function parseMessageType(raw: unknown): ChatMessageType {
  const value = String(raw ?? 'investigation');
  if (value === 'search' || value === 'followup') return value;
  return 'investigation';
}

function mapRowToThread(row: Record<string, unknown>): ChatThread {
  const statusRaw = String(row.status ?? 'active');
  const status: ChatThreadStatus = statusRaw === 'archived' ? 'archived' : 'active';
  const createdAt = toIso(row.created_at);
  const updatedAt = toIso(row.updated_at);
  const lastMessageAt = row.last_message_at ? toIso(row.last_message_at) : createdAt;
  return {
    id: String(row.id),
    title: String(row.title ?? 'New chat'),
    status,
    createdAt,
    updatedAt,
    lastMessageAt,
    messageCount: Math.max(0, Number(row.message_count ?? 0)),
  };
}

function mapRowToMessage(row: Record<string, unknown>): ChatMessage {
  const roleRaw = String(row.role ?? 'user');
  const role: ChatMessageRole = roleRaw === 'assistant' ? 'assistant' : 'user';
  const refRaw = row.response_reference;
  const responseReference = refRaw
    ? safeJsonParse<ChatMessageResponseReference | null>(refRaw, null)
    : null;
  return {
    id: String(row.id),
    threadId: String(row.thread_id),
    seq: Number(row.seq ?? 0),
    role,
    content: String(row.content ?? ''),
    messageType: parseMessageType(row.message_type),
    createdAt: toIso(row.created_at),
    clientRequestId: row.client_request_id ? String(row.client_request_id) : null,
    metadata: safeJsonParse<Record<string, unknown>>(row.metadata_json, {}),
    responseReference,
  };
}

function validateNormalizedAppendInput(raw: AppendMessageInput): {
  role: ChatMessageRole;
  content: string;
  messageType: ChatMessageType;
  clientRequestId: string | null;
  metadataJson: string;
  responseReferenceJson: string | null;
} {
  const parsed = AppendMessageInputSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ThreadValidationError(
      'INVALID_MESSAGE_PAYLOAD',
      'Invalid chat message payload.',
      400
    );
  }
  const data = parsed.data;
  const metadataJson = serializeBoundedJson(
    data.metadata ?? {},
    'MESSAGE_METADATA_TOO_LARGE',
    'Message metadata'
  );
  const responseReferenceJson = data.responseReference
    ? serializeBoundedJson(
        data.responseReference,
        'MESSAGE_RESPONSE_TOO_LARGE',
        'Message response payload'
      )
    : null;

  return {
    role: data.role,
    content: data.content,
    messageType: data.messageType,
    clientRequestId: data.clientRequestId ?? null,
    metadataJson,
    responseReferenceJson,
  };
}

export class SqliteThreadStore implements ThreadStore {
  public readonly backend: HistoryBackend = 'sqlite';
  private readonly db: DatabaseSync;
  private readonly ownsDb: boolean;

  constructor(options?: { db?: DatabaseSync; sqlitePath?: string }) {
    if (options?.db) {
      this.db = options.db;
      this.ownsDb = false;
    } else {
      const targetPath = options?.sqlitePath ?? resolvePhase2SqlitePath();
      if (targetPath !== ':memory:') {
        fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      }
      this.db = new DatabaseSync(targetPath);
      this.ownsDb = true;
    }
    this.initSchema();
  }

  private initSchema(): void {
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS chat_threads (
        id TEXT PRIMARY KEY,
        session_id TEXT NOT NULL,
        title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
        last_message_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (session_id, id)
      );

      CREATE INDEX IF NOT EXISTS idx_chat_threads_session_last_msg
        ON chat_threads (session_id, last_message_at DESC, created_at DESC);

      CREATE TABLE IF NOT EXISTS chat_messages (
        id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK (seq >= 1),
        role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
        message_type TEXT NOT NULL CHECK (message_type IN ('search', 'investigation', 'followup')),
        content TEXT NOT NULL,
        client_request_id TEXT,
        metadata_json TEXT NOT NULL DEFAULT '{}',
        response_reference TEXT,
        created_at TEXT NOT NULL,
        UNIQUE (thread_id, seq),
        FOREIGN KEY (session_id, thread_id)
          REFERENCES chat_threads (session_id, id)
          ON DELETE CASCADE
      );

      CREATE UNIQUE INDEX IF NOT EXISTS uq_chat_messages_thread_req_role
        ON chat_messages (thread_id, client_request_id, role)
        WHERE client_request_id IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_chat_messages_thread_seq
        ON chat_messages (thread_id, seq ASC);
    `);
  }

  public isConfigured(): boolean {
    return true;
  }

  public async healthCheck(): Promise<boolean> {
    try {
      this.db.prepare('SELECT 1 FROM chat_threads LIMIT 1;').all();
      return true;
    } catch {
      return false;
    }
  }

  public async listThreads(
    sessionId: string,
    limit = THREAD_DEFAULT_LIMIT
  ): Promise<ChatThread[]> {
    if (!isValidUuid(sessionId)) return [];
    const bounded = Math.min(Math.max(1, Math.floor(limit)), THREAD_MAX_LIMIT);
    const rows = this.db
      .prepare(
        `
        SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
               t.last_message_at,
               (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS message_count
        FROM chat_threads t
        WHERE t.session_id = ?
        ORDER BY t.last_message_at DESC, t.created_at DESC
        LIMIT ?;
        `
      )
      .all(sessionId.toLowerCase(), bounded) as Array<Record<string, unknown>>;
    return rows.map(mapRowToThread);
  }

  public async createThread(
    sessionId: string,
    input?: CreateThreadInput
  ): Promise<ChatThread> {
    if (!isValidUuid(sessionId)) {
      throw new ThreadValidationError('INVALID_SESSION', 'Invalid session identifier.', 400);
    }
    const parsed = CreateThreadInputSchema.safeParse(input ?? {});
    if (!parsed.success) {
      throw new ThreadValidationError('INVALID_THREAD_PAYLOAD', 'Invalid thread payload.', 400);
    }
    const id = generateUuidV7();
    const nowIso = new Date().toISOString();
    const title = normalizeTitle(parsed.data.title);

    this.db
      .prepare(
        `
        INSERT INTO chat_threads (
          id, session_id, title, status, last_message_at, created_at, updated_at
        ) VALUES (?, ?, ?, 'active', ?, ?, ?);
        `
      )
      .run(id, sessionId.toLowerCase(), title, nowIso, nowIso, nowIso);

    return {
      id,
      title,
      status: 'active',
      createdAt: nowIso,
      updatedAt: nowIso,
      lastMessageAt: nowIso,
      messageCount: 0,
    };
  }

  public async getThread(sessionId: string, threadId: string): Promise<ChatThread | null> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return null;
    const row = this.db
      .prepare(
        `
        SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
               t.last_message_at,
               (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS message_count
        FROM chat_threads t
        WHERE t.session_id = ? AND t.id = ?
        LIMIT 1;
        `
      )
      .get(sessionId.toLowerCase(), threadId.toLowerCase()) as
      | Record<string, unknown>
      | undefined;
    return row ? mapRowToThread(row) : null;
  }

  public async getThreadWithMessages(
    sessionId: string,
    threadId: string,
    messageLimit = THREAD_DEFAULT_MESSAGE_LIMIT
  ): Promise<ChatThreadWithMessages | null> {
    const thread = await this.getThread(sessionId, threadId);
    if (!thread) return null;
    const bounded = Math.min(Math.max(1, Math.floor(messageLimit)), 500);
    const rows = this.db
      .prepare(
        `
        SELECT id, thread_id, session_id, seq, role, message_type, content,
               client_request_id, metadata_json, response_reference, created_at
        FROM chat_messages
        WHERE session_id = ? AND thread_id = ?
        ORDER BY seq ASC
        LIMIT ?;
        `
      )
      .all(sessionId.toLowerCase(), threadId.toLowerCase(), bounded) as Array<
      Record<string, unknown>
    >;
    return {
      thread,
      messages: rows.map(mapRowToMessage),
    };
  }

  public async appendMessage(
    sessionId: string,
    threadId: string,
    input: AppendMessageInput
  ): Promise<AppendMessageResult> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) {
      throw new ThreadValidationError('THREAD_NOT_FOUND', 'Conversation thread not found.', 404);
    }
    const cleanSessionId = sessionId.toLowerCase();
    const cleanThreadId = threadId.toLowerCase();
    const normalized = validateNormalizedAppendInput(input);
    const nowIso = new Date().toISOString();

    this.db.exec('BEGIN IMMEDIATE;');
    try {
      const threadRow = this.db
        .prepare(
          `
          SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
                 t.last_message_at,
                 (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS message_count
          FROM chat_threads t
          WHERE t.session_id = ? AND t.id = ?
          LIMIT 1;
          `
        )
        .get(cleanSessionId, cleanThreadId) as Record<string, unknown> | undefined;

      if (!threadRow) {
        this.db.exec('ROLLBACK;');
        throw new ThreadValidationError(
          'THREAD_NOT_FOUND',
          'Conversation thread not found.',
          404
        );
      }

      if (normalized.clientRequestId) {
        const existingRow = this.db
          .prepare(
            `
            SELECT id, thread_id, session_id, seq, role, message_type, content,
                   client_request_id, metadata_json, response_reference, created_at
            FROM chat_messages
            WHERE session_id = ? AND thread_id = ? AND client_request_id = ? AND role = ?
            LIMIT 1;
            `
          )
          .get(
            cleanSessionId,
            cleanThreadId,
            normalized.clientRequestId,
            normalized.role
          ) as Record<string, unknown> | undefined;

        if (existingRow) {
          this.db.exec('COMMIT;');
          return {
            thread: mapRowToThread(threadRow),
            message: mapRowToMessage(existingRow),
            deduplicated: true,
          };
        }
      }

      const maxRow = this.db
        .prepare(
          `
          SELECT COALESCE(MAX(seq), 0) AS max_seq
          FROM chat_messages
          WHERE thread_id = ?;
          `
        )
        .get(cleanThreadId) as { max_seq: number } | undefined;

      const nextSeq = Number(maxRow?.max_seq ?? 0) + 1;
      const messageId = generateUuidV7();

      this.db
        .prepare(
          `
          INSERT INTO chat_messages (
            id, thread_id, session_id, seq, role, message_type, content,
            client_request_id, metadata_json, response_reference, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
          `
        )
        .run(
          messageId,
          cleanThreadId,
          cleanSessionId,
          nextSeq,
          normalized.role,
          normalized.messageType,
          normalized.content,
          normalized.clientRequestId,
          normalized.metadataJson,
          normalized.responseReferenceJson,
          nowIso
        );

      const currentTitle = String(threadRow.title ?? 'New chat');
      const currentCount = Number(threadRow.message_count ?? 0);
      const nextTitle =
        normalized.role === 'user' && shouldAutoTitle(currentTitle, currentCount)
          ? deriveThreadTitle(normalized.content)
          : currentTitle;

      this.db
        .prepare(
          `
          UPDATE chat_threads
          SET title = ?,
              updated_at = ?,
              last_message_at = ?
          WHERE session_id = ? AND id = ?;
          `
        )
        .run(nextTitle, nowIso, nowIso, cleanSessionId, cleanThreadId);

      const insertedRow = this.db
        .prepare(
          `
          SELECT id, thread_id, session_id, seq, role, message_type, content,
                 client_request_id, metadata_json, response_reference, created_at
          FROM chat_messages
          WHERE id = ?
          LIMIT 1;
          `
        )
        .get(messageId) as Record<string, unknown>;

      const updatedThreadRow = this.db
        .prepare(
          `
          SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
                 t.last_message_at,
                 (SELECT COUNT(*) FROM chat_messages m WHERE m.thread_id = t.id) AS message_count
          FROM chat_threads t
          WHERE t.session_id = ? AND t.id = ?
          LIMIT 1;
          `
        )
        .get(cleanSessionId, cleanThreadId) as Record<string, unknown>;

      this.db.exec('COMMIT;');
      return {
        thread: mapRowToThread(updatedThreadRow),
        message: mapRowToMessage(insertedRow),
        deduplicated: false,
      };
    } catch (err) {
      try {
        this.db.exec('ROLLBACK;');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  public async listRecentContextTurns(
    sessionId: string,
    threadId: string,
    options?: { excludeMessageId?: string; limit?: number }
  ): Promise<ConversationTurnContext[]> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return [];
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 20)), 40);
    const excludeId = options?.excludeMessageId?.trim() || null;

    const rows = excludeId
      ? (this.db
          .prepare(
            `
            SELECT role, content, message_type, created_at, seq
            FROM chat_messages
            WHERE session_id = ? AND thread_id = ? AND id <> ?
            ORDER BY seq DESC
            LIMIT ?;
            `
          )
          .all(sessionId.toLowerCase(), threadId.toLowerCase(), excludeId, limit) as Array<
          Record<string, unknown>
        >)
      : (this.db
          .prepare(
            `
            SELECT role, content, message_type, created_at, seq
            FROM chat_messages
            WHERE session_id = ? AND thread_id = ?
            ORDER BY seq DESC
            LIMIT ?;
            `
          )
          .all(sessionId.toLowerCase(), threadId.toLowerCase(), limit) as Array<
          Record<string, unknown>
        >);

    return rows.reverse().map((r) => ({
      role: (String(r.role) === 'assistant' ? 'assistant' : 'user') as ChatMessageRole,
      content: String(r.content ?? ''),
      messageType: parseMessageType(r.message_type),
      createdAt: toIso(r.created_at),
    }));
  }

  public async deleteThread(sessionId: string, threadId: string): Promise<boolean> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return false;
    const res = this.db
      .prepare('DELETE FROM chat_threads WHERE session_id = ? AND id = ?;')
      .run(sessionId.toLowerCase(), threadId.toLowerCase());
    return Number(res.changes ?? 0) > 0;
  }

  public async clearThreadsForSession(sessionId: string): Promise<void> {
    if (!isValidUuid(sessionId)) return;
    this.db
      .prepare('DELETE FROM chat_threads WHERE session_id = ?;')
      .run(sessionId.toLowerCase());
  }

  public async close(): Promise<void> {
    if (this.ownsDb) {
      try {
        this.db.close();
      } catch {
        // Suppress repeated close errors
      }
    }
  }
}

export interface ThreadPostgresStoreOptions {
  adapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}

export class PostgresThreadStore implements ThreadStore {
  public readonly backend: HistoryBackend = 'postgres';
  private readonly injectedAdapter: PostgresNodeAdapter | null;
  private readonly getEnv: () => NodeJS.ProcessEnv;
  private readonly lifecycle = new ManagedPostgresStoreLifecycle();
  private ownedAdapter: PostgresNodeAdapter | null = null;
  private ownedDsn: string | null = null;
  private verifiedAdapter: PostgresNodeAdapter | null = null;

  constructor(options?: ThreadPostgresStoreOptions) {
    this.injectedAdapter = options?.adapter ?? null;
    this.getEnv = options?.getEnv ?? (() => process.env);
  }

  public isConfigured(): boolean {
    if (this.lifecycle.isClosed()) return false;
    if (this.injectedAdapter) return true;
    try {
      const env = this.getEnv();
      const dsn = resolveHistoryPostgresConnectionString(env);
      if (!dsn || dsn.includes('CHANGE_ME')) return false;
      assertHistoryRuntimeDsnRole(dsn, env);
      return true;
    } catch {
      return false;
    }
  }

  private resolveAdapter(): PostgresNodeAdapter {
    this.lifecycle.assertOpen('PostgreSQL thread store has been shut down.');
    if (this.injectedAdapter) {
      return this.lifecycle.wrapAdapter(this.injectedAdapter);
    }
    const env = this.getEnv();
    let dsn: string | null;
    try {
      dsn = resolveHistoryPostgresConnectionString(env);
    } catch (err) {
      throw new DatabaseNotConfiguredError(
        err instanceof PostgresConfigurationError
          ? err.message
          : 'Invalid PostgreSQL connection parameters.'
      );
    }
    if (!dsn || dsn.includes('CHANGE_ME')) {
      throw new DatabaseNotConfiguredError(
        'PostgreSQL database is not configured for persistent chat threads.'
      );
    }
    assertHistoryRuntimeDsnRole(dsn, env);
    if (this.ownedAdapter && this.ownedDsn === dsn) {
      return this.lifecycle.wrapAdapter(this.ownedAdapter);
    }
    const adapter = new PostgresNodeAdapter({ connectionString: dsn, env });
    this.ownedAdapter = adapter;
    this.ownedDsn = dsn;
    return this.lifecycle.wrapAdapter(adapter);
  }

  private async verifyRuntimeRoleSafety(adapter: PostgresNodeAdapter): Promise<void> {
    const rawTarget = this.injectedAdapter ?? this.ownedAdapter ?? adapter;
    if (this.verifiedAdapter === rawTarget) return;
    const env = this.getEnv();
    const isProd = env.NODE_ENV === 'production';
    const expectedRole = resolveHistoryRequiredDbRole(env);
    const res = await adapter.query(
      `
      SELECT current_user AS role_name,
             r.rolsuper,
             r.rolcreaterole,
             r.rolcreatedb,
             r.rolbypassrls,
             r.rolinherit
      FROM pg_catalog.pg_roles r
      WHERE r.rolname = current_user
      LIMIT 1;
      `
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    if (!row) {
      throw new DatabaseNotConfiguredError('Unable to verify chat database role.');
    }
    const roleName = String(row.role_name ?? '').trim();
    const isPrivileged =
      Boolean(row.rolsuper) ||
      Boolean(row.rolcreaterole) ||
      Boolean(row.rolcreatedb) ||
      Boolean(row.rolbypassrls);
    if (isPrivileged || FORBIDDEN_HISTORY_DB_ROLES.has(roleName)) {
      throw new DatabaseNotConfiguredError(
        'Chat thread API refused privileged or unrelated database role.'
      );
    }
    if (row.rolinherit === true && (isProd || expectedRole === HISTORY_DEFAULT_REQUIRED_DB_ROLE)) {
      throw new DatabaseNotConfiguredError(
        'Chat thread API database role must enforce NOINHERIT.'
      );
    }
    if (expectedRole && roleName !== expectedRole) {
      throw new DatabaseNotConfiguredError(
        'Chat thread API database role does not match required least-privilege role.'
      );
    }
    this.verifiedAdapter = adapter;
  }

  public async healthCheck(): Promise<boolean> {
    if (!this.isConfigured()) return false;
    try {
      const adapter = this.resolveAdapter();
      await this.verifyRuntimeRoleSafety(adapter);
      return await adapter.healthCheck();
    } catch {
      return false;
    }
  }

  public async listThreads(
    sessionId: string,
    limit = THREAD_DEFAULT_LIMIT
  ): Promise<ChatThread[]> {
    if (!isValidUuid(sessionId)) return [];
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const bounded = Math.min(Math.max(1, Math.floor(limit)), THREAD_MAX_LIMIT);
    const res = await adapter.query(
      `
      SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
             t.last_message_at,
             (SELECT COUNT(*) FROM public.chat_messages m WHERE m.thread_id = t.id) AS message_count
      FROM public.chat_threads t
      WHERE t.session_id = $1
      ORDER BY t.last_message_at DESC, t.created_at DESC
      LIMIT $2;
      `,
      [sessionId.toLowerCase(), bounded]
    );
    return res.rows.map((r) => mapRowToThread(r as Record<string, unknown>));
  }

  public async createThread(
    sessionId: string,
    input?: CreateThreadInput
  ): Promise<ChatThread> {
    if (!isValidUuid(sessionId)) {
      throw new ThreadValidationError('INVALID_SESSION', 'Invalid session identifier.', 400);
    }
    const parsed = CreateThreadInputSchema.safeParse(input ?? {});
    if (!parsed.success) {
      throw new ThreadValidationError('INVALID_THREAD_PAYLOAD', 'Invalid thread payload.', 400);
    }
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const id = generateUuidV7();
    const title = normalizeTitle(parsed.data.title);
    const res = await adapter.query(
      `
      INSERT INTO public.chat_threads (
        id, session_id, title, status
      ) VALUES ($1, $2, $3, 'active')
      RETURNING id, session_id, title, status, created_at, updated_at,
                last_message_at, 0 AS message_count;
      `,
      [id, sessionId.toLowerCase(), title]
    );
    return mapRowToThread(res.rows[0] as Record<string, unknown>);
  }

  public async getThread(sessionId: string, threadId: string): Promise<ChatThread | null> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return null;
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const res = await adapter.query(
      `
      SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
             t.last_message_at,
             (SELECT COUNT(*) FROM public.chat_messages m WHERE m.thread_id = t.id) AS message_count
      FROM public.chat_threads t
      WHERE t.session_id = $1 AND t.id = $2
      LIMIT 1;
      `,
      [sessionId.toLowerCase(), threadId.toLowerCase()]
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? mapRowToThread(row) : null;
  }

  public async getThreadWithMessages(
    sessionId: string,
    threadId: string,
    messageLimit = THREAD_DEFAULT_MESSAGE_LIMIT
  ): Promise<ChatThreadWithMessages | null> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return null;
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const threadRes = await adapter.query(
      `
      SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
             t.last_message_at,
             (SELECT COUNT(*) FROM public.chat_messages m WHERE m.thread_id = t.id) AS message_count
      FROM public.chat_threads t
      WHERE t.session_id = $1 AND t.id = $2
      LIMIT 1;
      `,
      [sessionId.toLowerCase(), threadId.toLowerCase()]
    );
    const threadRow = threadRes.rows[0] as Record<string, unknown> | undefined;
    if (!threadRow) return null;
    const bounded = Math.min(Math.max(1, Math.floor(messageLimit)), 500);
    const msgRes = await adapter.query(
      `
      SELECT id, thread_id, session_id, seq, role, message_type, content,
             client_request_id, metadata_json, response_reference, created_at
      FROM public.chat_messages
      WHERE session_id = $1 AND thread_id = $2
      ORDER BY seq ASC
      LIMIT $3;
      `,
      [sessionId.toLowerCase(), threadId.toLowerCase(), bounded]
    );
    return {
      thread: mapRowToThread(threadRow),
      messages: msgRes.rows.map((r) => mapRowToMessage(r as Record<string, unknown>)),
    };
  }

  public async appendMessage(
    sessionId: string,
    threadId: string,
    input: AppendMessageInput
  ): Promise<AppendMessageResult> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) {
      throw new ThreadValidationError('THREAD_NOT_FOUND', 'Conversation thread not found.', 404);
    }
    const cleanSessionId = sessionId.toLowerCase();
    const cleanThreadId = threadId.toLowerCase();
    const normalized = validateNormalizedAppendInput(input);
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);

    return adapter.transaction(async (client) => {
      const threadRes = await client.query(
        `
        SELECT t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
               t.last_message_at,
               (SELECT COUNT(*) FROM public.chat_messages m WHERE m.thread_id = t.id) AS message_count
        FROM public.chat_threads t
        WHERE t.session_id = $1 AND t.id = $2
        FOR UPDATE;
        `,
        [cleanSessionId, cleanThreadId]
      );
      const threadRow = threadRes.rows[0] as Record<string, unknown> | undefined;
      if (!threadRow) {
        throw new ThreadValidationError(
          'THREAD_NOT_FOUND',
          'Conversation thread not found.',
          404
        );
      }

      if (normalized.clientRequestId) {
        const existingRes = await client.query(
          `
          SELECT id, thread_id, session_id, seq, role, message_type, content,
                 client_request_id, metadata_json, response_reference, created_at
          FROM public.chat_messages
          WHERE session_id = $1 AND thread_id = $2 AND client_request_id = $3 AND role = $4
          LIMIT 1;
          `,
          [
            cleanSessionId,
            cleanThreadId,
            normalized.clientRequestId,
            normalized.role,
          ]
        );
        const existingRow = existingRes.rows[0] as Record<string, unknown> | undefined;
        if (existingRow) {
          return {
            thread: mapRowToThread(threadRow),
            message: mapRowToMessage(existingRow),
            deduplicated: true,
          };
        }
      }

      const seqRes = await client.query(
        `
        SELECT COALESCE(MAX(seq), 0) AS max_seq
        FROM public.chat_messages
        WHERE thread_id = $1;
        `,
        [cleanThreadId]
      );
      const nextSeq = Number((seqRes.rows[0] as { max_seq?: unknown } | undefined)?.max_seq ?? 0) + 1;
      const messageId = generateUuidV7();

      const insertRes = await client.query(
        `
        INSERT INTO public.chat_messages (
          id, thread_id, session_id, seq, role, message_type, content,
          client_request_id, metadata_json, response_reference
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb)
        RETURNING id, thread_id, session_id, seq, role, message_type, content,
                  client_request_id, metadata_json, response_reference, created_at;
        `,
        [
          messageId,
          cleanThreadId,
          cleanSessionId,
          nextSeq,
          normalized.role,
          normalized.messageType,
          normalized.content,
          normalized.clientRequestId,
          normalized.metadataJson,
          normalized.responseReferenceJson,
        ]
      );

      const currentTitle = String(threadRow.title ?? 'New chat');
      const currentCount = Number(threadRow.message_count ?? 0);
      const nextTitle =
        normalized.role === 'user' && shouldAutoTitle(currentTitle, currentCount)
          ? deriveThreadTitle(normalized.content)
          : currentTitle;

      const updatedThreadRes = await client.query(
        `
        UPDATE public.chat_threads t
        SET title = $1,
            last_message_at = NOW()
        WHERE t.session_id = $2 AND t.id = $3
        RETURNING t.id, t.session_id, t.title, t.status, t.created_at, t.updated_at,
                  t.last_message_at,
                  (SELECT COUNT(*) FROM public.chat_messages m WHERE m.thread_id = t.id) AS message_count;
        `,
        [nextTitle, cleanSessionId, cleanThreadId]
      );

      return {
        thread: mapRowToThread(updatedThreadRes.rows[0] as Record<string, unknown>),
        message: mapRowToMessage(insertRes.rows[0] as Record<string, unknown>),
        deduplicated: false,
      };
    });
  }

  public async listRecentContextTurns(
    sessionId: string,
    threadId: string,
    options?: { excludeMessageId?: string; limit?: number }
  ): Promise<ConversationTurnContext[]> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return [];
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const limit = Math.min(Math.max(1, Math.floor(options?.limit ?? 20)), 40);
    const excludeId = options?.excludeMessageId?.trim() || null;

    const res = excludeId
      ? await adapter.query(
          `
          SELECT role, content, message_type, created_at, seq
          FROM public.chat_messages
          WHERE session_id = $1 AND thread_id = $2 AND id <> $3
          ORDER BY seq DESC
          LIMIT $4;
          `,
          [sessionId.toLowerCase(), threadId.toLowerCase(), excludeId, limit]
        )
      : await adapter.query(
          `
          SELECT role, content, message_type, created_at, seq
          FROM public.chat_messages
          WHERE session_id = $1 AND thread_id = $2
          ORDER BY seq DESC
          LIMIT $3;
          `,
          [sessionId.toLowerCase(), threadId.toLowerCase(), limit]
        );

    return res.rows.reverse().map((r) => {
      const row = r as Record<string, unknown>;
      return {
        role: (String(row.role) === 'assistant' ? 'assistant' : 'user') as ChatMessageRole,
        content: String(row.content ?? ''),
        messageType: parseMessageType(row.message_type),
        createdAt: toIso(row.created_at),
      };
    });
  }

  public async deleteThread(sessionId: string, threadId: string): Promise<boolean> {
    if (!isValidUuid(sessionId) || !isValidUuid(threadId)) return false;
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    const res = await adapter.query(
      'DELETE FROM public.chat_threads WHERE session_id = $1 AND id = $2;',
      [sessionId.toLowerCase(), threadId.toLowerCase()]
    );
    return Number(res.rowCount ?? 0) > 0;
  }

  public async clearThreadsForSession(sessionId: string): Promise<void> {
    if (!isValidUuid(sessionId)) return;
    const adapter = this.resolveAdapter();
    await this.verifyRuntimeRoleSafety(adapter);
    await adapter.query('DELETE FROM public.chat_threads WHERE session_id = $1;', [
      sessionId.toLowerCase(),
    ]);
  }

  public async close(): Promise<void> {
    return this.lifecycle.drainAndClose(async () => {
      const adapter = this.ownedAdapter;
      this.ownedAdapter = null;
      this.ownedDsn = null;
      this.verifiedAdapter = null;
      if (adapter) {
        await adapter.close();
      }
    });
  }
}

export function createThreadStore(options?: {
  historyStore?: HistoryStore;
  sqliteDb?: DatabaseSync;
  sqlitePath?: string;
  postgresAdapter?: PostgresNodeAdapter;
  getEnv?: () => NodeJS.ProcessEnv;
}): ThreadStore {
  const getEnv = options?.getEnv ?? (() => process.env);
  const env = getEnv();

  if (options?.postgresAdapter) {
    return new PostgresThreadStore({ adapter: options.postgresAdapter, getEnv });
  }
  if (options?.sqliteDb) {
    return new SqliteThreadStore({ db: options.sqliteDb });
  }
  if (options?.historyStore instanceof HistorySqliteStore) {
    return new SqliteThreadStore({ db: options.historyStore.getDatabase() });
  }

  const explicitBackend = (env.VERIQ_STORAGE_BACKEND ?? '').trim().toLowerCase();
  if (options?.sqlitePath || explicitBackend === 'sqlite') {
    return new SqliteThreadStore({ sqlitePath: options?.sqlitePath });
  }

  if (env.NODE_ENV === 'production' || explicitBackend === 'postgres') {
    return new PostgresThreadStore({ getEnv });
  }

  let hasDedicatedPg = false;
  try {
    const dsn = resolveHistoryPostgresConnectionString(env);
    hasDedicatedPg = Boolean(dsn && !dsn.includes('CHANGE_ME'));
  } catch {
    hasDedicatedPg = false;
  }
  if (hasDedicatedPg) {
    return new PostgresThreadStore({ getEnv });
  }

  return new SqliteThreadStore({ sqlitePath: options?.sqlitePath });
}
