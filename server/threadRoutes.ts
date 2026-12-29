import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { classifyGeminiError } from './gemini.js';
import type { runEvidenceInvestigationWithMeta } from './investigator.js';
import { DatabaseNotConfiguredError } from './phase2Db.js';
import type { runIntelligentWebSearchWithMeta } from './search.js';
import { createRateLimiter } from './security.js';
import {
  logSafeHistoryPersistenceFailure,
  verifyHistoryMutationRequest,
} from './services/historyPersistence.js';
import { isValidUuid } from './services/idGenerator.js';
import type { SessionLifecycleService } from './services/sessionLifecycle.js';
import {
  ClientRequestIdSchema,
  CreateThreadInputSchema,
  ThreadValidationError,
  type ThreadStore,
} from './threadStore.js';
import type {
  ChatMessage,
  ChatMessageResponseReference,
  ChatThread,
  ConversationTurnContext,
  InvestigationReport,
  Language,
  WebSearchResponse,
} from '../src/types/veriq.js';

const SendThreadMessageSchema = z
  .object({
    content: z.string().trim().min(1).max(1000),
    messageType: z.enum(['search', 'investigation']).default('investigation'),
    uiLanguage: z.enum(['bn', 'en']).optional(),
    language: z.enum(['bn', 'en']).optional(),
    clientRequestId: ClientRequestIdSchema.optional(),
    forceRefresh: z.boolean().optional(),
  })
  .strict();

function parseLanguage(val: unknown): Language | undefined {
  return val === 'bn' || val === 'en' ? val : undefined;
}

function summarizeSearchForContext(result: WebSearchResponse): string {
  const overview = (result.overview || '').replace(/\s+/g, ' ').trim();
  if (overview) return overview.slice(0, 600);
  const takeaways = (result.keyTakeaways ?? []).slice(0, 3).join(' ');
  return takeaways.replace(/\s+/g, ' ').trim().slice(0, 600) || result.query;
}

function summarizeReportForContext(report: InvestigationReport): string {
  const direct = (report.sections?.directAnswer || '').replace(/\s+/g, ' ').trim();
  const label = report.assessment ? `[${report.assessment}] ` : '';
  return `${label}${direct}`.trim().slice(0, 600) || report.query;
}

function handleThreadRouteError(
  res: Response,
  err: unknown,
  context: string,
  backend: ThreadStore['backend'],
  env: NodeJS.ProcessEnv
): void {
  if (err instanceof ThreadValidationError) {
    res.status(err.status).json({
      code: err.code,
      message: err.message,
    });
    return;
  }
  if (err instanceof DatabaseNotConfiguredError) {
    res.status(503).json({
      code: 'DATABASE_NOT_CONFIGURED',
      message: 'Persistent conversation storage is not configured.',
    });
    return;
  }
  logSafeHistoryPersistenceFailure(context, err, backend, env);
  res.status(503).json({
    code: 'THREAD_STORAGE_UNAVAILABLE',
    message: 'Persistent conversation storage is temporarily unavailable.',
  });
}

function formatSafeAiFailure(err: unknown, uiLanguage: Language) {
  return classifyGeminiError(err, uiLanguage);
}

/**
 * Serializes concurrent message turns per thread within a process so sequence ordering
 * and context assembly remain deterministic even under rapid overlapping requests.
 */
class ThreadMutex {
  private readonly chains = new Map<string, Promise<unknown>>();

  public async run<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.chains.get(key) ?? Promise.resolve();
    const current = previous.catch(() => undefined).then(fn);
    this.chains.set(key, current);
    try {
      return await current;
    } finally {
      if (this.chains.get(key) === current) {
        this.chains.delete(key);
      }
    }
  }
}

export interface ThreadRouterOptions {
  getEnv?: () => NodeJS.ProcessEnv;
  readRateLimitMax?: number;
  writeRateLimitMax?: number;
  heavyLimiter?: ReturnType<typeof createRateLimiter>;
  runSearch: typeof runIntelligentWebSearchWithMeta;
  runInvestigate: typeof runEvidenceInvestigationWithMeta;
}

export function createThreadRouter(
  threadStore: ThreadStore,
  sessionLifecycle: SessionLifecycleService,
  options: ThreadRouterOptions
): express.Router {
  const router = express.Router();
  const getEnv = options.getEnv ?? (() => process.env);
  const threadMutex = new ThreadMutex();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options.readRateLimitMax ?? 120,
  });
  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    maxRequests: options.writeRateLimitMax ?? 40,
  });

  // Never allow shared caches/CDNs to cache per-session thread data
  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, private');
    res.setHeader('Vary', 'Cookie, Origin');
    next();
  });

  const requireCsrfProtection = (req: Request, res: Response, next: NextFunction): void => {
    if (!verifyHistoryMutationRequest(req, getEnv())) {
      res.status(403).json({
        code: 'CSRF_CHECK_FAILED',
        message: 'Conversation mutation rejected by origin/header verification.',
      });
      return;
    }
    next();
  };

  const requireJsonContentType = (req: Request, res: Response, next: NextFunction): void => {
    if (!req.is('application/json')) {
      res.status(415).json({
        code: 'UNSUPPORTED_MEDIA_TYPE',
        message: 'Content-Type must be application/json.',
      });
      return;
    }
    next();
  };

  const resolveExistingSessionId = async (
    req: Request,
    res: Response
  ): Promise<string | null> => {
    const validated = await sessionLifecycle.validateRequestSession(req, res, {
      touch: false,
      clearInvalidCookie: true,
    });
    if (!validated.valid || !validated.session || !validated.identity) {
      return null;
    }
    return validated.session.id;
  };

  // List threads owned strictly by the caller's session (never creates empty session on GET)
  router.get(
    '/',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        if (!threadStore.isConfigured()) {
          throw new DatabaseNotConfiguredError('Conversation storage is not configured.');
        }
        const sessionId = await resolveExistingSessionId(req, res);
        if (!sessionId) {
          res.json({
            threads: [],
            hasSession: false,
            backend: threadStore.backend,
          });
          return;
        }
        const threads = await threadStore.listThreads(sessionId);
        res.json({
          threads,
          hasSession: true,
          backend: threadStore.backend,
        });
      } catch (err) {
        handleThreadRouteError(res, err, 'threads_list', threadStore.backend, getEnv());
      }
    }
  );

  // Create a new persistent conversation thread owned by the caller's session
  router.post(
    '/',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    requireJsonContentType,
    async (req, res) => {
      try {
        if (!threadStore.isConfigured()) {
          throw new DatabaseNotConfiguredError('Conversation storage is not configured.');
        }
        const parsed = CreateThreadInputSchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({
            code: 'INVALID_THREAD_PAYLOAD',
            message: 'Invalid thread creation payload.',
          });
          return;
        }
        const ensured = await sessionLifecycle.ensureActiveSession(req, res);
        if (!ensured.ok) {
          res.setHeader('Retry-After', String(ensured.retryAfterSec));
          res.status(429).json({
            code: 'SESSION_CREATE_RATE_LIMIT',
            message: 'Too many new sessions created. Please wait and try again.',
          });
          return;
        }
        const thread = await threadStore.createThread(ensured.session.id, parsed.data);
        res.status(201).json({
          thread,
          hasSession: true,
          backend: threadStore.backend,
        });
      } catch (err) {
        handleThreadRouteError(res, err, 'threads_create', threadStore.backend, getEnv());
      }
    }
  );

  // Fetch a single thread and its ordered message history (strict session ownership)
  router.get(
    '/:threadId',
    (req, res, next) => readLimiter.middleware(req, res, next),
    async (req, res) => {
      try {
        const threadId = String(req.params.threadId ?? '').trim();
        if (!isValidUuid(threadId)) {
          res.status(400).json({
            code: 'INVALID_THREAD_ID',
            message: 'Invalid conversation thread ID.',
          });
          return;
        }
        if (!threadStore.isConfigured()) {
          throw new DatabaseNotConfiguredError('Conversation storage is not configured.');
        }
        const sessionId = await resolveExistingSessionId(req, res);
        if (!sessionId) {
          res.status(404).json({
            code: 'THREAD_NOT_FOUND',
            message: 'Conversation thread not found.',
          });
          return;
        }
        const detail = await threadStore.getThreadWithMessages(sessionId, threadId);
        if (!detail) {
          res.status(404).json({
            code: 'THREAD_NOT_FOUND',
            message: 'Conversation thread not found.',
          });
          return;
        }
        res.json({
          thread: detail.thread,
          messages: detail.messages,
          hasSession: true,
          backend: threadStore.backend,
        });
      } catch (err) {
        handleThreadRouteError(res, err, 'threads_get', threadStore.backend, getEnv());
      }
    }
  );

  // Append a user question, execute context-aware Search or Investigation, and persist assistant reply on success
  router.post(
    '/:threadId/messages',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    (req, res, next) =>
      options.heavyLimiter ? options.heavyLimiter.middleware(req, res, next) : next(),
    requireCsrfProtection,
    requireJsonContentType,
    async (req, res) => {
      const uiLanguage: Language = parseLanguage(req.body?.uiLanguage) ?? 'bn';
      try {
        const threadId = String(req.params.threadId ?? '').trim();
        if (!isValidUuid(threadId)) {
          res.status(400).json({
            code: 'INVALID_THREAD_ID',
            message: 'Invalid conversation thread ID.',
          });
          return;
        }
        const parsed = SendThreadMessageSchema.safeParse(req.body ?? {});
        if (!parsed.success) {
          res.status(400).json({
            code: 'INVALID_QUERY',
            message:
              uiLanguage === 'bn'
                ? 'অনুগ্রহ করে ১ থেকে ১০০০ অক্ষরের মধ্যে একটি প্রশ্ন লিখুন।'
                : 'Please provide a question between 1 and 1000 characters.',
          });
          return;
        }
        if (!threadStore.isConfigured()) {
          throw new DatabaseNotConfiguredError('Conversation storage is not configured.');
        }

        const sessionId = await resolveExistingSessionId(req, res);
        if (!sessionId) {
          res.status(404).json({
            code: 'THREAD_NOT_FOUND',
            message: 'Conversation thread not found.',
          });
          return;
        }

        const { content, messageType, language, clientRequestId, forceRefresh } = parsed.data;
        const resolvedUiLang = parsed.data.uiLanguage ?? uiLanguage;

        const outcome = await threadMutex.run(`${sessionId}:${threadId}`, async () => {
          const existingThread = await threadStore.getThread(sessionId, threadId);
          if (!existingThread) {
            throw new ThreadValidationError(
              'THREAD_NOT_FOUND',
              'Conversation thread not found.',
              404
            );
          }

          // Idempotency check: if both user & assistant messages already exist for this clientRequestId,
          // return them immediately without re-invoking AI or creating duplicates.
          if (clientRequestId) {
            const detail = await threadStore.getThreadWithMessages(sessionId, threadId);
            if (detail) {
              const prevUser = detail.messages.find(
                (m) => m.clientRequestId === clientRequestId && m.role === 'user'
              );
              const prevAssistant = detail.messages.find(
                (m) => m.clientRequestId === clientRequestId && m.role === 'assistant'
              );
              if (prevUser && prevAssistant) {
                return {
                  ok: true as const,
                  deduplicated: true,
                  thread: detail.thread,
                  userMessage: prevUser,
                  assistantMessage: prevAssistant,
                  report: prevAssistant.responseReference?.report ?? undefined,
                  searchResult: prevAssistant.responseReference?.searchResult ?? undefined,
                };
              }
            }
          }

          const userAppended = await threadStore.appendMessage(sessionId, threadId, {
            role: 'user',
            content,
            messageType,
            clientRequestId: clientRequestId ?? null,
            metadata: {
              uiLanguage: resolvedUiLang,
              ...(language ? { language } : {}),
            },
          });

          const priorTurns: ConversationTurnContext[] =
            await threadStore.listRecentContextTurns(sessionId, threadId, {
              excludeMessageId: userAppended.message.id,
              limit: 20,
            });

          try {
            if (messageType === 'search') {
              const searchRes = await options.runSearch(content, language, {
                forceRefresh: forceRefresh === true,
                conversationContext: priorTurns,
              });
              const responseRef: ChatMessageResponseReference = {
                kind: 'search',
                id: searchRes.data.id,
                sourceCount: searchRes.data.sources.length,
                searchResult: searchRes.data,
              };
              const assistantAppended = await threadStore.appendMessage(sessionId, threadId, {
                role: 'assistant',
                content: summarizeSearchForContext(searchRes.data),
                messageType: 'search',
                clientRequestId: clientRequestId ?? null,
                metadata: {
                  modelUsed: searchRes.modelUsed,
                  cacheHit: searchRes.cacheHit,
                  usedFallback: searchRes.usedFallback,
                  responseLanguage: searchRes.data.responseLanguage,
                  contextTurnsUsed: priorTurns.length,
                },
                responseReference: responseRef,
              });
              return {
                ok: true as const,
                deduplicated: assistantAppended.deduplicated,
                thread: assistantAppended.thread,
                userMessage: userAppended.message,
                assistantMessage: assistantAppended.message,
                searchResult: searchRes.data,
                report: undefined,
                meta: {
                  cacheHit: searchRes.cacheHit,
                  ageSeconds: searchRes.ageSeconds,
                  ttlRemainingSeconds: searchRes.ttlRemainingSeconds,
                  modelUsed: searchRes.modelUsed,
                  usedFallback: searchRes.usedFallback,
                },
              };
            }

            const investigateRes = await options.runInvestigate(content, language, {
              forceRefresh: forceRefresh === true,
              conversationContext: priorTurns,
            });
            const responseRef: ChatMessageResponseReference = {
              kind: 'investigation',
              id: investigateRes.data.id,
              assessment: investigateRes.data.assessment,
              sourceCount: investigateRes.data.sections.sourceAnalysis.length,
              report: investigateRes.data,
            };
            const assistantAppended = await threadStore.appendMessage(sessionId, threadId, {
              role: 'assistant',
              content: summarizeReportForContext(investigateRes.data),
              messageType: 'investigation',
              clientRequestId: clientRequestId ?? null,
              metadata: {
                modelUsed: investigateRes.modelUsed,
                cacheHit: investigateRes.cacheHit,
                usedFallback: investigateRes.usedFallback,
                reportLanguage: investigateRes.data.reportLanguage,
                contextTurnsUsed: priorTurns.length,
              },
              responseReference: responseRef,
            });
            return {
              ok: true as const,
              deduplicated: assistantAppended.deduplicated,
              thread: assistantAppended.thread,
              userMessage: userAppended.message,
              assistantMessage: assistantAppended.message,
              report: investigateRes.data,
              searchResult: undefined,
              meta: {
                cacheHit: investigateRes.cacheHit,
                ageSeconds: investigateRes.ageSeconds,
                ttlRemainingSeconds: investigateRes.ttlRemainingSeconds,
                modelUsed: investigateRes.modelUsed,
                usedFallback: investigateRes.usedFallback,
              },
            };
          } catch (aiErr) {
            // Do NOT insert a misleading/fake assistant message on failure.
            const formatted = formatSafeAiFailure(aiErr, resolvedUiLang);
            return {
              ok: false as const,
              error: formatted,
              thread: userAppended.thread,
              userMessage: userAppended.message,
            };
          }
        });

        if (!outcome.ok) {
          res.status(outcome.error.status).json({
            code: outcome.error.code,
            message: outcome.error.message,
            thread: outcome.thread,
            userMessage: outcome.userMessage,
          });
          return;
        }

        if (outcome.meta) {
          res.setHeader('X-VERIQ-Cache', outcome.meta.cacheHit ? 'HIT' : 'MISS');
          res.setHeader('X-VERIQ-Cache-Age-Sec', String(outcome.meta.ageSeconds));
          res.setHeader('X-VERIQ-Cache-TTL-Sec', String(outcome.meta.ttlRemainingSeconds));
          res.setHeader('X-VERIQ-Model-Used', outcome.meta.modelUsed);
          res.setHeader('X-VERIQ-Fallback-Used', String(outcome.meta.usedFallback));
        }

        res.status(outcome.deduplicated ? 200 : 201).json({
          thread: outcome.thread as ChatThread,
          userMessage: outcome.userMessage as ChatMessage,
          assistantMessage: outcome.assistantMessage as ChatMessage,
          deduplicated: outcome.deduplicated,
          ...(outcome.report ? { report: outcome.report } : {}),
          ...(outcome.searchResult ? { searchResult: outcome.searchResult } : {}),
          backend: threadStore.backend,
        });
      } catch (err) {
        handleThreadRouteError(res, err, 'threads_send_message', threadStore.backend, getEnv());
      }
    }
  );

  // Delete a single thread owned strictly by the caller's session
  router.delete(
    '/:threadId',
    (req, res, next) => writeLimiter.middleware(req, res, next),
    requireCsrfProtection,
    async (req, res) => {
      try {
        const threadId = String(req.params.threadId ?? '').trim();
        if (!isValidUuid(threadId)) {
          res.status(400).json({
            code: 'INVALID_THREAD_ID',
            message: 'Invalid conversation thread ID.',
          });
          return;
        }
        if (!threadStore.isConfigured()) {
          throw new DatabaseNotConfiguredError('Conversation storage is not configured.');
        }
        const sessionId = await resolveExistingSessionId(req, res);
        if (!sessionId) {
          res.status(404).json({
            code: 'THREAD_NOT_FOUND',
            message: 'Conversation thread not found.',
          });
          return;
        }
        const deleted = await threadStore.deleteThread(sessionId, threadId);
        if (!deleted) {
          res.status(404).json({
            code: 'THREAD_NOT_FOUND',
            message: 'Conversation thread not found.',
          });
          return;
        }
        const threads = await threadStore.listThreads(sessionId);
        res.json({
          deleted: true,
          threads,
          backend: threadStore.backend,
        });
      } catch (err) {
        handleThreadRouteError(res, err, 'threads_delete', threadStore.backend, getEnv());
      }
    }
  );

  return router;
}
