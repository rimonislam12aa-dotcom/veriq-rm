import { sanitizeError } from '../redaction.js';
import type {
  EventCategory,
  VeriqDomainEvent,
  VeriqEventType,
} from './eventRegistry.js';

export interface HandlerRetryPolicy {
  maxAttempts: number;
  baseDelayMs: number;
  maxDelayMs: number;
}

export type EventHandlerFn<T extends VeriqEventType = VeriqEventType> = (
  event: VeriqDomainEvent<T>
) => void | Promise<void>;

export interface RegisterHandlerOptions {
  id?: string;
  priority?: number;
  retryPolicy?: Partial<HandlerRetryPolicy>;
}

export interface EventDispatcherOptions {
  maxDispatchDepth?: number;
  dedupeWindowMs?: number;
  maxDedupeEntries?: number;
  defaultRetryPolicy?: Partial<HandlerRetryPolicy>;
  onHandlerError?: (info: {
    handlerId: string;
    eventId: string;
    eventType: VeriqEventType;
    attempt: number;
    errorMessage: string;
  }) => void;
}

export interface DispatchReport {
  eventId: string;
  eventType: VeriqEventType;
  deduplicated: boolean;
  executedHandlers: number;
  failedHandlers: number;
  errors: Array<{ handlerId: string; error: string }>;
  skippedReason?: 'duplicate_event' | 'duplicate_idempotency_key';
}

export class EventDispatchRecursionError extends Error {
  public readonly code = 'EVENT_DISPATCH_RECURSION_LIMIT';
  constructor(depth: number, maxDepth: number) {
    super(`Event dispatch recursion depth (${depth}) exceeded maximum (${maxDepth}).`);
    this.name = 'EventDispatchRecursionError';
  }
}

interface RegisteredHandler {
  id: string;
  seq: number;
  priority: number;
  matcher:
    | { kind: 'type'; eventType: VeriqEventType }
    | { kind: 'category'; category: EventCategory }
    | { kind: 'all' };
  fn: (event: VeriqDomainEvent) => void | Promise<void>;
  retryPolicy: HandlerRetryPolicy;
}

const DEFAULT_HANDLER_RETRY_POLICY: HandlerRetryPolicy = {
  maxAttempts: 1,
  baseDelayMs: 25,
  maxDelayMs: 500,
};

function sleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

function normalizeRetryPolicy(
  override?: Partial<HandlerRetryPolicy>,
  fallback: HandlerRetryPolicy = DEFAULT_HANDLER_RETRY_POLICY
): HandlerRetryPolicy {
  const maxAttempts = Math.min(
    5,
    Math.max(1, Math.floor(override?.maxAttempts ?? fallback.maxAttempts))
  );
  const baseDelayMs = Math.min(
    5_000,
    Math.max(0, Math.floor(override?.baseDelayMs ?? fallback.baseDelayMs))
  );
  const maxDelayMs = Math.max(
    baseDelayMs,
    Math.min(10_000, Math.floor(override?.maxDelayMs ?? fallback.maxDelayMs))
  );
  return { maxAttempts, baseDelayMs, maxDelayMs };
}

/**
 * Isolated, deterministic, retry-capable in-process event dispatcher.
 * - Guarantees one failing handler never crashes the app or sibling handlers.
 * - Enforces eventId & idempotencyKey deduplication within a bounded TTL cache.
 * - Guards against uncontrolled recursive event emission via explicit depth cap.
 */
export class EventDispatcher {
  private readonly handlers: RegisteredHandler[] = [];
  private seqCounter = 0;
  private activeDepth = 0;
  private readonly maxDispatchDepth: number;
  private readonly dedupeWindowMs: number;
  private readonly maxDedupeEntries: number;
  private readonly defaultRetryPolicy: HandlerRetryPolicy;
  private readonly seenEventIds = new Map<string, number>();
  private readonly seenIdempotencyKeys = new Map<string, number>();
  private readonly onHandlerError?: EventDispatcherOptions['onHandlerError'];

  constructor(options?: EventDispatcherOptions) {
    this.maxDispatchDepth = Math.min(20, Math.max(1, options?.maxDispatchDepth ?? 4));
    this.dedupeWindowMs = Math.max(1_000, options?.dedupeWindowMs ?? 10 * 60 * 1000);
    this.maxDedupeEntries = Math.max(100, options?.maxDedupeEntries ?? 10_000);
    this.defaultRetryPolicy = normalizeRetryPolicy(options?.defaultRetryPolicy);
    this.onHandlerError = options?.onHandlerError;
  }

  private addHandler(
    matcher: RegisteredHandler['matcher'],
    fn: (event: VeriqDomainEvent) => void | Promise<void>,
    options?: RegisterHandlerOptions
  ): () => void {
    const seq = ++this.seqCounter;
    const entry: RegisteredHandler = {
      id: options?.id?.trim().slice(0, 80) || `handler_${seq}`,
      seq,
      priority: Number.isFinite(options?.priority) ? Number(options?.priority) : 100,
      matcher,
      fn,
      retryPolicy: normalizeRetryPolicy(options?.retryPolicy, this.defaultRetryPolicy),
    };
    this.handlers.push(entry);
    return () => {
      const idx = this.handlers.indexOf(entry);
      if (idx !== -1) {
        this.handlers.splice(idx, 1);
      }
    };
  }

  public on<T extends VeriqEventType>(
    eventType: T,
    handler: EventHandlerFn<T>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.addHandler(
      { kind: 'type', eventType },
      handler as (event: VeriqDomainEvent) => void | Promise<void>,
      options
    );
  }

  public onMany<T extends VeriqEventType>(
    eventTypes: readonly T[],
    handler: EventHandlerFn<T>,
    options?: RegisterHandlerOptions
  ): () => void {
    const unsubs = eventTypes.map((eventType, index) =>
      this.on(eventType, handler, {
        ...options,
        id: options?.id ? `${options.id}:${index}` : undefined,
      })
    );
    return () => {
      for (const unsub of unsubs) unsub();
    };
  }

  public onCategory(
    category: EventCategory,
    handler: (event: VeriqDomainEvent) => void | Promise<void>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.addHandler({ kind: 'category', category }, handler, options);
  }

  public onAny(
    handler: (event: VeriqDomainEvent) => void | Promise<void>,
    options?: RegisterHandlerOptions
  ): () => void {
    return this.addHandler({ kind: 'all' }, handler, options);
  }

  public handlerCount(): number {
    return this.handlers.length;
  }

  public clearHandlers(): void {
    this.handlers.length = 0;
  }

  public clearDedupeCache(): void {
    this.seenEventIds.clear();
    this.seenIdempotencyKeys.clear();
  }

  private pruneDedupeMap(map: Map<string, number>, now: number): void {
    for (const [key, expiresAt] of map.entries()) {
      if (expiresAt <= now) {
        map.delete(key);
      }
    }
    while (map.size > this.maxDedupeEntries) {
      const oldestKey = map.keys().next().value;
      if (oldestKey === undefined) break;
      map.delete(oldestKey);
    }
  }

  private checkAndMarkSeen(event: VeriqDomainEvent): 'duplicate_event' | 'duplicate_idempotency_key' | null {
    const now = Date.now();
    this.pruneDedupeMap(this.seenEventIds, now);
    this.pruneDedupeMap(this.seenIdempotencyKeys, now);

    const existingEventExp = this.seenEventIds.get(event.eventId);
    if (existingEventExp && existingEventExp > now) {
      return 'duplicate_event';
    }

    if (event.idempotencyKey) {
      const scopedKey = `${event.eventType}::${event.idempotencyKey}`;
      const existingIdempExp = this.seenIdempotencyKeys.get(scopedKey);
      if (existingIdempExp && existingIdempExp > now) {
        return 'duplicate_idempotency_key';
      }
      this.seenIdempotencyKeys.set(scopedKey, now + this.dedupeWindowMs);
    }

    this.seenEventIds.set(event.eventId, now + this.dedupeWindowMs);
    return null;
  }

  private matchingHandlers(event: VeriqDomainEvent): RegisteredHandler[] {
    return this.handlers
      .filter((h) => {
        if (h.matcher.kind === 'all') return true;
        if (h.matcher.kind === 'category') return h.matcher.category === event.category;
        return h.matcher.eventType === event.eventType;
      })
      .sort((a, b) => a.priority - b.priority || a.seq - b.seq);
  }

  private async runIsolatedHandler(
    entry: RegisteredHandler,
    event: VeriqDomainEvent
  ): Promise<{ ok: true } | { ok: false; error: string }> {
    const { maxAttempts, baseDelayMs, maxDelayMs } = entry.retryPolicy;
    let lastError = 'Handler execution failed.';

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        await entry.fn(event);
        return { ok: true };
      } catch (err) {
        lastError = sanitizeError(err, { maxLength: 300 });
        if (this.onHandlerError) {
          try {
            this.onHandlerError({
              handlerId: entry.id,
              eventId: event.eventId,
              eventType: event.eventType,
              attempt,
              errorMessage: lastError,
            });
          } catch {
            // Never let error observer crash dispatcher
          }
        }
        if (attempt < maxAttempts && baseDelayMs > 0) {
          const delay = Math.min(maxDelayMs, baseDelayMs * Math.pow(2, attempt - 1));
          await sleep(delay);
        }
      }
    }

    return { ok: false, error: lastError };
  }

  /**
   * Dispatches a validated domain event in priority order to matching handlers.
   * Deduplicates repeated eventIds/idempotencyKeys unless `skipDeduplication: true`
   * (used by durable outbox retries).
   */
  public async dispatch(
    event: VeriqDomainEvent,
    options?: { skipDeduplication?: boolean }
  ): Promise<DispatchReport> {
    if (this.activeDepth >= this.maxDispatchDepth) {
      throw new EventDispatchRecursionError(this.activeDepth + 1, this.maxDispatchDepth);
    }

    if (!options?.skipDeduplication) {
      const dupReason = this.checkAndMarkSeen(event);
      if (dupReason) {
        return {
          eventId: event.eventId,
          eventType: event.eventType,
          deduplicated: true,
          executedHandlers: 0,
          failedHandlers: 0,
          errors: [],
          skippedReason: dupReason,
        };
      }
    }

    const targets = this.matchingHandlers(event);
    const errors: Array<{ handlerId: string; error: string }> = [];
    let executedHandlers = 0;

    this.activeDepth += 1;
    try {
      for (const entry of targets) {
        executedHandlers += 1;
        const outcome = await this.runIsolatedHandler(entry, event);
        if (!outcome.ok) {
          errors.push({ handlerId: entry.id, error: outcome.error });
        }
      }
    } finally {
      this.activeDepth -= 1;
    }

    return {
      eventId: event.eventId,
      eventType: event.eventType,
      deduplicated: false,
      executedHandlers,
      failedHandlers: errors.length,
      errors,
    };
  }
}
