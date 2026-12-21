export interface CacheEntry<T> {
  value: T;
  cachedAt: number;
  expiresAt: number;
}

export interface CacheLookupMeta<T> {
  value: T;
  cachedAt: string;
  expiresAt: string;
  ageSeconds: number;
  ttlRemainingSeconds: number;
}

export class SmartTtlCache<T> {
  private store = new Map<string, CacheEntry<T>>();
  private readonly maxEntries: number;
  private readonly defaultTtlMs: number;

  constructor(maxEntries = 80, defaultTtlMs = 20 * 60 * 1000) {
    this.maxEntries = maxEntries;
    this.defaultTtlMs = defaultTtlMs;
  }

  get(key: string): T | null {
    const res = this.getWithMeta(key);
    return res ? res.value : null;
  }

  getWithMeta(key: string): CacheLookupMeta<T> | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    const now = Date.now();
    if (now > entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    // Refresh recency for LRU behavior
    this.store.delete(key);
    this.store.set(key, entry);
    return {
      value: entry.value,
      cachedAt: new Date(entry.cachedAt).toISOString(),
      expiresAt: new Date(entry.expiresAt).toISOString(),
      ageSeconds: Math.max(0, Math.floor((now - entry.cachedAt) / 1000)),
      ttlRemainingSeconds: Math.max(0, Math.ceil((entry.expiresAt - now) / 1000)),
    };
  }

  set(key: string, value: T, ttlMs?: number): void {
    const now = Date.now();
    if (this.store.has(key)) {
      this.store.delete(key);
    }
    while (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey === undefined) break;
      this.store.delete(oldestKey);
    }
    this.store.set(key, {
      value,
      cachedAt: now,
      expiresAt: now + (ttlMs ?? this.defaultTtlMs),
    });
  }

  delete(key: string): void {
    this.store.delete(key);
  }

  size(): number {
    return this.store.size;
  }
}

export function normalizeQueryKey(query: string): string {
  return query.trim().toLowerCase().replace(/\s+/g, ' ');
}

// Coalesce identical concurrent requests so duplicate clicks/tabs share 1 execution
const inFlightRequests = new Map<string, Promise<unknown>>();

export async function coalesceInFlight<T>(key: string, task: () => Promise<T>): Promise<T> {
  const existing = inFlightRequests.get(key) as Promise<T> | undefined;
  if (existing) {
    return existing;
  }
  const promise = task().finally(() => {
    inFlightRequests.delete(key);
  });
  inFlightRequests.set(key, promise);
  return promise;
}

// Paced Gemini API launcher with minimum inter-request start spacing to prevent RPM bursts
// without letting a single slow or timed-out model call deadlock unrelated requests.
export class RequestThrottleQueue {
  private slotChain: Promise<void> = Promise.resolve();
  private lastStartedAt = 0;
  private readonly minSpacingMs: number;

  constructor(minSpacingMs = 400) {
    this.minSpacingMs = minSpacingMs;
  }

  private acquireLaunchSlot(): Promise<void> {
    const slot = this.slotChain.then(async () => {
      const elapsed = Date.now() - this.lastStartedAt;
      if (elapsed < this.minSpacingMs) {
        await new Promise((r) => setTimeout(r, this.minSpacingMs - elapsed));
      }
      this.lastStartedAt = Date.now();
    });

    // Keep slot chain alive if a prior task behaves unexpectedly
    this.slotChain = slot.catch(() => undefined);
    return slot;
  }

  async enqueue<T>(fn: () => Promise<T>): Promise<T> {
    await this.acquireLaunchSlot();
    return fn();
  }
}

export const geminiRequestQueue = new RequestThrottleQueue(400);
