import dns from 'node:dns/promises';
import { SmartTtlCache } from './cache.js';
import { isPrivateOrUnsafeHost, isValidPublicHttpUrl } from './searchQuality.js';
import { redactUrlForLog } from './redaction.js';

export const VERIQ_CRAWLER_USER_AGENT =
  'VERIQ-Evidence-Platform/1.0 (+https://github.com/rimonislam12aa-dotcom/veriq)';
export const VERIQ_ROBOTS_PRODUCT_TOKEN = 'veriq-evidence-platform';

const DEFAULT_MAX_BYTES = 2 * 1024 * 1024; // 2 MB
const DEFAULT_MAX_REDIRECTS = 4;
const ROBOTS_CACHE_TTL_MS = 60 * 60 * 1000; // 1 hour
const ROBOTS_FAIL_CLOSED_TTL_MS = 5 * 60 * 1000; // 5 min retry window on server/network errors

/**
 * Authorized official APIs and institutional syndication feeds where programmatic
 * access is explicitly documented by the provider (subject to strict rate limits & SSRF guards).
 */
const AUTHORIZED_PUBLIC_API_HOSTS = new Set([
  'api.openalex.org',
  'api.crossref.org',
  'search.worldbank.org',
  'api.worldbank.org',
  'eutils.ncbi.nlm.nih.gov',
  'doaj.org',
  'en.wikipedia.org',
  'bn.wikipedia.org',
  'news.google.com',
]);

export type DnsResolverFn = (
  hostname: string
) => Promise<Array<{ address: string; family: number }>>;

export type FetchLikeFn = (input: string, init?: RequestInit) => Promise<Response>;

const defaultDnsResolver: DnsResolverFn = async (hostname: string) =>
  dns.lookup(hostname, { all: true, verbatim: true });

export interface SafeFetchOptions {
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  headers?: Record<string, string>;
  fetchImpl?: FetchLikeFn;
  dnsResolver?: DnsResolverFn;
  skipDnsCheck?: boolean;
  /** Enforce RFC 9309 robots.txt check unless destination is an authorized public API host */
  enforceRobots?: boolean;
  robotsGuard?: NodeRobotsComplianceGuard;
}

export interface SafeFetchResult {
  ok: boolean;
  status: number;
  finalUrl: string;
  headers: Headers;
  bodyText: string;
  blockedReason?: string;
}

export interface ComplianceDecisionLogEntry {
  timestamp: string;
  url: string;
  origin: string;
  decision: 'allowed' | 'disallowed' | 'authorized_api' | 'blocked_ssrf' | 'fail_closed';
  reason: string;
  crawlDelaySec?: number;
}

interface RobotRule {
  allow: boolean;
  pattern: string;
  regex: RegExp;
}

interface RobotGroup {
  userAgents: string[];
  rules: RobotRule[];
  crawlDelaySec: number | null;
}

function compileRobotsPattern(pattern: string): RegExp {
  const endAnchor = pattern.endsWith('$');
  const core = endAnchor ? pattern.slice(0, -1) : pattern;
  const escaped = core
    .split('*')
    .map((seg) => seg.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
    .join('.*');
  return new RegExp(`^${escaped}${endAnchor ? '$' : ''}`);
}

function extractProductToken(userAgent: string): string {
  return (userAgent || '').trim().split('/')[0].split(/\s+/)[0].toLowerCase();
}

export class NodeRobotsPolicy {
  private readonly groups: RobotGroup[];
  public readonly allowAll: boolean;
  public readonly disallowAll: boolean;

  constructor(
    groups: RobotGroup[] = [],
    opts?: { allowAll?: boolean; disallowAll?: boolean }
  ) {
    this.groups = groups;
    this.allowAll = Boolean(opts?.allowAll);
    this.disallowAll = Boolean(opts?.disallowAll);
  }

  static parse(text: string): NodeRobotsPolicy {
    const groups: RobotGroup[] = [];
    let currentGroup: RobotGroup | null = null;
    let seenRuleInGroup = false;

    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.split('#', 1)[0].trim();
      if (!line || !line.includes(':')) continue;
      const colonIdx = line.indexOf(':');
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      let val = line.slice(colonIdx + 1).trim();

      if (key === 'user-agent') {
        const token = val.toLowerCase();
        if (!token) continue;
        if (!currentGroup || seenRuleInGroup) {
          currentGroup = { userAgents: [], rules: [], crawlDelaySec: null };
          groups.push(currentGroup);
          seenRuleInGroup = false;
        }
        currentGroup.userAgents.push(token);
      } else if (key === 'allow' || key === 'disallow') {
        if (!currentGroup) continue;
        seenRuleInGroup = true;
        if (key === 'disallow' && val === '') {
          // Empty Disallow grants unrestricted access for this rule line
          continue;
        }
        if (!val.startsWith('/') && !val.startsWith('*')) {
          val = `/${val}`;
        }
        currentGroup.rules.push({
          allow: key === 'allow',
          pattern: val,
          regex: compileRobotsPattern(val),
        });
      } else if (key === 'crawl-delay') {
        if (!currentGroup) continue;
        seenRuleInGroup = true;
        const parsed = Number(val);
        if (Number.isFinite(parsed) && parsed >= 0) {
          currentGroup.crawlDelaySec = Math.min(parsed, 60);
        }
      } else if (key === 'request-rate') {
        if (!currentGroup) continue;
        seenRuleInGroup = true;
        const match = val.match(/^(\d+)\s*\/\s*(\d+)([smh]?)/i);
        if (match) {
          const reqs = Math.max(1, Number(match[1]));
          let secs = Math.max(1, Number(match[2]));
          const unit = (match[3] || 's').toLowerCase();
          if (unit === 'm') secs *= 60;
          if (unit === 'h') secs *= 3600;
          const derivedDelay = Math.min(60, secs / reqs);
          currentGroup.crawlDelaySec =
            currentGroup.crawlDelaySec !== null
              ? Math.max(currentGroup.crawlDelaySec, derivedDelay)
              : derivedDelay;
        }
      }
    }

    return new NodeRobotsPolicy(groups);
  }

  private selectGroups(userAgent: string): RobotGroup[] {
    const product = extractProductToken(userAgent);
    const uaLow = (userAgent || '').trim().toLowerCase();
    let bestLen = 0;
    let specific: RobotGroup[] = [];

    for (const grp of this.groups) {
      let matchedLen = 0;
      for (const token of grp.userAgents) {
        if (token === '*') continue;
        const tokenProd = extractProductToken(token);
        if (
          product &&
          tokenProd &&
          (product.startsWith(tokenProd) || tokenProd === product || uaLow.includes(token))
        ) {
          matchedLen = Math.max(matchedLen, token.length);
        }
      }
      if (matchedLen > 0) {
        if (matchedLen > bestLen) {
          bestLen = matchedLen;
          specific = [grp];
        } else if (matchedLen === bestLen) {
          specific.push(grp);
        }
      }
    }

    if (specific.length > 0) return specific;
    return this.groups.filter((g) => g.userAgents.includes('*'));
  }

  canFetch(userAgent: string, rawUrl: string): boolean {
    if (this.disallowAll) return false;
    if (this.allowAll) return true;

    const selected = this.selectGroups(userAgent);
    if (selected.length === 0) return true;

    let target = '/';
    let decodedTarget = '/';
    try {
      const parsed = new URL(rawUrl);
      const rawPath = parsed.pathname || '/';
      target = parsed.search ? `${rawPath}${parsed.search}` : rawPath;
      try {
        decodedTarget = decodeURIComponent(target);
      } catch {
        decodedTarget = target;
      }
    } catch {
      return false;
    }

    let bestLen = -1;
    let bestAllow = true;

    for (const grp of selected) {
      for (const rule of grp.rules) {
        const matched =
          rule.regex.test(target) || (decodedTarget !== target && rule.regex.test(decodedTarget));
        if (matched) {
          const ruleLen = rule.pattern.length;
          if (ruleLen > bestLen || (ruleLen === bestLen && rule.allow && !bestAllow)) {
            bestLen = ruleLen;
            bestAllow = rule.allow;
          }
        }
      }
    }

    return bestAllow;
  }

  crawlDelay(userAgent: string): number | null {
    if (this.disallowAll || this.allowAll) return null;
    const delays = this.selectGroups(userAgent)
      .map((g) => g.crawlDelaySec)
      .filter((d): d is number => typeof d === 'number' && Number.isFinite(d));
    return delays.length > 0 ? Math.max(...delays) : null;
  }
}

export async function verifyPublicUrlAndDns(
  rawUrl: string,
  options?: { dnsResolver?: DnsResolverFn; skipDnsCheck?: boolean }
): Promise<{ valid: boolean; parsed?: URL; reason?: string }> {
  if (!isValidPublicHttpUrl(rawUrl)) {
    return { valid: false, reason: 'invalid_or_private_url' };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: 'malformed_url' };
  }

  if (options?.skipDnsCheck) {
    return { valid: true, parsed };
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isIpLiteral = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':');
  if (!isIpLiteral) {
    try {
      const resolver = options?.dnsResolver ?? defaultDnsResolver;
      const records = await resolver(host);
      if (!records || records.length === 0) {
        return { valid: false, reason: 'dns_empty' };
      }
      for (const rec of records) {
        if (isPrivateOrUnsafeHost(rec.address)) {
          return { valid: false, reason: 'dns_resolved_private_ip' };
        }
      }
    } catch {
      return { valid: false, reason: 'dns_resolution_failed' };
    }
  }

  return { valid: true, parsed };
}

async function readBoundedResponseText(res: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) {
    const text = await res.text();
    const truncated = Buffer.byteLength(text, 'utf8') > maxBytes;
    return { text: truncated ? text.slice(0, maxBytes) : text, truncated };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (totalBytes + value.byteLength > maxBytes) {
        const remaining = maxBytes - totalBytes;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          totalBytes += remaining;
        }
        truncated = true;
        try {
          await reader.cancel();
        } catch {
          // ignore stream cancel errors
        }
        break;
      }
      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  const merged = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  return { text: merged.toString('utf8'), truncated };
}

export class NodeRobotsComplianceGuard {
  private readonly policyCache = new SmartTtlCache<{
    policy: NodeRobotsPolicy;
    failClosed: boolean;
    reason: string;
  }>(250, ROBOTS_CACHE_TTL_MS);
  private readonly inFlight = new Map<
    string,
    Promise<{ policy: NodeRobotsPolicy; failClosed: boolean; reason: string }>
  >();
  private readonly decisionLog: ComplianceDecisionLogEntry[] = [];

  private recordDecision(entry: ComplianceDecisionLogEntry): void {
    this.decisionLog.push({
      ...entry,
      url: redactUrlForLog(entry.url),
      origin: redactUrlForLog(entry.origin),
    });
    if (this.decisionLog.length > 200) {
      this.decisionLog.shift();
    }
  }

  public getComplianceDecisionLog(): ComplianceDecisionLogEntry[] {
    return [...this.decisionLog];
  }

  private async loadOriginPolicy(
    origin: string,
    opts?: { fetchImpl?: FetchLikeFn; dnsResolver?: DnsResolverFn; skipDnsCheck?: boolean }
  ): Promise<{ policy: NodeRobotsPolicy; failClosed: boolean; reason: string }> {
    const cached = this.policyCache.get(origin);
    if (cached) return cached;

    const existing = this.inFlight.get(origin);
    if (existing) return existing;

    const task = (async () => {
      const robotsUrl = `${origin}/robots.txt`;
      const fetchResult = await executeSafeRedirectFetch(robotsUrl, {
        timeoutMs: 5000,
        maxBytes: 512 * 1024, // 512 KB cap for robots.txt per RFC 9309
        maxRedirects: 4,
        fetchImpl: opts?.fetchImpl,
        dnsResolver: opts?.dnsResolver,
        skipDnsCheck: opts?.skipDnsCheck,
      });

      let outcome: { policy: NodeRobotsPolicy; failClosed: boolean; reason: string };

      if (fetchResult.blockedReason) {
        outcome = {
          policy: new NodeRobotsPolicy([], { disallowAll: true }),
          failClosed: true,
          reason: `robots_fetch_blocked:${fetchResult.blockedReason}`,
        };
        this.policyCache.set(origin, outcome, ROBOTS_FAIL_CLOSED_TTL_MS);
      } else if (fetchResult.status >= 200 && fetchResult.status < 300) {
        outcome = {
          policy: NodeRobotsPolicy.parse(fetchResult.bodyText),
          failClosed: false,
          reason: 'robots_2xx_parsed',
        };
        this.policyCache.set(origin, outcome, ROBOTS_CACHE_TTL_MS);
      } else if (fetchResult.status === 404 || fetchResult.status === 410) {
        outcome = {
          policy: new NodeRobotsPolicy([], { allowAll: true }),
          failClosed: false,
          reason: `robots_${fetchResult.status}_not_found`,
        };
        this.policyCache.set(origin, outcome, ROBOTS_CACHE_TTL_MS);
      } else {
        // RFC 9309 conservative fail-closed on 401/403/429/5xx/network failure
        outcome = {
          policy: new NodeRobotsPolicy([], { disallowAll: true }),
          failClosed: true,
          reason: `robots_fail_closed_http_${fetchResult.status || 0}`,
        };
        this.policyCache.set(origin, outcome, ROBOTS_FAIL_CLOSED_TTL_MS);
      }

      return outcome;
    })().finally(() => {
      this.inFlight.delete(origin);
    });

    this.inFlight.set(origin, task);
    return task;
  }

  public async checkUrlPermission(
    rawUrl: string,
    opts?: { fetchImpl?: FetchLikeFn; dnsResolver?: DnsResolverFn; skipDnsCheck?: boolean }
  ): Promise<{ allowed: boolean; crawlDelaySec: number; reason: string }> {
    const netCheck = await verifyPublicUrlAndDns(rawUrl, {
      dnsResolver: opts?.dnsResolver,
      skipDnsCheck: opts?.skipDnsCheck,
    });
    if (!netCheck.valid || !netCheck.parsed) {
      this.recordDecision({
        timestamp: new Date().toISOString(),
        url: rawUrl,
        origin: 'invalid',
        decision: 'blocked_ssrf',
        reason: netCheck.reason ?? 'ssrf_blocked',
      });
      return {
        allowed: false,
        crawlDelaySec: 0,
        reason: netCheck.reason ?? 'ssrf_blocked',
      };
    }

    const host = netCheck.parsed.hostname.toLowerCase();
    const origin = netCheck.parsed.origin;

    if (AUTHORIZED_PUBLIC_API_HOSTS.has(host)) {
      this.recordDecision({
        timestamp: new Date().toISOString(),
        url: rawUrl,
        origin,
        decision: 'authorized_api',
        reason: 'authorized_public_api_or_feed',
      });
      return {
        allowed: true,
        crawlDelaySec: 0,
        reason: 'authorized_public_api_or_feed',
      };
    }

    const policyState = await this.loadOriginPolicy(origin, opts);
    const allowed = policyState.policy.canFetch(VERIQ_CRAWLER_USER_AGENT, rawUrl);
    const delaySec = policyState.policy.crawlDelay(VERIQ_CRAWLER_USER_AGENT) ?? 0;

    this.recordDecision({
      timestamp: new Date().toISOString(),
      url: rawUrl,
      origin,
      decision: policyState.failClosed ? 'fail_closed' : allowed ? 'allowed' : 'disallowed',
      reason: policyState.failClosed
        ? policyState.reason
        : allowed
          ? 'robots_allowed'
          : 'robots_disallow',
      crawlDelaySec: delaySec,
    });

    return {
      allowed,
      crawlDelaySec: delaySec,
      reason: policyState.failClosed
        ? policyState.reason
        : allowed
          ? 'robots_allowed'
          : 'robots_disallow',
    };
  }
}

export const sharedRobotsComplianceGuard = new NodeRobotsComplianceGuard();

async function executeSafeRedirectFetch(
  url: string,
  options: SafeFetchOptions
): Promise<SafeFetchResult> {
  const timeoutMs = options.timeoutMs ?? 6000;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const maxRedirects = options.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const fetchImpl = options.fetchImpl ?? fetch;

  let currentUrl = url;
  const deadlineAt = Date.now() + timeoutMs;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const netCheck = await verifyPublicUrlAndDns(currentUrl, {
      dnsResolver: options.dnsResolver,
      skipDnsCheck: options.skipDnsCheck,
    });
    if (!netCheck.valid) {
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        headers: new Headers(),
        bodyText: '',
        blockedReason: netCheck.reason ?? 'ssrf_blocked',
      };
    }

    const remainingMs = Math.max(250, deadlineAt - Date.now());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    try {
      const res = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          'User-Agent': VERIQ_CRAWLER_USER_AGENT,
          ...(options.headers ?? {}),
        },
        signal: controller.signal,
      });

      if (res.status >= 300 && res.status < 400) {
        const location = res.headers.get('location');
        if (!location) {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            headers: res.headers,
            bodyText: '',
            blockedReason: 'redirect_missing_location',
          };
        }
        try {
          currentUrl = new URL(location, currentUrl).toString();
        } catch {
          return {
            ok: false,
            status: res.status,
            finalUrl: currentUrl,
            headers: res.headers,
            bodyText: '',
            blockedReason: 'invalid_redirect_url',
          };
        }
        continue;
      }

      const { text } = await readBoundedResponseText(res, maxBytes);
      return {
        ok: res.ok,
        status: res.status,
        finalUrl: currentUrl,
        headers: res.headers,
        bodyText: text,
      };
    } catch {
      return {
        ok: false,
        status: 0,
        finalUrl: currentUrl,
        headers: new Headers(),
        bodyText: '',
        blockedReason: 'network_or_timeout_error',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    ok: false,
    status: 0,
    finalUrl: currentUrl,
    headers: new Headers(),
    bodyText: '',
    blockedReason: 'too_many_redirects',
  };
}

/**
 * Central outbound HTTP fetch guard for VERIQ backend modules:
 * 1. Enforces SSRF URL + DNS validation across initial URL and every redirect hop.
 * 2. Enforces RFC 9309 robots.txt compliance (unless host is a pre-authorized public API).
 * 3. Enforces timeout and response size limits without leaking credentials.
 */
export async function safeServerFetch(
  url: string,
  options: SafeFetchOptions = {}
): Promise<SafeFetchResult> {
  const guard = options.robotsGuard ?? sharedRobotsComplianceGuard;
  const shouldCheckRobots = options.enforceRobots !== false;

  if (shouldCheckRobots) {
    const perm = await guard.checkUrlPermission(url, {
      fetchImpl: options.fetchImpl,
      dnsResolver: options.dnsResolver,
      skipDnsCheck: options.skipDnsCheck,
    });
    if (!perm.allowed) {
      return {
        ok: false,
        status: 0,
        finalUrl: url,
        headers: new Headers(),
        bodyText: '',
        blockedReason: perm.reason,
      };
    }
  }

  const res = await executeSafeRedirectFetch(url, options);

  // If a redirect crossed onto a non-API origin, ensure target origin also obeys robots.txt
  if (
    shouldCheckRobots &&
    !res.blockedReason &&
    res.finalUrl !== url &&
    isValidPublicHttpUrl(res.finalUrl)
  ) {
    const finalHost = new URL(res.finalUrl).hostname.toLowerCase();
    if (!AUTHORIZED_PUBLIC_API_HOSTS.has(finalHost)) {
      const finalPerm = await guard.checkUrlPermission(res.finalUrl, {
        fetchImpl: options.fetchImpl,
        dnsResolver: options.dnsResolver,
        skipDnsCheck: options.skipDnsCheck,
      });
      if (!finalPerm.allowed) {
        return {
          ok: false,
          status: 0,
          finalUrl: res.finalUrl,
          headers: new Headers(),
          bodyText: '',
          blockedReason: finalPerm.reason,
        };
      }
    }
  }

  return res;
}
