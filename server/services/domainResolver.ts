import net from 'node:net';
import { domainToASCII, domainToUnicode } from 'node:url';

export class DomainResolutionError extends Error {
  public readonly code = 'INVALID_OR_UNSAFE_DOMAIN';
  public readonly status = 400;

  constructor(message: string) {
    super(message);
    this.name = 'DomainResolutionError';
  }
}

export interface NormalizeHostnameOptions {
  stripWww?: boolean;
  allowIpLiteral?: boolean;
}

export interface ResolvedDomainInfo {
  valid: boolean;
  normalizedDomain: string | null;
  asciiHostname: string | null;
  unicodeHostname: string | null;
  canonicalOrigin: string | null;
  isIpLiteral: boolean;
  reason?: string;
}

const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const CONTROL_OR_INVALID_HOST_CHAR_RE = /[\s@/?#\\*\x00-\x1f\x7f]/;
const EXPLICIT_SCHEME_RE = /^([a-z][a-z0-9+.-]*):/i;

export function isPrivateOrUnsafeIpV4(ip: string): boolean {
  const match = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  const parts = match.slice(1).map(Number);
  if (parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // Link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

export function isPrivateOrUnsafeHost(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/\.+$/, '').replace(/^\[|\]$/g, '');
  if (!lower) return true;
  if (
    lower === 'localhost' ||
    lower === '0.0.0.0' ||
    lower === '::' ||
    lower === '::1' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.arpa') ||
    lower.endsWith('.localdomain')
  ) {
    return true;
  }
  if (isPrivateOrUnsafeIpV4(lower)) {
    return true;
  }
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (isPrivateOrUnsafeIpV4(mapped)) return true;
    const hexMapped = mapped.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMapped) {
      const hi = parseInt(hexMapped[1], 16);
      const lo = parseInt(hexMapped[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      if (isPrivateOrUnsafeIpV4(ipv4)) return true;
    }
  }
  if (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
    return true;
  }
  return false;
}

/**
 * Normalizes a hostname or host[:port] into canonical lowercase Punycode ASCII.
 * Handles casing, IDN/Punycode conversion, trailing FQDN dots, and optional `www.` removal.
 * Returns null for malformed hostnames.
 */
export function normalizeHostname(
  rawHost: string,
  options?: NormalizeHostnameOptions
): string | null {
  if (typeof rawHost !== 'string') return null;
  const stripWww = options?.stripWww ?? true;
  const allowIpLiteral = options?.allowIpLiteral ?? true;

  let candidate = rawHost.trim();
  if (!candidate || CONTROL_OR_INVALID_HOST_CHAR_RE.test(candidate)) {
    return null;
  }

  // Strip optional port safely (IPv6 bracketed or host:port)
  if (candidate.startsWith('[')) {
    const bracketMatch = candidate.match(/^\[([^\]]+)\](?::\d{1,5})?$/);
    if (!bracketMatch) return null;
    candidate = bracketMatch[1];
  } else {
    const colonCount = (candidate.match(/:/g) ?? []).length;
    if (colonCount === 1) {
      const portMatch = candidate.match(/^([^:]+):(\d{1,5})$/);
      if (!portMatch) return null;
      const portNum = Number(portMatch[2]);
      if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
      candidate = portMatch[1];
    } else if (colonCount > 1 && net.isIPv6(candidate) === false) {
      return null;
    }
  }

  // Remove a single trailing FQDN dot (e.g. "who.int." -> "who.int")
  if (candidate.endsWith('.')) {
    candidate = candidate.slice(0, -1);
  }
  if (!candidate || candidate.endsWith('.') || candidate.startsWith('.')) {
    return null;
  }

  const lowerCandidate = candidate.toLowerCase();
  if (net.isIP(lowerCandidate) !== 0) {
    return allowIpLiteral ? lowerCandidate : null;
  }

  const ascii = domainToASCII(lowerCandidate).toLowerCase();
  if (!ascii || ascii.length > 253 || ascii.includes('..')) {
    return null;
  }

  const labels = ascii.split('.');
  if (labels.length < 2) {
    return null;
  }
  for (const label of labels) {
    if (!label || label.length > 63 || !DNS_LABEL_RE.test(label)) {
      return null;
    }
  }
  const tld = labels[labels.length - 1];
  if (tld.length < 2 || /^\d+$/.test(tld)) {
    return null;
  }

  if (stripWww && labels.length > 2 && labels[0] === 'www') {
    return labels.slice(1).join('.');
  }
  return ascii;
}

/**
 * Resolves and validates a public URL or bare domain for search, ingestion, deduplication, and persistence.
 * Enforces HTTP/HTTPS (when URL), rejects credentials, normalizes casing/IDN/www/trailing dots, and blocks SSRF hosts.
 */
export function resolvePublicDomain(
  rawInput: string,
  options?: { stripWww?: boolean; allowIpLiteral?: boolean }
): ResolvedDomainInfo {
  if (typeof rawInput !== 'string') {
    return {
      valid: false,
      normalizedDomain: null,
      asciiHostname: null,
      unicodeHostname: null,
      canonicalOrigin: null,
      isIpLiteral: false,
      reason: 'empty_input',
    };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalizedDomain: null,
      asciiHostname: null,
      unicodeHostname: null,
      canonicalOrigin: null,
      isIpLiteral: false,
      reason: 'empty_input',
    };
  }

  const schemeMatch = trimmed.match(EXPLICIT_SCHEME_RE);
  const looksLikeBareHost = !schemeMatch;

  let parsedUrl: URL;
  if (looksLikeBareHost) {
    if (trimmed.includes('/') || trimmed.includes('?') || trimmed.includes('#') || trimmed.includes('@')) {
      return {
        valid: false,
        normalizedDomain: null,
        asciiHostname: null,
        unicodeHostname: null,
        canonicalOrigin: null,
        isIpLiteral: false,
        reason: 'malformed_hostname',
      };
    }
    try {
      parsedUrl = new URL(`https://${trimmed}`);
    } catch {
      return {
        valid: false,
        normalizedDomain: null,
        asciiHostname: null,
        unicodeHostname: null,
        canonicalOrigin: null,
        isIpLiteral: false,
        reason: 'malformed_hostname',
      };
    }
  } else {
    const scheme = schemeMatch[1].toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') {
      return {
        valid: false,
        normalizedDomain: null,
        asciiHostname: null,
        unicodeHostname: null,
        canonicalOrigin: null,
        isIpLiteral: false,
        reason: 'unsupported_scheme',
      };
    }
    try {
      parsedUrl = new URL(trimmed);
    } catch {
      return {
        valid: false,
        normalizedDomain: null,
        asciiHostname: null,
        unicodeHostname: null,
        canonicalOrigin: null,
        isIpLiteral: false,
        reason: 'malformed_url',
      };
    }
  }

  if (parsedUrl.username || parsedUrl.password) {
    return {
      valid: false,
      normalizedDomain: null,
      asciiHostname: null,
      unicodeHostname: null,
      canonicalOrigin: null,
      isIpLiteral: false,
      reason: 'embedded_credentials_forbidden',
    };
  }

  const asciiHostname = normalizeHostname(parsedUrl.hostname, {
    stripWww: false,
    allowIpLiteral: options?.allowIpLiteral ?? true,
  });
  if (!asciiHostname) {
    return {
      valid: false,
      normalizedDomain: null,
      asciiHostname: null,
      unicodeHostname: null,
      canonicalOrigin: null,
      isIpLiteral: false,
      reason: 'malformed_hostname',
    };
  }

  const isIpLiteral = net.isIP(asciiHostname) !== 0;
  if (isPrivateOrUnsafeHost(asciiHostname)) {
    return {
      valid: false,
      normalizedDomain: null,
      asciiHostname,
      unicodeHostname: isIpLiteral ? asciiHostname : domainToUnicode(asciiHostname),
      canonicalOrigin: null,
      isIpLiteral,
      reason: 'private_or_unsafe_host',
    };
  }

  const normalizedDomain =
    (options?.stripWww ?? true) && !isIpLiteral
      ? normalizeHostname(asciiHostname, { stripWww: true, allowIpLiteral: true }) ?? asciiHostname
      : asciiHostname;

  const unicodeHostname = isIpLiteral ? asciiHostname : domainToUnicode(asciiHostname) || asciiHostname;
  const canonicalOrigin = looksLikeBareHost
    ? `https://${asciiHostname}`
    : `${parsedUrl.protocol}//${parsedUrl.host.toLowerCase().replace(/\.+$/, '')}`;

  return {
    valid: true,
    normalizedDomain,
    asciiHostname,
    unicodeHostname,
    canonicalOrigin,
    isIpLiteral,
  };
}

export function isValidPublicHttpUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== 'string') return false;
  const trimmed = rawUrl.trim();
  const schemeMatch = trimmed.match(EXPLICIT_SCHEME_RE);
  if (!schemeMatch) return false;
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') return false;
  return resolvePublicDomain(trimmed).valid;
}

export function extractDomainStrict(
  rawUrl: string,
  options?: { stripWww?: boolean }
): string {
  const resolved = resolvePublicDomain(rawUrl, options);
  if (!resolved.valid || !resolved.normalizedDomain) {
    throw new DomainResolutionError(
      `Invalid or unsafe domain (${resolved.reason ?? 'unknown_error'}).`
    );
  }
  return resolved.normalizedDomain;
}

/**
 * Extracts a normalized domain from a URL (lowercased, IDN-ASCII, trailing dot & `www.` stripped).
 * Preserves safe fallback behavior for callers while avoiding corrupted domain strings.
 */
export function extractDomain(rawUrl: string, fallback = 'web'): string {
  try {
    const parsed = new URL(rawUrl);
    const normalized = normalizeHostname(parsed.hostname, {
      stripWww: true,
      allowIpLiteral: true,
    });
    if (normalized) {
      return normalized;
    }
    const rawClean = parsed.hostname
      .trim()
      .toLowerCase()
      .replace(/\.+$/, '')
      .replace(/^www\./, '');
    return rawClean || fallback;
  } catch {
    const normalizedFallback = normalizeHostname(fallback, {
      stripWww: true,
      allowIpLiteral: true,
    });
    return normalizedFallback ?? fallback;
  }
}

export function isSameNormalizedDomain(domainA: string, domainB: string): boolean {
  const resA = resolvePublicDomain(domainA, { stripWww: true });
  const resB = resolvePublicDomain(domainB, { stripWww: true });
  if (!resA.valid || !resB.valid || !resA.normalizedDomain || !resB.normalizedDomain) {
    return false;
  }
  return resA.normalizedDomain === resB.normalizedDomain;
}

export interface DomainEventEmitter {
  emitSafe: (input: any, options?: any) => Promise<void>;
}

/**
 * Resolves a public domain/URL and emits structured domain lifecycle telemetry
 * (`domain.resolved`, `domain.blocked`, or `domain.validation_failed`) when an
 * EventService/emitter is supplied, without breaking pure synchronous callers.
 */
export async function resolvePublicDomainWithEvents(
  rawInput: string,
  options?: {
    stripWww?: boolean;
    allowIpLiteral?: boolean;
    verified?: boolean;
    tier?: string;
    correlationId?: string | null;
    eventService?: DomainEventEmitter | null;
  }
): Promise<ResolvedDomainInfo> {
  const result = resolvePublicDomain(rawInput, {
    stripWww: options?.stripWww,
    allowIpLiteral: options?.allowIpLiteral,
  });

  if (options?.eventService) {
    const looksLikeUrl = /^[a-z][a-z0-9+.-]*:\/\//i.test(rawInput.trim());
    if (result.valid && result.normalizedDomain) {
      await options.eventService.emitSafe({
        eventType: 'domain.resolved',
        correlationId: options.correlationId ?? null,
        resource: { type: 'domain', id: result.normalizedDomain },
        metadata: {
          domain: result.normalizedDomain,
          tier: options.tier ?? 'unknown',
          verified: options.verified ?? true,
          sourceKind: looksLikeUrl ? 'url' : 'name',
        },
      });
    } else if (result.reason === 'private_or_unsafe_host' || result.reason === 'embedded_credentials_forbidden') {
      await options.eventService.emitSafe({
        eventType: 'domain.blocked',
        correlationId: options.correlationId ?? null,
        resource: { type: 'domain', id: result.asciiHostname ?? null },
        metadata: {
          ...(result.asciiHostname ? { domain: result.asciiHostname } : {}),
          reason: result.reason,
        },
      });
    } else {
      await options.eventService.emitSafe({
        eventType: 'domain.validation_failed',
        correlationId: options.correlationId ?? null,
        resource: { type: 'url', id: rawInput },
        metadata: {
          reason: result.reason ?? 'invalid_domain',
          urlPreview: rawInput,
        },
      });
    }
  }

  return result;
}
