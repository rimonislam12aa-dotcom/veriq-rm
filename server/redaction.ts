export interface RedactionOptions {
  /** Strip V8/JS stack-frame lines before applying secret patterns. Defaults to true. */
  stripStacks?: boolean;
  /** Optional maximum output length. Omit or pass <= 0 to avoid truncation. */
  maxLength?: number;
}

export interface SanitizeErrorOptions {
  /** Maximum length of the returned sanitized string. Defaults to 600. */
  maxLength?: number;
  /** Whether to include redacted stack text. Defaults to false (never emit raw stacks). */
  includeStack?: boolean;
  /** Maximum traversal depth for nested Error.cause / AggregateError chains. Defaults to 4. */
  maxDepth?: number;
  /** Maximum number of entries inspected inside an AggregateError. Defaults to 4. */
  maxAggregateErrors?: number;
}

const SENSITIVE_KEY_NAMES =
  'x[_-]?api[_-]?key|api[_-]?key|apikey|consumer[_-]?secret|secret[_-]?hmac[_-]?sha256|hmac[_-]?secret|signing[_-]?secret|client[_-]?secret|client[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|session[_-]?token|secret[_-]?key|private[_-]?key|key|token|auth|authorization|secret|password|pass|passfile|pwd|jwt[_-]?secret|admin[_-]?password[_-]?hash|sslpassword|sslkey|sslcert|credentials?|email|user|username|endpoint|options|host|hostaddr|dbname|service|signature|sig';

const URL_SENSITIVE_PARAM_KEYS = new Set([
  'x_api_key',
  'x-api-key',
  'api_key',
  'apikey',
  'api-key',
  'consumer_secret',
  'consumer-secret',
  'secret_hmac_sha256',
  'hmac_secret',
  'signing_secret',
  'client_secret',
  'client-secret',
  'client_key',
  'client-key',
  'access_token',
  'access-token',
  'refresh_token',
  'refresh-token',
  'id_token',
  'id-token',
  'auth_token',
  'auth-token',
  'session_token',
  'session-token',
  'secret_key',
  'secret-key',
  'private_key',
  'private-key',
  'key',
  'token',
  'auth',
  'authorization',
  'secret',
  'password',
  'pass',
  'passfile',
  'pwd',
  'jwt_secret',
  'jwt-secret',
  'admin_password_hash',
  'sslpassword',
  'sslkey',
  'sslcert',
  'credential',
  'credentials',
  'email',
  'user',
  'username',
  'endpoint',
  'options',
  'host',
  'hostaddr',
  'dbname',
  'service',
  'signature',
  'sig',
]);

// Pass 0: Stack trace frames (requires line/column or explicit runtime/file location so prose stays intact)
// Supports V8 named, anonymous, nested eval (...), bare (file://...), async, Node node:, Windows, and file URL frames.
const STACK_FRAME_LINE_RE =
  /^[ \t]*at[ \t]+(?:async[ \t]+)?(?:(?:new[ \t]+)?(?:[A-Za-z0-9_$.<>[\]]+(?:[ \t]+\[as[ \t]+[^\]]+\])?|\[as[ \t]+[^\]]+\])[ \t]+\((?:(?:[^\r\n()]*\([^\r\n()]*\))*[^\r\n()]*:\d+(?::\d+)?|<anonymous>|native|index[ \t]+\d+)\)|\((?:file:\/\/|node:|[A-Za-z]:\\|\/)[^\r\n)]*:\d+(?::\d+)?\)|(?:file:\/\/|node:|[A-Za-z]:\\|\/|https?:\/\/)[^\r\n]*:\d+(?::\d+)?)[ \t]*$/gm;
const EMBEDDED_STACK_FRAME_RE =
  /[ \t]+at[ \t]+(?:async[ \t]+)?(?:(?:new[ \t]+)?(?:[A-Za-z0-9_$.<>[\]]+(?:[ \t]+\[as[ \t]+[^\]]+\])?|\[as[ \t]+[^\]]+\])[ \t]+\((?:(?:[^\r\n()]*\([^\r\n()]*\))*[^\r\n()]*:\d+(?::\d+)?|<anonymous>|native|index[ \t]+\d+)\)|\((?:file:\/\/|node:|[A-Za-z]:\\|\/)[^\r\n)]*:\d+(?::\d+)?\)|(?:file:\/\/|node:|[A-Za-z]:\\|\/)[^\s)\r\n]*:\d+(?::\d+)?)/g;

// Pass 1: PostgreSQL DSNs (scanned via redactPostgresDsns helper to handle unencoded ')' in passwords)
// and credentialed / truncated / malformed URLs
const PG_DSN_START_RE = /\b(?:postgresql|postgres)(?:\+[a-z0-9_.-]+)?:\/\//gi;
const GENERIC_CRED_URL_RE =
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@"'<>\/]+:[^\s@"'<>\/]*@[^\s"'<>)]*/gi;
const GENERIC_EMPTY_USER_URL_RE =
  /\b[a-z][a-z0-9+.-]*:\/\/:[^\s@"'<>\/]+@[^\s"'<>)]*/gi;
const GENERIC_USER_ONLY_URL_RE =
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s@"'<>\/]+@[^\s"'<>)]*/gi;
const URL_WITH_COLON_AUTH_RE =
  /\b([a-z][a-z0-9+.-]*:\/\/)([^\s"'<>\/?#]+:[^\s"'<>\/?#]*)([^\s"'<>)]*)/gi;
const MALFORMED_SCHEME_CRED_URL_RE =
  /\b(?:https?|postgres(?:ql)?(?:\+[a-z0-9_.-]+)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqps?|ftp|sftp|ws|wss):[^\s:@"'<>\/]+:[^\s@"'<>\/]*@[^\s"'<>)]*/gi;
const SCHEME_RELATIVE_CRED_RE = /\/\/[^@\s"'<>\/]+@(?=[A-Za-z0-9.[-]|$)/g;

// Targeted bounded (max 2 passes) percent-encoded URL and sensitive query-param patterns
const MAX_ENCODED_DECODE_PASSES = 2;
const ENCODED_URL_SINGLE_RE = /\b[a-z][a-z0-9+.-]*%3a%2f%2f[^\s"'<>&#)]*/gi;
const ENCODED_URL_DOUBLE_RE =
  /\b[a-z][a-z0-9+.-]*(?:%3a%2f%2f|%253a%252f%252f)[^\s"'<>&#)]*/gi;
const ENCODED_SENSITIVE_PARAM_SINGLE_RE =
  /(^|[?&;,#\s("':{\[|]|%3f|%26|%23|%3b)((?:%5f|%2d|[a-z0-9_-])+)%3d((?:(?!%26|%23|%3b|%20|%22|%27)[^\s"'<>&#)])+)/gi;
const ENCODED_SENSITIVE_PARAM_DOUBLE_RE =
  /(^|[?&;,#\s("':{\[|]|%3f|%26|%23|%3b|%253f|%2526|%2523|%253b)((?:%5f|%2d|%255f|%252d|[a-z0-9_-])+)(?:%3d|%253d)((?:(?!%26|%23|%3b|%20|%22|%27|%2526|%2523|%253b|%2520|%2522|%2527)[^\s"'<>&#)])+)/gi;

// Pass 2: Verifiers and password hashes (matches full and truncated forms)
const SCRAM_VERIFIER_RE = /SCRAM-SHA-256\$[^\s"',)]*/gi;
const ARGON2_HASH_RE = /\$?argon2(?:id|i|d)\$[^\s"',)]*/gi;
const PHC_SCRYPT_HASH_RE = /\$scrypt\$[^\s"',)]*/gi;
const SCRYPT_HASH_RE = /scrypt\$[^\s"',)]*/gi;

// Pass 3: Authorization headers, JWTs, and known API/platform secret token prefixes
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const BASIC_AUTH_RE = /\bBasic\s+[A-Za-z0-9+/=._-]{6,}/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g;
const KNOWN_TOKEN_RE =
  /\b(?:AIza[0-9A-Za-z_-]{20,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|veriq_(?:live|test)_(?:[A-Za-z0-9_-]{12,}|[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{8,})(?:\.[A-Za-z0-9_-]{4,})?)\b/g;

// Pass 4: Boundary-anchored query/conninfo key=value pairs (supports optional whitespace around '=',
// backslash & doubled single-quote escaping, truncated quotes, and escaped spaces),
// narrow structured YAML/HTTP-header key: value fields (high-confidence secret keys only),
// and JSON secret fields (handled by redactJsonSecretFields).
const SENSITIVE_PARAM_RE = new RegExp(
  `(^|[?&;,#\\s("':{\\[|])(?:${SENSITIVE_KEY_NAMES})[ \\t]*=[ \\t]*(?:'(?:''|\\\\.|[^'\\\\]|\\\\$)*(?:'|$)|"(?:\\\\.|[^"\\\\]|\\\\$)*(?:"|$)|(?:\\\\.|[^&#;\\s"')\\]}])+)`,
  'gi'
);
const STRUCTURED_SECRET_KEYS =
  'password|passwd|pwd|secret|consumer[_-]?secret|secret[_-]?hmac[_-]?sha256|hmac[_-]?secret|signing[_-]?secret|api[_-]?key|x-api-key|x_api_key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?key|jwt[_-]?secret|sslpassword';
const YAML_HEADER_SECRET_RE = new RegExp(
  `(^[ \\t]*(?:-[ \\t]+)?|[ \\t]+\\|[ \\t]+|[;,{][ \\t]*)(${STRUCTURED_SECRET_KEYS})[ \\t]*:[ \\t]*(?!\\[REDACTED\\](?:$|\\s|,|;|\\}|\\]))(?:'(?:''|\\\\.|[^'\\\\]|\\\\$)*(?:'|$)|"(?:\\\\.|[^"\\\\]|\\\\$)*(?:"|$)|[^\\s,;}\\]\\r\\n]+)`,
  'gim'
);
const RAW_AUTH_HEADER_RE =
  /(^[ \t]*(?:-[ \t]+)?|[ \t]+\|[ \t]+|[;,{][ \t]*)(authorization)[ \t]*:[ \t]*(?!\[REDACTED\](?:$|\s|,|;|\}|\]))(?!(?:Bearer|Basic)[ \t]+\[REDACTED\])(?:'(?:''|\\.|[^'\\]|\\$)*(?:'|$)|"(?:\\.|[^"\\]|\\$)*(?:"|$)|(?:Token|Digest|ApiKey|Key)[ \t]+[^\s,;\r\n]+|[^\s,;}\]\r\n]+)/gim;
const JSON_SECRET_KEY_OPENER_RE = new RegExp(`"(${SENSITIVE_KEY_NAMES})"\\s*:\\s*`, 'gi');

// Pass 5: Emails and local filesystem paths (incl. any Windows drive letter and file:///C:/ paths)
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const FILESYSTEM_PATH_RE =
  /(?:file:\/\/\/[A-Za-z]:\/[^\s"'`:,)]+|\/app\/applet\/[^\s"'`:,)]*|\/home\/[^\s"'`:,)]+|\/Users\/[^\s"'`:,)]+|\/root\/[^\s"'`:,)]+|[A-Za-z]:\\[^\s"'`:,)]+)/g;

// Pass 6: Neon/cloud hostnames, endpoint IDs, and bare network-error hostnames
const NEON_HOST_RE = /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.neon\.tech(?::\d+)?\b/gi;
const NEON_ENDPOINT_RE = /\bep-[a-z0-9-]{4,}\b/gi;
const CLOUD_HOST_RE =
  /\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:onrender\.com|amazonaws\.com|database\.windows\.net|cloudsql\.goog|supabase\.co|railway\.app)(?::\d+)?\b/gi;
const NETWORK_ERROR_HOST_RE =
  /\b(ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|EHOSTUNREACH|ECONNRESET|connecting to|for host|hostname|server)\s+([`'"]?)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d+))?\2/gi;
const PG_SAFE_SCHEMA_PREFIX_RE = /^(?:public|pg_catalog|information_schema)\./i;
const NUMERIC_VERSION_RE = /^\d+(?:\.\d+)+$/;

// Pass 7: IPv6 (compressed, full 8-group, trailing '::', IPv4-mapped/embedded w/ optional port, zone ID)
// Requires '::' or all 8 groups (or IPv4-mapped/embedded) so timestamps like 06:27:56:123 stay intact,
// and rejects lookbehind ')' / ']' so SQL casts like (x)::ab and (w)::dead stay intact.
const IPV4_OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_ADDR = `${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}`;
const IPV4_EXACT_RE = new RegExp(`^${IPV4_ADDR}$`);
const DOTTED_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const IPV6_BRACKETED_RE =
  /\[(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{0,4}|(?:\d{1,3}\.){3}\d{1,3})(?:%[A-Za-z0-9_.-]+)?\](?::\d+)?/g;
const IPV6_BARE_RE = new RegExp(
  `(?<![A-Za-z0-9:)\\]])(?:` +
    `(?:(?:[0-9a-fA-F]{1,4}:){6}|::(?:[fF]{4}(?::0{1,4})?:)?|(?:[0-9a-fA-F]{1,4}:){1,5}:(?:[0-9a-fA-F]{1,4}:){0,4})${IPV4_ADDR}(?::\\d+)?` +
    `|(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}` +
    `|(?:[0-9a-fA-F]{1,4}:){1,6}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5})?` +
    `|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}|\\/\\d{1,3})` +
    `)(?:%[A-Za-z0-9_.-]+)?(?![A-Za-z0-9:])(?!\\.\\d)`,
  'g'
);
const IPV4_RE = new RegExp(`\\b${IPV4_ADDR}(?::\\d+)?\\b`, 'g');

function safeDecodeParamKey(rawKey: string): string {
  try {
    return decodeURIComponent(rawKey).trim().toLowerCase();
  } catch {
    return rawKey.trim().toLowerCase();
  }
}

function safeToString(value: unknown): string {
  try {
    return typeof value === 'string' ? value : String(value ?? '');
  } catch {
    return '';
  }
}

function safeReadProp(obj: object, key: string | number): unknown {
  try {
    return (obj as Record<string | number, unknown>)[key];
  } catch {
    return undefined;
  }
}

function isValidPort(portStr: string): boolean {
  if (!/^[1-9]\d{0,4}$/.test(portStr)) {
    return false;
  }
  const num = Number(portStr);
  return num >= 1 && num <= 65535;
}

/**
 * Fail-closed check: returns true only when an authority without '@' is unambiguously
 * a host (localhost, IPv4, bracketed IPv6, or dotted domain) with an optional valid port (1–65535).
 * Ambiguous forms like 'syn_user:123456' or 'api.example.invalid:99999' return false.
 */
function isUnambiguousHostPort(authority: string): boolean {
  if (!authority.includes(':')) {
    return true;
  }
  if (authority.startsWith('[')) {
    return true;
  }
  const colonIdx = authority.indexOf(':');
  if (colonIdx !== authority.lastIndexOf(':')) {
    return false;
  }
  const host = authority.slice(0, colonIdx);
  const port = authority.slice(colonIdx + 1);
  const hostIsUnambiguous =
    host.toLowerCase() === 'localhost' ||
    IPV4_EXACT_RE.test(host) ||
    DOTTED_HOST_RE.test(host);
  if (!hostIsUnambiguous) {
    return false;
  }
  return !port || isValidPort(port);
}

function scanQuotedSegment(text: string, startIdx: number, quoteChar: string): number {
  let i = startIdx + 1;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (ch === quoteChar) {
      if (quoteChar === "'" && text[i + 1] === "'") {
        i += 2;
        continue;
      }
      return i + 1;
    }
    i++;
  }
  return text.length;
}

/**
 * Scans and redacts PostgreSQL DSNs (including driver-qualified, quoted query options,
 * truncated forms, and unencoded ')' characters inside passwords) while preserving
 * enclosing diagnostic parentheses such as 'Failed (postgresql://...) retry'.
 */
function redactPostgresDsns(input: string): string {
  PG_DSN_START_RE.lastIndex = 0;
  let result = '';
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = PG_DSN_START_RE.exec(input)) !== null) {
    const start = match.index;
    const afterScheme = start + match[0].length;
    const wrappedByParen = start > 0 && input[start - 1] === '(';

    // Pre-scan token boundary (ignoring whitespace) to locate any '@' before query/path
    let i = afterScheme;
    let openParens = 0;
    let sawAt = false;
    let sawPathOrQuery = false;

    while (i < input.length) {
      const ch = input[i];
      if (ch === '=' && (input[i + 1] === "'" || input[i + 1] === '"')) {
        sawPathOrQuery = true;
        i = scanQuotedSegment(input, i + 1, input[i + 1] ?? "'");
        continue;
      }
      if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '"' || ch === "'" || ch === '<' || ch === '>') {
        break;
      }
      if (ch === '(') {
        openParens++;
        i++;
        continue;
      }
      if (ch === ')') {
        if (openParens > 0) {
          openParens--;
          i++;
          continue;
        }
        // Look ahead to see if '@' appears before the next delimiter (i.e. ')' is inside userinfo/password)
        let hasAtAhead = false;
        if (!sawPathOrQuery) {
          for (let j = i + 1; j < input.length; j++) {
            const look = input[j];
            if (look === ' ' || look === '\t' || look === '\r' || look === '\n' || look === '"' || look === "'" || look === '<' || look === '>') {
              break;
            }
            if (look === '@') {
              hasAtAhead = true;
              break;
            }
          }
        }
        if (hasAtAhead || (!sawAt && !wrappedByParen)) {
          i++;
          continue;
        }
        break;
      }
      if (ch === '@') {
        sawAt = true;
      } else if (ch === '/' || ch === '?' || ch === '#') {
        if (sawAt) {
          sawPathOrQuery = true;
        }
      }
      i++;
    }

    result += input.slice(lastIndex, start);
    result += '[REDACTED_DSN]';
    lastIndex = i;
    PG_DSN_START_RE.lastIndex = i;
  }

  return lastIndex === 0 ? input : result + input.slice(lastIndex);
}

/**
 * Redacts JSON-formatted sensitive fields including arbitrarily nested objects/arrays
 * and truncated JSON values, in a single linear pass with no regex backtracking.
 */
function redactJsonSecretFields(input: string): string {
  JSON_SECRET_KEY_OPENER_RE.lastIndex = 0;
  let result = '';
  let lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = JSON_SECRET_KEY_OPENER_RE.exec(input)) !== null) {
    const start = match.index;
    const key = match[1] ?? '';
    const valStart = start + match[0].length;
    let end = valStart;

    if (valStart < input.length) {
      const first = input[valStart];
      if (first === '"' || first === "'") {
        end = scanQuotedSegment(input, valStart, first);
      } else if (first === '{' || first === '[') {
        const stack: string[] = [first === '{' ? '}' : ']'];
        let i = valStart + 1;
        while (i < input.length && stack.length > 0) {
          const ch = input[i];
          if (ch === '"' || ch === "'") {
            i = scanQuotedSegment(input, i, ch);
            continue;
          }
          if (ch === '{') {
            stack.push('}');
          } else if (ch === '[') {
            stack.push(']');
          } else if (ch === '}' || ch === ']') {
            if (stack[stack.length - 1] === ch) {
              stack.pop();
            }
          }
          i++;
        }
        end = i;
      } else {
        let i = valStart;
        while (i < input.length) {
          const ch = input[i];
          if (ch === ',' || ch === '}' || ch === ']' || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
            break;
          }
          i++;
        }
        end = i;
      }
    }

    result += input.slice(lastIndex, start);
    result += `"${key}":"[REDACTED]"`;
    lastIndex = end;
    JSON_SECRET_KEY_OPENER_RE.lastIndex = end;
  }

  return lastIndex === 0 ? input : result + input.slice(lastIndex);
}

function decodeParamKeyBounded(rawKey: string, maxPasses: number): string {
  let current = rawKey;
  for (let i = 0; i < maxPasses; i++) {
    const next = safeDecodeValue(current);
    if (next === null) {
      break;
    }
    current = next;
  }
  return current.trim().toLowerCase();
}

/**
 * Targeted, strictly bounded percent-encoding redaction (maximum 2 decode passes total).
 * Decodes only tokens carrying explicit encoded URL (%3A%2F%2F / %253A%252F%252F) or
 * assignment (%3D / %253D) markers; 3+ layer encoding is never decoded.
 * Harmless encoded parameters and ordinary text remain unchanged.
 */
function redactPercentEncodedUrlsAndParams(input: string, maxPasses: number): string {
  if (maxPasses <= 0 || !input.includes('%')) {
    return input;
  }

  const urlRe = maxPasses >= 2 ? ENCODED_URL_DOUBLE_RE : ENCODED_URL_SINGLE_RE;
  let out = input.replace(urlRe, (encodedUrl) => {
    const decoded = safeDecodeValue(encodedUrl);
    if (decoded === null) {
      return encodedUrl;
    }
    const redacted = redactSensitiveTextCore(decoded, {
      stripStacks: false,
      maxEncodedPasses: maxPasses - 1,
    });
    return redacted !== decoded ? redacted : encodedUrl;
  });

  const paramRe =
    maxPasses >= 2 ? ENCODED_SENSITIVE_PARAM_DOUBLE_RE : ENCODED_SENSITIVE_PARAM_SINGLE_RE;
  out = out.replace(paramRe, (match, sep: string, rawKey: string) => {
    const normalizedKey = decodeParamKeyBounded(rawKey, maxPasses);
    if (URL_SENSITIVE_PARAM_KEYS.has(normalizedKey)) {
      return `${sep}[REDACTED_PARAM]`;
    }
    return match;
  });

  return out;
}

function redactHostAndIpOnly(input: string): string {
  return input
    .replace(NEON_HOST_RE, '[REDACTED_HOST]')
    .replace(NEON_ENDPOINT_RE, '[REDACTED_ENDPOINT]')
    .replace(CLOUD_HOST_RE, '[REDACTED_HOST]')
    .replace(IPV6_BRACKETED_RE, '[REDACTED_IP]')
    .replace(IPV6_BARE_RE, '[REDACTED_IP]')
    .replace(IPV4_RE, '[REDACTED_IP]');
}

/**
 * Removes V8/JavaScript stack-frame lines and embedded frame references while
 * preserving ordinary error descriptions, timestamps, SQLSTATEs, and prose.
 */
export function stripStackTraces(input: string): string {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  let out = input.replace(STACK_FRAME_LINE_RE, '');
  out = out.replace(EMBEDDED_STACK_FRAME_RE, '');
  out = out.replace(/[ \t]+\n/g, '\n');
  out = out.replace(/\n{3,}/g, '\n\n');
  return out.replace(/\n+$/g, '');
}

interface InternalRedactionOptions extends RedactionOptions {
  maxEncodedPasses?: number;
}

function redactSensitiveTextCore(input: string, options?: InternalRedactionOptions): string {
  let out = safeToString(input);
  if (out.length === 0) {
    return '';
  }

  if (options?.stripStacks !== false) {
    out = stripStackTraces(out);
  }

  // Pass 1: PostgreSQL DSNs (paren-safe scanner) and credentialed/ambiguous/malformed URLs
  out = redactPostgresDsns(out);
  out = out
    .replace(GENERIC_CRED_URL_RE, '[REDACTED_URL_CREDS]')
    .replace(GENERIC_EMPTY_USER_URL_RE, '[REDACTED_URL_CREDS]')
    .replace(GENERIC_USER_ONLY_URL_RE, '[REDACTED_URL_CREDS]')
    .replace(URL_WITH_COLON_AUTH_RE, (match, scheme: string, authority: string, rest: string) => {
      // Preserve outer closing ')' on unambiguous parenthesized host:port) URLs without '@'
      if (!authority.includes('@') && authority.endsWith(')')) {
        const trimmedAuth = authority.replace(/\)+$/, '');
        const trailingParens = authority.slice(trimmedAuth.length);
        if (isUnambiguousHostPort(trimmedAuth)) {
          return `${scheme}${trimmedAuth}${trailingParens}${rest}`;
        }
      }
      return isUnambiguousHostPort(authority) ? match : '[REDACTED_URL_CREDS]';
    })
    .replace(MALFORMED_SCHEME_CRED_URL_RE, '[REDACTED_URL_CREDS]')
    .replace(SCHEME_RELATIVE_CRED_RE, '//***@');

  // Pass 1b: Bounded (max 2 passes) targeted percent-encoded nested URLs & sensitive query params
  const maxEncodedPasses = Math.min(
    MAX_ENCODED_DECODE_PASSES,
    Math.max(0, options?.maxEncodedPasses ?? MAX_ENCODED_DECODE_PASSES)
  );
  if (maxEncodedPasses > 0 && out.includes('%')) {
    out = redactPercentEncodedUrlsAndParams(out, maxEncodedPasses);
  }

  // Pass 2: Verifiers and password hashes
  out = out
    .replace(SCRAM_VERIFIER_RE, '[REDACTED_SCRAM_VERIFIER]')
    .replace(ARGON2_HASH_RE, '[REDACTED_HASH]')
    .replace(PHC_SCRYPT_HASH_RE, '[REDACTED_HASH]')
    .replace(SCRYPT_HASH_RE, '[REDACTED_HASH]');

  // Pass 3: Authorization headers, JWTs, and secret tokens
  out = out
    .replace(BEARER_RE, 'Bearer [REDACTED]')
    .replace(BASIC_AUTH_RE, 'Basic [REDACTED]')
    .replace(JWT_RE, '[REDACTED_JWT]')
    .replace(KNOWN_TOKEN_RE, '[REDACTED_KEY]');

  // Pass 4: Sensitive query/conninfo parameters, narrow YAML/header secrets, and nested/truncated JSON secret fields
  out = out
    .replace(SENSITIVE_PARAM_RE, '$1[REDACTED_PARAM]')
    .replace(YAML_HEADER_SECRET_RE, '$1$2: [REDACTED]')
    .replace(RAW_AUTH_HEADER_RE, '$1$2: [REDACTED]');
  out = redactJsonSecretFields(out);

  // Pass 5: Email addresses and local filesystem paths
  out = out
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(FILESYSTEM_PATH_RE, '[INTERNAL_PATH]');

  // Pass 6: Cloud/Neon hostnames, endpoint IDs, and bare network-error hostnames
  out = out
    .replace(NEON_HOST_RE, '[REDACTED_HOST]')
    .replace(NEON_ENDPOINT_RE, '[REDACTED_ENDPOINT]')
    .replace(CLOUD_HOST_RE, '[REDACTED_HOST]')
    .replace(
      NETWORK_ERROR_HOST_RE,
      (match, label: string, quote: string, host: string, port?: string) => {
        if (PG_SAFE_SCHEMA_PREFIX_RE.test(host) || NUMERIC_VERSION_RE.test(host)) {
          return match;
        }
        return `${label} ${quote}[REDACTED_HOST]${port ? `:${port}` : ''}${quote}`;
      }
    );

  // Pass 7: IPv6 then IPv4
  out = out
    .replace(IPV6_BRACKETED_RE, '[REDACTED_IP]')
    .replace(IPV6_BARE_RE, '[REDACTED_IP]')
    .replace(IPV4_RE, '[REDACTED_IP]');

  if (options?.maxLength && options.maxLength > 0 && out.length > options.maxLength) {
    return out.slice(0, options.maxLength);
  }

  return out;
}

/**
 * Central canonical secret redactor. Applies ordered passes:
 * 0) Stack frames (unless stripStacks: false)
 * 1) PostgreSQL DSNs (incl. driver-qualified/truncated/encoded/unencoded ')'), credentialed/ambiguous/malformed URLs,
 *    and targeted single-pass percent-encoded nested URLs/parameters
 * 2) SCRAM-SHA-256 verifiers and scrypt hashes
 * 3) Bearer/Basic headers, JWTs, and known API/platform tokens
 * 4) Boundary-anchored conninfo/query parameters and nested/truncated JSON secret fields
 * 5) Email addresses and local filesystem paths
 * 6) Cloud/Neon hostnames, endpoint IDs, and bare network-error hostnames
 * 7) IPv6 and IPv4 addresses
 */
export function redactSensitiveText(input: string, options?: RedactionOptions): string {
  return redactSensitiveTextCore(input, options);
}

/**
 * Safely converts an unknown error (including Error, nested Error.cause,
 * AggregateError, circular references, or malformed objects) into a single
 * redacted diagnostic string. Raw stack traces are never included by default.
 */
export function sanitizeError(err: unknown, options?: SanitizeErrorOptions): string {
  const maxLength = options?.maxLength ?? 600;
  const includeStack = options?.includeStack === true;
  const maxDepth = Math.max(1, options?.maxDepth ?? 4);
  const maxAggregateErrors = Math.max(0, options?.maxAggregateErrors ?? 4);

  const seen = new WeakSet<object>();
  const parts: string[] = [];

  const visit = (current: unknown, depth: number, label: string): void => {
    if (current === undefined || current === null || depth >= maxDepth) {
      return;
    }

    if (typeof current !== 'object') {
      parts.push(`${label}${String(current)}`);
      return;
    }

    if (seen.has(current)) {
      parts.push('[circular cause omitted]');
      return;
    }
    seen.add(current);

    const rawName = safeReadProp(current, 'name');
    const rawCode = safeReadProp(current, 'code');
    const rawMessage = safeReadProp(current, 'message');
    const rawErrors = safeReadProp(current, 'errors');
    const rawCause = safeReadProp(current, 'cause');

    const nameStr = typeof rawName === 'string' && rawName && rawName !== 'Error' ? rawName : '';
    const codeStr =
      typeof rawCode === 'string' && rawCode
        ? `[${rawCode}]`
        : typeof rawCode === 'number' && Number.isFinite(rawCode)
          ? `[${rawCode}]`
          : '';
    const isAggregate = Array.isArray(rawErrors);
    const msgStr =
      typeof rawMessage === 'string' && rawMessage.length > 0
        ? rawMessage
        : isAggregate
          ? 'Aggregate error'
          : 'Unknown error';

    const prefix = [nameStr, codeStr].filter(Boolean).join(' ');
    parts.push(`${label}${prefix ? `${prefix} ` : ''}${msgStr}`);

    if (includeStack) {
      const rawStack = safeReadProp(current, 'stack');
      if (typeof rawStack === 'string' && rawStack.length > 0) {
        parts.push(`stack: ${rawStack}`);
      }
    }

    if (isAggregate) {
      const list = rawErrors as unknown[];
      const limit = Math.min(list.length, Math.max(0, maxAggregateErrors));
      for (let i = 0; i < limit; i++) {
        visit(safeReadProp(list, i), depth + 1, `error[${i}]: `);
      }
      if (list.length > limit) {
        parts.push(`[${list.length - limit} more error(s) omitted]`);
      }
    }

    if (rawCause !== undefined && rawCause !== null) {
      visit(rawCause, depth + 1, 'cause: ');
    }
  };

  try {
    visit(err, 0, '');
  } catch {
    return 'Unknown error';
  }

  const opts: RedactionOptions = { stripStacks: !includeStack };
  if (maxLength > 0) {
    opts.maxLength = maxLength;
  }
  return redactSensitiveText(parts.join(' | ') || 'Unknown error', opts);
}

function safeDecodeValue(raw: string): string | null {
  if (!raw.includes('%')) {
    return null;
  }
  try {
    const decoded = decodeURIComponent(raw);
    return decoded !== raw ? decoded : null;
  } catch {
    return null;
  }
}

function redactQueryStringForLog(query: string): string {
  if (!query) {
    return '';
  }

  return query
    .split('&')
    .map((segment) => {
      if (!segment) {
        return segment;
      }
      const eqIdx = segment.indexOf('=');
      if (eqIdx === -1) {
        return redactSensitiveText(segment);
      }
      const rawKey = segment.slice(0, eqIdx);
      const rawValue = segment.slice(eqIdx + 1);
      const normalizedKey = safeDecodeParamKey(rawKey);
      if (URL_SENSITIVE_PARAM_KEYS.has(normalizedKey)) {
        return `${rawKey}=[REDACTED]`;
      }
      const decodedValue = safeDecodeValue(rawValue);
      if (decodedValue !== null) {
        // One pass already decoded above; cap inner pass at MAX_ENCODED_DECODE_PASSES - 1 (total <= 2)
        const redactedDecoded = redactSensitiveTextCore(decodedValue, {
          stripStacks: false,
          maxEncodedPasses: MAX_ENCODED_DECODE_PASSES - 1,
        });
        if (redactedDecoded !== decodedValue) {
          return `${rawKey}=${redactedDecoded}`;
        }
      }
      return `${rawKey}=${redactSensitiveTextCore(rawValue, { stripStacks: false, maxEncodedPasses: MAX_ENCODED_DECODE_PASSES })}`;
    })
    .join('&');
}

/**
 * Redacts credentials, sensitive query parameter values, cloud/Neon hosts,
 * and IP literals from URLs while preserving safe URL structure, ordinary
 * public hostnames, and harmless query parameters (e.g. ?q=climate).
 * Never throws on malformed or truncated inputs.
 */
export function redactUrlForLog(rawUrl: string): string {
  if (typeof rawUrl !== 'string') {
    return '';
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return '';
  }

  // Always fully redact PostgreSQL DSNs (including driver-qualified and truncated forms)
  if (/^(?:postgresql|postgres)(?:\+[a-z0-9_.-]+)?:\/\//i.test(trimmed)) {
    return '[REDACTED_DSN]';
  }

  const schemeMatch = trimmed.match(/^([a-z][a-z0-9+.-]*:\/\/)/i);
  const isProtocolRelative = !schemeMatch && trimmed.startsWith('//');
  const isRelativePath = !schemeMatch && !isProtocolRelative && trimmed.startsWith('/');

  if (!schemeMatch && !isProtocolRelative && !isRelativePath) {
    return redactSensitiveText(trimmed);
  }

  let prefix = '';
  let rest = trimmed;

  if (schemeMatch || isProtocolRelative) {
    const scheme = schemeMatch ? (schemeMatch[1] ?? schemeMatch[0]) : '//';
    let afterScheme = trimmed.slice(scheme.length);
    let extraSlashes = '';
    // Handle malformed triple+ slashes (e.g. ///user:pass@host or https:///user:pass@host)
    if (afterScheme.startsWith('/')) {
      const nonSlashIdx = afterScheme.search(/[^/]/);
      const slashPrefix = nonSlashIdx === -1 ? afterScheme : afterScheme.slice(0, nonSlashIdx);
      const candidateRest = nonSlashIdx === -1 ? '' : afterScheme.slice(nonSlashIdx);
      const candidateAuthEnd = candidateRest.search(/[/?#]/);
      const candidateAuth =
        candidateAuthEnd === -1 ? candidateRest : candidateRest.slice(0, candidateAuthEnd);
      if (candidateAuth.includes('@')) {
        extraSlashes = slashPrefix;
        afterScheme = candidateRest;
      }
    }
    const authorityEndMatch = afterScheme.match(/[/?#]/);
    const authorityEnd = authorityEndMatch ? (authorityEndMatch.index ?? afterScheme.length) : afterScheme.length;
    let authority = afterScheme.slice(0, authorityEnd);
    rest = afterScheme.slice(authorityEnd);

    const atIdx = authority.lastIndexOf('@');
    if (atIdx !== -1) {
      authority = `***@${authority.slice(atIdx + 1)}`;
    } else if (!isUnambiguousHostPort(authority)) {
      // Truncated or ambiguous credentialed URL (e.g. https://user:partial_pass or https://user:123456)
      return '[REDACTED_URL_CREDS]';
    }
    authority = redactHostAndIpOnly(authority);
    prefix = `${scheme}${extraSlashes}${authority}`;
  }

  let fragment = '';
  const hashIdx = rest.indexOf('#');
  if (hashIdx !== -1) {
    fragment = `#${redactSensitiveText(rest.slice(hashIdx + 1))}`;
    rest = rest.slice(0, hashIdx);
  }

  let query = '';
  const queryIdx = rest.indexOf('?');
  if (queryIdx !== -1) {
    query = `?${redactQueryStringForLog(rest.slice(queryIdx + 1))}`;
    rest = rest.slice(0, queryIdx);
  }

  const safePath = redactSensitiveText(rest);
  return `${prefix}${safePath}${query}${fragment}`;
}
