import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as redactionModule from '../server/redaction.js';
import {
  redactSensitiveText,
  redactUrlForLog,
  sanitizeError,
  stripStackTraces,
  type RedactionOptions,
  type SanitizeErrorOptions,
} from '../server/redaction.js';

// Synthetic credentials constructed dynamically so no literal key-like strings appear in source.
const SYN_GOOGLE_KEY = ['AIza', 'SyFakeValidationKey00000000012345'].join('');
const SYN_SK_KEY = ['sk-proj-', 'FakeValidationToken000000000012345'].join('');
const SYN_GH_KEY = ['ghp_', 'FakeValidationToken000000000012345'].join('');
const SYN_JWT = [
  'eyJhbGciOiJIUzI1NiJ9',
  'eyJzdWIiOiJzeW5fdXNlciJ9',
  'SynSigValue123456',
].join('.');
const SYN_SCRAM = ['SCRAM-SHA-256$', '4096:c3luX3NhbHQ=$', 'c3luX3N0b3JlZA==:c3luX3NlcnZlcg=='].join('');
const SYN_SCRYPT = ['scrypt$', '11223344$', '55667788'].join('');
const SYN_BASIC = 'dXNlcjpzeW5fcGFzczEyMw==';

describe('server/redaction — contract and backward compatibility', () => {
  it('exports the expected public functions and accepts compatible option shapes', () => {
    assert.deepEqual(Object.keys(redactionModule).sort(), [
      'redactSensitiveText',
      'redactUrlForLog',
      'sanitizeError',
      'stripStackTraces',
    ]);

    const redactOpts: RedactionOptions = { stripStacks: false, maxLength: 100 };
    const sanitizeOpts: SanitizeErrorOptions = {
      maxLength: 200,
      includeStack: false,
      maxDepth: 3,
      maxAggregateErrors: 2,
    };

    assert.equal(typeof redactSensitiveText('ok'), 'string');
    assert.equal(typeof redactSensitiveText('ok', redactOpts), 'string');
    assert.equal(typeof redactUrlForLog('https://example.invalid'), 'string');
    assert.equal(typeof sanitizeError(new Error('ok')), 'string');
    assert.equal(typeof sanitizeError(new Error('ok'), sanitizeOpts), 'string');
    assert.equal(typeof stripStackTraces('ok'), 'string');
  });

  it('safely handles empty, nullish, symbol, and throwing toString inputs', () => {
    assert.equal(redactSensitiveText(''), '');
    assert.equal(redactSensitiveText(null as unknown as string), '');
    assert.equal(redactSensitiveText(undefined as unknown as string), '');
    assert.equal(redactUrlForLog(''), '');
    assert.equal(redactUrlForLog('   '), '');
    assert.equal(redactUrlForLog(null as unknown as string), '');
    assert.equal(stripStackTraces(''), '');
    assert.equal(stripStackTraces(null as unknown as string), '');
    assert.equal(sanitizeError(null), 'Unknown error');
    assert.equal(sanitizeError(undefined), 'Unknown error');
    assert.equal(sanitizeError(Symbol('syn_sym')), 'Symbol(syn_sym)');
    assert.equal(
      redactSensitiveText({
        toString() {
          throw new Error('toString boom');
        },
      } as unknown as string),
      ''
    );
  });
});

describe('server/redaction — sensitive structured fields (YAML / headers)', () => {
  it('redacts supported high-confidence YAML and header-style secret fields idempotently', () => {
    const cases: Array<[string, string, string[]]> = [
      ['password: synYamlPass123', 'password: [REDACTED]', ['synYamlPass123']],
      ['  passwd: synPasswd123', '  passwd: [REDACTED]', ['synPasswd123']],
      ['pwd: "syn quoted pwd"', 'pwd: [REDACTED]', ['syn quoted pwd']],
      ["  - secret: 'syn spaced secret'", '  - secret: [REDACTED]', ['syn spaced secret']],
      ['api_key: syn_yaml_key_456', 'api_key: [REDACTED]', ['syn_yaml_key_456']],
      ['api-key: syn-dash-key-789', 'api-key: [REDACTED]', ['syn-dash-key-789']],
      ['x-api-key: synHeaderKey123', 'x-api-key: [REDACTED]', ['synHeaderKey123']],
      ['client_secret: synCliSec', 'client_secret: [REDACTED]', ['synCliSec']],
      ['client-secret: synCliDashSec', 'client-secret: [REDACTED]', ['synCliDashSec']],
      ['access_token: synAccTok', 'access_token: [REDACTED]', ['synAccTok']],
      ['refresh_token: synRefTok', 'refresh_token: [REDACTED]', ['synRefTok']],
      ['auth_token: synAuthTok', 'auth_token: [REDACTED]', ['synAuthTok']],
      ['private_key: synPrivKey', 'private_key: [REDACTED]', ['synPrivKey']],
      ['jwt_secret: synJwtSec', 'jwt_secret: [REDACTED]', ['synJwtSec']],
      ['sslpassword: synSslPass', 'sslpassword: [REDACTED]', ['synSslPass']],
      ['err | password: synPipePass', 'err | password: [REDACTED]', ['synPipePass']],
    ];

    for (const [input, expected, forbidden] of cases) {
      const once = redactSensitiveText(input);
      assert.equal(once, expected, `unexpected output for ${input}`);
      for (const secret of forbidden) {
        assert.equal(once.includes(secret), false, `leaked ${secret}`);
      }
      assert.equal(redactSensitiveText(once), once, `not idempotent for ${input}`);
    }
  });

  it('redacts raw Authorization, custom auth schemes, Bearer, and Basic idempotently', () => {
    const raw = redactSensitiveText('Authorization: synRawToken123');
    assert.equal(raw, 'Authorization: [REDACTED]');
    assert.equal(redactSensitiveText(raw), raw);

    const custom = redactSensitiveText('Authorization: Token synCustomTok123');
    assert.equal(custom, 'Authorization: [REDACTED]');
    assert.equal(redactSensitiveText(custom), custom);

    const bearer = redactSensitiveText(`Authorization: Bearer ${SYN_JWT}`);
    assert.equal(bearer, 'Authorization: Bearer [REDACTED]');
    assert.equal(redactSensitiveText(bearer), bearer);

    const basic = redactSensitiveText(`Authorization: Basic ${SYN_BASIC}`);
    assert.equal(basic, 'Authorization: Basic [REDACTED]');
    assert.equal(redactSensitiveText(basic), basic);
  });

  it('redacts quoted, escaped, and multiline YAML structures without altering harmless keys', () => {
    const yaml = [
      'config:',
      "  password: 'syn''quoted''pass'",
      '  api_key: "syn \\"dq\\" key"',
      '  - client_secret: synListSecret',
      '  host: db.internal.example',
    ].join('\n');

    const cleaned = redactSensitiveText(yaml);
    assert.equal(
      cleaned,
      [
        'config:',
        '  password: [REDACTED]',
        '  api_key: [REDACTED]',
        '  - client_secret: [REDACTED]',
        '  host: db.internal.example',
      ].join('\n')
    );
    assert.equal(redactSensitiveText(cleaned), cleaned);
  });

  it('preserves ordinary prose, harmless key/value descriptions, and SQLSTATE diagnostics', () => {
    const preserved = [
      'The key: value pair is missing',
      'host: unreachable',
      'user: not found',
      'connecting to database failed',
      'The password: check failed validation',
      'PostgreSQL 18.7 SQLSTATE 42501 on public.schema_migrations at 2026-12-19T06:27:56.123Z',
    ];

    for (const line of preserved) {
      assert.equal(redactSensitiveText(line), line, `expected preservation of: ${line}`);
    }
  });
});

describe('server/redaction — bounded percent-encoding depth and parity', () => {
  it('redacts single- and double-layer encoded URLs and sensitive params with parity', () => {
    const cases: Array<[string, string, string[]]> = [
      [
        'https://api.example.invalid/cb?next=https%3A%2F%2Fother.example.invalid%3Fapi_key%3Dsyn_l1&q=climate',
        'https://api.example.invalid/cb?next=https://other.example.invalid?[REDACTED_PARAM]&q=climate',
        ['syn_l1'],
      ],
      [
        'https://api.example.invalid/cb?next=https%253A%252F%252Fother.example.invalid%253Fapi_key%253Dsyn_l2&q=climate',
        'https://api.example.invalid/cb?next=https://other.example.invalid?[REDACTED_PARAM]&q=climate',
        ['syn_l2'],
      ],
      [
        'https://api.example.invalid/cb?next=postgresql%3A%2F%2Fsyn_u%3Asyn_p%40db.example.invalid%2Fappdb&q=climate',
        'https://api.example.invalid/cb?next=[REDACTED_DSN]&q=climate',
        ['syn_u', 'syn_p'],
      ],
      [
        'https://api.example.invalid/cb?next=https%3A%2F%2Fsyn_u%3Asyn_p%40other.example.invalid%2Fpath&q=climate',
        'https://api.example.invalid/cb?next=[REDACTED_URL_CREDS]&q=climate',
        ['syn_u', 'syn_p'],
      ],
      ['api%5Fkey%3Dsyn_u_key&page=2', '[REDACTED_PARAM]&page=2', ['syn_u_key']],
      ['token%3Dsyn_tok_123%26page%3D2', '[REDACTED_PARAM]%26page%3D2', ['syn_tok_123']],
      ['api_key%253Dsyn_denc_param%2526page%253D2', '[REDACTED_PARAM]%2526page%253D2', ['syn_denc_param']],
      ['api%255Fkey%253Dsyn_dk&page=2', '[REDACTED_PARAM]&page=2', ['syn_dk']],
    ];

    for (const [input, expected, forbidden] of cases) {
      const textOut = redactSensitiveText(input);
      const urlOut = redactUrlForLog(input);
      assert.equal(textOut, expected, `redactSensitiveText mismatch for ${input}`);
      assert.equal(urlOut, expected, `redactUrlForLog mismatch for ${input}`);
      for (const secret of forbidden) {
        assert.equal(textOut.includes(secret), false);
        assert.equal(urlOut.includes(secret), false);
      }
    }
  });

  it('preserves harmless encoded search parameters and ordinary percent text', () => {
    const harmless = [
      'https://api.example.invalid/cb?next=https%3A%2F%2Fother.example.invalid%2Fsearch%3Fq%3Dclimate&page=2',
      'search?q%3Dclimate%26page%3D2',
      'search?q%253Dclimate%2526page%253D2',
      'Disk usage is 95% complete and 20%20remaining',
    ];

    for (const input of harmless) {
      assert.equal(redactSensitiveText(input), input);
      assert.equal(redactUrlForLog(input), input);
    }
  });

  it('does not decode three-or-more-layer percent-encoded secrets in either function', () => {
    const tripleUrl =
      'https://api.example.invalid/cb?next=https%25253A%25252F%25252Fother.example.invalid%25253Fapi_key%25253Dsyn_l3&q=ok';
    const tripleParam = 'api_key%25253Dsyn_tenc_param';

    assert.equal(redactSensitiveText(tripleUrl), tripleUrl);
    assert.equal(redactUrlForLog(tripleUrl), tripleUrl);
    assert.equal(redactSensitiveText(tripleParam), tripleParam);
    assert.equal(redactUrlForLog(tripleParam), tripleParam);
  });
});

describe('server/redaction — URL and PostgreSQL DSN boundaries', () => {
  it('preserves outer closing parentheses on unambiguous host:port URLs', () => {
    assert.equal(
      redactSensitiveText('See (https://www.example.invalid:443) now'),
      'See (https://www.example.invalid:443) now'
    );
    assert.equal(
      redactSensitiveText('See (http://localhost:3000) now'),
      'See (http://localhost:3000) now'
    );
    assert.equal(
      redactSensitiveText('See (https://www.example.invalid:443/search?q=1) now'),
      'See (https://www.example.invalid:443/search?q=1) now'
    );
    assert.equal(
      redactSensitiveText('See (http://127.0.0.1:3000) now'),
      'See (http://[REDACTED_IP]) now'
    );
  });

  it('redacts credentialed, malformed, and truncated URLs including ) in passwords', () => {
    const textCases: Array<[string, string, string[]]> = [
      ['https://syn_user:abc)def@api.example.invalid/v1', '[REDACTED_URL_CREDS]', ['syn_user', 'abc)def']],
      [
        'Fetch failed (https://syn_user:abc)def@api.example.invalid/v1) retry',
        'Fetch failed ([REDACTED_URL_CREDS]) retry',
        ['syn_user', 'abc)def'],
      ],
      ['https://:abc)def@api.example.invalid/v1', '[REDACTED_URL_CREDS]', ['abc)def']],
      ['https://syn_user:partial_pass', '[REDACTED_URL_CREDS]', ['syn_user', 'partial_pass']],
      ['https://syn_user:123456', '[REDACTED_URL_CREDS]', ['syn_user', '123456']],
      ['https://syn_user:123456)', '[REDACTED_URL_CREDS]', ['syn_user', '123456']],
      ['https://syn_user:4432', '[REDACTED_URL_CREDS]', ['syn_user', '4432']],
      ['https://syn_user:00443', '[REDACTED_URL_CREDS]', ['syn_user', '00443']],
      ['https://api.example.invalid:99999', '[REDACTED_URL_CREDS]', ['99999']],
      ['https://syn_user:pass:extra', '[REDACTED_URL_CREDS]', ['syn_user', 'pass:extra']],
      ['https://syn_user:syn_pass@', '[REDACTED_URL_CREDS]', ['syn_user', 'syn_pass']],
      ['https:syn_user:syn_pass@api.example.invalid/path', '[REDACTED_URL_CREDS]', ['syn_user', 'syn_pass']],
    ];

    for (const [input, expected, forbidden] of textCases) {
      const cleaned = redactSensitiveText(input);
      assert.equal(cleaned, expected, `unexpected result for ${input}`);
      for (const secret of forbidden) {
        assert.equal(cleaned.includes(secret), false, `leaked ${secret}`);
      }
    }

    assert.equal(redactUrlForLog('https://syn_user:123456'), '[REDACTED_URL_CREDS]');
    assert.equal(redactUrlForLog('https://syn_user:abc)def@api.example.invalid/v1'), 'https://***@api.example.invalid/v1');
    assert.equal(redactUrlForLog('///syn_user:syn_pass@api.example.invalid/path'), '///***@api.example.invalid/path');
    assert.equal(redactUrlForLog('https:///syn_user:syn_pass@api.example.invalid/path'), 'https:///***@api.example.invalid/path');
    assert.equal(redactUrlForLog('//syn_user:123456'), '[REDACTED_URL_CREDS]');
    assert.equal(redactSensitiveText('// note:123 check line 4'), '// note:123 check line 4');
    assert.equal(redactSensitiveText('//syn_user:syn_pass@cdn.example.invalid/a'), '//***@cdn.example.invalid/a');
    assert.equal(redactUrlForLog('https://api.example.invalid/cb#access_token=frag_tok'), 'https://api.example.invalid/cb#[REDACTED_PARAM]');
    assert.equal(redactUrlForLog('https://api.example.invalid/users/alice@example.invalid/info'), 'https://api.example.invalid/users/[REDACTED_EMAIL]/info');
  });

  it('redacts PostgreSQL DSNs containing ) in passwords, driver prefixes, and quoted options while preserving prose', () => {
    const cases: Array<[string, string, string[]]> = [
      ['postgresql://syn_user:abc)def@db.example.invalid/appdb', '[REDACTED_DSN]', ['syn_user', 'abc', 'def']],
      [
        'Failed (postgresql://syn_user:abc)def@db.example.invalid/appdb) retry',
        'Failed ([REDACTED_DSN]) retry',
        ['syn_user', 'abc', 'def'],
      ],
      [
        'Failed (postgresql://syn_user:syn_pass@db.example.invalid/appdb) retry',
        'Failed ([REDACTED_DSN]) retry',
        ['syn_user', 'syn_pass'],
      ],
      ['postgresql://syn_user:p(a)s@db.example.invalid/appdb', '[REDACTED_DSN]', ['syn_user', 'p(a)s']],
      ['postgresql://syn_user:a)b)c@db.example.invalid/appdb?sslmode=require', '[REDACTED_DSN]', ['syn_user', 'sslmode']],
      ['postgresql://syn_user:syn_pass@db.example.invalid/appdb)', '[REDACTED_DSN])', ['syn_user', 'syn_pass']],
      ['postgresql://syn_user:abc)def', '[REDACTED_DSN]', ['syn_user', 'abc', 'def']],
      ['Failed (postgresql://syn_user:partial) retry', 'Failed ([REDACTED_DSN]) retry', ['syn_user', 'partial']],
      [
        "postgresql://syn_user:syn_pass@db.example.invalid/appdb?sslmode=require&options='-c endpoint=ep-abc-1234 -c secret_opt=val999'",
        '[REDACTED_DSN]',
        ['ep-abc-1234', 'val999'],
      ],
      ['postgresql+psycopg://syn_user:partial_sec', '[REDACTED_DSN]', ['syn_user', 'partial_sec']],
      ['POSTGRESQL://syn_user:syn_pass@[2001:db8::10]:5432/appdb', '[REDACTED_DSN]', ['syn_user', '2001:db8::10']],
    ];

    for (const [input, expected, forbidden] of cases) {
      const cleaned = redactSensitiveText(input);
      assert.equal(cleaned, expected, `unexpected DSN output for ${input}`);
      for (const secret of forbidden) {
        assert.equal(cleaned.includes(secret), false, `leaked ${secret}`);
      }
    }

    assert.equal(redactUrlForLog('postgresql+psycopg://syn_user:partial_sec'), '[REDACTED_DSN]');
  });
});

describe('server/redaction — existing protection regressions', () => {
  it('redacts IPv4, IPv6 (incl. mapped, NAT64, zone IDs, quoted ::1) while preserving timestamps and casts', () => {
    assert.equal(redactSensitiveText('connect ECONNREFUSED 203.0.113.42:5432'), 'connect ECONNREFUSED [REDACTED_IP]');
    assert.equal(redactSensitiveText('version 300.1.2.3 released'), 'version 300.1.2.3 released');
    assert.equal(redactSensitiveText('peer 2001:0db8:85a3:0000:0000:8a2e:0370:7334 dropped'), 'peer [REDACTED_IP] dropped');
    assert.equal(redactSensitiveText('dial tcp 2001:db8:85a3::8a2e:370:7334 failed'), 'dial tcp [REDACTED_IP] failed');
    assert.equal(redactSensitiveText('net 2001:db8:: unreachable'), 'net [REDACTED_IP] unreachable');
    assert.equal(redactSensitiveText('host ::1 refused'), 'host [REDACTED_IP] refused');
    assert.equal(redactSensitiveText("peer '::1' refused"), "peer '[REDACTED_IP]' refused");
    assert.equal(redactSensitiveText('allow ::/0 denied'), 'allow [REDACTED_IP] denied');
    assert.equal(redactSensitiveText('peer ::ffff:203.0.113.42:5432'), 'peer [REDACTED_IP]');
    assert.equal(redactSensitiveText('peer ::ffff:0:203.0.113.42:5432'), 'peer [REDACTED_IP]');
    assert.equal(redactSensitiveText('peer 64:ff9b::192.0.2.33:5432'), 'peer [REDACTED_IP]');
    assert.equal(redactSensitiveText('connect fe80::1%eth0 and fe80::1%25eth0 failed'), 'connect [REDACTED_IP] and [REDACTED_IP] failed');
    assert.equal(redactSensitiveText('connect [2001:db8::1]:5432 refused'), 'connect [REDACTED_IP] refused');
    assert.equal(redactSensitiveText('Host was 2001:db8::1.'), 'Host was [REDACTED_IP].');

    // Preservation of timestamps, SQL casts, namespaces, and non-IP hex tokens
    assert.equal(redactSensitiveText('2026-12-19 06:27:56:123 error'), '2026-12-19 06:27:56:123 error');
    assert.equal(redactSensitiveText('Failed at 2026-12-19T06:27:56.123Z'), 'Failed at 2026-12-19T06:27:56.123Z');
    assert.equal(
      redactSensitiveText("SELECT val::text, (x)::ab, (w)::dead, '2026-01-01'::date, arr[1]::jsonb FROM public.jobs"),
      "SELECT val::text, (x)::ab, (w)::dead, '2026-01-01'::date, arr[1]::jsonb FROM public.jobs"
    );
    assert.equal(redactSensitiveText('std::vector lookup failed'), 'std::vector lookup failed');
    assert.equal(redactSensitiveText('namespace :: separator failed'), 'namespace :: separator failed');
    assert.equal(redactSensitiveText('mac-like ab:cd:ef:01 seen'), 'mac-like ab:cd:ef:01 seen');
  });

  it('redacts conninfo parameters across quoting, escaping, spacing, and truncation styles', () => {
    const samples: Array<[string, string[]]> = [
      ['host=db.example.invalid port=5432 dbname=veriq_syn user=syn_op password=syn_secret sslmode=require', ['db.example.invalid', 'veriq_syn', 'syn_op', 'syn_secret']],
      ["host = db.example.invalid password = 'syn spaced secret' user = syn_op", ['db.example.invalid', 'syn spaced secret', 'syn_op']],
      ["password='abc''def''ghi' dbname=veriq_syn", ['abc', 'def', 'ghi', 'veriq_syn']],
      ["password='abc\\'def' dbname=veriq_syn", ['abc', 'def', 'veriq_syn']],
      ["password='unclosed secret pass", ['unclosed secret pass']],
      ['password="unclosed secret pass', ['unclosed secret pass']],
      ["password='abc\\", ['abc']],
      ['password=a\\ b sslmode=require', ['a\\ b']],
      ['sslkey=/tmp/syn.key signature=sig_val_123 sig=short_sig_456', ['/tmp/syn.key', 'sig_val_123', 'short_sig_456']],
      ['{password=braceSecret123}', ['braceSecret123']],
    ];

    for (const [input, forbidden] of samples) {
      const cleaned = redactSensitiveText(input);
      for (const secret of forbidden) {
        assert.equal(cleaned.includes(secret), false, `leaked ${secret} from ${input}`);
      }
    }
    assert.ok(redactSensitiveText('password=a\\ b sslmode=require').includes('sslmode=require'));
  });

  it('redacts API keys, JWTs, SCRAM verifiers, scrypt hashes, and cloud/Neon hosts', () => {
    const synVeriqLive = ['veriq_live_', 'SynConsumerToken0000012345'].join('');
    const synVeriqTestDot = ['veriq_test_', 'pk000001', '.SynConsumerSecret998877'].join('');
    const combined = [
      `k1=${SYN_GOOGLE_KEY}`,
      `k2=${SYN_SK_KEY}`,
      `k3=${SYN_GH_KEY}`,
      `k4=${synVeriqLive}`,
      `k5=${synVeriqTestDot}`,
      `Bearer ${synVeriqLive}`,
      `{"x_api_key":"${synVeriqTestDot}","secret_hmac_sha256":"${'f'.repeat(64)}","ok":true}`,
      `jwt=${SYN_JWT}`,
      `scram=${SYN_SCRAM}`,
      `scrypt=${SYN_SCRYPT}`,
      'getaddrinfo ENOTFOUND ep-cool-forest-998877.us-east-2.aws.neon.tech',
      'connect ECONNREFUSED db.internal.example.invalid:5432',
    ].join('\n');

    const cleaned = redactSensitiveText(combined);
    for (const secret of [
      SYN_GOOGLE_KEY.slice(0, 20),
      SYN_SK_KEY.slice(0, 20),
      SYN_GH_KEY.slice(0, 20),
      synVeriqLive,
      'SynConsumerToken0000012345',
      synVeriqTestDot,
      'SynConsumerSecret998877',
      'f'.repeat(64),
      SYN_JWT.split('.')[0] ?? '',
      'c3luX3NhbHQ=',
      '11223344',
      'ep-cool-forest-998877',
      'neon.tech',
      'db.internal.example.invalid',
    ]) {
      assert.equal(cleaned.includes(secret), false, `leaked ${secret}`);
    }

    assert.equal(
      redactSensitiveText(`Rejected ${synVeriqLive}.`),
      'Rejected [REDACTED_KEY].'
    );
    assert.equal(
      redactUrlForLog(`https://api.example.invalid/v1/evidence?x-api-key=${synVeriqLive}&page=2`),
      'https://api.example.invalid/v1/evidence?x-api-key=[REDACTED]&page=2'
    );
    // Preserve short labels, env var names, cookie name, and 8-char non-secret key_prefix
    for (const safeText of [
      'veriq_live',
      'veriq_test',
      'veriq_history_sid',
      'VERIQ_LIVE_MODE=true',
      'key_prefix=veriq_live_pk000001',
    ]) {
      assert.equal(redactSensitiveText(safeText), safeText, `unexpectedly redacted: ${safeText}`);
    }
  });

  it('strips V8, async, Node, eval, bare file URL, and Windows stack frames and redacts local paths', () => {
    const stackText = [
      'Error: query failed',
      '    at Object.run (/app/applet/server/db.ts:42:13)',
      '    at async Query.exec (node:internal/async_hooks:10:2)',
      '    at eval (eval at <anonymous> (/app/applet/a.ts:1:1), <anonymous>:2:3)',
      '    at Object.fn [as handle] (/home/alice/veriq/h.ts:12:4)',
      '    at Promise.all (index 0)',
      '    at (file:///home/alice/veriq/server.ts:12:3)',
      '    at run (D:\\projects\\veriq\\server.ts:12:3)',
      '    at C:\\Program Files\\Veriq\\server.ts:12:3',
    ].join('\n');

    assert.equal(stripStackTraces(stackText), 'Error: query failed');
    assert.equal(redactSensitiveText(stackText), 'Error: query failed');
    assert.equal(
      redactSensitiveText('Error: boom at file:///home/alice/veriq/server.ts:12:3'),
      'Error: boom'
    );

    const paths = 'Read /app/applet/server.ts /home/alice/a.ts /Users/bob/b.ts /root/c.ts C:\\Users\\a.txt c:\\users\\b.txt D:\\work\\c.txt file:///C:/Users/alice/app.ts:12:3';
    const cleanedPaths = redactSensitiveText(paths, { stripStacks: false });
    for (const fragment of ['/app/applet', '/home/alice', '/Users/bob', '/root/c.ts', 'C:\\Users', 'c:\\users', 'D:\\work', 'C:/Users']) {
      assert.equal(cleanedPaths.includes(fragment), false, `leaked path ${fragment}`);
    }
  });

  it('redacts deeply nested and truncated JSON secrets while preserving harmless JSON', () => {
    assert.equal(
      redactSensitiveText('{"auth":{"l1":{"l2":{"raw":"deepSec","arr":[{"v":"arrSec"}]}}},"ok":true}'),
      '{"auth":"[REDACTED]","ok":true}'
    );
    assert.equal(
      redactSensitiveText('{"auth":{"l1":{"l2":{"raw":"truncDeepSec'),
      '{"auth":"[REDACTED]"'
    );
    assert.equal(
      redactSensitiveText('{"credentials":[{"nested":{"x":"sec1"}},{"y":"sec2'),
      '{"credentials":"[REDACTED]"'
    );
    assert.equal(
      redactSensitiveText('{"meta":{"password":"innerPass","count":3}}'),
      '{"meta":{"password":"[REDACTED]","count":3}}'
    );
    assert.equal(
      redactSensitiveText('{"password":"a{b}c\\"d","ok":1}'),
      '{"password":"[REDACTED]","ok":1}'
    );
    assert.equal(redactSensitiveText('{"status":"ok","count":3}'), '{"status":"ok","count":3}');
  });

  it('sanitizes AggregateError, circular Error.cause, throwing getters, and enforces maxLength', () => {
    const root = Object.assign(new Error('getaddrinfo ENOTFOUND ep-tiny-lake-112233.eu-central-1.aws.neon.tech'), {
      code: 'ENOTFOUND',
    });
    const outer = Object.assign(
      new Error('Failed postgresql://syn_u:syn_p@ep-tiny-lake-112233.eu-central-1.aws.neon.tech/neondb?token=secretTok'),
      { code: 'ECONNFAILED', name: 'DatabaseError', cause: root }
    );
    (root as { cause?: unknown }).cause = outer;

    const circ = sanitizeError(outer);
    assert.ok(circ.includes('[ECONNFAILED]'));
    assert.ok(circ.includes('[ENOTFOUND]'));
    assert.ok(circ.includes('[circular cause omitted]'));
    assert.equal(circ.includes('ep-tiny-lake-112233'), false);
    assert.equal(circ.includes('syn_p'), false);
    assert.equal(circ.includes('secretTok'), false);

    const badArr: unknown[] = [];
    Object.defineProperty(badArr, 0, {
      get() {
        throw new Error('idx0 boom');
      },
    });
    badArr.push(
      Object.assign(new Error('connect ECONNREFUSED 203.0.113.10:5432 password=aggSec'), {
        code: 'ECONNREFUSED',
      })
    );
    const aggOut = sanitizeError({ name: 'AggregateError', message: 'outer', errors: badArr });
    assert.ok(aggOut.includes('outer'));
    assert.ok(aggOut.includes('[ECONNREFUSED]'));
    assert.equal(aggOut.includes('203.0.113.10'), false);
    assert.equal(aggOut.includes('aggSec'), false);

    const limitedAgg = new AggregateError(
      [new Error('e0'), new Error('e1'), new Error('e2'), new Error('e3'), new Error('e4')],
      'many'
    );
    assert.ok(sanitizeError(limitedAgg, { maxAggregateErrors: 2 }).includes('[3 more error(s) omitted]'));

    const allThrowing = {};
    for (const prop of ['name', 'code', 'message', 'errors', 'cause']) {
      Object.defineProperty(allThrowing, prop, {
        get() {
          throw new Error(`${prop} boom`);
        },
      });
    }
    assert.equal(sanitizeError(allThrowing), 'Unknown error');

    const withStack = new Error('boom password=sec1');
    withStack.stack = 'Error: boom password=sec1\n    at run (/app/applet/server.ts:10:2)';
    assert.equal(sanitizeError(withStack), 'boom [REDACTED_PARAM]');
    assert.ok(sanitizeError(withStack, { includeStack: true }).includes('stack:'));
    assert.equal(sanitizeError(withStack, { includeStack: true }).includes('sec1'), false);
    assert.equal(sanitizeError(withStack, { includeStack: true }).includes('/app/applet'), false);

    // maxLength applies after redaction and 0 disables truncation
    assert.equal(sanitizeError(new Error('hello password=sec1'), { maxLength: 5 }), 'hello');
    assert.equal(sanitizeError(new Error('hello password=sec1'), { maxLength: 0 }), 'hello [REDACTED_PARAM]');
    assert.equal(redactSensitiveText('err postgresql://syn_u:syn_p@db.example.invalid/db', { maxLength: 10 }).length, 10);
  });
});
