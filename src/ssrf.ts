/**
 * SSRF defence — §7.11 / §13.0, two URL classes.
 *
 * The whole point of the split is that a self-hosted Gitea on 10.0.0.4 must be
 * reachable while a URL an agent constructed from untrusted content must not be
 * able to reach the same host. Collapsing them into one check is the bug the
 * review flagged, so both entry points are exported and tested separately.
 */

export type SsrfCode =
  | 'SSRF_PROTOCOL'
  | 'SSRF_CREDENTIALS_IN_URL'
  | 'SSRF_INVALID_HOST'
  | 'SSRF_PRIVATE_ADDRESS'
  | 'SSRF_METADATA_ENDPOINT'
  | 'SSRF_BAD_PORT';

export interface UrlVerdict {
  ok: boolean;
  code?: SsrfCode;
  href?: string;
  host?: string;
  /** Set when a dynamic URL was allowed because it targets a configured base. */
  viaConfiguredBase?: string;
}

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);

/** Cloud metadata services: never reachable, not even from a configured base. */
const METADATA_HOSTS = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  '169.254.169.254',
  '169.254.170.2',
  'fd00:ec2::254',
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value >>> 0;
}

interface Cidr {
  base: number;
  bits: number;
}

const PRIVATE_V4: Cidr[] = [
  { base: 0x00000000, bits: 8 }, // 0.0.0.0/8
  { base: 0x0a000000, bits: 8 }, // 10/8
  { base: 0x64400000, bits: 10 }, // 100.64/10 CGNAT
  { base: 0x7f000000, bits: 8 }, // loopback
  { base: 0xa9fe0000, bits: 16 }, // 169.254/16 link-local
  { base: 0xac100000, bits: 12 }, // 172.16/12
  { base: 0xc0a80000, bits: 16 }, // 192.168/16
  { base: 0xc6120000, bits: 15 }, // 198.18/15 benchmark
  { base: 0xe0000000, bits: 4 }, // multicast
  { base: 0xf0000000, bits: 4 }, // reserved
  { base: 0xc0000200, bits: 24 }, // 192.0.2.0/24 TEST-NET-1
  { base: 0xc6336400, bits: 24 }, // 198.51.100/24 TEST-NET-2
  { base: 0xcb007100, bits: 24 }, // 203.0.113/24 TEST-NET-3
];

const inCidr = (value: number, cidr: Cidr): boolean => {
  const mask = cidr.bits === 0 ? 0 : (0xffffffff << (32 - cidr.bits)) >>> 0;
  return (value & mask) === (cidr.base & mask);
};

export function isPrivateIpv4(ip: string): boolean {
  const value = ipv4ToInt(ip);
  if (value === null) return false;
  return PRIVATE_V4.some((cidr) => inCidr(value, cidr));
}

export function isPrivateIpv6(raw: string): boolean {
  const ip = raw.replace(/^\[|\]$/g, '').toLowerCase();
  if (ip === '::1' || ip === '::') return true;
  // IPv4-mapped: ::ffff:10.0.0.1
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
  if (mapped) return isPrivateIpv4(mapped[1] as string);
  if (/^f[cd][0-9a-f]{2}:/.test(ip)) return true; // fc00::/7 unique local
  if (/^fe[89ab][0-9a-f]:/.test(ip)) return true; // fe80::/10 link local
  if (/^ff[0-9a-f]{2}:/.test(ip)) return true; // multicast
  return false;
}

export function isPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    return true;
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) return isPrivateIpv4(host);
  if (host.includes(':')) return isPrivateIpv6(host);
  return false;
}

export function isMetadataHost(hostname: string): boolean {
  return METADATA_HOSTS.has(hostname.toLowerCase().replace(/^\[|\]$/g, ''));
}

function parse(raw: string): URL | null {
  try {
    return new URL(raw);
  } catch {
    return null;
  }
}

/**
 * Class 1 — a base URL the user explicitly typed in the connector wizard.
 * Intranet addresses are legitimate here, so only the protocol and shape are
 * validated (§7.11 row 1). Metadata endpoints stay blocked regardless.
 */
export function validateConfiguredBase(raw: string): UrlVerdict {
  const url = parse(raw.trim());
  if (!url) return { ok: false, code: 'SSRF_INVALID_HOST' };
  if (!ALLOWED_PROTOCOLS.has(url.protocol)) return { ok: false, code: 'SSRF_PROTOCOL' };
  if (url.username || url.password) return { ok: false, code: 'SSRF_CREDENTIALS_IN_URL' };
  if (!url.hostname) return { ok: false, code: 'SSRF_INVALID_HOST' };
  if (isMetadataHost(url.hostname)) return { ok: false, code: 'SSRF_METADATA_ENDPOINT' };
  if (url.port && !/^\d+$/.test(url.port)) return { ok: false, code: 'SSRF_BAD_PORT' };
  return { ok: true, href: url.href, host: url.hostname.toLowerCase() };
}

export interface DynamicUrlContext {
  /** Hostnames of user-configured connector bases (already validated). */
  configuredBaseHosts?: readonly string[];
  /** DNS resolver injection so tests can simulate rebinding. */
  resolve?: (hostname: string) => string[];
  /** Allow http:// when the endpoint is a configured base. */
  allowPlainHttpForConfigured?: boolean;
}

/**
 * Class 2 — a URL constructed by an agent, a skill or from untrusted content.
 * Full SSRF validation, with a single exception: the host belongs to a base the
 * user configured themselves (§7.11 "命中则放行").
 */
export function validateDynamicUrl(raw: string, ctx: DynamicUrlContext = {}): UrlVerdict {
  const url = parse(raw.trim());
  if (!url) return { ok: false, code: 'SSRF_INVALID_HOST' };
  if (url.username || url.password) return { ok: false, code: 'SSRF_CREDENTIALS_IN_URL' };
  if (!url.hostname) return { ok: false, code: 'SSRF_INVALID_HOST' };

  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const bases = (ctx.configuredBaseHosts ?? []).map((h) => h.toLowerCase());
  const viaBase = bases.find((base) => hostname === base || hostname.endsWith(`.${base}`));

  if (!ALLOWED_PROTOCOLS.has(url.protocol)) {
    // A configured base may legitimately be http on an intranet VLAN, but the
    // protocol allowlist still applies to everything else.
    if (!(viaBase && ctx.allowPlainHttpForConfigured && url.protocol === 'http:')) {
      return { ok: false, code: 'SSRF_PROTOCOL' };
    }
  }

  if (isMetadataHost(hostname)) return { ok: false, code: 'SSRF_METADATA_ENDPOINT' };
  if (url.port && !/^\d+$/.test(url.port)) return { ok: false, code: 'SSRF_BAD_PORT' };

  if (viaBase) {
    return { ok: true, href: url.href, host: hostname, viaConfiguredBase: viaBase };
  }

  if (isPrivateHost(hostname)) return { ok: false, code: 'SSRF_PRIVATE_ADDRESS' };

  // DNS rebinding: the hostname looked public, the address it resolves to is not.
  if (ctx.resolve) {
    for (const address of ctx.resolve(hostname)) {
      if (/^\d+\.\d+\.\d+\.\d+$/.test(address) ? isPrivateIpv4(address) : isPrivateIpv6(address)) {
        return { ok: false, code: 'SSRF_PRIVATE_ADDRESS' };
      }
    }
  }

  return { ok: true, href: url.href, host: hostname };
}

export function configuredBaseHosts(bases: readonly string[]): string[] {
  return bases
    .map((base) => validateConfiguredBase(base))
    .filter((verdict) => verdict.ok && verdict.host)
    .map((verdict) => verdict.host as string);
}
