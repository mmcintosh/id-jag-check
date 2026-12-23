// What the report may show of your IdP's data. The checkers decide each rule on the real data; the messages are then
// written by the same checkers from the copy made here, which has only values the report may show. So a value that isn't
// allowed below can't be in a message, whatever the rule: it is never given to what writes them.
import type { ExchangeCheckInput, RuleResult } from "better-auth-id-jag";

export const NOT_SHOWN = "(not shown)";

/**
 * The header parameters whose values the report may show: those RFC 7515 section 4.1 registers, without jwk and x5c,
 * which hold whole keys and certificates. Any other could be about the user, so only its name is shown.
 */
const SHOWN_HEADER = ["alg", "typ", "cty", "kid", "crit", "x5t", "x5t#S256", "x5u", "jku"] as const;
/** The claims whose values the report may show: they say which IdP, receiver and client this is, not who the user is. */
const SHOWN_CLAIMS = ["iss", "aud", "client_id", "resource", "scope", "jti", "iat", "exp", "nbf", "tenant"] as const;

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");

/** Whether a listed value has its registered type. One of another type could hold anything, so it isn't shown. */
function rightType(name: string, v: unknown): boolean {
  if (name === "iat" || name === "exp" || name === "nbf") return typeof v === "number";
  if (name === "crit") return isStrings(v);
  return typeof v === "string" || ((name === "aud" || name === "resource") && isStrings(v));
}

/** The names inside a claim that a rule reads (act.sub, sub_id.format). Any other name could be data. */
const READ_INSIDE = ["sub", "format"];

/** A value with the same shape and none of its content, so a rule about its type or presence still goes the same way. */
function scrub(v: unknown, depth = 0): unknown {
  if (typeof v === "string") return v === "" ? v : NOT_SHOWN;
  if (typeof v === "number") return depth === 0 ? NOT_SHOWN : 0;
  if (typeof v !== "object" || v === null) return v;
  if (depth >= 8) return NOT_SHOWN;
  if (Array.isArray(v)) return v.map((x) => scrub(x, depth + 1));
  return Object.fromEntries(Object.entries(v).map(([name, x]) => [READ_INSIDE.includes(name) ? name : NOT_SHOWN, scrub(x, depth + 1)]));
}

/** The names of a header or of claims, and the values of them the report may show. */
export interface Shown {
  names: string[];
  values: Record<string, unknown>;
  /** Listed ones whose value isn't of the registered type, so isn't shown. */
  wrongType: string[];
}

export interface Safe {
  metadata: (metadata: Record<string, unknown>) => Record<string, unknown>;
  jwks: (jwks: unknown) => unknown;
  answer: (answer: ExchangeCheckInput) => ExchangeCheckInput;
  token: (token: string) => string;
  header: (header: Record<string, unknown>) => Shown;
  claims: (claims: Record<string, unknown>) => Shown;
}

/**
 * The copies, for one run. `holdsSecret` says whether text holds a secret; `setup` has the workflow's own inputs, which
 * are always shown. `token` is the ID-JAG, for the user's values in it.
 */
export function safeCopies(holdsSecret: (text: string) => boolean, setup: readonly string[], token: string | null): Safe {
  /** A value the report may show, unless it holds a secret. */
  const unlessSecret = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(unlessSecret);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([name, x]) => [holdsSecret(name) ? NOT_SHOWN : name, unlessSecret(x)]));
    if (typeof v !== "string" && typeof v !== "number") return v;
    return !setup.includes(String(v)) && holdsSecret(String(v)) ? NOT_SHOWN : v;
  };
  const name = (n: string) => (holdsSecret(n) ? NOT_SHOWN : n);
  const listed = (members: Record<string, unknown>, list: readonly string[]) =>
    Object.fromEntries(Object.entries(members).map(([n, v]) => [name(n), !list.includes(n) ? scrub(v, 1) : rightType(n, v) ? unlessSecret(v) : scrub(v)]));
  const shown = (members: Record<string, unknown>, list: readonly string[]): Shown => {
    const has = list.filter((n) => Object.hasOwn(members, n));
    return {
      names: Object.keys(members).map(name),
      values: Object.fromEntries(has.filter((n) => rightType(n, members[n])).map((n) => [n, unlessSecret(members[n])])),
      wrongType: has.filter((n) => !rightType(n, members[n])),
    };
  };

  const [header, claims] = decode(token ?? "");
  const user = [...others(header, SHOWN_HEADER), ...others(claims, SHOWN_CLAIMS)].map((s) => s.toLowerCase());
  /** A string of the token endpoint's answer: shown when it has the form its field asks for and nothing of the user's. */
  const field = (v: unknown, form: RegExp): unknown => {
    if (typeof v !== "string") return scrub(v);
    const lower = v.toLowerCase();
    return form.test(v) && !user.some((u) => (u.length < 4 ? lower === u : lower.includes(u))) ? unlessSecret(v) : scrub(v);
  };

  const safeToken = (t: string) => {
    const [h, c] = decode(t);
    return h && c ? `${encode(listed(h, SHOWN_HEADER))}.${encode(listed(c, SHOWN_CLAIMS))}.AAAA` : NOT_SHOWN;
  };
  return {
    // Metadata is public and the same for every user; of its values, the rules quote these two.
    metadata: (m) => Object.fromEntries(Object.entries(m).map(([n, v]) => [name(n), (n === "issuer" || n === "jwks_uri") && typeof v !== "string" ? scrub(v) : unlessSecret(v)])),
    jwks: unlessSecret,
    answer: (a) => ({
      ...a,
      contentType: field(a.contentType, /^[\w.+-]{1,60}\/[\w.+-]{1,60}(\s*;\s*charset="?[\w-]{1,30}"?)?$/) as string | null,
      cacheControl: field(a.cacheControl, /^[a-z0-9=, -]{0,100}$/i) as string | null,
      body: isObject(a.body) ? answerBody(a.body) : scrub(a.body),
    }),
    token: safeToken,
    header: (h) => shown(h, SHOWN_HEADER),
    claims: (c) => shown(c, SHOWN_CLAIMS),
  };

  function answerBody(body: Record<string, unknown>): Record<string, unknown> {
    const safe: Record<string, unknown> = {
      error: field(body.error, /^[a-z0-9_.-]{1,60}$/i),
      token_type: field(body.token_type, /^[a-z0-9_.-]{1,60}$/i),
      issued_token_type: field(body.issued_token_type, /^(urn:[a-z0-9:._-]{1,120}|[a-z0-9_.-]{1,60})$/i),
      scope: typeof body.scope === "string" ? unlessSecret(body.scope) : scrub(body.scope),
      expires_in: typeof body.expires_in === "number" ? unlessSecret(body.expires_in) : scrub(body.expires_in),
      access_token: typeof body.access_token === "string" && body.access_token !== "" ? safeToken(body.access_token) : scrub(body.access_token),
      refresh_token: scrub(body.refresh_token),
    };
    return Object.fromEntries(Object.entries(safe).filter(([n]) => body[n] !== undefined));
  }
}

/** Every string and number in the members that aren't listed: the user's values. */
function others(members: Record<string, unknown> | null, list: readonly string[]): string[] {
  const inside = (v: unknown, depth: number): string[] =>
    typeof v === "string" || typeof v === "number" ? [String(v)] : typeof v === "object" && v !== null && depth < 32 ? Object.values(v).flatMap((x) => inside(x, depth + 1)) : [];
  return Object.entries(members ?? {}).flatMap(([n, v]) => (list.includes(n) ? [] : inside(v, 0))).filter((s) => s.trim() !== "");
}

/** A token's header and claims, decoded as better-auth-id-jag's checkers do, or null for each that isn't an object. */
function decode(token: string): [Record<string, unknown> | null, Record<string, unknown> | null] {
  const parts = token.split(".");
  const part = (p: string | undefined) => {
    try {
      const bin = atob((p ?? "").replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil((p ?? "").length / 4) * 4, "="));
      const json: unknown = JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
      return isObject(json) ? json : null;
    } catch {
      return null;
    }
  };
  return parts.length === 3 ? [part(parts[0]), part(parts[1])] : [null, null];
}
const encode = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");

/** The rules whose messages never quote a value: fixed text, or one of the receiver's own reason codes. */
const QUOTES_NOTHING = ["jwt.structure", "signature", "receiver.parse"];

/**
 * The real results, each with the message the checker wrote for the safe copy. When the copy doesn't get the same result
 * for a rule, its message would explain something else, so the rule gets a message without one.
 */
export function explain(real: readonly RuleResult[], safe: readonly RuleResult[]): RuleResult[] {
  return real.map((r) => {
    if (QUOTES_NOTHING.includes(r.id)) return r;
    const same = safe.find((s) => s.id === r.id && s.outcome === r.outcome && s.level === r.level);
    // Without the quotes, so it doesn't read as a value the IdP sent.
    return { ...r, message: same ? same.message.replaceAll(`"${NOT_SHOWN}"`, NOT_SHOWN) : "The details have a value this report doesn't show." };
  });
}
