// What the report may show of your IdP's data. The checkers decide each rule on the real data; the messages are then
// written by the same checkers from the copy made here, which has only values the report may show. So a value that isn't
// allowed below can't be in a message, whatever the rule: it is never given to what writes them.
import type { ExchangeCheckInput, RuleResult } from "better-auth-id-jag";

const NOT_SHOWN = "(not shown)";
/**
 * What stands in the copy for a value that isn't shown: of the same type, so a rule reads the copy the same way, and
 * short, so the copy isn't longer than the token. In a message it becomes "(not shown)".
 */
const TEXT = "~";
const NUMBER = 7777777777777;
/** The longest token better-auth-id-jag's checkers read. */
const MAX_TOKEN_CHARS = 16_384;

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

const hiddenNumber = (v: number) => (v >= 0 ? NUMBER : -NUMBER);

/** A value with the same type and none of its content. A list keeps one of each kind of thing in it. */
function scrub(v: unknown, depth = 0): unknown {
  if (typeof v === "string") return v === "" ? v : TEXT;
  if (typeof v === "number") return depth === 0 ? hiddenNumber(v) : Math.sign(v);
  if (typeof v !== "object" || v === null) return v;
  if (depth >= 8) return Array.isArray(v) ? [] : {};
  if (Array.isArray(v)) return [...new Map(v.map((x) => scrub(x, depth + 1)).map((x) => [JSON.stringify(x), x])).values()];
  return Object.fromEntries(Object.entries(v).map(([name, x]) => [READ_INSIDE.includes(name) ? name : TEXT, scrub(x, depth + 1)]));
}

// Of the token endpoint's answer, the values the standards and common servers use. Any other could be about the user.
const ERRORS = /^(invalid_(request|client|grant|scope|target|token|dpop_proof|authorization_details)|unauthorized_client|unsupported_(grant|token|response)_type|insufficient_(scope|user_authentication)|access_denied|server_error|temporarily_unavailable|(consent|interaction|login)_required|use_dpop_nonce|slow_down)$/;
const TOKEN_TYPES = /^(n_a|bearer|dpop|pop|mac|jwt)$/i;
const ISSUED_TYPES = /^(urn:ietf:params:oauth:token-type:)?(access_token|refresh_token|id_token|saml1|saml2|jwt|id-jag)$/;
const MEDIA_TYPES = /^(application\/(json|problem\+json|jwt|xml|octet-stream|x-www-form-urlencoded)|text\/(html|plain|xml|json))(\s*;\s*charset="?(utf-8|us-ascii|iso-8859-1|windows-1252)"?)?$/i;
const DIRECTIVES = /^\s*(no-cache|no-store|private|public|must-revalidate|proxy-revalidate|no-transform|immutable|(s-maxage|max-age)=\d{1,9})(\s*,\s*(no-cache|no-store|private|public|must-revalidate|proxy-revalidate|no-transform|immutable|(s-maxage|max-age)=\d{1,9}))*\s*$/i;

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
 * are always shown.
 */
export function safeCopies(holdsSecret: (text: string) => boolean, setup: readonly string[]): Safe {
  /** A value the report may show, unless it holds a secret. */
  const unlessSecret = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(unlessSecret);
    if (isObject(v)) return Object.fromEntries(Object.entries(v).map(([name, x]) => [hiddenName(name), unlessSecret(x)]));
    if (typeof v !== "string" && typeof v !== "number") return v;
    if (setup.includes(String(v)) || !holdsSecret(String(v))) return v;
    return typeof v === "number" ? hiddenNumber(v) : TEXT;
  };
  const hiddenName = (n: string) => (holdsSecret(n) ? TEXT : n);
  const listed = (members: Record<string, unknown>, list: readonly string[]) =>
    Object.fromEntries(Object.entries(members).map(([n, v]) => [hiddenName(n), !list.includes(n) ? scrub(v, 1) : rightType(n, v) ? unlessSecret(v) : scrub(v)]));
  const shown = (members: Record<string, unknown>, list: readonly string[]): Shown => {
    const has = list.filter((n) => Object.hasOwn(members, n));
    return {
      names: Object.keys(members).map((n) => (holdsSecret(n) ? NOT_SHOWN : n)),
      values: Object.fromEntries(has.filter((n) => rightType(n, members[n])).map((n) => [n, display(unlessSecret(members[n]))])),
      wrongType: has.filter((n) => !rightType(n, members[n])),
    };
  };

  /** A string of the token endpoint's answer: shown when it is one of these. */
  const known = (v: unknown, values: RegExp): unknown => (typeof v === "string" && values.test(v) ? v : scrub(v));

  const safeToken = (t: string) => {
    const [h, c] = t.length <= MAX_TOKEN_CHARS ? decode(t) : [null, null];
    return h && c ? `${encode(listed(h, SHOWN_HEADER))}.${encode(listed(c, SHOWN_CLAIMS))}.AAAA` : TEXT;
  };
  return {
    // Metadata is public and the same for every user; of its values, the rules quote these two.
    metadata: (m) => Object.fromEntries(Object.entries(m).map(([n, v]) => [hiddenName(n), (n === "issuer" || n === "jwks_uri") && typeof v !== "string" ? scrub(v) : unlessSecret(v)])),
    jwks: unlessSecret,
    answer: (a) => ({
      ...a,
      // The part of each that a rule asks for is kept, whatever else is there.
      contentType: (/^application\/json\s*(;|$)/i.test(a.contentType ?? "") ? "application/json" : known(a.contentType, MEDIA_TYPES)) as string | null,
      cacheControl: (/(^|,)\s*no-store\s*(,|$)/i.test(a.cacheControl ?? "") ? "no-store" : known(a.cacheControl, DIRECTIVES)) as string | null,
      body: isObject(a.body) ? answerBody(a.body) : scrub(a.body),
    }),
    token: safeToken,
    header: (h) => shown(h, SHOWN_HEADER),
    claims: (c) => shown(c, SHOWN_CLAIMS),
  };

  function answerBody(body: Record<string, unknown>): Record<string, unknown> {
    const safe: Record<string, unknown> = {
      error: known(body.error, ERRORS),
      token_type: known(body.token_type, TOKEN_TYPES),
      issued_token_type: known(body.issued_token_type, ISSUED_TYPES),
      scope: typeof body.scope === "string" ? unlessSecret(body.scope) : scrub(body.scope),
      expires_in: typeof body.expires_in === "number" ? unlessSecret(body.expires_in) : scrub(body.expires_in),
      access_token: typeof body.access_token === "string" && body.access_token !== "" ? safeToken(body.access_token) : scrub(body.access_token),
      refresh_token: scrub(body.refresh_token),
    };
    return Object.fromEntries(Object.entries(safe).filter(([n]) => body[n] !== undefined));
  }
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

const HIDDEN = new RegExp(`"${TEXT}"|-?${NUMBER}`, "g");
const hidden = (message: string) => message.replace(HIDDEN, NOT_SHOWN);

/** A listed value for the report's own tables. */
function display(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(display);
  return v === TEXT || v === NUMBER || v === -NUMBER ? NOT_SHOWN : v;
}

/**
 * The real results, each with the message the checker wrote for the safe copy. The copy's message is only used when it
 * is the real one with some values hidden: everything around them has to be in the real message too, in order. If not,
 * it explains something else, and the rule gets a message without an explanation.
 */
export function explain(real: readonly RuleResult[], safe: readonly RuleResult[]): RuleResult[] {
  return real.map((r) => {
    if (QUOTES_NOTHING.includes(r.id)) return r;
    const same = safe.find((s) => s.id === r.id && s.outcome === r.outcome && s.level === r.level && isWithHidden(s.message, r.message));
    return { ...r, message: same ? hidden(same.message) : "The details have a value this report doesn't show." };
  });
}

function isWithHidden(copy: string, real: string): boolean {
  const around = copy.split(HIDDEN);
  let at = 0;
  for (const [i, text] of around.entries()) {
    const found = i === 0 ? (real.startsWith(text) ? 0 : -1) : i === around.length - 1 ? (real.endsWith(text) ? real.length - text.length : -1) : real.indexOf(text, at);
    if (found < at) return false;
    at = found + text.length;
  }
  return around.length > 1 || copy === real;
}
