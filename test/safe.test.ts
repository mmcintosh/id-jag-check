// What the report may show: only listed values, of the right type, without a secret. Everything your IdP can send is
// tried in many shapes, and the log, the summary and the outputs are searched for it.
import { describe, expect, it } from "vitest";
import { logLines, markdown } from "../src/report.js";
import { run } from "../src/run.js";
import { explain, safeCopies } from "../src/safe.js";
import { AUDIENCE, CLIENT_ID, fakeIdp, ISSUER, json, RESOURCE } from "./idp.js";

// A character that form encoding changes every few places, so each encoding is only found by its own check.
const SECRET = 's3cr+et/9="\\q...z+48/15=16+23/42';
const SUBJECT = `subject.${"0123456789abcdef".repeat(12)}`;
const NOTHING_SAID = "The details have a value this report doesn't show.";
const URN = "urn:ietf:params:oauth:token-type:id-jag";

type Idp = Awaited<ReturnType<typeof fakeIdp>>;
const base = { issuer: ISSUER, audience: AUDIENCE, resource: RESOURCE, scopes: ["read", "write"], clientId: CLIENT_ID, failOn: "must" as const, now: Math.floor(Date.now() / 1000) };
const minting = (secret = SECRET) => ({ mint: { tokenEndpoint: undefined, clientId: "c", clientSecret: secret, clientAuth: "client_secret_basic" as const, subjectToken: SUBJECT, subjectTokenType: "id_token" as const, audience: AUDIENCE, resource: RESOURCE, scopes: ["read", "write"] } });
async function check(idp: Idp, idJag: { token: string } | ReturnType<typeof minting>) {
  const r = await run({ ...base, idJag }, idp.fetch);
  const log = logLines(r);
  // Without Markdown's backslashes, as the summary page shows it.
  return { ...r, log, shown: [...log, markdown(r).replace(/\\/g, "")].join("\n"), line: (id: string) => log.find((l) => l.slice(5).startsWith(`${id} `)) ?? "" };
}
/** Checks one ID-JAG both ways: passed in, and minted with this answer around it. */
async function both(idp: Idp, token: string, answer: Record<string, unknown> = {}) {
  idp.routes.set(`${ISSUER}/token`, () => json({ access_token: token, token_type: "N_A", issued_token_type: URN, expires_in: 300, scope: "read", ...answer }, { "cache-control": "no-store" }));
  return [await check(idp, { token }), await check(idp, minting())];
}

describe("a value that isn't listed, or isn't of its type, is never shown", () => {
  const MARK = "who@example.org";
  const shapes: [string, unknown][] = [
    ["an object", { a: MARK }], ["a list of objects", [{ a: MARK }]], ["a mixed list", [MARK, {}]], ["a name", { [MARK]: 1 }], ["nested", { a: { b: [[{ sub: MARK }]] } }], ["cut short", { a: "x".repeat(90) + MARK }], ["a number", 5551234], ["a list of numbers", [5551234]],
  ];
  const leaked = /who@|5551234|xxxx/;

  it.each(shapes)("%s, in every header parameter and claim", async (_shape, value) => {
    const idp = await fakeIdp();
    const claims = ["iss", "aud", "client_id", "resource", "scope", "jti", "tenant", "sub", "email", "act", "sub_id", "acr", "amr", "auth_time", "aud_sub", "cnf", "authorization_details", "other"];
    const header = ["typ", "kid", "cty", "x5t", "x5t#S256", "x5u", "jku", "jwk", "x5c", "other"];
    const all = (names: string[]) => Object.fromEntries(names.map((n) => [n, value]));
    for (const r of await both(idp, await idp.sign(all(claims), all(header)))) expect(r.shown).not.toMatch(leaked);
    // One at a time too: a failed rule can stop another from being reached.
    for (const n of claims) for (const r of await both(idp, await idp.sign({ [n]: value }))) expect(r.shown, n).not.toMatch(leaked);
    for (const n of header) for (const r of await both(idp, await idp.sign({}, { [n]: value }))) expect(r.shown, n).not.toMatch(leaked);
  });

  it.each([...shapes, ["the text itself", MARK], ["inside other text", `Bearer ${MARK}`]] as [string, unknown][])("%s, in every field of the token endpoint's answer and in the metadata", async (_shape, value) => {
    const idp = await fakeIdp();
    const token = await idp.sign({ email: MARK });
    for (const n of ["error", "error_description", "token_type", "issued_token_type", "refresh_token", "access_token", "other"]) {
      const [, r] = await both(idp, token, { [n]: value });
      expect(r?.shown, n).not.toMatch(leaked);
      idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ [n]: value }), { status: 400, headers: { "content-type": "application/json" } }));
      expect((await check(idp, minting())).shown, n).not.toMatch(leaked);
    }
    if (typeof value === "string") return;
    for (const n of ["scope", "expires_in"]) if (!(n === "expires_in" && typeof value === "number")) expect((await both(idp, token, { [n]: value }))[1]?.shown, n).not.toMatch(leaked);
    for (const n of ["issuer", "jwks_uri", "other"]) {
      const before = idp.metadata[n];
      idp.metadata[n] = value;
      expect((await check(idp, { token })).shown, n).not.toMatch(leaked);
      idp.metadata[n] = before;
    }
  });

  it("a user name the answer sends back where a plain word belongs", async () => {
    const idp = await fakeIdp();
    const [, r] = await both(idp, await idp.sign({ act: { sub: "alice-7c1e" }, uid: "bob" }), { token_type: "for-ALICE-7c1e", issued_token_type: "bob" });
    expect(r?.shown).not.toMatch(/alice|"bob"/i);
    expect(r?.line("exchange.token_type")).toContain("it is (not shown).");
  });

  it("a user name in the error code of a refusal, where there is no ID-JAG to know it from", async () => {
    const idp = await fakeIdp();
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ error: "jane.doe_not_assigned" }), { status: 400, headers: { "content-type": "application/json" } }));
    const r = await check(idp, minting());
    expect(r.shown).not.toContain("jane");
    expect(r.line("exchange.status")).toContain("HTTP 400 with error (not shown)");
  });

  it("the copy the messages are written from has no unlisted value, whether or not a rule quotes it today", async () => {
    const idp = await fakeIdp();
    const token = await idp.sign({ sub: "user-9f2c", email: MARK, other: "plain text" }, { other: "plain text" });
    const copy = safeCopies(() => false, []).token(token).split(".").slice(0, 2).map((p) => Buffer.from(p, "base64url").toString()).join();
    expect(copy).not.toMatch(/user-9f2c|who@|plain text/);
    expect(copy).toContain(ISSUER);
  });

  it("in the answer's Content-Type and Cache-Control", async () => {
    const idp = await fakeIdp();
    const token = await idp.sign();
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ access_token: token }), { status: 200, headers: { "content-type": `text/plain; user=${MARK}`, "cache-control": `private="${MARK}"` } }));
    const r = await check(idp, minting());
    expect(r.shown).not.toMatch(leaked);
    expect(r.line("exchange.status")).toContain("Content-Type is (not shown)");
  });

  it("in an ID-JAG nested too deeply to check, which only the exchange's rules read", async () => {
    const idp = await fakeIdp();
    let deep: unknown = 1;
    for (let i = 0; i < 40; i++) deep = [deep];
    const [, r] = await both(idp, await idp.sign({ deep, resource: [{ a: MARK }], email: MARK }), { token_type: MARK });
    expect(r?.failed).toContain("jwt.structure");
    expect(r?.shown).not.toMatch(leaked);
  });

  it("a user's name that contains JSON from elsewhere in the data is hidden whole", async () => {
    const idp = await fakeIdp();
    idp.metadata.other = [1];
    for (const r of await both(idp, await idp.sign({ act: { sub: "who[1]@example.org" } }))) {
      expect(r.shown).not.toMatch(/who|@example/);
      expect(r.line("claim.act")).toContain("act names an actor ((not shown))");
    }
  });
});

describe("a secret your IdP sends back is hidden", () => {
  const basic = btoa(`c:${new URLSearchParams([["", SECRET]]).toString().slice(1)}`);
  it.each([
    ["as it is", SECRET, "s3cr"],
    ["cut short by the report", `${"x".repeat(90)}${SECRET}`, "s3cr"],
    ["URL-encoded", encodeURIComponent(SECRET), "s3cr"],
    ["form-encoded", new URLSearchParams([["", SECRET]]).toString().slice(1), "s3cr"],
    ["in base64", btoa(SECRET), btoa(SECRET).slice(0, 12)],
    ["in base64 after one other byte", btoa(`:${SECRET}`), btoa(`:${SECRET}`).slice(4, 16)],
    ["in base64 after two, with more behind it", btoa(`c:${SECRET}!!`), btoa(`c:${SECRET}!!`).slice(4, 16)],
    ["as the Basic credentials", `Basic ${basic}`, basic.slice(0, 12)],
    ["the subject token cut short by the IdP", `bad token ${SUBJECT.slice(0, 40)}...`, "subject.0123"],
    ["in a list", ["ok", SECRET], "s3cr"],
    ["as a name", { [SECRET]: 1 }, "s3cr"],
  ])("%s", async (_how, value, trace) => {
    const idp = await fakeIdp();
    for (const n of ["iss", "aud", "client_id", "resource", "scope", "jti", "tenant", "other"]) expect((await both(idp, await idp.sign({ [n]: value }), { scope: value }))[1]?.shown, n).not.toContain(trace);
    for (const n of ["typ", "kid", "other"]) expect((await both(idp, await idp.sign({}, { [n]: value })))[1]?.shown, n).not.toContain(trace);
    if (typeof value === "object" && !Array.isArray(value)) for (const at of ["claims", "header"]) expect((await both(idp, await idp.sign(at === "claims" ? value : {}, at === "header" ? value : {})))[1]?.shown).not.toContain(trace);
    for (const n of ["issuer", "jwks_uri"]) {
      const before = idp.metadata[n];
      idp.metadata[n] = value;
      expect((await check(idp, minting())).shown, n).not.toContain(trace);
      idp.metadata[n] = before;
    }
  });

  it("as a number, in a code the answer may have, and in the ID-JAG the Action minted", async () => {
    const idp = await fakeIdp();
    idp.routes.set(`${ISSUER}/token`, async () => json({ access_token: await idp.sign({ exp: 4815162342 }), token_type: "4815162342", issued_token_type: "x4815162342", expires_in: 4815162342 }));
    expect((await check(idp, minting("4815162342"))).shown).not.toContain("4815162342");
    const token = await idp.sign();
    const [, r] = await both(idp, token, { scope: token });
    expect(r?.shown).not.toContain(token.slice(0, 20));
  });

  it("the workflow's own inputs are still shown, even with a short secret inside them", async () => {
    const idp = await fakeIdp();
    idp.metadata.issuer = `${ISSUER}/`;
    const r = await check(idp, minting("example"));
    expect(r.line("metadata.issuer")).toContain(`must be exactly "${ISSUER}"; it is (not shown).`);
    // Also when the IdP sends the input itself, in the wrong place.
    idp.metadata.issuer = ISSUER;
    idp.routes.set(`${ISSUER}/token`, async () => json({ access_token: await idp.sign({ client_id: AUDIENCE }) }));
    expect((await check(idp, minting("example"))).line("claim.client_id")).toContain(`it is "${AUDIENCE}"`);
  });
});

describe("what helps to fix a rule is still shown", () => {
  it("a number where a string belongs is explained as that", async () => {
    const idp = await fakeIdp();
    const r = await check(idp, { token: await idp.sign({ client_id: 12345, resource: 12345, jti: 12345, scope: 12345, iss: 12345 }, { kid: 12345 }) });
    expect(r.shown).not.toMatch(/12345|7777/);
    expect(r.shown).not.toContain(NOTHING_SAID);
    expect(r.line("claim.client_id")).toContain("client_id is REQUIRED");
    expect(r.line("claim.resource")).toContain("resource must be a string");
    expect(r.line("claim.scope")).toContain("scope must be one string");
    expect(r.line("claim.iss")).toContain("it is (not shown).");
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ error: 5 }), { status: 400, headers: { "content-type": "application/json" } }));
    expect((await check(idp, minting())).line("exchange.status")).toContain("without an OAuth error response");
  });

  it("an ID-JAG with many short values, and one too long to read", async () => {
    const idp = await fakeIdp();
    const groups = Array.from({ length: 1000 }, (_, i) => `g${i}`);
    const many = Object.fromEntries(Array.from({ length: 700 }, (_, i) => [`c${i}`, i % 2 ? "a" : i % 9]));
    for (const claims of [{ groups }, many]) {
      const [, r] = await both(idp, await idp.sign(claims));
      expect(r?.passed).toBe(true);
      expect(r?.shown).not.toContain(NOTHING_SAID);
    }
    const [, long] = await both(idp, await idp.sign({ groups: groups.concat(groups, groups) }));
    expect(long?.failed).toContain("jwt.structure");
    expect(long?.line("exchange.expires_in")).toContain("not compared");
    expect(long?.shown).not.toContain(NOTHING_SAID);
  });

  it("the values the rules ask for, whatever the user's claims say and whatever stands next to them", async () => {
    const idp = await fakeIdp();
    const token = await idp.sign({ provider: "oauth", kind: "application", x: "n_a" });
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ access_token: token, token_type: "N_A", issued_token_type: URN, expires_in: 300, scope: "read" }), { headers: { "content-type": "application/json; profile=\"x\"", "cache-control": 'no-cache="set-cookie", no-store' } }));
    const r = await check(idp, minting());
    expect(r.passed).toBe(true);
    expect(r.shown).not.toContain(NOTHING_SAID);
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ access_token: token }), { headers: { "content-type": "text/html; charset=utf-8", "cache-control": "private, max-age=0" } }));
    const wrong = await check(idp, minting());
    expect(wrong.line("exchange.status")).toContain('Content-Type is "text/html; charset=utf-8"');
    expect(wrong.line("exchange.no_store")).toContain('it has "private, max-age=0"');
  });

  it("a good ID-JAG: every rule has its details", async () => {
    const idp = await fakeIdp();
    for (const r of await both(idp, await idp.sign({ act: { sub: "agent", iss: ISSUER }, sub_id: { format: "email", email: "who@example.org" }, auth_time: base.now, acr: "1", amr: ["pwd"], roles: ["read"] }))) {
      expect(r.passed).toBe(true);
      expect(r.shown).not.toContain(NOTHING_SAID);
    }
  });

  it("wrong values of the right type, also when a user's claim has the same text", async () => {
    const idp = await fakeIdp();
    idp.metadata.issuer = `${ISSUER}/`;
    const token = await idp.sign({ iss: "https://other.example.com", aud: "https://elsewhere.example.net", scope: "read", act: { sub: "agent", iss: ISSUER }, roles: ["read"], azp: AUDIENCE }, { typ: "JWT" });
    const r = await check(idp, { token });
    expect(r.line("metadata.issuer")).toContain(`must be exactly "${ISSUER}"; it is "${ISSUER}/"`);
    expect(r.line("claim.iss")).toContain('it is "https://other.example.com"');
    expect(r.line("claim.aud")).toContain(`"${AUDIENCE}"`);
    expect(r.line("header.typ")).toContain('it is "JWT"');
    idp.metadata.issuer = ISSUER;
    const [, minted] = await both(idp, await idp.sign({ roles: ["read"] }), { token_type: "Bearer", issued_token_type: "urn:ietf:params:oauth:token-type:access_token", scope: "read write" });
    expect(minted?.line("exchange.token_type")).toContain('it is "Bearer"');
    expect(minted?.line("exchange.issued_token_type")).toContain('it is "urn:ietf:params:oauth:token-type:access_token"');
    expect(minted?.line("exchange.scope")).toContain(`"read write" isn't the ID-JAG's scope "read"`);
    idp.routes.set(`${ISSUER}/token`, () => new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400, headers: { "content-type": "application/json" } }));
    expect((await check(idp, minting())).line("exchange.status")).toContain('HTTP 400 with error "invalid_grant"');
  });

  it("a message that explains something else than the real one isn't used", () => {
    const rule = (message: string) => ({ id: "x", level: "MUST" as const, cite: "c", outcome: "fail" as const, message });
    const written = (real: string, copy: string) => explain([rule(real)], [rule(copy)])[0]?.message;
    expect(written('x must be a; it is "who".', 'x must be a; it is "~".')).toBe("x must be a; it is (not shown).");
    expect(written("x is REQUIRED.", 'x must be a; it is "~".')).toBe(NOTHING_SAID);
    expect(written('x must be a; it is "who".', "x is REQUIRED.")).toBe(NOTHING_SAID);
    expect(explain([rule("x is REQUIRED.")], [])[0]?.message).toBe(NOTHING_SAID);
  });

  it("the header and claims of the wrong type are named", async () => {
    const idp = await fakeIdp();
    const r = markdown(await run({ ...base, idJag: { token: await idp.sign({ tenant: { a: 1 }, scope: ["read"] }, { kid: { a: 1 } }) } }, idp.fetch));
    expect(r).toContain("Of the wrong type, so not shown: kid.");
    expect(r).toContain("Of the wrong type, so not shown: scope, tenant.");
  });
});
