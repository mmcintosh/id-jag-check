// Finds the secrets the Action was given, or minted, in what your IdP sends back. The runner's masks only match a value
// exactly as it was registered, so not once it is encoded, escaped for Markdown or cut short.

/** Text holds a secret when it has this many characters in a row from a secret, or all of a shorter one. */
const RUN = 16;

/** Whether text holds one of the secrets, or a long part of one: as it is, URL-encoded or in base64, in any case. */
export function secretFinder(secrets: readonly string[]): (text: string) => boolean {
  const bySize = new Map<number, Set<string>>();
  for (const secret of secrets.flatMap((s) => [s, ...s.split(/\r?\n/)]).filter((s) => s.trim() !== "")) {
    const bytes = Buffer.from(secret);
    for (const form of [secret, bytes.toString("base64").replace(/=+$/, ""), bytes.toString("base64url")]) {
      const text = form.toLowerCase();
      const size = Math.min(RUN, text.length);
      const runs = bySize.get(size) ?? new Set<string>();
      for (let i = 0; i + size <= text.length; i++) runs.add(text.slice(i, i + size));
      bySize.set(size, runs);
    }
  }
  const holds = (text: string) => {
    for (const [size, runs] of bySize) for (let i = 0; i + size <= text.length; i++) if (runs.has(text.slice(i, i + size))) return true;
    return false;
  };
  return (text) => [...new Set([text, urlDecoded(text), urlDecoded(text.replace(/\+/g, " "))])].some((t) => holds(t.toLowerCase()));
}

/** Every %XX run that is valid UTF-8, decoded; anything else is left as it is. */
const urlDecoded = (text: string) =>
  text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      return run;
    }
  });
