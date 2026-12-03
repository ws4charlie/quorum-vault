// Where the page may send the person back to after an approval. The console names the place (?return= in the link); the core checked it when it made the link,
// and the page checks it again here, because the link is only text until the page acts on it.
//
// The rule is the core's (internal/weborigin CheckReturn), and both run the same cases (internal/weborigin/testdata/return-cases.json): the origin of the return URL must EQUAL one of
// cfg.return_origins (which qv-approval-web checked at start: https, or http on loopback in dev and test only). Equal means scheme, host and port, never a
// prefix or a suffix, so a longer host that merely starts with an allowed one, and a URL whose userinfo looks like an allowed host, do not pass.
// Refused too: userinfo, a fragment (the page adds its own), a space, control or non-ASCII character, a backslash, a URL longer than 2048 characters.

// checkReturn returns the URL to use, or null when it must not be used.
export function checkReturn(raw, allowedOrigins) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return null;
  if (/[^\x21-\x7e]/.test(raw) || raw.includes("\\") || raw.includes("#")) return null;
  let u;
  try { u = new URL(raw); } catch { return null; }
  if (u.username !== "" || u.password !== "") return null;
  if (u.protocol !== "https:" && u.protocol !== "http:") return null;
  if (!Array.isArray(allowedOrigins) || !allowedOrigins.includes(u.origin)) return null;
  return u.href;
}

// returnTo is the URL to navigate to when the page is done: the checked return URL and what happened, in the fragment. Nothing secret goes in it (no token, no
// assertion, no hash): the console reads the state again from its own API and trusts nothing here.
export function returnTo(checkedURL, what, id, result) {
  const u = new URL(checkedURL);
  u.hash = new URLSearchParams({ [what]: id, result }).toString();
  return u.href;
}

// hashRoute splits the page's hash into a path and its query: "#/changes/abc?return=..." is ["/changes/abc", URLSearchParams].
export function hashRoute(hash) {
  const h = hash.startsWith("#") ? hash.slice(1) : hash;
  const i = h.indexOf("?");
  return i < 0 ? [h, new URLSearchParams()] : [h.slice(0, i), new URLSearchParams(h.slice(i + 1))];
}
