// Run by cmd/qv-approval-web's Go test with `node --test`. The cases are shared with the core's Go test.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkReturn, returnTo, hashRoute } from "../../../web/approval/return.js";

const cases = JSON.parse(readFileSync(new URL("../../../internal/weborigin/testdata/return-cases.json", import.meta.url)));

test("return URLs that are in the list's origins pass", () => {
  for (const u of cases.ok) assert.notEqual(checkReturn(u, cases.allowed), null, u);
});

test("every trick is refused", () => {
  for (const u of cases.bad) assert.equal(checkReturn(u, cases.allowed), null, JSON.stringify(u));
  assert.equal(checkReturn("https://console.example.com/", []), null);
  assert.equal(checkReturn("https://console.example.com/", undefined), null);
  // http is refused when the list (as qv-approval-web builds it in production) has no http origin
  assert.equal(checkReturn("http://localhost:5173/cb", ["https://console.example.com"]), null);
});

test("the way back carries the outcome and nothing else", () => {
  const url = returnTo("https://console.example.com/changes?x=1", "change", "c-1", "approved");
  assert.equal(url, "https://console.example.com/changes?x=1#change=c-1&result=approved");
  assert.equal(returnTo("https://console.example.com/", "withdrawal", "w 1", "error"), "https://console.example.com/#withdrawal=w+1&result=error");
});

test("the hash route keeps its query apart", () => {
  const [path, q] = hashRoute("#/changes/abc?return=https%3A%2F%2Fconsole.example.com%2Fx%3Fa%3D1");
  assert.equal(path, "/changes/abc");
  assert.equal(q.get("return"), "https://console.example.com/x?a=1");
  assert.deepEqual([...hashRoute("#/enrol")[1]], []);
});

// The page reads a change from its canonical bytes with its own parser (intent.js). These are the golden vector of internal/change (made by a separate script).
import { checkedChange, fromHex, parseChange } from "../../../web/approval/intent.js";
const GOLDEN = "71762d6368616e67652d76310a0000002437663163326433652d346135622d346336642d386539662d306131623263336434653566000000056f72672d31000000046e6f6f7000000006757365722d610000000a313739363239353630300000000a31373936333832303030000000107b226e6f7465223a2268656c6c6f227d";
const GOLDEN_HASH = "2b8078b1d8d258199683b01517ceb667961ffbfab86e08cccbdc13071fc31dce";
const ID = "7f1c2d3e-4a5b-4c6d-8e9f-0a1b2c3d4e5f";
const b64 = (hex) => Buffer.from(hex, "hex").toString("base64");

test("the page reads the go vector", async () => {
  const c = parseChange(fromHex(GOLDEN));
  assert.deepEqual([c.id, c.org, c.kind, c.requested_by, c.created_at, c.expires_at, c.payload], [ID, "org-1", "noop", "user-a", "1796295600", "1796382000", '{"note":"hello"}']);
  const ok = await checkedChange({ canonical: b64(GOLDEN), hash: GOLDEN_HASH }, ID);
  assert.equal(ok.change.payloadValue.note, "hello");
});

test("the page refuses a change whose hash, id or bytes are not right", async () => {
  await assert.rejects(checkedChange({ canonical: b64(GOLDEN), hash: "00".repeat(32) }, ID), /not the hash/);
  await assert.rejects(checkedChange({ canonical: b64(GOLDEN), hash: GOLDEN_HASH }, "other-id"), /another change/);
  await assert.rejects(checkedChange({ canonical: b64(GOLDEN + "00"), hash: GOLDEN_HASH }, ID));
  assert.throws(() => parseChange(fromHex(GOLDEN.slice(0, -2))), /cut short/);
  assert.throws(() => parseChange(fromHex("71762d696e74656e742d76320a" + GOLDEN.slice(26))), /not a change/);
});
