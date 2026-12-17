import assert from "node:assert/strict"
import { test } from "node:test"

import { describe, parse, serialize } from "../src/lib/expression.ts"

const roundtrip = (e: string) => {
  const g = parse(e)
  return g && serialize(g)
}

test("what the rows produce comes back unchanged", () => {
  for (const e of [
    'starts_with(http.request.uri.path, "/admin") and not ip.src in {203.0.113.0/24}',
    'http.request.uri.path in {"/wp-login.php" "/xmlrpc.php"} and not ip.src.country in {"ID"}',
    'not ip.src.country in {"ID"} and not bot.verified',
    "ip.src in $hitam and bot.score lt 30",
    '(http.host eq "a.b" and ssl) or http.user_agent matches "a\\\\.b\\"c"',
    'any(http.request.headers["x-key"][*] eq "rahasia")',
    'not starts_with(http.request.uri.path, "/x") or bot.score ge 5',
    "ip.src in {2001:db8::/32 1.2.3.4}",
    'http.host ne "a" and not http.referer contains "evil"',
  ]) {
    assert.equal(roundtrip(e), e)
    assert.ok(describe(e))
  }
})

test("other spellings are understood", () => {
  for (const [a, b] of [
    ['http.request.method == "POST" && ssl', 'http.request.method in {"POST"} and ssl'],
    ["((bot.ai or not (ssl)))", "bot.ai or not ssl"],
    ['not http.host eq "a"', 'http.host ne "a"'],
    ['http.user_agent matches "a\\.b"', 'http.user_agent matches "a\\\\.b"'],
  ])
    assert.equal(roundtrip(a), b)
})

test("what the rows cannot express is refused", () => {
  for (const e of [
    "ssl and (bot.ai or ssl)",
    'lower(http.host) eq "a"',
    "not (ssl and bot.ai)",
    "bot.ai xor ssl",
    'http.host matches r"a"',
    'http.host eq "a" trailing',
    "ip.src.asnum in {1..5}",
    'http.request.uri.path in {"a,b"}',
    'not any(http.request.headers["a"][*] eq "b")',
    'http.request.headers["a"] eq "b"',
    'http.host eq "a\\n"',
    "bot.ai eq false",
    'http.host eq ""',
    "true",
    "",
  ])
    assert.equal(parse(e), null, e)
})
