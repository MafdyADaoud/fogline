import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { build, render } from "./build.mjs";

const ACTION = "https://forms.example/subscribe?list=a&tag=b";

test("refuses a missing or insecure form address", () => {
  const html = '<form action="{{WAITLIST_FORM_ACTION}}">';
  assert.throws(() => render(html, ""), /not set/);
  assert.throws(() => render(html, "http://forms.example/"), /https/);
  assert.throws(() => render(html, "javascript:alert(1)"), /https/);
  assert.throws(() => render("<form>", ACTION), /has no/);
});

test("escapes the form address", () => {
  assert.equal(render('"{{WAITLIST_FORM_ACTION}}"', ACTION), '"https://forms.example/subscribe?list=a&amp;tag=b"');
});

test("builds one headline, one image and an email form, with nothing loaded from other sites", async () => {
  const out = await mkdtemp(join(tmpdir(), "fogline-site-"));
  try {
    await build(out, ACTION);
    const html = await readFile(join(out, "index.html"), "utf8");
    assert.equal(html.match(/<h1[ >]/g).length, 1);
    assert.equal(html.match(/<img /g).length, 1);
    assert.match(html, /<form [^>]*action="https:\/\/forms\.example\/[^"]*" method="post">/);
    assert.match(html, /<input [^>]*type="email" name="email"[^>]* required>/);
    assert.ok(!html.includes("{{"));
    assert.ok(!/<script|<iframe|<link rel="stylesheet"|@import|src="https?:|url\(https?:/.test(html));

    const files = await readdir(out);
    for (const [, src] of html.matchAll(/src="([^"]+)"/g)) assert.ok(files.includes(src), src);
  } finally {
    await rm(out, { recursive: true });
  }
});
