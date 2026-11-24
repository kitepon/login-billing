import { test } from "node:test";
import assert from "node:assert/strict";
import { qrSvg } from "./index.js";

/** The dark modules of qrSvg's output, quiet zone cut off: [rows][cols] of booleans. */
function modules(svg: string) {
  const size = Number(/viewBox="0 0 (\d+) \1"/.exec(svg)![1]);
  const n = size - 8;
  const grid = Array.from({ length: n }, () => Array<boolean>(n).fill(false));
  for (const [, x, y, w] of svg.matchAll(/M(\d+) (\d+)h(\d+)v1h-\3z/g)) {
    assert.ok(Number(x) >= 4 && Number(y) >= 4 && Number(x) + Number(w) <= size - 4 && Number(y) < size - 4, "the dark modules stay out of the quiet zone");
    for (let i = 0; i < Number(w); i++) grid[Number(y) - 4]![Number(x) - 4 + i] = true;
  }
  return { n, size, grid };
}

const link = "https://login-billing.kitepon.dev/join/dev.example.app#lbw1:" + "A".repeat(22) + "." + "B".repeat(87) + ".google." + "x".repeat(1100) + "." + "y".repeat(100) + ".z";

test("qrSvg: a viewBox and no size, a quiet zone of 4 modules, about 129 modules for a 1300-character text", () => {
  const svg = qrSvg(link);
  assert.ok(svg.startsWith("<svg ") && svg.endsWith("</svg>"));
  assert.ok(!/<svg[^>]* (width|height)=/.test(svg), "the product sizes it");
  assert.match(svg, /viewBox="0 0 \d+ \d+"/);
  const { n, size } = modules(svg);
  assert.equal(size, n + 8);
  assert.ok(link.length > 1300 && n >= 121 && n <= 137, "modules: " + n);
  assert.match(svg, /<rect width="\d+" height="\d+" fill="#fff"\/>/);
});

test("qrSvg: the error correction level is L (the format information says 01) and the finder patterns stand", () => {
  const { n, grid } = modules(qrSvg(link));
  // 15 format bits at column 8 (bits 8..14 read down from row n-7) and the mask 0x5412: the two highest data bits are the level (L is 01)
  let bits = 0;
  for (let i = 14; i >= 10; i--) bits = (bits << 1) | (grid[n - 15 + i]![8] ? 1 : 0);
  assert.equal((bits ^ (0x5412 >> 10)) >> 3, 1);
  for (const [r, c] of [[0, 0], [0, n - 7], [n - 7, 0]] as const) {
    assert.ok(grid[r]![c] && grid[r + 6]![c + 6] && grid[r + 3]![c + 3] && !grid[r + 1]![c + 1], "finder at " + r + "," + c);
  }
});

test("qrSvg: a short text is a small version", () => {
  assert.equal(modules(qrSvg("hello")).n, 21);
});
