import { test } from "node:test";
import assert from "node:assert/strict";
import { WIRE_VERSION } from "./index.js";

test("wire version", () => assert.equal(WIRE_VERSION, "v1"));
