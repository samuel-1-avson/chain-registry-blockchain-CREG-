import { test } from "node:test";
import assert from "node:assert/strict";
import { parseEpoch } from "../src/model/evidence.ts";

test("epoch input accepts only whole non-negative safe integers", () => {
  assert.equal(parseEpoch("0"), 0);
  assert.equal(parseEpoch(" 12 "), 12);
  assert.equal(parseEpoch(""), null);
  assert.equal(parseEpoch("1.5"), null);
  assert.equal(parseEpoch("-1"), null);
  assert.equal(parseEpoch("1e3"), null);
  assert.equal(parseEpoch("9007199254740993"), null);
});
