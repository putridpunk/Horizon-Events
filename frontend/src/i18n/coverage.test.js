// Fails when a screen gains English text that no language has a translation for. Without this check, new text
// quietly stays English until someone notices. If the text is deliberately untranslated (a technical term,
// a product name), add it to src/i18n/untranslated.json.
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { PHRASES } from "./langs/pt.js";
import { SOURCE_PATTERNS } from "./patterns.js";
import allowed from "./untranslated.json";

const SRC = join(__dirname, "..");

function sourceFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      if (!["i18n", "test", "node_modules"].includes(name)) out.push(...sourceFiles(path));
    } else if (name.endsWith(".jsx") && !name.includes(".test.")) out.push(path);
  }
  return out;
}

const CODE = /[;=$`{}[\]|*\\<>]|\b(?:const|return|function|import|export)\b/;

function candidates(src) {
  const found = new Set();
  const add = (raw) => {
    const t = raw.split(/\s+/).filter(Boolean).join(" ");
    if (t.length < 2 || !/[A-Za-z]{2}/.test(t)) return;
    if (!t.includes(" ") && (t === t.toLowerCase() || /[_.]/.test(t))) return; // identifiers, values, urls
    if (!/^[A-Z]/.test(t) || CODE.test(t)) return; // code, or a fragment
    found.add(t);
  };
  for (const m of src.matchAll(/(?:>|\})([^<>{}]*[A-Za-z][^<>{}]*)(?:<|\{)/g)) add(m[1]);
  for (const m of src.matchAll(/\b(?:placeholder|aria-label|title|alt)="([^"{}]+)"/g)) add(m[1]);
  return found;
}

describe("translation coverage", () => {
  it("has a translation for every English text on screen", () => {
    const missing = new Set();
    for (const file of sourceFiles(SRC)) {
      for (const text of candidates(readFileSync(file, "utf8"))) {
        if (Object.prototype.hasOwnProperty.call(PHRASES, text)) continue;
        if (SOURCE_PATTERNS.some(([pattern]) => pattern.test(text))) continue;
        if (allowed.includes(text)) continue;
        missing.add(text);
      }
    }
    expect([...missing].sort()).toEqual([]);
  });
});
