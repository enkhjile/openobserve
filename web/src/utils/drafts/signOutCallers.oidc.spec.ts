// Copyright 2026 OpenObserve Inc.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..", "..");
// Upstream's /logout guard; withOidcRoutes removes that route, so its call never runs.
const UNREACHABLE = new Set(["composables/shared/router.ts"]);

const unawaitedCalls = (): string[] =>
  (readdirSync(SRC, { recursive: true }) as string[])
    .filter((file) => /\.(ts|vue)$/.test(file) && !file.endsWith(".spec.ts"))
    .filter((file) => !UNREACHABLE.has(file))
    .flatMap((file) =>
      readFileSync(join(SRC, file), "utf8")
        .split("\n")
        .map((line, index) => ({ line, at: `${file}:${index + 1}` }))
        .filter(({ line }) => /\bendSignedInSession\(/.test(line))
        .filter(({ line }) => !/(await|\?\?=)\s+endSignedInSession\(/.test(line))
        .map(({ at }) => at),
    );

describe("endSignedInSession callers", () => {
  it("await it, so OIDC revocation and the local cleanup finish before the caller navigates", () => {
    expect(unawaitedCalls()).toEqual([]);
  });
});
