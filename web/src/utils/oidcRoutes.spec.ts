// Copyright 2026 OpenObserve Inc.
import { describe, expect, it, vi } from "vitest";
import { createStore } from "vuex";
import createAppRouter from "@/router/index";

vi.mock("@/views/ConfirmSignOut.vue", () => ({ default: { name: "ConfirmSignOut" } }));
vi.mock("@/views/OidcCallback.vue", () => ({ default: { name: "OidcCallback" } }));

const viewName = async (path: string) => {
  const [record] = createAppRouter(createStore({ state: {} })).resolve(path).matched;
  const load = record.components?.default as () => Promise<{ default: { name: string } }>;
  return { record, name: (await load()).default.name };
};

describe("withOidcRoutes", () => {
  it("serves /logout from the public confirmation page instead of upstream's guard", async () => {
    const { record, name } = await viewName("/logout");
    expect(name).toBe("ConfirmSignOut");
    expect(record.beforeEnter).toBeUndefined();
    expect(record.meta.public).toBe(true);
  });

  it("serves /oidc/cb from the public callback view", async () => {
    const { record, name } = await viewName("/oidc/cb");
    expect(name).toBe("OidcCallback");
    expect(record.meta.public).toBe(true);
  });
});
