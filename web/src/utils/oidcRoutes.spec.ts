// Copyright 2026 OpenObserve Inc.
import { describe, expect, it, vi } from "vitest";
import { createStore } from "vuex";
import type { RouteRecordRaw } from "vue-router";
import useRoutes from "@/composables/shared/router";
import createAppRouter from "@/router/index";
import { withOidcRoutes } from "@/utils/oidcRoutes";

vi.mock("@/views/ConfirmSignOut.vue", () => ({ default: { name: "ConfirmSignOut" } }));
vi.mock("@/views/OidcCallback.vue", () => ({ default: { name: "OidcCallback" } }));

const viewName = async (path: string) => {
  const [record] = createAppRouter(createStore({ state: {} })).resolve(path).matched;
  const load = record.components?.default as () => Promise<{ default: { name: string } }>;
  return { record, name: (await load()).default.name };
};

const paths = (routes: RouteRecordRaw[]) => routes.map((route) => route.path);

describe("withOidcRoutes", () => {
  it("finds upstream's /logout record in the real shared routes, so it replaces rather than appends", () => {
    const upstream = useRoutes().parentRoutes as RouteRecordRaw[];
    const at = paths(upstream).indexOf("/logout");
    expect(at).toBeGreaterThanOrEqual(0);
    expect(paths(withOidcRoutes(upstream)).indexOf("/logout")).toBe(at);
  });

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

  it("replaces every /logout record in place and keeps one of each OIDC route", () => {
    const guard = vi.fn();
    const routes = withOidcRoutes([
      { path: "/login", redirect: "/" },
      { path: "/logout", redirect: "/", beforeEnter: guard },
      { path: "/cb", redirect: "/" },
      { path: "/logout", name: "envLogout", redirect: "/" },
      { path: "/oidc/cb", name: "envCallback", redirect: "/" },
    ]);
    expect(paths(routes)).toEqual(["/login", "/logout", "/oidc/cb", "/cb"]);
    expect(routes[1].meta?.public).toBe(true);
    expect(routes.some((route) => route.beforeEnter === guard || route.name)).toBe(false);
  });

  it("appends both public routes when upstream has no /logout record", () => {
    const routes = withOidcRoutes([
      { path: "/login", redirect: "/" },
      { path: "/cb", redirect: "/" },
    ]);
    expect(paths(routes)).toEqual(["/login", "/cb", "/logout", "/oidc/cb"]);
    expect(routes.slice(2).every((route) => route.meta?.public === true)).toBe(true);
  });
});
