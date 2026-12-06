// Copyright 2026 OpenObserve Inc.
import type { RouteRecordRaw } from "vue-router";

const LOGOUT_PATH = "/logout";
const CALLBACK_PATH = "/oidc/cb";

/** Puts the confirmation page and the OIDC callback where upstream's /logout was, or at the end. */
export const withOidcRoutes = (parentRoutes: RouteRecordRaw[]): RouteRecordRaw[] => {
  const oidcRoutes: RouteRecordRaw[] = [
    {
      path: LOGOUT_PATH,
      // An HttpOnly session can outlive its locally cached display profile.
      meta: { public: true },
      component: () => import("@/views/ConfirmSignOut.vue"),
    },
    {
      path: CALLBACK_PATH,
      // The view reads identity from the HttpOnly session and needs no cached profile.
      meta: { public: true },
      component: () => import("@/views/OidcCallback.vue"),
    },
  ];
  const routes: RouteRecordRaw[] = [];
  let placed = false;
  for (const route of parentRoutes) {
    if (route.path === LOGOUT_PATH && !placed) {
      routes.push(...oidcRoutes);
      placed = true;
    }
    // Upstream's guard signs out unconfirmed and navigates before revocation ends, so it must not survive.
    if (route.path !== LOGOUT_PATH && route.path !== CALLBACK_PATH) routes.push(route);
  }
  return placed ? routes : [...routes, ...oidcRoutes];
};
