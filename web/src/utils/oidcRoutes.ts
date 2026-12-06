// Copyright 2026 OpenObserve Inc.
import type { RouteRecordRaw } from "vue-router";

const LOGOUT_PATH = "/logout";
const CALLBACK_PATH = "/oidc/cb";

/** Replaces upstream's /logout with the confirmation page and adds the OIDC callback. */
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
  return [
    // Upstream's guard signs out unconfirmed and navigates before revocation ends, so it must not survive.
    ...parentRoutes.filter((route) => route.path !== LOGOUT_PATH && route.path !== CALLBACK_PATH),
    ...oidcRoutes,
  ];
};
