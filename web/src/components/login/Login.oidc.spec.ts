// Copyright 2026 OpenObserve Inc.
import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createStore } from "vuex";
import { createMemoryHistory, createRouter } from "vue-router";
import i18n from "@/locales";
import appStore from "@/stores";
import Login from "@/components/login/Login.vue";

vi.mock("@/aws-exports", () => ({ default: { isCloud: "false", isEnterprise: "false" } }));
vi.mock("@/lib/feedback/Toast/useToast", () => ({ toast: vi.fn() }));
vi.mock("@openobserve/browser-rum", () => ({
  openobserveRum: { setUser: vi.fn(), startSessionReplayRecording: vi.fn() },
}));

const mountLogin = async (path = "/") => {
  const store = createStore({
    state: { zoConfig: { native_login_enabled: false }, userInfo: {} },
  });
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: "/:path(.*)*", component: { template: "<div />" } }],
  });
  await router.push(path);
  const wrapper: any = mount(Login, { global: { plugins: [i18n, store, router] } });
  await flushPromises();
  return { store, wrapper };
};

describe("Login with OSS OIDC", () => {
  beforeEach(() => {
    appStore.state.zoConfig = { oidc_enabled: true };
  });

  afterEach(() => {
    appStore.state.zoConfig = {};
    vi.unstubAllGlobals();
  });

  it("shows SSO and offers local login only when the server allows it", async () => {
    const { store, wrapper } = await mountLogin();
    expect(wrapper.vm.showSSO).toBe(true);
    expect(wrapper.vm.showInternalLogin).toBe(false);
    expect(wrapper.find("#login-internal-form").exists()).toBe(false);
    store.state.zoConfig.native_login_enabled = true;
    await flushPromises();
    expect(wrapper.vm.showInternalLogin).toBe(true);
    wrapper.unmount();
  });

  it("sends SSO to the OIDC login and shows a failed sign-in in the shared SSO banner", async () => {
    const assign = vi.fn();
    vi.stubGlobal("location", { ...window.location, assign });
    const { wrapper } = await mountLogin("/?sso_error=sign_in_failed");
    expect(wrapper.find('[data-test="login-sso-error-banner"]').exists()).toBe(true);
    await wrapper.get('[data-test="sso-login-btn"]').trigger("click");
    expect(assign).toHaveBeenCalledWith(expect.stringMatching(/\/auth\/oidc\/login$/));
    wrapper.unmount();
  });
});
