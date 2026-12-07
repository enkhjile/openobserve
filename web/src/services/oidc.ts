// Copyright 2026 OpenObserve Inc.
import axios from "axios";
import store from "@/stores";

export interface OidcSessionProfile {
  email: string;
  name: string;
  given_name: string;
  family_name: string;
  exp: number;
}

type ConfigStore = { state: { zoConfig: { oidc_enabled?: boolean } } };

// Auth failures must reach the login UI without the global 401 reload interceptor.
export const authClient = () =>
  axios.create({ baseURL: store.state.API_ENDPOINT, withCredentials: true });
const oidc = {
  enabled: (config: ConfigStore) => config.state.zoConfig.oidc_enabled === true,
  loginUrl: () => `${store.state.API_ENDPOINT.replace(/\/$/, "")}/auth/oidc/login`,
  // False leaves the sign-in to Dex; true means the page is already leaving for the OIDC provider.
  startSignIn: (config: ConfigStore) => {
    if (!oidc.enabled(config)) return false;
    window.location.assign(oidc.loginUrl());
    return true;
  },
  session: async (): Promise<OidcSessionProfile> =>
    (await authClient().get<OidcSessionProfile>("/auth/oidc/session")).data,
  logout: async (): Promise<void> => {
    await authClient().post("/auth/oidc/logout");
  },
};
export default oidc;
