import "server-only";
import { createHmac } from "node:crypto";
import { z } from "zod";
import { appUrl } from "@/env";
import { deriveKey, randomToken, safeEqual } from "@/server/crypto";
import type { InstagramAccount } from "@/server/db/schema";
import type { SubscriptionStatus } from "@/lib/webhook-diagnostics";
import { logger } from "@/server/log";
import { getSettings, setSetting } from "@/server/settings";
import { tokenResponseSchema, upsertAccount } from "./account";
import { IG_AUTHORIZE_URL, IG_LOGIN_CONFIG_ID, IG_TOKEN_URL } from "./constants";
import { GraphApiError, graphId, graphRequest, safeErrorMessage } from "./graph";

const log = logger("oauth");

export const OAUTH_STATE_COOKIE = "ig_oauth_state";
export const OAUTH_STATE_MAX_AGE_S = 10 * 60;
export const OAUTH_CALLBACK_PATH = "/api/instagram/oauth/callback";

export type OAuthErrorCode =
  | "missing_app_credentials"
  | "access_denied"
  | "invalid_state"
  | "missing_code"
  | "missing_permissions"
  | "token_exchange_failed"
  | "profile_fetch_failed";

export class OAuthFlowError extends Error {
  override readonly name = "OAuthFlowError";

  constructor(
    readonly code: OAuthErrorCode,
    readonly cause?: unknown,
  ) {
    super(code);
  }
}

export function oauthRedirectUri(): string {
  return `${appUrl()}${OAUTH_CALLBACK_PATH}`;
}

/* ---------------------------------- state ---------------------------------- */

function signState(state: string): string {
  return createHmac("sha256", deriveKey("session"))
    .update(`ig-oauth:${state}`)
    .digest("base64url");
}

export function createOAuthState(): { state: string; cookieValue: string } {
  const state = randomToken(32);
  return { state, cookieValue: `${state}.${signState(state)}` };
}

export function verifyOAuthState(
  returnedState: string | null,
  cookieValue: string | undefined,
): boolean {
  if (!returnedState || !cookieValue) return false;

  const dot = cookieValue.lastIndexOf(".");
  if (dot <= 0) return false;

  const state = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);

  return safeEqual(sig, signState(state)) && safeEqual(state, returnedState);
}

/* ---------------------------------- flow ----------------------------------- */

async function getAppCredentials(): Promise<{
  appId: string;
  appSecret: string;
}> {
  const s = await getSettings(["meta.appId", "meta.appSecret"]);
  const appId = s["meta.appId"];
  const appSecret = s["meta.appSecret"];

  if (!appId || !appSecret) {
    throw new OAuthFlowError("missing_app_credentials");
  }

  return { appId, appSecret };
}

/** Builds the Meta Unified Login authorization URL. */
export async function buildAuthorizeUrl(state: string): Promise<string> {
  const { appId } = await getAppCredentials();

  const url = new URL(IG_AUTHORIZE_URL);

  url.searchParams.set("client_id", appId);
  url.searchParams.set("config_id", IG_LOGIN_CONFIG_ID);
  url.searchParams.set("redirect_uri", oauthRedirectUri());
  url.searchParams.set("response_type", "code");
  url.searchParams.set("state", state);
  url.searchParams.set("display", "popup");
  url.searchParams.set("override_default_response_type", "true");

  return url.toString();
}

/* -------------------------------- token ------------------------------------ */

const assignedInstagramSchema = z.object({
  data: z.array(
    z.object({
      id: graphId,
      username: z.string().min(1),
      name: z.string().optional(),
      profile_picture_url: z.string().optional(),
    }),
  ),
});

const subscribeSchema = z.object({
  success: z.boolean().optional(),
});

export interface ConnectResult {
  account: InstagramAccount;
  subscribed: boolean;
}

/**
 * Completes Meta Unified Login:
 * authorization code -> system-user token -> assigned Instagram account.
 */
export async function completeOAuth(rawCode: string): Promise<ConnectResult> {
  const { appId, appSecret } = await getAppCredentials();
  const code = rawCode.replace(/#_$/, "");

  let token: z.infer<typeof tokenResponseSchema>;

  try {
    token = await graphRequest({
      path: IG_TOKEN_URL,
      query: {
        client_id: appId,
        client_secret: appSecret,
        redirect_uri: oauthRedirectUri(),
        code,
      },
      schema: tokenResponseSchema,
      retries: 0,
    });
  } catch (err) {
    throw new OAuthFlowError("token_exchange_failed", err);
  }

  let profile: z.infer<typeof assignedInstagramSchema>["data"][number];

  try {
    const result = await graphRequest({
      path: "/me/assigned_instagram_accounts",
      query: {
        fields: "id,username,name,profile_picture_url",
      },
      accessToken: token.access_token,
      schema: assignedInstagramSchema,
    });

    if (!result.data.length) {
      throw new Error("No Instagram account assigned to this login.");
    }

    profile = result.data[0]!;
  } catch (err) {
    throw new OAuthFlowError("profile_fetch_failed", err);
  }

  const account = await upsertAccount({
    igUserId: profile.id,
    username: profile.username,
    name: profile.name ?? null,
    profilePictureUrl: profile.profile_picture_url ?? null,
    accessToken: token.access_token,
    expiresInSeconds: token.expires_in ?? null,
  });

  const status = await subscribeAndRecord(token.access_token, "connect");

  return {
    account,
    subscribed: status.ok,
  };
}

/* ------------------------------- webhooks --------------------------------- */

export async function subscribeToWebhooks(
  accessToken: string,
): Promise<boolean> {
  return (await subscribeWithDetails(accessToken)).ok;
}

export const WEBHOOK_SUBSCRIBED_FIELDS = "comments,messaging_postbacks";

const subscribedAppsSchema = z.object({
  data: z
    .array(
      z.looseObject({
        subscribed_fields: z.array(z.string()).optional(),
      }),
    )
    .optional(),
});

export async function subscribeWithDetails(
  accessToken: string,
): Promise<{ ok: boolean; fields?: string[]; error?: string }> {
  try {
    const res = await graphRequest({
      method: "POST",
      path: "/me/subscribed_apps",
      query: {
        subscribed_fields: WEBHOOK_SUBSCRIBED_FIELDS,
      },
      accessToken,
      schema: subscribeSchema,
      idempotent: true,
    });

    if (res.success === false) {
      return {
        ok: false,
        error: "Instagram answered success: false",
      };
    }
  } catch (err) {
    if (err instanceof GraphApiError) {
      return {
        ok: false,
        error: safeErrorMessage(err, [accessToken], 300),
      };
    }

    throw err;
  }

  try {
    const current = await graphRequest({
      path: "/me/subscribed_apps",
      accessToken,
      schema: subscribedAppsSchema,
      retries: 0,
      timeoutMs: 5000,
    });

    const fields = [
      ...new Set(
        (current.data ?? []).flatMap(
          (item) => item.subscribed_fields ?? [],
        ),
      ),
    ].slice(0, 20);

    return { ok: true, fields };
  } catch {
    return { ok: true };
  }
}

export async function subscribeAndRecord(
  accessToken: string,
  source: SubscriptionStatus["source"],
): Promise<SubscriptionStatus> {
  const result = await subscribeWithDetails(accessToken);

  const status: SubscriptionStatus = {
    ok: result.ok,
    at: new Date().toISOString(),
    source,
    ...(result.fields ? { fields: result.fields } : {}),
    ...(result.error ? { error: result.error } : {}),
  };

  try {
    await setSetting("webhook.subscription", status);
  } catch (err) {
    log.warn("webhook.subscription_record_failed", {
      err: safeErrorMessage(err),
    });
  }

  log.info("webhook.subscribed", {
    ok: status.ok,
    source,
    fields: status.fields,
  });

  return status;
}
