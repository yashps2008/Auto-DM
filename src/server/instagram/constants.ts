import "server-only";

/**
 * Facebook Login for Business / Meta Unified Login.
 */
export const GRAPH_API_VERSION = "v25.0";
export const GRAPH_HOST = "https://graph.facebook.com";
export const GRAPH_BASE_URL = `${GRAPH_HOST}/${GRAPH_API_VERSION}`;

/** Meta Unified Login authorization. */
export const IG_AUTHORIZE_URL = "https://www.facebook.com/dialog/oauth";

/** Login configuration ID from Meta Developer Dashboard. */
export const IG_LOGIN_CONFIG_ID = "3127443784126459";

/** OAuth authorization-code exchange endpoint. */
export const IG_TOKEN_URL = `${GRAPH_BASE_URL}/oauth/access_token`;

/** Legacy constants retained temporarily for existing imports. */
export const IG_SHORT_TOKEN_URL = "https://api.instagram.com/oauth/access_token";
export const IG_LONG_TOKEN_URL = `${GRAPH_HOST}/access_token`;
export const IG_REFRESH_TOKEN_URL = `${GRAPH_HOST}/refresh_access_token`;

/** Legacy scopes; the new Unified Login flow will use the Meta configuration. */
export const IG_SCOPES = [
  "instagram_business_basic",
  "instagram_business_manage_comments",
  "instagram_business_manage_messages",
] as const;

/** Meta limit for Private Reply / DM text. */
export const DM_MAX_CHARS = 1000;

/** Button template text limit. */
export const BUTTON_TEMPLATE_TEXT_MAX = 640;

/** Button title limit. */
export const BUTTON_TITLE_MAX = 20;

/** Instagram caption/comment limit. */
export const COMMENT_MAX_CHARS = 2200;
