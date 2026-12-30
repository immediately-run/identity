// env.ts — what the Worker is configured with (wrangler.toml, README.md).
import type { DirectoryObject } from './objects/directory';
import type { LimiterObject } from './objects/limiter';
import type { OnceObject } from './objects/once';
import type { RolesObject } from './objects/roles';
import type { SessionObject } from './objects/session';

export interface Env {
  SESSION: DurableObjectNamespace<SessionObject>;
  DIRECTORY: DurableObjectNamespace<DirectoryObject>;
  LIMITER: DurableObjectNamespace<LimiterObject>;
  ROLES: DurableObjectNamespace<RolesObject>;
  ONCE: DurableObjectNamespace<OnceObject>;

  /** `eu` in every deployment (R-ID-11). Empty where the runtime knows no jurisdictions: `wrangler dev` and the tests. */
  JURISDICTION: '' | 'eu';
  /** What a document that an owner signs must name: `staging` or `production`. */
  ENVIRONMENT: string;
  /** The page's origin, and the host that alone may serve identity. */
  ORIGIN: string;
  /** Whose callback pages the providers may return to. Staging adds the agent venue's. */
  REDIRECT_ORIGINS: string[];
  /** The backend's own address, not through `host`. `gone` once Firebase is. */
  BACKEND_URL: string;
  /** The public keys of the services that call identity. */
  CALLER_KEYS: Record<string, JsonWebKey[]>;
  /** Public keys for users' tokens beside the current one: the next key, and in an emergency the old one. */
  OTHER_USER_KEYS: JsonWebKey[];
  /** The owners' OpenSSH public key lines (§7.1). */
  OWNER_KEYS: string[];
  /** The Access application in front of the admin route. Without one, the route refuses everything. */
  ACCESS: { issuer: string; audience: string; emails: string[]; keys: (JsonWebKey & { kid: string })[] };
  /** The kiosks, which `host` serves too. They get attestations, and nothing else from here (R-ID-3). */
  KIOSK_ORIGINS: string[];
  /** The hostname of the page that runs Turnstile (§8). */
  ATTEST_HOSTNAME: string;

  /** Signs users' tokens. A private JWK. */
  USER_SIGNING_KEY: string;
  /** Identity's own service key (R-ID-15). A private JWK. */
  SERVICE_SIGNING_KEY: string;
  IDENTITY_CALL_KEY: string;
  SESSION_MAC_KEY: string;
  AUTH_STATE_SECRET: string;
  TURNSTILE_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  GITHUB_APP_ID?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
  GITHUB_APP_INSTALLATION_ID?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  APPLE_CLIENT_ID?: string;
  APPLE_TEAM_ID?: string;
  APPLE_KEY_ID?: string;
  APPLE_PRIVATE_KEY?: string;
}

/** The only tenant until TENANCY_SPEC brings more. */
export const TENANT = 'public';
export const issuerOf = (env: Env): string => `${env.ORIGIN}/_identity`;
