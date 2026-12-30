// registry.ts — the providers this deployment has.
import type { Env } from '../env';
import { AppleProvider } from './apple';
import { GithubProvider } from './github';
import { GithubAppAuth } from './githubApp';
import { GoogleProvider } from './google';
import type { IdentityProvider } from './types';

export const PROVIDERS = ['github', 'google', 'apple'] as const;

export function getProvider(env: Env, slug: string): IdentityProvider | undefined {
  const returnTo = env.REDIRECT_ORIGINS.map((origin) => `${origin}/auth/${slug}/callback`);
  switch (slug) {
    case 'github': {
      const app = env.GITHUB_APP_ID && env.GITHUB_APP_PRIVATE_KEY ? new GithubAppAuth(env.GITHUB_APP_ID, env.GITHUB_APP_PRIVATE_KEY, env.GITHUB_APP_INSTALLATION_ID) : null;
      return new GithubProvider(env.GITHUB_CLIENT_ID, env.GITHUB_CLIENT_SECRET, returnTo, app);
    }
    case 'google':
      return new GoogleProvider(env.GOOGLE_CLIENT_ID, env.GOOGLE_CLIENT_SECRET, returnTo);
    case 'apple': {
      const { APPLE_CLIENT_ID: clientId, APPLE_TEAM_ID: teamId, APPLE_KEY_ID: keyId } = env;
      return new AppleProvider(clientId && teamId && keyId ? { clientId, teamId, keyId } : undefined, env.APPLE_PRIVATE_KEY, returnTo);
    }
    default:
      return undefined;
  }
}
