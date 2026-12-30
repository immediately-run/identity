// index.ts — every object of identity has its name built here.
import { type Env, TENANT } from '../env';
import type { DirectoryVerbs } from './directory';
import type { LimiterVerbs } from './limiter';
import type { OnceVerbs } from './once';
import type { RolesVerbs } from './roles';
import { remote } from './sealed';
import type { SessionVerbs } from './session';

export const sessionOf = (env: Env, uid: string) => remote<SessionVerbs>(env, 'SessionObject', env.SESSION, `${TENANT}:${uid}`);
export const directoryOf = (env: Env) => remote<DirectoryVerbs>(env, 'DirectoryObject', env.DIRECTORY, `${TENANT}:directory`);
export const limiterOf = (env: Env, bucket: string) => remote<LimiterVerbs>(env, 'LimiterObject', env.LIMITER, `${TENANT}:${bucket}`);
export const rolesOf = (env: Env) => remote<RolesVerbs>(env, 'RolesObject', env.ROLES, `${TENANT}:roles`);
/** `hash` is that of the code or nonce, so its secret is in no object's name. */
export const onceOf = (env: Env, what: 'cli' | 'nonce', hash: string) => remote<OnceVerbs>(env, 'OnceObject', env.ONCE, `${TENANT}:${what}:${hash}`);
