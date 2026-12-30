// index.ts — every object of identity has its name built here.
import { type Env, TENANT } from '../env';
import type { DirectoryVerbs } from './directory';
import type { LimiterVerbs } from './limiter';
import { remote } from './sealed';
import type { SessionVerbs } from './session';

export const sessionOf = (env: Env, uid: string) => remote<SessionVerbs>(env, 'SessionObject', env.SESSION, `${TENANT}:${uid}`);
export const directoryOf = (env: Env) => remote<DirectoryVerbs>(env, 'DirectoryObject', env.DIRECTORY, `${TENANT}:directory`);
export const limiterOf = (env: Env, bucket: string) => remote<LimiterVerbs>(env, 'LimiterObject', env.LIMITER, `${TENANT}:${bucket}`);
