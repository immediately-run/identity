// ownerSigned.ts — a document that an owner signed with an SSH key: roles, the CI allowlist, the
// end of a uid's sessions, flips, host config (IDENTITY_SPEC §7.1, plan phase 2 §3).
import { encode, jsonObject } from './bytes.js';
import { parseSshKey, verifySshSignature } from './sshsig.js';

/** A namespace for each purpose, so that no document passes for another. */
export type OwnerNamespace = 'ir-roles' | 'ir-ci-allowlist' | 'ir-end-sessions' | 'ir-flips' | 'ir-host-config' | 'ir-manifest';

export interface OwnerSigned {
  /** The text exactly as it was signed. */
  document: string;
  /** What `ssh-keygen -Y sign` wrote. */
  signature: string;
}

export interface OwnedBy {
  namespace: OwnerNamespace;
  /** The owners' OpenSSH public key lines, from the configuration. */
  ownerKeys: readonly string[];
  /** Whom the document must name. A document for staging never works in production. */
  env: string;
  iss: string;
  /** For the documents that belong to one tenant. */
  tenant?: string;
}

/**
 * The document, or null if no owner signed it for this place. A versioned document must still be
 * compared with the highest version ever accepted, and only the object that keeps that number can
 * do it (R-ID-18). `isVersion` says whether there is one to compare.
 */
export async function openOwnerSigned(signed: OwnerSigned, by: OwnedBy): Promise<Record<string, unknown> | null> {
  if (!by.env || !by.iss) throw new Error('a signed document is for one environment and issuer');
  const keys = by.ownerKeys.map(parseSshKey);
  if (typeof signed.document !== 'string' || typeof signed.signature !== 'string') return null;
  const bytes = encode(signed.document);
  if (!(await verifySshSignature(keys, signed.signature, bytes, by.namespace))) return null;
  const doc = jsonObject(bytes);
  if (!doc || doc.env !== by.env || doc.iss !== by.iss) return null;
  // A document that names a tenant where none is expected isn't for this place either.
  return doc.tenant === by.tenant ? doc : null;
}

/** A version that can be compared: a whole number from 1. */
export const isVersion = (x: unknown): x is number => Number.isSafeInteger(x) && (x as number) >= 1;
