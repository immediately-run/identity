// events.ts — security events (IDENTITY_SPEC §11). Until Phase 8 an event is one line in the log.
// This is the only place in the Worker that logs about a request, and an event has only the
// fields below, so there is no way for a token, a cookie or an address to get in.

export type EndReason = 'sign-out' | 'old-cookie' | 'linked' | 'unlinked' | 'another-sign-in' | 'linked-away' | 'sign-in-raced' | 'owner';

export type SecurityEvent =
  | { kind: 'identity:signed-in'; uid: string; sid: string; provider: string }
  | { kind: 'identity:sessions-ended'; uid: string; sids: string[]; reason: EndReason }
  | { kind: 'identity:migrated'; uid: string; sid: string; provider: string }
  | { kind: 'identity:connected'; uid: string; sid: string; provider: string }
  | { kind: 'identity:cli-approved'; uid: string; sid: string }
  | { kind: 'identity:ci-token'; outcome: 'given' | 'refused'; uid: string | null }
  | { kind: 'identity:document'; namespace: string; outcome: 'accepted' | 'refused'; version: number | null }
  | { kind: 'identity:importer-called'; verb: string }
  | {
      /** Enough to repair the directory with (§12), if its MAC is right. */
      kind: 'identity:directory-changed';
      change: 'account-created' | 'linked' | 'unlinked';
      uid: string;
      /** The second identity, for a link. */
      other: string | null;
      seq: number;
      at: number;
      mac: string;
    };

export function record(event: SecurityEvent): void {
  console.log(JSON.stringify({ securityEvent: 1, ...event }));
}
