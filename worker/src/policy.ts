// policy.ts — two questions that IDENTITY_SPEC §17 leaves to the owner. Both answers are built and
// tested. What stands here is what the spec says until the owner has answered.

export interface Policy {
  /**
   * Question 1. An id that was replaced ends the session, also if the browser only never got the
   * new one. With `true`, the new id is sent again as long as nobody has used it.
   */
  resendUnusedId: boolean;
  /**
   * Question 5. How long ago somebody may have signed in, with the primary identity, to link
   * another one. With `null`, any live session will do.
   */
  linkNeedsSignInWithinMs: number | null;
}

export const POLICY: Policy = { resendUnusedId: false, linkNeedsSignInWithinMs: null };
