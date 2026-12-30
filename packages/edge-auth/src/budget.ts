// budget.ts — a call waits at most five seconds for the keys, identity and the store of used
// tokens, all together (IDENTITY_SPEC §6.2, STORE_PORTABILITY §5.5.5). One budget goes with one
// call through every step at one place, so the second wait only gets what the first one left.

export const WAIT_MS = 5_000;

export class OutOfTime extends Error {
  constructor() {
    super('the wait is over');
    this.name = 'OutOfTime';
  }
}

export class Budget {
  #left: number;

  constructor(ms: number = WAIT_MS) {
    this.#left = ms;
  }

  /** What `work` gives, or a throw: its own, or OutOfTime. A late answer changes nothing. */
  async wait<T>(work: () => Promise<T>): Promise<T> {
    if (this.#left <= 0) throw new OutOfTime();
    const began = performance.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const over = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new OutOfTime()), this.#left);
      });
      return await Promise.race([work(), over]);
    } finally {
      clearTimeout(timer);
      this.#left -= performance.now() - began;
    }
  }
}
