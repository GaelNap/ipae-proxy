/**
 * threading.Event for the async bench: the modem loop and the proxy wait on
 * it with a timeout in virtual seconds and return early when it is set.
 */

import type { Clock } from './log.ts';

export class StopEvent {
  private flag = false;
  private waiters: (() => void)[] = [];

  get isSet(): boolean {
    return this.flag;
  }

  set(): void {
    if (this.flag) return;
    this.flag = true;
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) w();
  }

  /** Resolves true when the event is set, false when `seconds` of virtual time elapsed first. */
  wait(seconds: number, clock: Clock): Promise<boolean> {
    if (this.flag) return Promise.resolve(true);
    return new Promise(resolve => {
      let done = false;
      const timer = setTimeout(() => {
        if (done) return;
        done = true;
        resolve(false);
      }, Math.max(0, (seconds * 1000) / clock.speed));
      this.waiters.push(() => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(true);
      });
    });
  }
}
