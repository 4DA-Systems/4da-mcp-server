// SPDX-License-Identifier: Apache-2.0

interface Bucket {
  /** Below zero while waiters hold reservations on tokens that have not refilled yet (acquire). */
  tokens: number;
  maxTokens: number;
  refillRate: number; // tokens per second
  lastRefill: number; // timestamp ms
}

/** The time a limiter reads and the wait it sleeps; tests pass one that needs no real waiting. */
export interface LimiterClock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

const SYSTEM_CLOCK: LimiterClock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms).unref()),
};

export class RateLimiter {
  private buckets: Map<string, Bucket> = new Map();

  constructor(
    config: Record<string, { maxPerMinute: number }>,
    private readonly clock: LimiterClock = SYSTEM_CLOCK,
  ) {
    for (const [source, { maxPerMinute }] of Object.entries(config)) {
      this.buckets.set(source, {
        tokens: maxPerMinute,
        maxTokens: maxPerMinute,
        refillRate: maxPerMinute / 60,
        lastRefill: clock.now(),
      });
    }
  }

  /** The limiter's own time (epoch ms): the clock a deadline passed to acquire is read against. */
  now(): number {
    return this.clock.now();
  }

  canProceed(source: string): boolean {
    const bucket = this.buckets.get(source);
    if (!bucket) return true;
    this.refill(bucket);
    return bucket.tokens >= 1;
  }

  consume(source: string): boolean {
    const bucket = this.buckets.get(source);
    if (!bucket) return true;
    this.refill(bucket);
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }

  /**
   * Take `count` tokens, waiting for them to refill when the bucket is short,
   * as long as the last of them arrives by `deadline` (epoch ms, on this
   * limiter's clock). False when it would not, and nothing is taken: the
   * caller then has no answer for those requests and must say so, never treat
   * it as an empty one. Waiters are served in the order they asked: each
   * reserves the next tokens to refill, so a later caller never takes a token
   * an earlier one is waiting for.
   */
  async acquire(source: string, deadline: number, count = 1): Promise<boolean> {
    const bucket = this.buckets.get(source);
    if (!bucket) return true;
    this.refill(bucket);
    if (bucket.tokens >= count) {
      bucket.tokens -= count;
      return true;
    }
    const wait = Math.max(1, Math.ceil(((count - bucket.tokens) / bucket.refillRate) * 1000));
    if (this.clock.now() + wait > deadline) return false;
    bucket.tokens -= count;
    await this.clock.sleep(wait);
    return true;
  }

  /** Give back tokens taken with acquire and not spent (never past the bucket's size). */
  refund(source: string, count: number): void {
    const bucket = this.buckets.get(source);
    if (!bucket || count <= 0) return;
    this.refill(bucket);
    bucket.tokens = Math.min(bucket.maxTokens, bucket.tokens + count);
  }

  /** Milliseconds until `count` tokens no waiter has reserved have refilled (0 when they are free now). */
  waitTimeMs(source: string, count = 1): number {
    const bucket = this.buckets.get(source);
    if (!bucket) return 0;
    this.refill(bucket);
    if (bucket.tokens >= count) return 0;
    const deficit = count - bucket.tokens;
    return Math.ceil((deficit / bucket.refillRate) * 1000);
  }

  /** Whole seconds until `count` requests this limiter refuses now could be made (at least 1). */
  retryAfterSeconds(source: string, count = 1): number {
    return Math.max(1, Math.ceil(this.waitTimeMs(source, count) / 1000));
  }

  private refill(bucket: Bucket): void {
    const now = this.clock.now();
    // Never negative: the clock read here is the host's wall clock, and one that is set back (a time
    // sync correcting a clock that ran ahead) made "elapsed" minus the size of the step. Ten days back
    // took 864,000 tokens from a bucket of 60, and every lookup was refused as "this server's own
    // request limit" until the clock caught up or the server was started again (audit 2026-12-19).
    // A clock set back refills nothing and takes nothing.
    const elapsed = Math.max(0, (now - bucket.lastRefill) / 1000);
    bucket.tokens = Math.min(bucket.maxTokens, bucket.tokens + elapsed * bucket.refillRate);
    bucket.lastRefill = now;
  }
}

export const DEFAULT_RATE_LIMITS = {
  // querybatch requests (1,000 dependencies each). OSV.dev publishes no
  // per-client limit for it and osv-scanner sends a tree's batches back to
  // back; 10 a minute made any tree over 10,000 dependencies fail outright
  // (the 4DA app repository's Rust tree, 10,568, reported 0 vulnerable on 2026-10-12). A burst
  // of 60 covers 60,000 dependencies; past that a scan waits for tokens.
  osv: { maxPerMinute: 60 },
  // Per-package advisory lists for fix-path checks (/v1/query), one request per vulnerable package.
  "osv-package": { maxPerMinute: 300 },
  // Fix-path lookups on registry CDNs (crates.io sparse index, abbreviated npm
  // documents): separate from the API buckets so a plan never starves health checks.
  "fixpath-registry": { maxPerMinute: 600 },
  // The scan's yank check (yanked-installed.ts): one crates.io sparse-index read per installed crate
  // name, as `cargo update` and `cargo deny check` read every crate of a lockfile (fix round a1201,
  // N1). Its own bucket, so a large Cargo.lock never starves the fix paths.
  "yank-index": { maxPerMinute: 1200 },
  // An npm lockfile of version 1 records no peer ranges: one manifest per locked release says whether npm 7
  // and later add a missing peer (upgrade-plan-old-lockfiles.ts; fix round a1201, R3B). Its own bucket, so a
  // 1,300-entry lockfile never starves the fix paths.
  "lockfile-peers": { maxPerMinute: 3000 },
  hn: { maxPerMinute: 30 },
  npm: { maxPerMinute: 120 },
  crates: { maxPerMinute: 50 },
  pypi: { maxPerMinute: 60 },
  // proxy.golang.org publishes no per-client limit (the go command itself sends its reads in
  // parallel, unpaced). One dependency_check item costs up to GO_READS_PER_ITEM (go-releases.ts)
  // reads, so a 25-item batch is about 100: the burst holds three such batches back to back, and
  // past it a read waits in line (5 a second) within the call's time instead of being dropped.
  go: { maxPerMinute: 300 },
};
