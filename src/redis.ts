import {randomUUID} from 'crypto';
import {ISessionStorage, ITokenStorage} from './types';
import {Redis} from 'ioredis';
import {createPool, Pool} from 'generic-pool';
import {TokenSet} from 'openid-client';

export function NewRedisStorage(redisUri: string): {
  ss: ISessionStorage;
  ts: ITokenStorage;
} {
  const redis = createRedis(redisUri);

  const redisPool = createPool<Redis>(
    {
      async create() {
        const redis = createRedis(redisUri);
        await redis.connect();

        return redis;
      },
      async destroy(redis) {
        await redis.quit();
      },
    },
    {
      min: 0,
      max: 1000,
      evictionRunIntervalMillis: 10_000,
      acquireTimeoutMillis: 10_000,
    },
  );

  let closed = false;
  const closeFn = () => {
    if (closed) return Promise.resolve();
    closed = true;

    redis.quit();
    redisPool.drain();
    return Promise.resolve();
  };

  return {
    ss: new RedisSessionStorage(redis, redisPool, closeFn),
    ts: new RedisTokenStorage(redis, redisPool, closeFn),
  };
}

class RedisTokenStorage implements ITokenStorage {
  constructor(
    private redis: Redis,
    private redisPool: Pool<Redis>,
    private fnClose: () => Promise<void>,
  ) {}

  public close(): Promise<void> {
    return this.fnClose();
  }

  public async set(
    key: string,
    value: string,
    expires_sec: number,
  ): Promise<void> {
    await this.redis.xadd(key, '*', 'token', value);
    await this.redis.expire(key, expires_sec);
  }

  public async get(key: string, timeout: number): Promise<string | null> {
    const result = await this.redisPool.use(redis =>
      redis.xread('BLOCK', timeout, 'STREAMS', key, '0-0'),
    );

    if (result == null || result.length === 0) {
      return null;
    }

    return result[0][1][0][1][1]; // omg sorry
  }
}

class RedisSessionStorage implements ISessionStorage {
  constructor(
    private redis: Redis,
    _redisPool: Pool<Redis>,
    private fnClose: () => Promise<void>,
  ) {}

  public close(): Promise<void> {
    return this.fnClose();
  }

  public async set(
    key: string,
    value: TokenSet,
    expires_sec: number,
  ): Promise<void> {
    await this.redis.set(key, JSON.stringify(value), 'EX', expires_sec);
  }

  public async get(key: string): Promise<TokenSet | null> {
    const rawData = await this.redis.get(key);
    if (rawData == null) {
      return null;
    }

    const rv = JSON.parse(rawData);
    return rv;
  }

  public async delete(key: string): Promise<void> {
    await this.redis.del(key);
  }

  public async lock(
    key: string,
    ttl_ms: number,
  ): Promise<(() => Promise<void>) | null> {
    const owner = randomUUID();
    const result = await this.redis.set(key, owner, 'PX', ttl_ms, 'NX');
    if (result !== 'OK') {
      return null;
    }

    return async () => {
      // delete the lock only if we still own it
      await this.redis.eval(
        "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end",
        1,
        key,
        owner,
      );
    };
  }
}

function createRedis(uri: string): Redis {
  return new Redis(uri, {
    lazyConnect: true,
    retryStrategy: (attempt: number) => {
      const baseMs = 100;
      const maxDelayMs = 10_000;

      const backoff = Math.min(maxDelayMs, Math.pow(2, attempt) * baseMs);

      return Math.round((backoff * (1 + Math.random())) / 2);
    },
  });
}
