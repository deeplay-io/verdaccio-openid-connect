import {TokenSet} from 'openid-client';

export interface ISessionStorage {
  close(): Promise<void>;
  set(key: string, value: TokenSet, expires_sec: number): Promise<void>;
  get(key: string): Promise<TokenSet | null>;
  delete(key: string): Promise<void>;
  /**
   * Tries to acquire an exclusive lock shared by all verdaccio instances using
   * this storage. Returns a release function, or null if the lock is held by
   * someone else. The lock expires by itself after `ttl_ms`.
   */
  lock(key: string, ttl_ms: number): Promise<(() => Promise<void>) | null>;
}

export interface ITokenStorage {
  close(): Promise<void>;
  set(key: string, value: string, expires_sec: number): Promise<void>;
  get(key: string, timeout: number): Promise<string | null>;
}
