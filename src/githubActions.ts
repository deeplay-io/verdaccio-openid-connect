import {createPublicKey, KeyObject} from 'crypto';
import * as jwt from 'jsonwebtoken';

export const GITHUB_ACTIONS_ISSUER =
  'https://token.actions.githubusercontent.com';
const JWKS_URL = `${GITHUB_ACTIONS_ISSUER}/.well-known/jwks`;

/** Don't refetch JWKS for an unknown key id more often than this. */
const MIN_JWKS_REFETCH_MS = 60_000;
const CLOCK_TOLERANCE_SEC = 30;

export type GithubActionsConfig = {
  /** Expected `aud` claim, e.g. the public URL of the registry. */
  audience: string;
  /**
   * Numeric id of the GitHub organization (or user) whose workflows are
   * trusted. Unlike the login, it never changes.
   */
  repositoryOwnerId: string | number;
  /**
   * Allowed repository visibilities. Defaults to private and internal, so that
   * workflows of public repositories (which may run code from forks) are not
   * trusted.
   */
  repositoryVisibility?: string[];
};

export type GithubActionsClaims = jwt.JwtPayload & {
  repository: string;
  repository_owner_id: string;
  repository_visibility?: string;
  ref?: string;
  workflow_ref?: string;
  run_id?: string;
};

/**
 * Verifies OIDC ID tokens that GitHub Actions issues to workflow jobs.
 */
export class GithubActionsVerifier {
  private keys = new Map<string, KeyObject>();
  private lastJwksFetch = 0;
  private jwksFetching: Promise<void> | undefined;
  private readonly visibility: string[];

  constructor(
    private readonly config: GithubActionsConfig,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    if (!config.audience) {
      throw new Error('githubActions.audience is required');
    }
    if (config.repositoryOwnerId == null || config.repositoryOwnerId === '') {
      throw new Error('githubActions.repositoryOwnerId is required');
    }
    this.visibility = config.repositoryVisibility ?? ['private', 'internal'];
  }

  /** Cheap check whether a bearer token claims to be issued by GitHub Actions. */
  static isGithubActionsToken(token: string): boolean {
    const payload = jwt.decode(token, {json: true});
    return payload?.iss === GITHUB_ACTIONS_ISSUER;
  }

  async verify(token: string): Promise<GithubActionsClaims> {
    const decoded = jwt.decode(token, {complete: true});
    if (decoded == null || typeof decoded.payload === 'string') {
      throw new Error('malformed token');
    }
    const {kid} = decoded.header;
    if (!kid) {
      throw new Error('token has no key id');
    }

    const key = await this.getKey(kid);
    const claims = jwt.verify(token, key, {
      algorithms: ['RS256'],
      issuer: GITHUB_ACTIONS_ISSUER,
      audience: this.config.audience,
      clockTolerance: CLOCK_TOLERANCE_SEC,
    }) as GithubActionsClaims;

    if (
      String(claims.repository_owner_id) !==
      String(this.config.repositoryOwnerId)
    ) {
      throw new Error(
        `repository owner ${claims.repository_owner_id} is not trusted`,
      );
    }
    if (typeof claims.repository !== 'string' || !claims.repository) {
      throw new Error('token has no repository claim');
    }
    if (
      claims.repository_visibility == null ||
      !this.visibility.includes(claims.repository_visibility)
    ) {
      throw new Error(
        `repository visibility ${claims.repository_visibility} is not allowed`,
      );
    }

    return claims;
  }

  private async getKey(kid: string): Promise<KeyObject> {
    let key = this.keys.get(kid);
    if (key == null && Date.now() - this.lastJwksFetch >= MIN_JWKS_REFETCH_MS) {
      await this.fetchJwks();
      key = this.keys.get(kid);
    }
    if (key == null) {
      throw new Error(`unknown signing key ${kid}`);
    }
    return key;
  }

  private fetchJwks(): Promise<void> {
    this.jwksFetching ??= (async () => {
      // set before fetching so that a failing endpoint isn't hammered
      this.lastJwksFetch = Date.now();
      try {
        const res = await this.fetchImpl(JWKS_URL);
        if (!res.ok) {
          throw new Error(`failed to fetch ${JWKS_URL}: HTTP ${res.status}`);
        }
        const {keys} = (await res.json()) as {keys: any[]};
        const map = new Map<string, KeyObject>();
        for (const jwk of keys) {
          if (jwk.kid && jwk.kty === 'RSA') {
            map.set(jwk.kid, createPublicKey({key: jwk, format: 'jwk'}));
          }
        }
        this.keys = map;
      } finally {
        this.jwksFetching = undefined;
      }
    })();
    return this.jwksFetching;
  }
}
