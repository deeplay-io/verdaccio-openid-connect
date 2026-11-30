import {
  IBasicAuth,
  IPluginMiddleware,
  IPluginAuth,
  AuthCallback,
  PluginOptions,
  Logger,
  RemoteUser,
  JWTSignOptions,
} from '@verdaccio/types';
import {Issuer, Client, TokenSet, errors} from 'openid-client';
import asyncRetry = require('async-retry');
import * as express from 'express';
import {Express, Response} from 'express';
import {nanoid} from 'nanoid/async';
import ms = require('ms');
import * as jwt from 'jsonwebtoken';
import {URL} from 'url';

import {ISessionStorage, ITokenStorage} from './types';
import {NewRedisStorage} from './redis';
import {NewFileStorage} from './fs';
import {GithubActionsConfig, GithubActionsVerifier} from './githubActions';

/** Group of users authenticated by a GitHub Actions OIDC token. */
const GITHUB_ACTIONS_GROUP = 'github-actions';
/**
 * Value of the `typ` claim of npm tokens issued in exchange for a GitHub
 * Actions OIDC token. Such tokens have no session, see
 * `exchangeGithubActionsToken`.
 */
const GITHUB_ACTIONS_TOKEN_TYPE = 'github-actions';
const DEFAULT_GITHUB_ACTIONS_TOKEN_TTL = '1h';

type OidcPluginConfig = {
  publicUrl: string;
  issuer: string;
  clientId: string;
  clientSecret: string;
  scope: string;
  usernameClaim?: string;
  rolesClaim?: string;

  redisUri?: string;
  fsSessionStorePath?: string;
  fsTokenStorePath?: string;

  accessTokenAuth?: boolean;

  /** Trust OIDC tokens of GitHub Actions workflows, see README. */
  githubActions?: GithubActionsConfig & {
    /**
     * Lifetime of npm tokens issued in exchange for GitHub Actions OIDC
     * tokens: seconds or an `ms` string. Defaults to 1h.
     */
    tokenTtl?: string | number;
  };

  oidcPluginInstance: OidcPlugin;
};

type Tokens = {
  npmToken: string;
  webToken: string;
};

type RemoteUserEx = RemoteUser & {sid: string};

type GithubActionsTokenPayload = RemoteUser & {
  typ: typeof GITHUB_ACTIONS_TOKEN_TYPE;
};

const TOKEN_BEARER = 'Bearer';

/** How long a session refresh lock is held at most. */
const REFRESH_LOCK_TTL_MS = 15_000;
/** How long to wait for another instance to refresh a session. */
const REFRESH_WAIT_TIMEOUT_MS = 20_000;
const REFRESH_POLL_INTERVAL_MS = 100;

export default class OidcPlugin
  implements IPluginAuth<OidcPluginConfig>, IPluginMiddleware<OidcPluginConfig>
{
  private readonly pluginName = 'verdaccio-openid-connect';

  private config: OidcPluginConfig;
  private options: PluginOptions<OidcPluginConfig>;
  private clientPromise!: Promise<Client>;
  private closed = false;
  private logger!: Logger;
  private ss!: ISessionStorage;
  private ts!: ITokenStorage;
  private sessionTtl!: number;
  private refreshing = new Map<string, Promise<TokenSet | null>>();
  private githubActions?: GithubActionsVerifier;
  /** In seconds. */
  private githubActionsTokenTtl!: number;

  constructor(
    config: OidcPluginConfig,
    appOptions: PluginOptions<OidcPluginConfig>,
  ) {
    this.config = config;
    this.options = appOptions;
    if (this.config.oidcPluginInstance != null) {
      return this.options.config.oidcPluginInstance;
    }

    this.options.config.middlewares = {
      ...appOptions.config.middlewares,
      'openid-connect': {oidcPluginInstance: this},
    };
    this.logger = appOptions.logger;

    this.logger.trace(
      {pluginName: this.pluginName},
      '@{pluginName} in jwt mode',
    );
    this.apiJWTmiddleware = this._apiJWTmiddleware;
    const sessionExpiresIn =
      this.options.config.security?.api?.jwt?.sign?.expiresIn;
    const sessionTtl =
      sessionExpiresIn == null || sessionExpiresIn === 'never'
        ? '30d'
        : sessionExpiresIn;
    // In seconds, as jsonwebtoken treats numeric `expiresIn`. `ms` returns
    // milliseconds.
    this.sessionTtl = toSeconds(sessionTtl);

    if (this.config.githubActions != null) {
      this.githubActions = new GithubActionsVerifier(this.config.githubActions);
      const tokenTtl = toSeconds(
        this.config.githubActions.tokenTtl ?? DEFAULT_GITHUB_ACTIONS_TOKEN_TTL,
      );
      if (!(tokenTtl > 0)) {
        throw new Error(
          `invalid githubActions.tokenTtl: ${this.config.githubActions.tokenTtl}`,
        );
      }
      this.githubActionsTokenTtl = tokenTtl;
    }

    if (this.config.redisUri) {
      const rs = NewRedisStorage(this.config.redisUri);
      this.ss = rs.ss;
      this.ts = rs.ts;
    } else if (this.config.fsSessionStorePath && this.config.fsTokenStorePath) {
      const rs = NewFileStorage(
        this.logger,
        this.config.fsSessionStorePath,
        this.config.fsTokenStorePath,
      );
      this.ss = rs.ss;
      this.ts = rs.ts;
    } else {
      throw new Error(
        'invalid configuration: none of [redisUri] or [fsSessionStorePath, fsTokenStorePath] is set',
      );
    }

    this.clientPromise = asyncRetry(() => Issuer.discover(this.config.issuer), {
      forever: true,
      maxTimeout: 30_000,
      onRetry: (err, attempt) => {
        this.logger.error(
          {err, attempt},
          'Failed to discover issuer, retrying [@{attempt}]: @{!err.message}\n@{err.stack}',
        );
      },
    }).then(
      issuer =>
        new issuer.Client({
          client_id: process.env.OIDC_CLIENT_ID || this.config.clientId,
          client_secret:
            process.env.OIDC_CLIENT_SECRET || this.config.clientSecret,
          redirect_uris: [
            new URL('oidc/callback', this.config.publicUrl).toString(),
          ],
          response_types: ['code'],
        }),
    );
  }

  public close() {
    let plugin = this.getInstance();
    if (plugin.closed) {
      return;
    }

    plugin.closed = true;
    plugin.ss.close();
    plugin.ts.close();
  }

  private getInstance(): OidcPlugin {
    if ('oidcPluginInstance' in this.config) {
      return this.config.oidcPluginInstance;
    } else if ('clientPromise' in this) {
      return this;
    } else {
      throw new Error(
        `Unable to find plugin instance. This = ${JSON.stringify(this)}`,
      );
    }
  }

  private getUsername(tokenSet: TokenSet): string {
    let plugin = this.getInstance();

    const {usernameClaim = 'preferred_username'} = plugin.config;
    const username = tokenSet.claims()[usernameClaim];

    if (typeof username !== 'string') {
      throw new Error(
        `Missing username claim '${usernameClaim}'. Available claims: ${JSON.stringify(
          Object.keys(tokenSet.claims()),
        )}`,
      );
    }
    return username;
  }

  private getRoles(tokenSet: TokenSet): string[] {
    let plugin = this.getInstance();

    const {rolesClaim} = plugin.config;
    if (!rolesClaim) {
      return [];
    }

    let roles: any = tokenSet.claims()[rolesClaim];
    if (typeof roles === 'string') {
      roles = roles.split(',').map((x: string) => x.trim());
    }
    if (!Array.isArray(roles)) {
      // oidc server can exlude roles claim from token if its length == 0
      plugin.logger.info(
        {rolesClaim, claims: JSON.stringify(Object.keys(tokenSet.claims()))},
        `Missing roles claim '@{rolesClaim}. Available claims: @{claims}'`,
      );
      return [];
    }
    return roles;
  }

  private async saveSession(
    sessionId: string,
    tokenSet: TokenSet,
  ): Promise<void> {
    let plugin = this.getInstance();
    return plugin.ss.set(`session:${sessionId}`, tokenSet, plugin.sessionTtl);
  }

  /**
   * Refreshes an expired session so that only one refresh request per session
   * reaches the OIDC server at a time, across concurrent requests and across
   * verdaccio instances sharing the storage.
   *
   * The OIDC server may rotate the refresh token on every use. If several
   * requests refreshed concurrently with the same refresh token, the session
   * could end up storing an already rotated refresh token, and presenting it
   * later makes the server revoke the whole grant, forcing the user to log in
   * again.
   *
   * Returns null if the session no longer exists or can't be refreshed.
   */
  private refreshSession(
    sessionId: string,
    username: string,
  ): Promise<TokenSet | null> {
    let plugin = this.getInstance();

    let promise = plugin.refreshing.get(sessionId);
    if (promise == null) {
      promise = this.doRefreshSession(sessionId, username).finally(() => {
        plugin.refreshing.delete(sessionId);
      });
      plugin.refreshing.set(sessionId, promise);
    }
    return promise;
  }

  private async doRefreshSession(
    sessionId: string,
    username: string,
  ): Promise<TokenSet | null> {
    let plugin = this.getInstance();

    const sessionKey = `session:${sessionId}`;
    const deadline = Date.now() + REFRESH_WAIT_TIMEOUT_MS;

    while (true) {
      const release = await plugin.ss.lock(
        `lock:${sessionKey}`,
        REFRESH_LOCK_TTL_MS,
      );

      if (release != null) {
        try {
          // another instance may have refreshed the session while we were
          // waiting for the lock
          const tokenSetObj = await plugin.ss.get(sessionKey);
          if (tokenSetObj == null) {
            return null;
          }
          let tokenSet = new TokenSet(tokenSetObj);
          if (!tokenSet.expired()) {
            return tokenSet;
          }

          plugin.logger.info(
            {username},
            'Refreshing expired session for @{username}',
          );

          const client = await plugin.clientPromise;
          try {
            tokenSet = await client.refresh(tokenSet);
          } catch (err) {
            if (
              err instanceof errors.OPError &&
              err.error === 'invalid_grant'
            ) {
              plugin.logger.warn(
                {username, err: err.message},
                'Session of @{username} is no longer valid, removing it: @{err}',
              );
              await plugin.ss.delete(sessionKey);
              return null;
            }
            throw err;
          }

          await this.saveSession(sessionId, tokenSet);
          return tokenSet;
        } finally {
          await release();
        }
      }

      if (Date.now() > deadline) {
        throw new Error(
          `Timed out waiting for another instance to refresh session of ${username}`,
        );
      }

      await new Promise(resolve =>
        setTimeout(resolve, REFRESH_POLL_INTERVAL_MS),
      );

      const tokenSetObj = await plugin.ss.get(sessionKey);
      if (tokenSetObj == null) {
        return null;
      }
      const tokenSet = new TokenSet(tokenSetObj);
      if (!tokenSet.expired()) {
        return tokenSet;
      }
    }
  }

  public authenticate(user: string, password: string, cb: AuthCallback): void {
    let plugin = this.getInstance();

    Promise.resolve()
      .then(async () => {
        const sessionId = password;
        const tokenSetObj: any | null = await plugin.ss.get(
          `session:${sessionId}`,
        );
        if (tokenSetObj == null) {
          cb(null, false);
          return;
        }

        let tokenSet = new TokenSet(tokenSetObj);
        const username = this.getUsername(tokenSet);

        if (username !== user) {
          plugin.logger.error(
            {user, username},
            'Rejecting auth because username @{user} does not match session username @{username}',
          );
          cb(null, false);
          return;
        }
        if (tokenSet.expired()) {
          const refreshed = await this.refreshSession(sessionId, username);
          if (refreshed == null) {
            cb(null, false);
            return;
          }
          tokenSet = refreshed;
        }

        plugin.logger.info({username}, 'Authenticated @{username}');

        const roles = this.getRoles(tokenSet);
        cb(null, [username, ...roles]);
      })
      .catch(err => cb(err, false));
  }

  public apiJWTmiddleware?: (helpers: any) => any;

  private _apiJWTmiddleware(helpers: any): any {
    let plugin = this.getInstance();

    return (
      req: express.Request & {remote_user: RemoteUserEx},
      res: express.Response,
      _next: express.NextFunction,
    ) => {
      req.pause();

      const next = function (err?: Error) {
        req.resume(); // uncomment this to reject users with bad auth headers
        // return _next.apply(null, arguments)
        // swallow error, user remains unauthorized
        // set remoteUserError to indicate that user was attempting authentication

        if (err) {
          req.remote_user.error = err.message;
        }

        return _next();
      };

      if (req.remote_user?.name) {
        return next();
      }

      req.remote_user = helpers.createAnonymousRemoteUser();

      const {authorization} = req.headers;
      if (!authorization) {
        // looks like this is anonymous query - pass req to verdaccio core
        return next();
      }

      const authorizationParts = authorization.split(' ', 2);
      if (
        authorizationParts.length !== 2 ||
        authorizationParts[0] !== TOKEN_BEARER
      ) {
        plugin.logger.warn(
          {scheme: authorizationParts[0]},
          'unsupported authorization encoding or scheme @{scheme}',
        );
        return next(new Error('unsupported authorization encoding or scheme'));
      }

      const jwtRaw = authorizationParts[1];

      if (
        plugin.githubActions != null &&
        GithubActionsVerifier.isGithubActionsToken(jwtRaw)
      ) {
        plugin.githubActions.verify(jwtRaw).then(
          claims => {
            const name = githubActionsUsername(claims.repository);
            plugin.logger.debug(
              {name, ref: claims.ref, runId: claims.run_id},
              'Authenticated GitHub Actions workflow of @{name} (@{ref}, run @{runId})',
            );
            req.remote_user = helpers.createRemoteUser(name, [
              GITHUB_ACTIONS_GROUP,
            ]);
            next();
          },
          err => {
            plugin.logger.warn(
              {err: err.message},
              'Rejected GitHub Actions token: @{err}',
            );
            next(new Error('invalid GitHub Actions token'));
          },
        );
        return;
      }

      let jwtPayload = undefined;

      try {
        jwtPayload = jwt.verify(jwtRaw, plugin.options.config.secret);
      } catch (err) {
        plugin.logger.error(
          {err},
          'erro while verify jwt bearer token: @{!err.message}\n@{err.stack}',
        );
      }

      if (!jwtPayload) {
        return next(new Error('unable to verify jwt bearer token'));
      }

      if (
        typeof jwtPayload === 'object' &&
        jwtPayload.typ === GITHUB_ACTIONS_TOKEN_TYPE
      ) {
        // Issued by exchangeGithubActionsToken: has no session, the claims are
        // trusted because they are signed with our secret. Stop accepting such
        // tokens as soon as GitHub Actions trust is turned off.
        const {name, real_groups} = jwtPayload as GithubActionsTokenPayload;
        if (
          plugin.githubActions == null ||
          typeof name !== 'string' ||
          !name ||
          !Array.isArray(real_groups)
        ) {
          plugin.logger.warn(
            {name},
            'Rejected GitHub Actions npm token of @{name}',
          );
          return next(new Error('invalid GitHub Actions npm token'));
        }
        req.remote_user = helpers.createRemoteUser(name, real_groups);
        return next();
      }

      const {sid, name, real_groups} = jwtPayload as RemoteUserEx;
      if (!sid) {
        plugin.logger.error({}, 'income jwt token not contains [sid] claim');
        return next(new Error('jwt token not contains sid'));
      }
      if (!name) {
        plugin.logger.error({}, 'income jwt token not contains [name] claim');
        return next(new Error('jwt token not contains name'));
      }
      if (!real_groups) {
        plugin.logger.error(
          {},
          'income jwt token not contains [real_groups] claim',
        );
        return next(new Error('jwt token not contains real_groups'));
      }

      this.authenticate(name, sid, (err, groups) => {
        if (err) {
          plugin.logger.error(
            {err},
            'auth error: @{!err.message}\n@{err.stack}',
          );
          return next(err);
        }
        if (!groups) {
          plugin.logger.error(
            {sid},
            'unable to found session groups for income jwt token session @{sid}',
          );
          return next(
            new Error(
              'unable to found session groups for income jwt token session',
            ),
          );
        }

        const groupsWithoutUser: string[] = groups.slice(1);
        const {rolesClaim} = plugin.config;
        if (rolesClaim) {
          if (!real_groups.every(v => groupsWithoutUser.includes(v))) {
            plugin.logger.error(
              {},
              'income token contains [real_groups] claim that not subset of oidc server roles claim',
            );
            return next(
              new Error(
                'income token contains [real_groups] claim that not subset of oidc server roles claim',
              ),
            );
          }
        }

        req.remote_user = helpers.createRemoteUser(name, groupsWithoutUser);
        next();
      });
    };
  }

  public register_middlewares(
    app: Express,
    auth: IBasicAuth<OidcPluginConfig>,
  ): void {
    let plugin = this.getInstance();

    if (plugin.githubActions != null) {
      app.post('/oidc/github-actions/token', (req, res, next) => {
        Promise.resolve()
          .then(() => this.exchangeGithubActionsToken(req, res, auth))
          .catch(next);
      });
    }

    app.put(
      '/-/user/org.couchdb.user::userId',
      express.json(),
      (req, res, next) => {
        Promise.resolve()
          .then(async () => {
            const subjectToken = req.body.password;
            if (!subjectToken) {
              this.unauthorized(res, 'Password attribute is missing.');
              return;
            }
            const userName = req.body.name;
            if (userName !== req.params[':userId']) {
              this.unauthorized(res, 'User ID in URL and body do not match.');
              return;
            }
            const client = await plugin.clientPromise;
            let tokenSet = await client.grant({
              grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
              'requested_token_type ':
                'urn:ietf:params:oauth:token-type:refresh_token',
              client_id: process.env.OIDC_CLIENT_ID || plugin.config.clientId,
              client_secret:
                process.env.OIDC_CLIENT_SECRET || plugin.config.clientSecret,
              subject_token: subjectToken,
              subject_token_type:
                'urn:ietf:params:oauth:token-type:access_token',
              scope: plugin.config.scope,
            });

            const tokenUsername = this.getUsername(tokenSet);
            if (userName !== tokenUsername) {
              this.unauthorized(
                res,
                'Access token is not issued for the user trying to log in.',
              );
              return;
            }

            const sessionId = await nanoid();
            const {npmToken} = await this.saveSessionAndCreateTokens(
              sessionId,
              tokenSet,
              auth,
            );
            const responseBody = JSON.stringify({token: npmToken});
            res.status(201);
            res.set('Content-Type', 'application/json').end(responseBody);
          })
          .catch(next);
      },
    );

    if (plugin.config.accessTokenAuth !== true) {
      app.post('/-/v1/login', express.json(), (req, res, next) => {
        Promise.resolve()
          .then(async () => {
            const loginRequestId = await nanoid();

            res.set('Content-Type', 'application/json').end(
              JSON.stringify({
                loginUrl: new URL(
                  `oidc/login/${loginRequestId}`,
                  plugin.config.publicUrl,
                ),
                doneUrl: new URL(
                  `oidc/done/${loginRequestId}`,
                  plugin.config.publicUrl,
                ),
              }),
            );
          })
          .catch(next);
      });
    }

    app.get('/oidc/login/:loginRequestId', (req, res, next) => {
      Promise.resolve()
        .then(async () => {
          const client = await plugin.clientPromise;

          const scope = plugin.config.scope || 'openid email profile';

          const authorizationUrl = client.authorizationUrl({
            scope,
            state: req.params.loginRequestId,
            redirect_uri: new URL(
              'oidc/callback',
              plugin.config.publicUrl,
            ).toString(),
            // Per OpenID Connect Core, `offline_access` is ignored unless
            // `prompt=consent` is present. Without it the refresh token may
            // be bound to the browser session on the OIDC server and stop
            // working once that session ends.
            ...(scope.split(' ').includes('offline_access')
              ? {prompt: 'consent'}
              : {}),
          });

          res.redirect(authorizationUrl);
        })
        .catch(next);
    });

    app.get('/oidc/callback', (req, res, next) => {
      Promise.resolve()
        .then(async () => {
          const client = await plugin.clientPromise;
          const params = client.callbackParams(req);

          const tokenSet = await client.callback(
            new URL('oidc/callback', plugin.config.publicUrl).toString(),
            params,
            {
              state: params.state,
            },
          );

          const loginRequestId = params.state;
          const sessionId = await nanoid();
          const {npmToken, webToken} = await this.saveSessionAndCreateTokens(
            sessionId,
            tokenSet,
            auth,
          );

          await plugin.ts.set(`login:${loginRequestId}`, npmToken, 5 * 60);
          res
            .set('Content-Type', 'text/html')
            .end(callbackResponseHtml(this.getUsername(tokenSet), webToken));
        })
        .catch(next);
    });

    app.get('/oidc/done/:loginRequestId', (req, res, next) => {
      Promise.resolve()
        .then(async () => {
          const token = await plugin.ts.get(
            `login:${req.params.loginRequestId}`,
            10_000,
          );

          if (token == null) {
            res.status(202).end(JSON.stringify({}));
            return;
          }

          res
            .set('Content-Type', 'application/json')
            .end(JSON.stringify({token}));
        })
        .catch(next);
    });
  }

  /**
   * Exchanges a GitHub Actions OIDC token for an npm token of the same user.
   *
   * GitHub Actions OIDC tokens live only a few minutes, and npm reads its
   * token once, so a job could not install packages if a lot of time passes
   * between getting the token and `npm ci` (e.g. a slow `docker build`). The
   * issued token lives for `githubActions.tokenTtl` and needs no session.
   */
  private async exchangeGithubActionsToken(
    req: express.Request,
    res: Response,
    auth: IBasicAuth<OidcPluginConfig>,
  ): Promise<void> {
    let plugin = this.getInstance();
    const verifier = plugin.githubActions!;

    const [scheme, token] = (req.headers.authorization ?? '').split(' ', 2);
    if (scheme !== TOKEN_BEARER || !token) {
      this.unauthorized(res, 'Bearer GitHub Actions OIDC token is required.');
      return;
    }

    let claims;
    try {
      claims = await verifier.verify(token);
    } catch (err: any) {
      plugin.logger.warn(
        {err: err.message},
        'Rejected GitHub Actions token: @{err}',
      );
      this.unauthorized(res, 'Invalid GitHub Actions token.');
      return;
    }

    const name = githubActionsUsername(claims.repository);
    const payload: GithubActionsTokenPayload = {
      ...createRemoteUser(name, [GITHUB_ACTIONS_GROUP]),
      typ: GITHUB_ACTIONS_TOKEN_TYPE,
    };
    const expiresIn = plugin.githubActionsTokenTtl;
    // no `notBefore` unlike signPayload: the token is used right away
    const npmToken = jwt.sign(payload, auth.config.secret, {expiresIn});

    plugin.logger.info(
      {name, ref: claims.ref, runId: claims.run_id, expiresIn},
      'Issued npm token for GitHub Actions workflow of @{name} (@{ref}, run @{runId}) for @{expiresIn}s',
    );
    res
      .status(200)
      .set('Content-Type', 'application/json')
      .end(JSON.stringify({token: npmToken, expiresIn}));
  }

  private unauthorized(res: Response, msg: string): void {
    let plugin = this.getInstance();
    plugin.logger.trace({msg}, 'Unauthorized access: @{msg}');
    res.status(401);
    res.set('Content-Type', 'text/plain').end(msg);
  }

  private async saveSessionAndCreateTokens(
    sessionId: string,
    tokenSet: TokenSet,
    auth: IBasicAuth<OidcPluginConfig>,
  ): Promise<Tokens> {
    await this.saveSession(sessionId, tokenSet);
    const username = this.getUsername(tokenSet);
    const userroles = this.getRoles(tokenSet);

    let npmToken: string;
    let webToken: string;

    const rUser = {
      ...createRemoteUser(username, userroles),
      sid: sessionId,
    };
    npmToken = await signPayload(rUser, auth.config.secret, {
      expiresIn: this.options.config.security?.api?.jwt?.sign?.expiresIn,
    });
    webToken = await signPayload(rUser, auth.config.secret, {
      // default expiration for web tokens is 7 days:
      // https://github.com/verdaccio/verdaccio/blob/64f0921477ef68fc96a2327c7a3c86a45f6d0255/packages/config/src/security.ts#L5-L11
      expiresIn: this.options.config.security?.web?.sign?.expiresIn ?? '7d',
    });

    return {npmToken, webToken};
  }
}

function githubActionsUsername(repository: string): string {
  return `github:${repository}`;
}

/** Seconds or an `ms` string to seconds, as jsonwebtoken treats `expiresIn`. */
function toSeconds(value: string | number): number {
  return Number.isNaN(+value) ? Math.round(ms(String(value)) / 1000) : +value;
}

function createRemoteUser(name: string, pluginGroups: string[]): RemoteUser {
  //copy&paste from: verdaccio/src/lib/auth-utils.ts
  const isGroupValid: boolean = Array.isArray(pluginGroups);
  const groups = (isGroupValid ? pluginGroups : []).concat([
    '$all',
    'all',
    '$authenticated',
    '@all',
    '@authenticated',
  ]);

  return {
    name,
    groups,
    real_groups: pluginGroups,
  };
}

function signPayload(
  payload: RemoteUserEx,
  secretOrPrivateKey: string,
  options: JWTSignOptions,
): Promise<string> {
  // copy&paste from verdaccio/src/lib/crypto-utils.ts
  const opts: any = {
    notBefore: '1', // Make sure the time will not rollback :)
    ...options,
  };
  // jsonwebtoken rejects options explicitly set to undefined, e.g. a missing
  // `security.api.jwt.sign.expiresIn` meaning "token does not expire"
  for (const key of Object.keys(opts)) {
    if (opts[key] === undefined) {
      delete opts[key];
    }
  }
  return new Promise(function (resolve, reject) {
    jwt.sign(payload, secretOrPrivateKey, opts, (error: any, token: any) =>
      error ? reject(error) : resolve(token),
    );
  });
}

const callbackResponseHtml = (username: string, token: string) => `
<!DOCTYPE html>
<html>
  <head>
  </head>
  <body>
    <script>
      localStorage.setItem('username', ${JSON.stringify(username)});
      localStorage.setItem('token', ${JSON.stringify(token)});
    </script>
    You are now authenticated in npm and on this website. You may close this page now.
    <script>setTimeout(function() {window.close()}, 0)</script>
  </body>
</html>
`;
