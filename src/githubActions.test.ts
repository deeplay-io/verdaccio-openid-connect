import {test, before, after, mock} from 'node:test';
import * as assert from 'node:assert/strict';
import {generateKeyPairSync} from 'crypto';
import {createServer, Server} from 'http';
import {AddressInfo} from 'net';
import {mkdtempSync, rmSync} from 'fs';
import {tmpdir} from 'os';
import * as path from 'path';
import * as express from 'express';
import * as jwt from 'jsonwebtoken';

import OidcPlugin from './index';
import {GITHUB_ACTIONS_ISSUER} from './githubActions';

const SECRET = 'verdaccio-secret';
const AUDIENCE = 'https://npm.example.com';
const OWNER_ID = 42;
const KID = 'test-key';
const TOKEN_TTL_SEC = 60;

const {privateKey, publicKey} = generateKeyPairSync('rsa', {
  modulusLength: 2048,
});
const jwk = {...publicKey.export({format: 'jwk'}), kid: KID, alg: 'RS256'};

const originalFetch = globalThis.fetch;
const logger: any = new Proxy({}, {get: () => () => {}});

let tmp: string;
let issuerServer: Server;
let appServer: Server;
let baseUrl: string;
let plugin: OidcPlugin;

function githubToken(
  claims: Record<string, unknown> = {},
  options: jwt.SignOptions = {},
): string {
  return jwt.sign(
    {
      repository: 'acme/app',
      repository_owner_id: String(OWNER_ID),
      repository_visibility: 'private',
      ref: 'refs/heads/main',
      run_id: '1',
      ...claims,
    },
    privateKey,
    {
      algorithm: 'RS256',
      keyid: KID,
      issuer: GITHUB_ACTIONS_ISSUER,
      audience: AUDIENCE,
      expiresIn: 300,
      ...options,
    },
  );
}

function exchange(authorization?: string) {
  return originalFetch(`${baseUrl}/oidc/github-actions/token`, {
    method: 'POST',
    headers: authorization ? {authorization} : {},
  });
}

/** Runs the plugin's API middleware, resolves to the resulting remote user. */
function authenticate(token: string): Promise<any> {
  const helpers = {
    createAnonymousRemoteUser: () => ({
      name: undefined,
      groups: [],
      real_groups: [],
    }),
    createRemoteUser: (name: string, groups: string[]) => ({
      name,
      groups,
      real_groups: groups,
    }),
  };
  const middleware = plugin.apiJWTmiddleware!(helpers);
  const req: any = {
    headers: {authorization: `Bearer ${token}`},
    pause() {},
    resume() {},
  };
  return new Promise(resolve =>
    middleware(req, {}, () => resolve(req.remote_user)),
  );
}

before(async () => {
  globalThis.fetch = (async (input: any, init?: any) => {
    if (String(input) === `${GITHUB_ACTIONS_ISSUER}/.well-known/jwks`) {
      return new Response(JSON.stringify({keys: [jwk]}), {
        headers: {'content-type': 'application/json'},
      });
    }
    return originalFetch(input, init);
  }) as typeof fetch;

  // minimal OIDC discovery so that the plugin's client setup settles
  issuerServer = createServer((req, res) => {
    const issuer = `http://127.0.0.1:${(issuerServer.address() as AddressInfo).port}`;
    res.setHeader('content-type', 'application/json');
    res.end(
      JSON.stringify({
        issuer,
        authorization_endpoint: `${issuer}/auth`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/jwks`,
      }),
    );
  });
  await new Promise<void>(r => issuerServer.listen(0, '127.0.0.1', r));

  tmp = mkdtempSync(path.join(tmpdir(), 'verdaccio-oidc-test-'));
  plugin = new OidcPlugin(
    {
      publicUrl: AUDIENCE,
      issuer: `http://127.0.0.1:${(issuerServer.address() as AddressInfo).port}`,
      clientId: 'verdaccio',
      clientSecret: 'secret',
      scope: 'openid',
      fsSessionStorePath: tmp,
      fsTokenStorePath: tmp,
      githubActions: {
        audience: AUDIENCE,
        repositoryOwnerId: OWNER_ID,
        tokenTtl: TOKEN_TTL_SEC,
      },
    } as any,
    {config: {secret: SECRET, middlewares: {}, security: {}}, logger} as any,
  );

  const app = express();
  plugin.register_middlewares(app, {config: {secret: SECRET}} as any);
  appServer = await new Promise<Server>(r => {
    const s = app.listen(0, '127.0.0.1', () => r(s));
  });
  baseUrl = `http://127.0.0.1:${(appServer.address() as AddressInfo).port}`;
});

after(() => {
  globalThis.fetch = originalFetch;
  appServer?.close();
  issuerServer?.close();
  plugin?.close();
  rmSync(tmp, {recursive: true, force: true});
});

test('exchanges a valid GitHub Actions token for an npm token', async () => {
  const res = await exchange(`Bearer ${githubToken()}`);
  assert.equal(res.status, 200);
  const body = (await res.json()) as any;
  assert.equal(body.expiresIn, TOKEN_TTL_SEC);

  const payload = jwt.verify(body.token, SECRET) as jwt.JwtPayload;
  assert.equal(payload.typ, 'github-actions');
  assert.equal(payload.name, 'github:acme/app');
  assert.deepEqual(payload.real_groups, ['github-actions']);
  assert.equal(payload.sid, undefined);
  assert.equal(payload.exp! - payload.iat!, TOKEN_TTL_SEC);

  // no session exists in the storage, the token is accepted by itself
  const user = await authenticate(body.token);
  assert.equal(user.name, 'github:acme/app');
  assert.deepEqual(user.real_groups, ['github-actions']);
  assert.equal(user.error, undefined);
});

for (const [name, token] of [
  ['another organization', () => githubToken({repository_owner_id: '7'})],
  ['a public repository', () => githubToken({repository_visibility: 'public'})],
  [
    'a wrong audience',
    () => githubToken({}, {audience: 'https://evil.example.com'}),
  ],
  [
    'an expired token',
    // expired 2 minutes ago, beyond the clock tolerance
    () => githubToken({}, {expiresIn: -120}),
  ],
  [
    'a token signed by an unknown key',
    () =>
      jwt.sign(
        {
          repository: 'acme/app',
          repository_owner_id: String(OWNER_ID),
          repository_visibility: 'private',
        },
        generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey,
        {
          algorithm: 'RS256',
          keyid: KID,
          issuer: GITHUB_ACTIONS_ISSUER,
          audience: AUDIENCE,
          expiresIn: 300,
        },
      ),
  ],
] as const) {
  test(`rejects exchange of ${name}`, async () => {
    const res = await exchange(`Bearer ${token()}`);
    assert.equal(res.status, 401);
  });
}

test('rejects exchange without a bearer token', async () => {
  assert.equal((await exchange()).status, 401);
  assert.equal((await exchange('Basic Zm9vOmJhcg==')).status, 401);
});

test('rejects an npm token without the GitHub Actions mark and session id', async () => {
  const token = jwt.sign(
    {
      name: 'github:acme/app',
      groups: ['github-actions'],
      real_groups: ['github-actions'],
    },
    SECRET,
  );
  const user = await authenticate(token);
  assert.equal(user.name, undefined);
  assert.ok(user.error);
});

test('rejects a GitHub Actions npm token signed with another secret', async () => {
  const token = jwt.sign(
    {
      name: 'github:acme/app',
      real_groups: ['github-actions'],
      typ: 'github-actions',
    },
    'another-secret',
  );
  const user = await authenticate(token);
  assert.equal(user.name, undefined);
  assert.ok(user.error);
});

test('stops accepting an exchanged token after tokenTtl', async () => {
  const res = await exchange(`Bearer ${githubToken()}`);
  const {token} = (await res.json()) as any;

  mock.timers.enable({apis: ['Date'], now: Date.now()});
  try {
    mock.timers.tick((TOKEN_TTL_SEC - 1) * 1000);
    assert.equal((await authenticate(token)).name, 'github:acme/app');

    mock.timers.tick(2000);
    const user = await authenticate(token);
    assert.equal(user.name, undefined);
    assert.ok(user.error);
  } finally {
    mock.timers.reset();
  }
});

test('still accepts a GitHub Actions OIDC token directly', async () => {
  const user = await authenticate(githubToken());
  assert.equal(user.name, 'github:acme/app');
  assert.deepEqual(user.real_groups, ['github-actions']);
});
