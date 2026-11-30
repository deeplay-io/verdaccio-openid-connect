# verdaccio-openid-connect

Verdaccio authentication plugin for OpenID Connect. When installed,
`npm login --registry ...` command will open the browser to start login flow.

Compatible with Verdaccio 4.x, 5.x and 6.x.

## Installation

    npm i -g verdaccio-openid-connect

## Configuration

See sample configuration in [./config.yaml](config.yaml).

Note: OpenID Connect Client must be configured to allow
`${publicUrl}/oidc/callback` as a redirect URI.

## GitHub Actions

The plugin can trust OIDC tokens that GitHub Actions issues to workflow jobs, so
CI needs no secrets:

```yaml
auth:
  openid-connect:
    # ...
    githubActions:
      # expected `aud` of the tokens
      audience: https://npm.example.com
      # numeric id of the trusted organization:
      # gh api orgs/<org> --jq .id
      repositoryOwnerId: 123456
      # optional, defaults to [private, internal]: workflows of public
      # repositories may run code from forks
      # repositoryVisibility: [private, internal]
      # optional, defaults to 1h: lifetime of registry tokens issued in
      # exchange for OIDC tokens (seconds or a string like `30m`)
      # tokenTtl: 1h
```

A job authenticated this way acts as user `github:<owner>/<repo>` in group
`github-actions`, e.g. it is matched by `$authenticated`.

GitHub OIDC tokens live only a few minutes, so the job exchanges its token for a
registry token valid for `tokenTtl`:

```
POST /oidc/github-actions/token
Authorization: Bearer <GitHub Actions OIDC token>

200 {"token": "<registry token>", "expiresIn": 3600}
```

The registry token has no session and can't be revoked before it expires, but it
carries only the `github-actions` group, whose access is checked against the
config on every request. The registry also accepts OIDC tokens directly, as
older versions of the action use them.

In a workflow:

```yaml
jobs:
  build:
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: deeplay-io/verdaccio-openid-connect/github-action@v3
        with:
          registry: https://npm.example.com/
          scopes: '@foo @bar'
      - run: npm ci
```

The token is valid for the registry's `tokenTtl` (1 hour by default), so the
step can go anywhere in the job before the npm commands, including ones run
inside `docker build`. It also sets `NODE_AUTH_TOKEN` and outputs the token as
`token`.
