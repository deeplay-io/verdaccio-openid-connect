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
```

A job authenticated this way acts as user `github:<owner>/<repo>` in group
`github-actions`, e.g. it is matched by `$authenticated`.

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

The token lives only a few minutes, so add the step right before the npm
commands that need the registry.
