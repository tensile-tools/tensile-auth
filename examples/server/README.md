# server

A `docker compose` file that starts the tensile-auth server with Postgres 18 on one machine. To run the server in production, read the [operator guide](../../docs/server.md). Its design, including the image, is in [`docs/design/server.md`](../../docs/design/server.md).

## Run it

1. Create the three secret files in this directory:

   ```sh
   openssl rand -base64 32 > master_key
   openssl rand -hex 16 > postgres_password
   printf 'postgres://auth:%s@postgres:5432/auth?sslmode=disable' "$(cat postgres_password)" > database_url
   ```

2. Start both services:

   ```sh
   docker compose up --build
   ```

3. Create an app key for your app's backend:

   ```sh
   docker compose exec tensile-auth /tensile-auth-server app-key create my-app
   ```

4. Make yourself an administrator: run `admin invite`, open the link it prints within 15 minutes, and sign in with a passkey.

   ```sh
   docker compose exec tensile-auth /tensile-auth-server admin invite
   ```

The server serves the API on `localhost:8080` for an app at `http://localhost:3000` that proxies `/auth/` to it. The health and metrics port, 9090, stays inside the Compose network. Keep `master_key` backed up apart from the database: losing it loses every TOTP secret.

To check that the example starts and answers, run `just smoke-server` from the repository's root. It starts these services under another project name, checks the health, sign-in, and app API routes, and removes them.

The example builds the image from this repository, so it runs the code beside it. To run a released version instead, replace the `build` section in `compose.yaml` with `image: ghcr.io/tensile-tools/tensile-auth-server:vX.Y.Z`. Don't commit the secret files.

## Contents

| Name | What it holds |
|---|---|
| `compose.yaml` | Postgres 18 and the server, read-only, as UID 65532, with secrets from files |
