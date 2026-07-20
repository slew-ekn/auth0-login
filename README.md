# auth0-login

A minimal Auth0 application (Express + [`express-openid-connect`](https://github.com/auth0/express-openid-connect),
[server.js](server.js)) that also serves as the **reference implementation** of
TAC's *Login As* (support-agent impersonation) feature.

## Run it

```bash
npm install
cp .env.example .env   # then fill in the Auth0 values
npm run dev            # HTTPS on https://localhost:8080 by default
```

Requires `key.pem` / `cert.pem` for local HTTPS (already present in this repo).

## Routes

| Route | Purpose |
| --- | --- |
| `/` | Home; shows auth status and links. |
| `/login`, `/logout`, `/callback` | Provided by `express-openid-connect`. |
| `/login-as` | *Login As* entry point — forwards an TAC impersonation handle to Auth0 (see the blueprint). |
| `/profile` | Authenticated user's profile (or the impersonated user's, when acting as them). |
| `/api/contacts`, `/api/job` | Forward the access token to the downstream resource API. |
| `/api/mfa-invite` | Creates an MFA enrollment ticket (blocked while impersonating). |

## Login As

This app is the canonical reference for TAC's user-impersonation feature. The
full integration guide — the `/login-as` URL, the two Auth0 Action secrets
(`TAC_IMPERSONATION_SECRET`, `TAC_REDEEM_URL`), the claims contract, and the
checklist for onboarding new apps — lives in **[LOGIN_AS.md](LOGIN_AS.md)**.
