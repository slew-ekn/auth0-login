# "Login As" integration blueprint

This is the **reference blueprint** for making any application support TAC's
*Login As* (support-agent impersonation) feature. `auth0-login` (this repo) is
the canonical implementation; other apps follow the same contract, adapted to
their own stack.

Read this end-to-end before integrating a new app. The two moving parts you
will configure are:

1. A **`/login-as` URL** in the application (this repo).
2. **Two secrets on an Auth0 post-login Action** in the customer's tenant —
   `TAC_IMPERSONATION_SECRET` and `TAC_REDEEM_URL`.

> **Where the pieces live — read this first.** The two secrets are **Auth0
> Action secrets**, configured on the Action inside the customer's Auth0
> tenant. They are **not** application environment variables and never appear
> in this app's `.env`. The application's only new surface is the `/login-as`
> route and the code that honors the impersonation claims.

---

## 1. How the flow works

```
Support agent (in TAC)                Auth0 (customer tenant)            This app
──────────────────────                ───────────────────────           ────────
1. Clicks "Login as" on a user
2. TAC emails a one-time code to
   the target user (consent)
3. Agent enters the relayed code
4. TAC issues an OPAQUE, single-use,
   2-minute handle and redirects the
   browser to:
        https://<app>/login-as?login_as=<handle>  ─────────────────────▶ 5. /login-as forwards
                                                                             login_as to Auth0
                                                                             /authorize
                                       6. Universal Login runs; the
                                          post-login Action sees
                                          event.request.query.login_as
                                       7. Action POSTs the handle to
                                          TAC's redeem endpoint with the
                                          shared secret (server-to-server)
        TAC validates + burns handle ◀──┘
        returns { sub, act, tenantId, exp }
                                       8. Action stamps namespaced claims
                                          onto the ID + access tokens
                                                                        ◀── 9. Session created;
                                                                             app reads the claims
```

Key security properties:

- **Nothing sensitive is ever in a URL.** The `login_as` value is an opaque,
  single-use handle — no user id, no token. The real identity claims travel
  only over the server-to-server TLS redeem call. A leaked link is worthless
  (the handle is burned on first use and expires in ~2 minutes).
- **Consent.** The target user must relay the one-time code, so impersonation
  cannot start silently.
- **Short-lived.** The one-time code lives 10 minutes; the handle 2 minutes;
  the stamped `impersonation_exp` bounds the impersonated session.

---

## 2. The `/login-as` URL

TAC stores, **per tenant**, an "app login URL" it redirects the agent to. For
an app to participate, expose a route that forwards the `login_as` query
parameter into the Auth0 `/authorize` request, then register that route's URL
in TAC.

- **This app's URL:** `https://<app-base-url>/login-as`
  (local dev: `https://app.local:8080/login-as`).
- **Register it in TAC:** tenant page → *Login As* card → **App login URL**.

Why a dedicated route: Auth0 only runs the Action and exposes a query
parameter to it if that parameter was on the `/authorize` request. A plain
login link won't carry `login_as` through, so the route explicitly forwards it
as an authorization parameter.

Reference implementation ([server.js](server.js), `express-openid-connect`):

```js
app.get('/login-as', (req, res) => {
  const loginAs = typeof req.query.login_as === 'string' ? req.query.login_as : undefined;
  if (!loginAs) return res.oidc.login({ returnTo: '/' });
  return res.oidc.login({
    returnTo: '/',
    // Forwarded to Auth0 /authorize; the Action reads it from
    // event.request.query.login_as.
    authorizationParams: { login_as: loginAs },
  });
});
```

**Porting to other stacks:** whatever your OIDC library, the requirement is
identical — take `login_as` off the incoming request and include it as a
custom parameter on the authorization redirect to Auth0. (e.g. `passport`/
`openid-client`: add it to the `authorizationParams`; a hand-rolled redirect:
append `&login_as=<handle>` to the `/authorize` URL.)

---

## 3. The two Auth0 Action secrets

These are set on the **post-login Action** in the customer's Auth0 tenant
(Actions → your Login-As Action → **Secrets**). They are the same for every
application in that tenant — they belong to the tenant, not the app.

| Secret | What it is | Where it comes from |
| --- | --- | --- |
| `TAC_IMPERSONATION_SECRET` | Per-tenant shared secret the Action presents to authenticate its server-to-server redeem call to TAC. | Generated in TAC: tenant page → *Login As* card → **Generate signing secret**. Shown **once** — copy it immediately. Rotating it in TAC means updating this secret too. |
| `TAC_REDEEM_URL` | TAC's redeem endpoint the Action calls to exchange the handle for claims. | `https://<your-tac-host>/api/impersonation/redeem` |

The redeem call is `POST` with `Authorization: Bearer <TAC_IMPERSONATION_SECRET>`
and body `{ "handle": "<login_as value>" }`. TAC validates the handle
(single-use, unexpired) and the secret, then returns:

```json
{ "sub": "<impersonated user id>", "act": "<acting staff id>", "tenantId": "…", "exp": 1712345678 }
```

Any non-200 (used, expired, wrong secret) → the Action ignores it and login
proceeds as normal, with **no** impersonation claims stamped (fail-closed).

### The Action

The authoritative Action source lives in the TAC repo at
`tenant-admin-login/docs/impersonation-action.md`. Paste it into the tenant,
add the two secrets above, deploy, and bind it to the **post-login** trigger
(TAC's Triggers/Actions tab can do the binding). It reads the handle, redeems
it, and — on success — stamps the claims below.

---

## 4. The impersonation claims

On success the Action stamps three **namespaced** claims onto both the ID
token and the access token. Namespace: `https://tac.over.vu/`.

| Claim | Meaning |
| --- | --- |
| `https://tac.over.vu/impersonated_user_id` | The end-user the agent is acting as (the *effective* principal). |
| `https://tac.over.vu/impersonator_id` | The real support agent — log this as the actor for everything. |
| `https://tac.over.vu/impersonation_exp` | Unix seconds when the impersonation grant expires. |

These arrive on `req.oidc.user` (ID token) exactly like any other custom claim,
and on the access token your app forwards to downstream APIs.

---

## 5. The application contract (what every app MUST implement)

Implementing `/login-as` is necessary but not sufficient. Every integrating app
also has to honor the claims. The reference implementation is in
[server.js](server.js); the contract is:

### 5.1 Read the claims and compute the effective principal

```js
const TAC_NS = 'https://tac.over.vu/';

function getImpersonation(req) {
  const u = (req.oidc && req.oidc.user) || {};
  const impersonatedUserId = u[`${TAC_NS}impersonated_user_id`] || null;
  const exp = u[`${TAC_NS}impersonation_exp`] ?? null;
  const expired = typeof exp === 'number' && Date.now() / 1000 > exp;
  const isImpersonating = Boolean(impersonatedUserId) && !expired;
  return {
    isImpersonating,
    effectiveUserId: isImpersonating ? impersonatedUserId : u.sub,
    actorId: u[`${TAC_NS}impersonator_id`] || u.sub,
    exp,
    expired: Boolean(impersonatedUserId) && expired,
  };
}
```

### 5.2 Key user-facing data off the *effective* user

When impersonating, show/read the impersonated user's data, not the agent's.
In the reference app, `/profile` looks up `effectiveUserId` in the Management
API instead of the authenticated `sub`.

### 5.3 Show a persistent impersonation banner

Make it impossible to forget you're impersonating. The reference app renders a
red banner ("Impersonating X — acting as Y") on every page during a session.

### 5.4 Block all writes / destructive actions

Impersonation is read-oriented. Refuse state-changing requests. The reference
app rejects any non-GET/HEAD request with `403` while impersonating:

```js
app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  if (getImpersonation(req).isImpersonating) {
    return res.status(403).json({ error: 'forbidden_during_impersonation' });
  }
  next();
});
```

### 5.5 Audit the real actor

Log `actorId` (the real agent) **and** `effectiveUserId` for every request in
an impersonated session.

### 5.6 Honor expiry

The app session outlives the 2-minute grant. Once `impersonation_exp` passes,
drop impersonation privileges (revert to the agent's own identity or force
logout). `getImpersonation` above returns `isImpersonating: false` once expired.

---

## 6. The two hard constraints (design, not code)

Every integration must account for these — they are inherent to using a
post-login Action, not gaps in any one app.

### 6.1 The token `sub` does not change → the resource API must enforce scope

A post-login Action can only **add claims**; it cannot change the token
subject. So the ID/access token `sub` stays whoever actually authenticated
(the agent). Any app that forwards its access token to a downstream API
(this app calls `api-dev-manager.eknengineering.com`) **cannot** scope that
data to the impersonated user by itself. The downstream API must read
`https://tac.over.vu/impersonated_user_id` off the validated access token,
serve that user's data, and audit `impersonator_id`. In `server.js`, see the
`TODO(impersonation)` markers in `/api/contacts` and `/api/job` — that is the
boundary where real data-scoping lives.

### 6.2 Who authenticates?

A session only exists once someone completes an Auth0 login **in the customer
tenant**. Support staff live in TAC's separate staff tenant, so this works as a
**claim-based "act-as"** (the agent's own `sub` plus the impersonation claims),
which requires the agent to be able to log into that tenant. There is no way
for an Action to mint a session for a user who did not authenticate. Decide per
tenant how the agent authenticates (a staff connection in the customer tenant,
an SSO bridge, etc.) before enabling the feature.

---

## 7. New-app integration checklist

1. [ ] Add a `/login-as` route that forwards `login_as` to Auth0 `/authorize`
       (§2). Register `https://<app>/login-as` as the tenant's **App login URL**
       in TAC.
2. [ ] In TAC, generate the tenant's **signing secret** (shown once).
3. [ ] Paste the Action from `tenant-admin-login/docs/impersonation-action.md`
       into the customer tenant; set `TAC_IMPERSONATION_SECRET` (step 2) and
       `TAC_REDEEM_URL` (§3); deploy and **bind to post-login**.
4. [ ] Implement the application contract (§5): read claims, effective user,
       banner, block writes, audit, expiry.
5. [ ] Make the **resource API** honor the claim and audit the actor (§6.1).
6. [ ] Decide **how the agent authenticates** into the customer tenant (§6.2).
7. [ ] Security/compliance review before enabling — this grants staff access
       to a customer account.

---

## 8. Testing

You cannot fully exercise this without an interactive Auth0 login in the
customer tenant. Verify in layers:

- **`/login-as` forwarding:** hit `https://<app>/login-as?login_as=TEST123`
  and confirm the redirect to Auth0 `/authorize` includes `login_as=TEST123`.
- **Redeem endpoint:** TAC's own tests cover handle validity (single-use,
  expiry, wrong secret). From the Action's perspective, a `POST` to
  `TAC_REDEEM_URL` with the correct bearer + a fresh handle returns the claims;
  a second call returns `410`.
- **Claim handling:** once a real impersonated session lands, confirm the
  banner shows, `/profile` reflects the impersonated user, and any non-GET
  request returns `403`.

---

## 9. Reference implementation map (`server.js`)

| Piece | Location |
| --- | --- |
| `TAC_NS` namespace constant | near the top of the impersonation block |
| `getImpersonation(req)` / `impersonationBanner(imp)` | same block |
| Audit middleware (real actor + effective user) | registered right after `auth(config)` |
| Write-blocking middleware (403 on non-GET) | registered right after the audit middleware |
| `/login-as` route | top of the routes section |
| Effective-user profile + banner | `/` and `/profile` routes |
| Downstream-API boundary TODOs | `/api/contacts`, `/api/job` |
