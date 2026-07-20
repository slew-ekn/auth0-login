// server.js
require('dotenv').config();
if (process.env.TAC_INSECURE_TLS === 'true') {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
  console.warn('[dev] TLS certificate verification disabled — do not use in production (TAC_INSECURE_TLS=true)');
}
const express = require('express');
const https = require('https');
const fs = require('fs');
const { auth, requiresAuth } = require('express-openid-connect');
const session = require('express-session');
const geoip = require('geoip-lite');

const app = express();
const host = process.env.HOST || 'app.local';
const port = process.env.PORT || 8080;

// Escape HTML special characters in any value before interpolating into HTML.
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');



// --- Auth0 Middleware Configuration ---
const config = {
  authRequired: false, // Don't protect all routes by default
  auth0Logout: true,   // Enable Auth0 logout
  secret: process.env.APP_SECRET,
  baseURL: `https://${host}:${port}`,
  clientID: process.env.AUTH0_CLIENT_ID,
  issuerBaseURL: process.env.AUTH0_ISSUER_BASE_URL,
  clientSecret: process.env.AUTH0_CLIENT_SECRET,
  routes: {
    callback: '/callback'
  },
  authorizationParams: {
    response_type: 'code',
    audience: process.env.AUDIENCE,
    scope: 'openid profile email offline_access',
    //...(process.env.AUTH0_CONNECTION && { connection: process.env.AUTH0_CONNECTION })   //SSO Only Connection
  },
//   getAccessToken: {
//     scopes: ['read:jobs'],
//     audience: process.env.AUDIENCE
//   }
};

app.set('trust proxy', 1); // trust first hop (load balancer / reverse proxy)

app.use(session({
  secret: process.env.APP_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { secure: true, httpOnly: true, sameSite: 'lax' }
}));

// --- Wire up the Auth0 middleware ---
app.use(auth(config));

// --- "Login As" (support impersonation) support ---
// TAC sends a support agent here via /login-as?login_as=<opaque handle>. A
// post-login Action in this tenant redeems that handle against TAC and stamps
// the namespaced claims below onto the tokens. This app then treats the
// impersonated user as the effective principal, blocks writes, and audits the
// real actor.
//
// IMPORTANT: an Auth0 post-login Action cannot change the token `sub`, so
// `req.oidc.user.sub` (and the access token subject) remain whoever actually
// authenticated. Authoritative data-scoping to the impersonated user must
// therefore also be enforced by the downstream resource API, which can read
// the same claims off the access token (see the TODOs in /api/contacts and
// /api/job).
const TAC_NS = 'https://tac.over.vu/';

function getImpersonation(req) {
  // Session-based impersonation (TAC server-to-server redemption) takes priority.
  const tacSession = req.session?.tac;
  if (tacSession?.impersonatedUserId) {
    const expired = typeof tacSession.exp === 'number' && Date.now() / 1000 > tacSession.exp;
    return {
      isImpersonating: !expired,
      effectiveUserId: expired ? null : tacSession.impersonatedUserId,
      actorId: tacSession.actorId,
      impersonatedUserId: tacSession.impersonatedUserId,
      exp: tacSession.exp,
      expired,
      source: 'tac_session',
    };
  }
  // Fall back to OIDC token claims for existing token-based impersonation sessions.
  const u = (req.oidc && req.oidc.user) || {};
  const impersonatedUserId = u[`${TAC_NS}impersonated_user_id`] || null;
  const exp = u[`${TAC_NS}impersonation_exp`] ?? null;
  const expired = typeof exp === 'number' && Date.now() / 1000 > exp;
  const isImpersonating = Boolean(impersonatedUserId) && !expired;
  return {
    isImpersonating,
    effectiveUserId: isImpersonating ? impersonatedUserId : u.sub,
    actorId: u[`${TAC_NS}impersonator_id`] || u.sub,
    impersonatedUserId,
    exp,
    expired: Boolean(impersonatedUserId) && expired,
    source: 'oidc_token',
  };
}

function impersonationBanner(imp) {
  if (imp.isImpersonating) {
    return `<div style="background:#fca5a5;border:1px solid #ef4444;padding:10px;margin-bottom:12px;">
      <strong>Impersonating</strong> ${esc(imp.effectiveUserId)} — acting as ${esc(imp.actorId)}. Write actions are disabled.
    </div>`;
  }
  if (imp.expired) {
    return `<div style="background:#fde68a;border:1px solid #f59e0b;padding:10px;margin-bottom:12px;">
      Impersonation session expired — showing your own account.
    </div>`;
  }
  return '';
}

// Audit every request made while impersonating (real actor + effective user).
app.use((req, _res, next) => {
  const imp = getImpersonation(req);
  if (imp.isImpersonating) {
    console.info(
      `[impersonation] actor=${imp.actorId} acting_as=${imp.effectiveUserId} ${req.method} ${req.path}`
    );
  }
  next();
});

// Block all state-changing requests during an impersonated session. Reads
// (GET/HEAD) are allowed; anything else is refused. Defense-in-depth at the
// app tier — the resource API must also refuse writes for impersonated tokens.
app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const imp = getImpersonation(req);
  if (imp.isImpersonating) {
    return res.status(403).json({
      error: 'forbidden_during_impersonation',
      message: 'Write actions are disabled while impersonating a user.',
    });
  }
  next();
});

// --- Routes ---

/**
 * "Login As" entry point — TAC redirects here with ?login_as=<handle>.
 * The handle is redeemed server-to-server against TAC's API; no Auth0 login
 * UI is ever shown. On success the impersonation state is stored in the
 * express-session and the browser is redirected to /profile directly.
 */
app.get('/login-as', async (req, res) => {
  const handle = typeof req.query.login_as === 'string' ? req.query.login_as.trim() : undefined;
  console.log(`[login-as] handle=${handle ? '(present)' : '(missing)'}`);
  if (!handle) return res.redirect('/');

  if (!process.env.TAC_REDEEM_URL || !process.env.TAC_IMPERSONATION_SECRET) {
    console.error('[login-as] TAC_REDEEM_URL or TAC_IMPERSONATION_SECRET not configured');
    return res.status(500).send('Impersonation not configured on this server.');
  }

  let claims;
  try {
    const redeemRes = await fetch(process.env.TAC_REDEEM_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${process.env.TAC_IMPERSONATION_SECRET}`,
      },
      body: JSON.stringify({ handle }),
    });
    if (!redeemRes.ok) {
      const body = await redeemRes.json().catch(() => ({}));
      console.error(`[login-as] TAC redeem failed: status=${redeemRes.status} error=${body.error ?? 'unknown'}`);
      return res.status(403).send('Invalid or expired impersonation handle.');
    }
    claims = await redeemRes.json();
  } catch (err) {
    console.error('[login-as] TAC redeem network error:', err);
    return res.status(502).send('Could not reach impersonation service.');
  }

  if (typeof claims.exp === 'number' && Date.now() / 1000 > claims.exp) {
    console.warn(`[login-as] handle already expired at ${claims.exp}`);
    return res.status(403).send('Impersonation handle has expired.');
  }

  req.session.tac = {
    impersonatedUserId: claims.sub,
    actorId: claims.act,
    tenantId: claims.tenantId,
    exp: claims.exp,
  };

  req.session.save(err => {
    if (err) {
      console.error('[login-as] session save error:', err);
      return res.status(500).send('Session error — please try again.');
    }
    console.log(`[login-as] impersonation session created: actor=${claims.act} target=${claims.sub}`);
    res.redirect('/profile');
  });
});

// End an TAC impersonation session without touching the OIDC session.
app.get('/logout-impersonation', (req, res) => {
  delete req.session.tac;
  req.session.save(() => res.redirect('/'));
});

/**
 * This is the "webpage" part of your request.
 * It serves a simple
 * - The `req.oidc.isAuthenticated()` check
 * - Links to /login, /logout, and /profile
 */
app.get('/', (req, res) => {
  const isAuthenticated = req.oidc.isAuthenticated();
  const imp = getImpersonation(req);
  const hasSession = isAuthenticated || imp.isImpersonating;
  let userName = isAuthenticated ? req.oidc.user.name : (imp.isImpersonating ? imp.actorId : 'Guest');
  let accessToken = isAuthenticated ? req.oidc.accessToken : null;

  console.log(`[/] authenticated=${isAuthenticated} tacSession=${Boolean(req.session?.tac)} isImpersonating=${imp.isImpersonating} effectiveUserId=${imp.effectiveUserId ?? 'n/a'} actorId=${imp.actorId ?? 'n/a'}`);

  // --- Get GeoLocation -- //
  const geo = geoip.lookup(req.ip);
  const countryCode = geo ? geo.country : 'Unknown';
  console.log(req.ip);
  console.log(countryCode);

  res.send(`
    <html>
      <head><title>Auth0 Sample</title></head>
      <body style="font-family: sans-serif; padding: 20px;">
        ${impersonationBanner(imp)}
        <h1>Auth0 Node.js Example</h1>
        <p>Welcome, <strong>${esc(userName)}</strong>!</p>
        <p>Current Status: <strong>${isAuthenticated ? 'Logged In' : (imp.isImpersonating ? 'Impersonation Session' : 'Logged Out')}</strong></p>
        <hr>
        <ul>
          ${!hasSession ? '<li><a href="/login" style="font-size: 1.2em;">Log In</a></li>' : ''}
          ${hasSession ? '<li><a href="/profile" style="font-size: 1.2em;">View Profile</a></li>' : ''}
          ${isAuthenticated ? '<li><a href="/api/jobs" style="font-size: 1.2em;">View Jobs</a></li>' : ''}
          ${isAuthenticated ? '<li><a href="/api/contacts" style="font-size: 1.2em;">View Contacts</a></li>' : ''}
          ${hasSession ? '<li><a href="/malware" style="font-size: 1.2em;">Malware Data</a></li>' : ''}
          ${hasSession ? '<li><a href="/debug-json" style="font-size: 1.2em;">Debug JSON</a></li>' : ''}
          ${imp.isImpersonating ? '<li><a href="/logout-impersonation" style="font-size: 1.2em;">End Impersonation</a></li>' : ''}
          ${isAuthenticated ? '<li><a href="/logout" style="font-size: 1.2em;">Log Out</a></li>' : ''}

        <div style="margin-top: 20px;">
          <h3>Access Token:</h3>
          <pre style="background: #f4f4f4; padding: 10px; border: 1px solid #ddd; max-width: 600px; overflow-x: auto;">${esc(accessToken?.access_token ?? 'N/A')}</pre>
        </div>
      </body>
    </html>
  `);
});

// Profile works for both OIDC-authenticated users and TAC impersonation sessions
// (which have no OIDC user). requiresAuth() is intentionally not used here.
app.get('/profile', async (req, res) => {
  const imp = getImpersonation(req);
  const isAuthenticated = req.oidc.isAuthenticated();

  if (!imp.isImpersonating && !isAuthenticated) {
    return res.redirect('/');
  }

  const oidcUser = req.oidc?.user ?? null;
  const name = oidcUser?.name ?? imp.actorId ?? 'Unknown';
  const sub = imp.effectiveUserId ?? oidcUser?.sub;

  const oidcEmail = (imp.source === 'tac_session' || imp.isImpersonating)
    ? null
    : oidcUser?.email
      ?? oidcUser?.preferred_username
      ?? oidcUser?.upn
      ?? oidcUser?.unique_name
      ?? null;

  let appMetadata = null;
  let userMetadata = null;
  let emailFromMgmt = null;
  let metadataError = null;
  let mgmtUser = null;

  try {
    const token = await getMgmtToken();
    const mgmtUrl = `https://${process.env.AUTH0_DOMAIN}/api/v2/users/${encodeURIComponent(sub)}`;
    console.log('Fetching user from Management API:', mgmtUrl);
    const mgmtRes = await fetch(mgmtUrl, {
      headers: { Authorization: `Bearer ${token}` }
    });
    const mgmtBody = await mgmtRes.json();
    if (mgmtRes.ok) {
      mgmtUser = mgmtBody;
      appMetadata = mgmtBody.app_metadata ?? null;
      userMetadata = mgmtBody.user_metadata ?? null;
      emailFromMgmt = mgmtBody.email ?? oidcEmail;
    } else {
      metadataError = `HTTP ${mgmtRes.status}: ${mgmtBody.message || JSON.stringify(mgmtBody)}`;
      console.error('Management API error:', metadataError);
    }
  } catch (err) {
    metadataError = `${err.message}${err.cause ? ' — ' + err.cause.message : ''}`;
    console.error('Failed to fetch user metadata:', err);
  }

  // For TAC sessions, impersonation claims come from the session rather than the OIDC token.
  const impClaims = imp.source === 'tac_session'
    ? {
        impersonated_user_id: imp.impersonatedUserId,
        impersonator_id:      imp.actorId,
        impersonation_exp:    imp.exp,
        source:               'tac_session',
      }
    : {
        impersonated_user_id: oidcUser?.[`${TAC_NS}impersonated_user_id`] ?? null,
        impersonator_id:      oidcUser?.[`${TAC_NS}impersonator_id`]      ?? null,
        impersonation_exp:    oidcUser?.[`${TAC_NS}impersonation_exp`]    ?? null,
        source:               'oidc_token',
      };

  res.send(`
    <html>
      <body style="font-family: sans-serif;">
        ${impersonationBanner(imp)}
        <h2>Welcome, ${esc(name)}</h2>
        <p>Profile shown for: ${esc(sub)}</p>
        <p>Your email: ${esc(oidcEmail ?? emailFromMgmt ?? 'unavailable')}</p>
        <p><a href="/">Back to Home</a></p>
        <hr>
        <h3>Impersonation Claims:</h3>
        <pre>${esc(JSON.stringify(impClaims, null, 2))}</pre>
        <h3>OIDC Claims:</h3>
        <pre>${esc(JSON.stringify(oidcUser, null, 2))}</pre>
        ${metadataError ? `<p style="color:red"><strong>Metadata fetch error:</strong> ${esc(metadataError)}</p>` : ''}
        <h3>app_metadata:</h3>
        <pre>${esc(JSON.stringify(appMetadata, null, 2))}</pre>
        <h3>user_metadata:</h3>
        <pre>${esc(JSON.stringify(userMetadata, null, 2))}</pre>
        <h3>Entra Groups:</h3>
        <pre>${esc(JSON.stringify(oidcUser?.['https://ekn-poc/groups'] ?? null, null, 2))}</pre>
        <h3>Management API User (raw):</h3>
        <pre>${esc(JSON.stringify(mgmtUser, null, 2))}</pre>
      </body>
    </html>
  `);
});

app.get('/api/contacts', requiresAuth(), async (req, res) => {
  try {
    // Use the access token from the authenticated session
    const tokenData = req.oidc.accessToken;

    // TODO(impersonation): this only forwards the agent's access token. When
    // impersonating, the token still carries the agent's `sub`; the
    // impersonation claims (https://tac.over.vu/impersonated_user_id, etc.)
    // are also on the access token, so api-dev-manager must read them and
    // scope the response to the impersonated user while logging the real
    // actor. Data-scoping cannot be enforced here in the BFF.
    const response = await fetch('https://api-dev-manager.eknengineering.com/api/contacts', {
      headers: {
        'Authorization': `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json'
      }
    });
    
    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }
    
    const contacts = await response.json();
    res.json(contacts);
  } catch (error) {
    console.error('Error fetching contacts:', error);
    res.status(500).json({ error: 'Failed to fetch contacts' });
  }
});

app.get('/api/job', requiresAuth(), async (req, res) => {
  try {
    // Use the access token from the authenticated session
    const tokenData = req.oidc.accessToken;
    const queryParams = new URLSearchParams(req.query).toString();

    // TODO(impersonation): same as /api/contacts — api-dev-manager must scope
    // results to the impersonation claim on the access token and audit the
    // real actor; the BFF only forwards the token.

    
    const response = await fetch(`https://api-dev-manager.eknengineering.com/api/job?${queryParams}`, {
      headers: {
        'Authorization': `Bearer ${tokenData.access_token}`,
        'Content-Type': 'application/json'
      }
    });
    
    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }
    
    const jobs = await response.json();
    res.json(jobs);
  } catch (error) {
    console.error('Error fetching jobs:', error);
    res.status(500).json({ error: 'Failed to fetch jobs' });
  }
});

app.get('/api/swagger', (req, res) => {

    res.redirect(`http://localhost:${port}/api/docs`);

});

app.get('/malware', requiresAuth(), async (req, res) => {
  try {
    const response = await fetch('https://urlhaus.abuse.ch/downloads/json_online/');
    const rawData = await response.json();
    console.log('Raw data type:', typeof rawData);
    console.log('Raw data keys:', Object.keys(rawData));
    console.log('Sample raw data:', JSON.stringify(rawData, null, 2).substring(0, 500)); // Log first 500 chars
    let data = [];
    if (Array.isArray(rawData)) {
      data = rawData;
    } else if (rawData && typeof rawData === 'object') {
      data = Object.values(rawData).filter(item => item && typeof item === 'object');
    }
    
    if (!data || data.length === 0) {
      throw new Error('No valid data found in API response');
    }
    
    res.send(`
      <html>
        <head>
          <title>URLhaus Data</title>
          <style>
            body { font-family: Arial, sans-serif; margin: 20px; }
            table { border-collapse: collapse; width: 100%; margin-top: 20px; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
            th { background-color: #f2f2f2; cursor: pointer; }
            th:hover { background-color: #e2e2e2; }
            #search { width: 300px; padding: 8px; margin-bottom: 10px; }
            .url-cell { max-width: 300px; word-break: break-all; }
          </style>
        </head>
        <body>
          <h1>URLhaus Malicious URLs</h1>
          <p><a href="/">← Back to Home</a></p>
          <input type="text" id="search" placeholder="Search URLs, threats, tags..." onkeyup="filterTable()">
          <table id="urlTable">
            <thead>
              <tr>
                <th onclick="sortTable(0)">ID</th>
                <th onclick="sortTable(1)">Date Added</th>
                <th onclick="sortTable(2)">URL</th>
                <th onclick="sortTable(3)">Threat</th>
                <th onclick="sortTable(4)">Tags</th>
                <th onclick="sortTable(5)">Status</th>
              </tr>
            </thead>
            <tbody>
              ${data.map(item => `
                <tr>
                  <td>${esc(item.id ?? item[0]?.id ?? '')}</td>
                  <td>${esc((item.dateadded ?? item[0]?.dateadded) ?? '')}</td>
                  <td class="url-cell">${esc((item.url ?? item[0]?.url) ?? '')}</td>
                  <td>${esc((item.threat ?? item[0]?.threat) || 'N/A')}</td>
                  <td>${esc((Array.isArray(item.tags) ? item.tags.join(', ') : (item.tags ?? item[0]?.tags ?? '')) || 'N/A')}</td>
                  <td>${esc((item.url_status ?? item[0]?.url_status) ?? '')}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
          
          <script>
            function filterTable() {
              const input = document.getElementById('search');
              const filter = input.value.toLowerCase();
              const table = document.getElementById('urlTable');
              const rows = table.getElementsByTagName('tr');
              
              for (let i = 1; i < rows.length; i++) {
                const row = rows[i];
                const cells = row.getElementsByTagName('td');
                let found = false;
                
                for (let j = 0; j < cells.length; j++) {
                  if (cells[j].textContent.toLowerCase().includes(filter)) {
                    found = true;
                    break;
                  }
                }
                
                row.style.display = found ? '' : 'none';
              }
            }
            
            function sortTable(columnIndex) {
              const table = document.getElementById('urlTable');
              const tbody = table.getElementsByTagName('tbody')[0];
              const rows = Array.from(tbody.getElementsByTagName('tr'));
              
              rows.sort((a, b) => {
                const aText = a.getElementsByTagName('td')[columnIndex].textContent;
                const bText = b.getElementsByTagName('td')[columnIndex].textContent;
                return aText.localeCompare(bText, undefined, { numeric: true });
              });
              
              rows.forEach(row => tbody.appendChild(row));
            }
          </script>
        </body>
      </html>
    `);
  } catch (error) {
    console.error('Error fetching URLhaus data:', error);
    res.status(500).json({ error: 'Failed to fetch URLhaus data' });
  }
});

app.get('/debug-json', requiresAuth(), async (req, res) => {
  try {
    const response = await fetch('https://urlhaus.abuse.ch/downloads/json_online/');
    const rawData = await response.json();
    
    res.send(`
      <html>
        <head><title>JSON Debug</title></head>
        <body style="font-family: monospace; padding: 20px;">
          <h1>JSON Structure Debug</h1>
          <p><a href="/">← Back to Home</a></p>
          <h3>Data Type: ${esc(typeof rawData)}</h3>
          <h3>Keys: ${esc(Object.keys(rawData).join(', '))}</h3>
          <h3>First 2000 characters:</h3>
          <pre>${esc(JSON.stringify(rawData, null, 2).substring(0, 2000))}...</pre>
        </body>
      </html>
    `);
  } catch (error) {
    res.status(500).send(`Error: ${esc(error.message)}`);
  }
});

// --- MFA Enrollment ---

// Gets a Management API token using client credentials
async function getMgmtToken() {
  const res = await fetch(`https://${process.env.AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      client_id: process.env.AUTH0_MGMT_CLIENT_ID,
      client_secret: process.env.AUTH0_MGMT_CLIENT_SECRET,
      audience: `https://${process.env.AUTH0_DOMAIN}/api/v2/`
    })
  });
  if (!res.ok) throw new Error(`Failed to get mgmt token: ${res.status}`);
  const { access_token } = await res.json();
  if (!access_token) throw new Error('getMgmtToken: response missing access_token (check audience config)');
  return access_token;
}

// POST /api/mfa-invite  body: { userId: "auth0|..." }
// Requires: create:guardian_enrollment_tickets scope on the M2M app
app.post('/api/mfa-invite', requiresAuth(), express.json(), async (req, res) => {
  const { userId } = req.body;
  if (!userId) return res.status(400).json({ error: 'userId is required' });

  // Only allow a user to enroll their own account unless they carry an admin role.
  const callerSub = req.oidc.user.sub;
  const rolesFromToken = req.oidc.user['https://ekn-poc/roles'];
  if (!rolesFromToken) console.warn('[mfa-invite] roles claim absent — Post-Login Action may not be configured');
  const isAdmin = (rolesFromToken ?? []).includes('admin');
  if (userId !== callerSub && !isAdmin) {
    return res.status(403).json({ error: 'forbidden', message: 'You may only enroll your own account in MFA.' });
  }

  try {
    const token = await getMgmtToken();
    const response = await fetch(`https://${process.env.AUTH0_DOMAIN}/api/v2/guardian/enrollments/ticket`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ user_id: userId })
    });

    if (!response.ok) {
      const err = await response.json();
      return res.status(response.status).json({ error: err.message });
    }

    const { ticket_url } = await response.json();
    res.json({ ticket_url });
  } catch (error) {
    console.error('MFA invite error:', error);
    res.status(500).json({ error: 'Failed to create MFA enrollment ticket' });
  }
});

// Error handler for Auth0/OIDC errors
app.use((err, _req, res, next) => {
  console.error(`[error] status=${err.status} message=${err.message}`);
  if (err.status === 400 && err.message) {
    const isAccessDenied = err.message.toLowerCase().includes('access_denied');
    const statusCode = isAccessDenied ? 403 : 400;
    return res.status(statusCode).send(`
      <html>
        <head><title>Login Error</title></head>
        <body style="font-family: sans-serif; padding: 20px;">
          <h1>${isAccessDenied ? 'Access Denied' : 'Login Error'}</h1>
          <p>${isAccessDenied
            ? 'Your login attempt was blocked. This may be due to location restrictions or a security policy.'
            : 'There was a problem completing your login.'}</p>
          <p style="color: #888; font-size: 0.9em;">Details: ${esc(err.message)}</p>
          <p><a href="/">Return Home</a></p>
        </body>
      </html>
    `);
  }
  next(err);
});

// HTTPS server configuration
const httpsOptions = {
  key: fs.readFileSync('key.pem'),
  cert: fs.readFileSync('cert.pem')
};

https.createServer(httpsOptions, app).listen(port, () => {
  console.log(`Server listening on https://app.local:${port}`);
});