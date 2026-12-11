// Self-hosted stand-in for Orca Cloud's desktop sign-in, with one account per person.
// Wire contract mirrors stablyai/orca:
//   desktop: src/main/orca-profiles/cloud-auth/profile-cloud-client.ts
//   relay:   cloud/apps/relay/src/authentication/relay-token-verifier.ts
import { createHash, createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer } from 'node:http'
import { hashPassword, randomToken, sha256b64u, signJwt, verifyJwt, verifyPassword } from './crypto.mjs'
import { LoginThrottle } from './throttle.mjs'

const ACCESS_TTL_S = 60 * 60
const REFRESH_TTL_MS = 90 * 24 * 60 * 60 * 1000
const RELAY_TTL_S = 15 * 60
// The desktop retries a refresh whose reply was lost, for up to this long after first use.
const REFRESH_GRACE_MS = 60 * 1000
const CODE_TTL_MS = 5 * 60 * 1000
const SERVER_SIGN_IN_TTL_S = 10 * 60
const SERVER_SIGN_IN_INTERVAL_S = 3
const SERVER_SIGN_IN_RETENTION_MS = 60 * 60 * 1000
const MAX_PENDING_CODES = 1000
// Pending requests one address may hold at once, so one caller cannot fill the pool above.
const MAX_PENDING_PER_CLIENT = 5
const MAX_BODY = 64 * 1024
const LOOPBACK_CALLBACK = /^http:\/\/127\.0\.0\.1:\d{1,5}\/auth\/callback$/
const B64U = /^[A-Za-z0-9_-]+$/
// 32 unambiguous uppercase characters so randomBytes(8) indices have zero modulo bias.
const USER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
// Browsers also check a form's redirect target against form-action, so the desktop's loopback
// callback must be listed or the sign-in submit is blocked after the password is accepted.
const LOGIN_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' http://127.0.0.1:*; frame-ancestors 'none'"
const VERIFY_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

function generateUserCode() {
  const bytes = randomBytes(8)
  let out = ''
  for (let i = 0; i < 8; i += 1) {
    if (i === 4) out += '-'
    out += USER_CODE_ALPHABET[bytes[i] & 31]
  }
  return out
}

function normalizeUserCode(raw) {
  const cleaned = String(raw ?? '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '')
  if (cleaned.length !== 8) return ''
  return `${cleaned.slice(0, 4)}-${cleaned.slice(4)}`
}

/** Expands a textual IPv6 address to its eight 16-bit groups, or null when it is not one. */
function ipv6Groups(address) {
  if (!/^[0-9a-f:.]+$/.test(address)) return null
  let text = address
  // An embedded dotted quad stands for the last two groups (::ffff:192.0.2.1).
  const quad = /(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  if (quad) {
    const octets = quad.slice(1).map(Number)
    if (octets.some((n) => n > 255)) return null
    const high = ((octets[0] << 8) | octets[1]).toString(16)
    const low = ((octets[2] << 8) | octets[3]).toString(16)
    text = `${text.slice(0, quad.index)}${high}:${low}`
  }
  const halves = text.split('::')
  if (halves.length > 2) return null
  const parse = (parts) => {
    const groups = []
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return null
      groups.push(parseInt(part, 16))
    }
    return groups
  }
  const head = parse(halves[0] ? halves[0].split(':') : [])
  if (!head) return null
  if (halves.length === 1) return head.length === 8 ? head : null
  const tail = parse(halves[1] ? halves[1].split(':') : [])
  if (!tail) return null
  const missing = 8 - head.length - tail.length
  if (missing < 1) return null
  return [...head, ...Array(missing).fill(0), ...tail]
}

/** The key a per-address limit is counted against. IPv6 collapses to its /64, because one client
 *  can take any address inside its prefix for free. IPv4 keeps the address, where a host behind
 *  NAT already shares one. An IPv4-mapped IPv6 peer is an IPv4 client and keeps its IPv4 address;
 *  keying it by /64 would put every IPv4 client in the same bucket. */
export function addressKey(address) {
  const raw = String(address ?? '').trim().toLowerCase()
  if (!raw) return 'unknown'
  const text = raw.includes('%') ? raw.slice(0, raw.indexOf('%')) : raw
  if (!text.includes(':')) return text
  const groups = ipv6Groups(text)
  if (!groups) return text
  // ::ffff:a.b.c.d is an IPv4 client on a dual-stack socket. Keying it by /64 would put every
  // IPv4 client in one bucket, so it keeps its IPv4 address.
  const mapped = groups.slice(0, 5).every((group) => group === 0) && groups[5] === 0xffff
  if (mapped) {
    return [groups[6] >> 8, groups[6] & 255, groups[7] >> 8, groups[7] & 255].join('.')
  }
  return `${groups.slice(0, 4).map((group) => group.toString(16)).join(':')}/64`
}

class HttpError extends Error {
  constructor(status, code) {
    super(code)
    this.status = status
    this.code = code
  }
}

export function createApp({
  store,
  privateKey,
  issuer,
  clientId = 'orca-desktop',
  serverClientId = 'orca-server',
  orgName = 'Orca Relay',
  trustProxy = false,
  now = Date.now,
  log = () => {}
}) {
  const publicKey = createPublicKey(privateKey)
  const jwk = publicKey.export({ format: 'jwk' })
  const kid = sha256b64u(publicKey.export({ type: 'spki', format: 'der' })).slice(0, 16)
  const jwks = { keys: [{ ...jwk, kid, alg: 'ES256', use: 'sig' }] }
  const allowedClientIds = new Set([
    'orca-server',
    clientId,
    ...(Array.isArray(serverClientId) ? serverClientId : String(serverClientId ?? '').split(','))
      .map((s) => s.trim())
      .filter(Boolean)
  ])
  const throttle = new LoginThrottle(now)
  // Starting a sign-in is limited with its own instance: a host that retries its start must not
  // lock the browser's approval form out from the same address.
  const startThrottle = new LoginThrottle(now)
  const codes = new Map()
  // Pending server sign-ins per client address. Kept in memory on purpose: a restart only forgets
  // the counts, and the rows themselves expire on their own. Each bucket holds the ids of the
  // requests still open from that address, so a slot comes back the moment one resolves or closes
  // instead of waiting for the window to roll over.
  const pendingByClient = new Map()
  // The bucket a pending request was counted in, so an approval or close frees the right one even
  // when the person resolving it posts from another address.
  const pendingClientByRequest = new Map()
  let dummyHash

  const nowS = () => Math.floor(now() / 1000)
  const sign = (claims, ttlS) =>
    signJwt(privateKey, kid, { iss: issuer, iat: nowS(), exp: nowS() + ttlS, jti: randomToken(8), ...claims })

  const org = { orgId: 'default', name: orgName, role: 'Member' }
  const account = (user) => ({
    cloud: {
      cloudProfileId: user.id,
      userId: user.id,
      email: user.email,
      displayName: user.display_name ?? user.email,
      activeOrgId: org.orgId,
      activeOrgName: org.name,
      linkedAt: user.created_at
    },
    organizations: [org],
    // Only relay access: sharing and team features call Orca Cloud APIs this service lacks.
    capabilities: { flags: { 'relay.use': true }, refreshedAt: now() }
  })

  function session(user, familyId, refreshToken) {
    return {
      accessToken: sign({ sub: user.id, typ: 'access', sid: familyId }, ACCESS_TTL_S),
      refreshToken,
      expiresAt: now() + ACCESS_TTL_S * 1000,
      ...account(user)
    }
  }

  function issueRefresh(familyId) {
    const token = randomToken(32)
    store.insertRefresh(sha256b64u(token), familyId, now() + REFRESH_TTL_MS)
    return token
  }

  /** Spends a refresh token and returns its successor, or null if it is not usable. */
  function rotate(refreshToken) {
    const hash = sha256b64u(String(refreshToken ?? ''))
    const row = store.refresh(hash)
    if (!row) return null
    const family = store.family(row.family_id)
    if (!family || family.revoked_at !== null || row.expires_at <= now()) return null
    const user = store.userById(family.user_id)
    if (!user || user.disabled) return null

    if (row.used_at !== null) {
      // Reuse of a spent token. Inside the grace window it is the desktop retrying a lost
      // reply, so supersede the successor it never saw. Later, or if the successor was already
      // spent, treat it as theft and end the whole sign-in.
      const successor = row.replaced_by ? store.refresh(row.replaced_by) : null
      if (now() - row.used_at > REFRESH_GRACE_MS) {
        store.revokeFamily(family.id, now())
        log('refresh_replay_revoked', { user: user.email })
        return null
      }
      if (successor && successor.used_at !== null) return null
      if (successor) store.deleteRefresh(row.replaced_by)
    }
    const next = issueRefresh(family.id)
    store.markRefreshUsed(hash, now(), sha256b64u(next))
    return { user, familyId: family.id, refreshToken: next }
  }

  /** Validates a bearer access token and that its sign-in is still live. */
  function authenticate(req) {
    const token = /^Bearer (\S+)$/.exec(req.headers.authorization ?? '')?.[1]
    const claims = verifyJwt(publicKey, token, nowS())
    // Tokens from an earlier deployment sharing this signing key carry no session id.
    if (!claims || claims.typ !== 'access' || claims.iss !== issuer || typeof claims.sid !== 'string') {
      throw new HttpError(401, 'unauthorized')
    }
    const family = store.family(claims.sid)
    const user = family && family.revoked_at === null ? store.userById(family.user_id) : null
    if (!user || user.disabled || user.id !== claims.sub) throw new HttpError(401, 'unauthorized')
    return { user, familyId: family.id }
  }

  const clientIp = (req) => {
    if (trustProxy) {
      const forwarded = String(req.headers['x-forwarded-for'] ?? '').split(',')
      // The reverse proxy appends the real peer last; earlier entries are client-supplied.
      const last = forwarded[forwarded.length - 1].trim()
      if (last) return last
    }
    return req.socket.remoteAddress ?? 'unknown'
  }

  /** What a per-address limit counts against. An IPv6 client can move anywhere inside its /64 at
   *  no cost, so the limit follows the /64; IPv4 stays per address, where a host behind NAT
   *  already shares one. */
  const clientKey = (req) => addressKey(clientIp(req))

  async function readBody(req) {
    let raw = ''
    for await (const chunk of req) {
      raw += chunk
      if (raw.length > MAX_BODY) throw new HttpError(413, 'body_too_large')
    }
    return raw
  }

  async function readJson(req) {
    try {
      const body = JSON.parse((await readBody(req)) || '{}')
      if (body && typeof body === 'object' && !Array.isArray(body)) return body
    } catch (error) {
      if (error instanceof HttpError) throw error
    }
    throw new HttpError(400, 'bad_request')
  }

  function loginPage(params, message) {
    const hidden = [...params]
      .filter(([k]) => k !== 'email' && k !== 'password')
      .map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`)
      .join('')
    const email = esc(params.get('email') ?? '')
    return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Orca relay sign-in</title>
<style>body{font:16px system-ui;background:#111;color:#eee;display:grid;place-items:center;height:100vh;margin:0}
form{display:grid;gap:12px;width:300px}input,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #444;background:#1c1c1c;color:#eee}
button{background:#eee;color:#111;cursor:pointer}p{color:#f77;margin:0}</style>
<form method="post">${hidden}<h2>Orca relay</h2>${message ? `<p>${esc(message)}</p>` : ''}
<input type="email" name="email" placeholder="Email" value="${email}" autocomplete="username" required ${email ? '' : 'autofocus'}>
<input type="password" name="password" placeholder="Password" autocomplete="current-password" required ${email ? 'autofocus' : ''}><button>Sign in</button></form>`
  }

  function validateAuthorize(params) {
    const challenge = params.get('code_challenge') ?? ''
    const supplied = params.get('client_id')
    if (
      params.get('response_type') !== 'code' ||
      !LOOPBACK_CALLBACK.test(params.get('redirect_uri') ?? '') ||
      params.get('code_challenge_method') !== 'S256' ||
      !B64U.test(challenge) ||
      challenge.length < 43 ||
      !params.get('state') ||
      (supplied !== null && supplied !== clientId)
    ) {
      throw new HttpError(400, 'invalid_request')
    }
  }

  function issueAuthCode(entry) {
    for (const [code, existing] of codes) if (existing.exp <= now()) codes.delete(code)
    if (codes.size >= MAX_PENDING_CODES) throw new HttpError(503, 'busy')
    const code = randomToken(32)
    codes.set(code, { ...entry, exp: now() + CODE_TTL_MS })
    return code
  }

  async function verifyFormLogin(req, res, params) {
    const email = String(params.get('email') ?? '').trim().toLowerCase()
    const password = String(params.get('password') ?? '')
    params.delete('password')
    const ip = clientIp(req)
    const key = addressKey(ip)
    const wait = throttle.check(key, email)
    if (wait > 0) {
      res.setHeader('retry-after', String(Math.ceil(wait / 1000)))
      return { status: 429, message: 'Too many attempts. Try again later.', email, ip }
    }

    const user = email ? store.userByEmail(email) : null
    // Always run a full hash so unknown accounts and wrong passwords take the same time.
    dummyHash ??= await hashPassword(randomToken(8))
    const valid = await verifyPassword(user?.password_hash ?? dummyHash, password)
    if (!user || user.disabled || !valid) {
      throttle.failure(key, email)
      log('login_failed', { email, ip })
      return { status: 401, message: 'Wrong email or password.', email, ip }
    }
    throttle.success(email)
    return { status: 200, user, email, ip }
  }

  function validClaimToken(row, claimToken) {
    if (!row || typeof claimToken !== 'string' || !claimToken) return false
    const actual = Buffer.from(sha256b64u(claimToken))
    const expected = Buffer.from(row.claim_token_hash)
    return actual.length === expected.length && timingSafeEqual(actual, expected)
  }

  /** Counts a request start against the caller's address the way a failed sign-in counts, so a loop
   *  of unauthenticated POSTs cannot fill the pending pool. The account key is scoped to the
   *  address: one busy host must not delay anyone else's sign-in. The count happens before the body
   *  is validated, so a start rejected for a bad body still spends the caller's budget; that is
   *  intended, because the limit is on how often one address may open the endpoint. */
  function limitServerSignInStart(req, res) {
    const key = clientKey(req)
    const account = `server-sign-in:${key}`
    const wait = startThrottle.check(key, account)
    if (wait > 0) {
      res.setHeader('retry-after', String(Math.ceil(wait / 1000)))
      throw new HttpError(429, 'too_many_requests')
    }
    startThrottle.failure(key, account)
    return key
  }

  /** Drops a bucket and the request ids that pointed at it. */
  function forgetPendingClient(key, entry) {
    pendingByClient.delete(key)
    for (const requestId of entry.ids) pendingClientByRequest.delete(requestId)
  }

  /** Pending requests this address started inside the current request lifetime. */
  function assertPendingCapacity(key, res) {
    const entry = pendingByClient.get(key)
    if (!entry) return
    const elapsed = now() - entry.first
    if (elapsed >= SERVER_SIGN_IN_TTL_S * 1000) {
      forgetPendingClient(key, entry)
      return
    }
    if (entry.ids.size < MAX_PENDING_PER_CLIENT) return
    // A slot comes back when its request resolves or closes; a request nobody resolves holds its
    // slot until this window ends.
    res.setHeader('retry-after', String(Math.ceil((SERVER_SIGN_IN_TTL_S * 1000 - elapsed) / 1000)))
    throw new HttpError(429, 'too_many_requests')
  }

  function notePendingForClient(key, requestId) {
    const at = now()
    const entry = pendingByClient.get(key)
    if (!entry || at - entry.first >= SERVER_SIGN_IN_TTL_S * 1000) {
      if (entry) forgetPendingClient(key, entry)
      // A memory guard, not a fairness rule: at ten thousand tracked addresses the oldest bucket is
      // dropped, so its open requests stop counting and their resolutions free nothing.
      if (pendingByClient.size >= 10_000) {
        const [oldestKey, oldest] = pendingByClient.entries().next().value
        forgetPendingClient(oldestKey, oldest)
      }
      pendingByClient.set(key, { first: at, ids: new Set([requestId]) })
    } else {
      entry.ids.add(requestId)
    }
    pendingClientByRequest.set(requestId, key)
  }

  /** Frees the slot a resolved or closed request held. */
  function releasePendingForClient(requestId) {
    const key = pendingClientByRequest.get(requestId)
    if (key === undefined) return
    pendingClientByRequest.delete(requestId)
    const entry = pendingByClient.get(key)
    if (!entry) return
    entry.ids.delete(requestId)
    if (entry.ids.size === 0) pendingByClient.delete(key)
  }

  /** A form post from another site must not approve or cancel a pending sign-in. Browsers send
   *  Origin on a cross-site post; a post from our own page may send neither header. */
  function assertSameSitePost(req) {
    const origin = req.headers.origin
    if (origin !== undefined) {
      if (origin !== issuer) throw new HttpError(403, 'forbidden')
      return
    }
    const referer = req.headers.referer
    if (referer === undefined) return
    let refererOrigin = null
    try {
      refererOrigin = new URL(referer).origin
    } catch {
      refererOrigin = null
    }
    if (refererOrigin !== issuer) throw new HttpError(403, 'forbidden')
  }

  function serverVerifyPage({
    code = '',
    lockedCode = false,
    machineLabel = null,
    machinePlatform = null,
    moveWarning = null,
    email = '',
    message = ''
  }) {
    const hostParts = [machineLabel, machinePlatform].filter(Boolean)
    const hostMeta = hostParts.length > 0 ? `<div class="meta">Host: ${esc(hostParts.join(' · '))}</div>` : ''
    const moveMeta = moveWarning ? `<div class="warn">${esc(moveWarning)}</div>` : ''
    const codeBlock = lockedCode
      ? `<div class="code">${esc(code)}</div><input type="hidden" name="code" value="${esc(code)}">`
      : `<input type="text" name="code" placeholder="Code (e.g. ABCD-2345)" value="${esc(code)}" autocomplete="one-time-code" required ${code ? '' : 'autofocus'}>`
    const emailFocus = (lockedCode || code) && !email ? 'autofocus' : ''
    const passFocus = (lockedCode || code) && email ? 'autofocus' : ''
    return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Orca server sign-in</title>
<style>body{font:16px system-ui;background:#111;color:#eee;display:grid;place-items:center;height:100vh;margin:0}
form{display:grid;gap:12px;width:320px}input,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #444;background:#1c1c1c;color:#eee}
button{background:#eee;color:#111;cursor:pointer}.secondary{background:#1c1c1c;color:#eee}
.actions{display:grid;grid-template-columns:1fr 1fr;gap:8px}.meta{color:#aaa;font-size:14px}
.code{font:600 20px/1.2 ui-monospace,monospace;letter-spacing:2px;padding:10px;border-radius:8px;border:1px solid #333;background:#181818;text-align:center}
p{color:#f77;margin:0}.warn{color:#ffb84d;font-size:14px;border:1px solid #5a4a1f;background:#2a2313;border-radius:8px;padding:8px}</style>
<form method="post"><h2>Orca server sign-in</h2>${hostMeta}${moveMeta}${codeBlock}${message ? `<p>${esc(message)}</p>` : ''}
<input type="email" name="email" placeholder="Email" value="${esc(email)}" autocomplete="username" required ${emailFocus}>
<input type="password" name="password" placeholder="Password" autocomplete="current-password" required ${passFocus}>
<div class="actions"><button type="submit" name="action" value="approve">Approve</button>
<button type="submit" name="action" value="deny" class="secondary" formnovalidate>Decline</button></div></form>`
  }

  function serverResultPage({ title, heading, body, error = false }) {
    return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>${esc(title)}</title>
<style>body{font:16px system-ui;background:#111;color:#eee;display:grid;place-items:center;height:100vh;margin:0}
main{display:grid;gap:12px;width:320px}p{color:${error ? '#f77' : '#bbb'};margin:0}</style>
<main><h2>${esc(heading)}</h2><p>${esc(body)}</p></main>`
  }

  async function authorize(req, res, url, send) {
    const params = req.method === 'POST' ? new URLSearchParams(await readBody(req)) : url.searchParams
    validateAuthorize(params)
    const html = (status, message) => send(status, loginPage(params, message), 'text/html; charset=utf-8')
    if (req.method !== 'POST') return html(200)

    const auth = await verifyFormLogin(req, res, params)
    if (auth.status !== 200) return html(auth.status, auth.message)

    const code = issueAuthCode({
      userId: auth.user.id,
      clientId: params.get('client_id') ?? clientId,
      challenge: params.get('code_challenge'),
      redirect: params.get('redirect_uri'),
      state: params.get('state'),
      nonce: params.get('nonce')
    })
    log('login_ok', { email: auth.email, ip: auth.ip })
    const to = new URL(params.get('redirect_uri'))
    to.searchParams.set('code', code)
    to.searchParams.set('state', params.get('state'))
    res.writeHead(302, { location: to.toString() })
    res.end()
  }

  /** What the page says when the host is moving from another account. The client sends these only
   *  for `orca auth login --switch`; an older client sends none and the page shows no warning.
   *  Nothing here is verified: an unauthenticated caller starts the request and supplies the values,
   *  so the page must attribute them to the host instead of stating them as fact. */
  function moveWarningFor(row) {
    let move = null
    try {
      move = row.move_context ? JSON.parse(row.move_context) : null
    } catch {
      move = null
    }
    if (!move || typeof move !== 'object') return null
    const parts = []
    if (typeof move.previousEmail === 'string' && move.previousEmail) {
      parts.push(`This host reports it is signed in as ${move.previousEmail}. Approving moves it to your account.`)
    }
    const bots = Array.isArray(move.linkedBotNames)
      ? move.linkedBotNames.filter((name) => typeof name === 'string' && name)
      : []
    if (bots.length > 0) parts.push(`The host reports these bots are linked: ${bots.join(', ')}.`)
    return parts.length > 0 ? parts.join(' ') : null
  }

  async function verifyServerSignIn(req, res, url, send) {
    const html = (status, body) => send(status, body, 'text/html; charset=utf-8', VERIFY_CSP)
    const params = req.method === 'POST' ? new URLSearchParams(await readBody(req)) : url.searchParams
    const rawCode = params.get('code')
    const code = normalizeUserCode(rawCode)

    if (req.method === 'GET') {
      if (!rawCode?.trim()) return html(200, serverVerifyPage({}))
      const row = code ? store.serverSignInByCode(code) : null
      if (!row) {
        return html(
          404,
          serverResultPage({
            title: 'Invalid code',
            heading: 'Sign-in unavailable',
            body: 'Sign-in code not found or invalid.',
            error: true
          })
        )
      }
      if (row.status !== 'pending' || row.expires_at <= now()) {
        return html(
          410,
          serverResultPage({
            title: 'Code unavailable',
            heading: 'Sign-in unavailable',
            body:
              row.expires_at <= now()
                ? 'This sign-in code has expired. Start a new sign-in from your terminal.'
                : 'This sign-in request has already been resolved.',
            error: true
          })
        )
      }
      return html(
        200,
        serverVerifyPage({
          code: row.user_code,
          lockedCode: true,
          machineLabel: row.machine_label,
          machinePlatform: row.machine_platform,
          moveWarning: moveWarningFor(row)
        })
      )
    }

    assertSameSitePost(req)
    const action = String(params.get('action') ?? 'approve')
    if (action !== 'approve' && action !== 'deny') {
      return html(
        400,
        serverResultPage({
          title: 'Invalid request',
          heading: 'Invalid request',
          body: 'Unsupported sign-in action.',
          error: true
        })
      )
    }

    const row = code ? store.serverSignInByCode(code) : null
    if (!row) {
      return html(
        404,
        serverResultPage({
          title: 'Invalid code',
          heading: 'Sign-in unavailable',
          body: 'Sign-in code not found or invalid.',
          error: true
        })
      )
    }
    if (row.status !== 'pending' || row.expires_at <= now()) {
      return html(
        410,
        serverResultPage({
          title: 'Code unavailable',
          heading: 'Sign-in unavailable',
          body:
            row.expires_at <= now()
              ? 'This sign-in code has expired. Start a new sign-in from your terminal.'
              : 'This sign-in request has already been resolved.',
          error: true
        })
      )
    }

    if (action === 'deny') {
      // Declining does not require a password so a user can immediately reject an unwanted prompt;
      // userCode has ~40 bits of entropy (32^8) and a 10-minute lifetime.
      if (!store.resolveServerSignIn(row.id, { status: 'denied', now: now() })) {
        return html(
          410,
          serverResultPage({
            title: 'Code unavailable',
            heading: 'Sign-in unavailable',
            body: 'This sign-in request has expired or was already resolved.',
            error: true
          })
        )
      }
      log('server_sign_in_denied', { clientId: row.client_id, ip: clientIp(req) })
      releasePendingForClient(row.id)
      return html(
        200,
        serverResultPage({
          title: 'Sign-in declined',
          heading: 'Declined',
          body: 'Sign-in request declined — you can close this tab.'
        })
      )
    }

    const auth = await verifyFormLogin(req, res, params)
    if (auth.status !== 200) {
      return html(
        auth.status,
        serverVerifyPage({
          code: row.user_code,
          lockedCode: true,
          machineLabel: row.machine_label,
          machinePlatform: row.machine_platform,
          moveWarning: moveWarningFor(row),
          email: auth.email,
          message: auth.message
        })
      )
    }

    const redirectUri = new URL('/v1/desktop/auth/server-sign-in/code', issuer).toString()
    let authCode
    try {
      authCode = issueAuthCode({
        userId: auth.user.id,
        clientId: row.client_id,
        challenge: row.code_challenge,
        redirect: redirectUri,
        state: row.state,
        nonce: row.nonce
      })
    } catch (error) {
      // The code map is full. Answer in the page the person is looking at, not in JSON.
      if (!(error instanceof HttpError) || error.code !== 'busy') throw error
      return html(
        503,
        serverResultPage({
          title: 'Try again',
          heading: 'Sign-in unavailable',
          body: 'The sign-in service is busy right now. Start a new sign-in from your terminal in a moment.',
          error: true
        })
      )
    }
    if (!store.resolveServerSignIn(row.id, { status: 'approved', authCode, redirectUri, now: now() })) {
      codes.delete(authCode)
      return html(
        410,
        serverResultPage({
          title: 'Code unavailable',
          heading: 'Sign-in unavailable',
          body: 'This sign-in request has expired or was already resolved.',
          error: true
        })
      )
    }
    log('login_ok', { email: auth.email, ip: auth.ip, clientId: row.client_id })
    releasePendingForClient(row.id)
    return html(
      200,
      serverResultPage({
        title: 'Sign-in approved',
        heading: 'Approved',
        body: 'Approved — you can return to your terminal and close this tab.'
      })
    )
  }

  async function startServerSignIn(req, res) {
    const key = limitServerSignInStart(req, res)
    assertPendingCapacity(key, res)
    const body = await readJson(req)
    const reqClientId = body.clientId
    const codeChallenge = body.codeChallenge
    const codeChallengeMethod = body.codeChallengeMethod
    const state = body.state
    if (
      typeof reqClientId !== 'string' ||
      !allowedClientIds.has(reqClientId) ||
      typeof codeChallenge !== 'string' ||
      codeChallenge.length === 0 ||
      codeChallenge.length > 512 ||
      codeChallengeMethod !== 'S256' ||
      typeof state !== 'string' ||
      state.length === 0 ||
      state.length > 512
    ) {
      throw new HttpError(400, 'bad_request')
    }
    const optStr = (value, max = 512) => {
      if (value === undefined || value === null) return null
      if (typeof value !== 'string') throw new HttpError(400, 'bad_request')
      const trimmed = value.trim()
      return trimmed ? trimmed.slice(0, max) : null
    }
    const optStrList = (value, maxItems, max = 128) => {
      if (value === undefined || value === null) return null
      if (!Array.isArray(value)) throw new HttpError(400, 'bad_request')
      const items = []
      for (const item of value.slice(0, maxItems)) {
        if (typeof item !== 'string') throw new HttpError(400, 'bad_request')
        const trimmed = item.trim().slice(0, max)
        if (trimmed) items.push(trimmed)
      }
      return items.length > 0 ? items : null
    }
    // `scope` and `localProfileId` are accepted from the client and ignored: this service issues
    // full relay access for one account and has no local profile to bind.
    const nonce = optStr(body.nonce)
    const machineLabel = optStr(body.machineLabel, 256)
    const machinePlatform = optStr(body.machinePlatform, 64)
    // Only `orca auth login --switch` sends these; the page uses them to warn that the host is
    // moving accounts. Caps match the ones the client applies before it sends them.
    const moveContext = {
      previousUserId: optStr(body.previousUserId, 256),
      previousEmail: optStr(body.previousEmail, 256),
      linkOwnerUserIds: optStrList(body.linkOwnerUserIds, 8),
      linkedBotNames: optStrList(body.linkedBotNames, 5)
    }
    const hasMoveContext = Object.values(moveContext).some((value) => value !== null)

    store.purgeServerSignIns(now() - SERVER_SIGN_IN_RETENTION_MS)
    if (store.countPendingServerSignIns(now()) >= MAX_PENDING_CODES) throw new HttpError(503, 'busy')

    const requestId = randomToken(24)
    const claimToken = randomToken(32)
    const claimTokenHash = sha256b64u(claimToken)
    const expiresAt = now() + SERVER_SIGN_IN_TTL_S * 1000

    let row
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const userCode = generateUserCode()
      try {
        row = store.createServerSignIn({
          id: requestId,
          claimTokenHash,
          userCode,
          clientId: reqClientId,
          codeChallenge,
          state,
          nonce,
          machineLabel,
          machinePlatform,
          moveContext: hasMoveContext ? JSON.stringify(moveContext) : null,
          now: now(),
          expiresAt
        })
        break
      } catch (err) {
        if (attempt === 4 || !String(err?.message ?? '').includes('UNIQUE')) throw err
      }
    }

    notePendingForClient(key, row.id)
    const verificationUrl = new URL('/v1/server-sign-in/verify', issuer)
    verificationUrl.searchParams.set('code', row.user_code)
    log('server_sign_in_started', { clientId: reqClientId, machinePlatform: machinePlatform ?? undefined })

    return {
      requestId: row.id,
      claimToken,
      userCode: row.user_code,
      verificationUrl: verificationUrl.toString(),
      intervalSeconds: SERVER_SIGN_IN_INTERVAL_S,
      expiresInSeconds: SERVER_SIGN_IN_TTL_S
    }
  }

  async function pollServerSignIn(req) {
    const body = await readJson(req)
    if (typeof body.requestId !== 'string' || !body.requestId || typeof body.claimToken !== 'string' || !body.claimToken) {
      throw new HttpError(400, 'bad_request')
    }
    const row = store.serverSignInById(body.requestId)
    if (!validClaimToken(row, body.claimToken)) throw new HttpError(404, 'not_found')
    if (row.status === 'denied') return { status: 'denied' }
    if (row.expires_at <= now()) return { status: 'expired' }
    if (row.status === 'approved') {
      // The code the exchange redeems is held in this process's memory. After a restart the row
      // still says approved but nothing can redeem it, so say expired rather than hand the host a
      // code that /v1/desktop/auth/session will reject.
      if (!row.auth_code || !codes.has(row.auth_code)) return { status: 'expired' }
      return { status: 'approved', code: row.auth_code, redirectUri: row.redirect_uri }
    }
    return { status: 'pending' }
  }

  async function closeServerSignIn(req) {
    const body = await readJson(req)
    if (typeof body.requestId !== 'string' || !body.requestId || typeof body.claimToken !== 'string' || !body.claimToken) {
      throw new HttpError(400, 'bad_request')
    }
    const row = store.serverSignInById(body.requestId)
    if (!validClaimToken(row, body.claimToken)) throw new HttpError(404, 'not_found')
    if (row.auth_code) codes.delete(row.auth_code)
    if (store.deleteServerSignIn(row.id)) releasePendingForClient(row.id)
    return { ok: true }
  }

  async function api(req, op) {
    const body = await readJson(req)

    if (op === 'session') {
      // Authorization codes live in this process's memory for their five minutes, so a restart
      // between approval and exchange leaves poll reporting expired instead of approved.
      const entry = codes.get(body.code)
      codes.delete(body.code) // single use, even when the checks below fail
      const challenge = sha256b64u(String(body.codeVerifier ?? ''))
      const clientMatches =
        body.clientId === undefined ||
        body.clientId === null ||
        (typeof body.clientId === 'string' && allowedClientIds.has(body.clientId) && body.clientId === entry?.clientId)
      if (
        !entry ||
        entry.exp <= now() ||
        !clientMatches ||
        entry.redirect !== body.redirectUri ||
        entry.challenge !== challenge ||
        (entry.state && entry.state !== body.state) ||
        (entry.nonce && entry.nonce !== body.nonce)
      ) {
        throw new HttpError(400, 'invalid_grant')
      }
      const user = store.userById(entry.userId)
      if (!user || user.disabled) throw new HttpError(400, 'invalid_grant')
      const familyId = store.createFamily(user.id, now())
      return session(user, familyId, issueRefresh(familyId))
    }

    if (op === 'refresh') {
      const next = rotate(body.refreshToken)
      if (!next) throw new HttpError(401, 'invalid_grant')
      return session(next.user, next.familyId, next.refreshToken)
    }

    if (op === 'logout') {
      const row = store.refresh(sha256b64u(String(body.refreshToken ?? '')))
      if (row) store.revokeFamily(row.family_id, now())
      return {}
    }

    const { user, familyId } = authenticate(req)

    if (op === 'capabilities' || op === 'org') return account(user)

    if (op === 'profile') {
      // Proves the long-lived sign-in, so it must be this sign-in's own refresh token.
      const row = store.refresh(sha256b64u(String(body.refreshToken ?? '')))
      if (!row || row.family_id !== familyId) throw new HttpError(401, 'invalid_grant')
      const next = rotate(body.refreshToken)
      if (!next) throw new HttpError(401, 'invalid_grant')
      return session(next.user, next.familyId, next.refreshToken)
    }

    if (op === 'relay-token') {
      const publicKeyBytes = Buffer.from(String(body.hostPublicKeyB64 ?? ''), 'base64')
      const relayHostId = String(body.relayHostId ?? '')
      const derived = createHash('sha256').update(publicKeyBytes).digest('base64url').slice(0, 16)
      if (publicKeyBytes.length !== 32 || derived !== relayHostId) throw new HttpError(400, 'invalid_host')
      return {
        relayToken: sign(
          { sub: user.id, prof: user.id, org: org.orgId, aud: 'orca-relay', purpose: 'host-control', relayHostId },
          RELAY_TTL_S
        ),
        expiresAt: now() + RELAY_TTL_S * 1000
      }
    }

    throw new HttpError(404, 'not_found')
  }

  const server = createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x')
    const send = (status, body, type = 'application/json', csp = LOGIN_CSP) => {
      res.writeHead(status, {
        'content-type': type,
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
        'x-content-type-options': 'nosniff',
        ...(type.startsWith('text/html') ? { 'content-security-policy': csp } : {})
      })
      res.end(type === 'application/json' ? JSON.stringify(body) : body)
    }
    try {
      const path = url.pathname
      if (path === '/health') return send(200, { ok: true })
      if (path === '/.well-known/jwks.json') return send(200, jwks)
      if (path === '/v1/desktop/auth/authorize' && (req.method === 'GET' || req.method === 'POST')) {
        return await authorize(req, res, url, send)
      }
      if (req.method === 'GET' && path.startsWith('/v1/desktop/auth/clients/')) {
        const segment = path.slice('/v1/desktop/auth/clients/'.length)
        if (!segment || segment.includes('/')) throw new HttpError(404, 'not_found')
        let requestedClientId
        try {
          requestedClientId = decodeURIComponent(segment)
        } catch {
          throw new HttpError(400, 'bad_request')
        }
        if (!allowedClientIds.has(requestedClientId)) throw new HttpError(404, 'not_found')
        return send(200, { ok: true, clientId: requestedClientId })
      }
      if (path === '/v1/server-sign-in/verify' && (req.method === 'GET' || req.method === 'POST')) {
        return await verifyServerSignIn(req, res, url, send)
      }
      if (req.method === 'POST' && path === '/v1/server-sign-in/requests') {
        return send(201, await startServerSignIn(req, res))
      }
      if (req.method === 'POST' && path === '/v1/server-sign-in/requests/poll') {
        return send(200, await pollServerSignIn(req))
      }
      if (req.method === 'POST' && path === '/v1/server-sign-in/requests/close') {
        return send(200, await closeServerSignIn(req))
      }
      if (req.method !== 'POST' || !path.startsWith('/v1/desktop/auth/')) throw new HttpError(404, 'not_found')
      return send(200, await api(req, path.slice('/v1/desktop/auth/'.length)))
    } catch (error) {
      if (error instanceof HttpError) {
        return send(
          error.status,
          error.code === 'invalid_request' ? 'Invalid sign-in request.' : { error: error.code },
          error.code === 'invalid_request' ? 'text/plain' : 'application/json'
        )
      }
      log('internal_error', { message: error.message })
      if (!res.headersSent) send(500, { error: 'server_error' })
    }
  })

  return { server, kid, purge: () => store.purge(now(), 7 * 24 * 60 * 60 * 1000) }
}
