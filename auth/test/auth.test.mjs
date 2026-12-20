import assert from 'node:assert/strict'
import { createHash, createPublicKey, generateKeyPairSync, randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, it } from 'node:test'
import { createApp, addressKey } from '../src/app.mjs'
import { hashPassword, signJwt, verifyJwt } from '../src/crypto.mjs'
import { openStore } from '../src/store.mjs'

const ISSUER = 'https://auth.example.com'
const PASSWORD = 'correct horse battery'
const REDIRECT = 'http://127.0.0.1:53211/auth/callback'
const b64u = (buf) => Buffer.from(buf).toString('base64url')

let ctx

async function start(options = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'orca-auth-'))
  const store = openStore(join(dir, 'auth.sqlite'))
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const clock = { t: 1_800_000_000_000 }
  const { server } = createApp({ store, privateKey, issuer: ISSUER, now: () => clock.t, trustProxy: true, ...options })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const base = `http://127.0.0.1:${server.address().port}`
  const hash = await hashPassword(PASSWORD)
  const users = {}
  for (const email of ['alice@example.com', 'bob@example.com']) {
    users[email] = store.createUser({ email, displayName: email.split('@')[0], passwordHash: hash, now: clock.t })
  }
  const publicKey = createPublicKey(privateKey)
  return { dir, store, server, base, clock, users, publicKey, privateKey }
}

function pkce() {
  const verifier = b64u(randomBytes(32))
  return { verifier, challenge: b64u(createHash('sha256').update(verifier).digest()), state: b64u(randomBytes(16)) }
}

async function login(email, password, { ip = '203.0.113.7', redirect = REDIRECT, ...p } = pkce()) {
  const body = new URLSearchParams({
    client_id: 'orca-desktop',
    response_type: 'code',
    redirect_uri: redirect,
    code_challenge: p.challenge,
    code_challenge_method: 'S256',
    state: p.state,
    email,
    password
  })
  const res = await fetch(`${ctx.base}/v1/desktop/auth/authorize`, {
    method: 'POST',
    body,
    redirect: 'manual',
    headers: { 'x-forwarded-for': `198.51.100.1, ${ip}` }
  })
  return { res, p }
}

const post = (path, body, token) =>
  fetch(`${ctx.base}/v1/desktop/auth/${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body)
  })

async function signIn(email = 'alice@example.com', ip) {
  const { res, p } = await login(email, PASSWORD, { ...pkce(), ip })
  assert.equal(res.status, 302)
  const location = new URL(res.headers.get('location'))
  assert.equal(location.searchParams.get('state'), p.state)
  const exchange = await post('session', {
    code: location.searchParams.get('code'),
    codeVerifier: p.verifier,
    redirectUri: REDIRECT,
    state: p.state,
    nonce: 'n',
    localProfileId: 'local'
  })
  assert.equal(exchange.status, 200)
  return exchange.json()
}

beforeEach(async () => {
  ctx = await start()
})
afterEach(async () => {
  await new Promise((resolve) => ctx.server.close(resolve))
  ctx.server.closeAllConnections?.()
  ctx.store.close()
  rmSync(ctx.dir, { recursive: true, force: true })
})

describe('sign-in', () => {
  it('returns a session the desktop accepts, then a relay token the relay accepts', async () => {
    const session = await signIn()
    assert.equal(session.cloud.email, 'alice@example.com')
    assert.equal(session.cloud.userId, ctx.users['alice@example.com'].id)
    assert.equal(session.capabilities.flags['relay.use'], true)
    assert.ok(session.expiresAt > ctx.clock.t)

    const hostKey = randomBytes(32)
    const relayHostId = createHash('sha256').update(hostKey).digest('base64url').slice(0, 16)
    const res = await post('relay-token', { relayHostId, hostPublicKeyB64: hostKey.toString('base64') }, session.accessToken)
    assert.equal(res.status, 200)
    const { relayToken, expiresAt } = await res.json()
    assert.ok(expiresAt > ctx.clock.t)

    // The claims cloud/apps/relay/src/authentication/relay-token-verifier.ts requires.
    const claims = verifyJwt(ctx.publicKey, relayToken, ctx.clock.t / 1000)
    assert.equal(claims.iss, ISSUER)
    assert.equal(claims.aud, 'orca-relay')
    assert.equal(claims.purpose, 'host-control')
    assert.equal(claims.relayHostId, relayHostId)
    assert.equal(claims.sub, ctx.users['alice@example.com'].id)
    assert.equal(claims.prof, claims.sub)
  })

  it('gives each person a distinct relay identity', async () => {
    const [a, b] = [await signIn('alice@example.com'), await signIn('bob@example.com')]
    const hostKey = randomBytes(32)
    const relayHostId = createHash('sha256').update(hostKey).digest('base64url').slice(0, 16)
    const subs = []
    for (const s of [a, b]) {
      const { relayToken } = await (
        await post('relay-token', { relayHostId, hostPublicKeyB64: hostKey.toString('base64') }, s.accessToken)
      ).json()
      subs.push(verifyJwt(ctx.publicKey, relayToken, ctx.clock.t / 1000).sub)
    }
    assert.notEqual(subs[0], subs[1])
  })

  it('rejects a relay token request whose host id is not derived from the key', async () => {
    const session = await signIn()
    const res = await post(
      'relay-token',
      { relayHostId: 'AAAAAAAAAAAAAAAA', hostPublicKeyB64: randomBytes(32).toString('base64') },
      session.accessToken
    )
    assert.equal(res.status, 400)
  })

  it('does not let an access token pass as a relay token', async () => {
    const session = await signIn()
    const claims = verifyJwt(ctx.publicKey, session.accessToken, ctx.clock.t / 1000)
    assert.equal(claims.aud, undefined)
    assert.notEqual(claims.purpose, 'host-control')
  })

  it('answers wrong password and unknown account identically and issues no code', async () => {
    const wrong = await login('alice@example.com', 'not the password')
    const unknown = await login('nobody@example.com', PASSWORD)
    for (const { res } of [wrong, unknown]) {
      assert.equal(res.status, 401)
      assert.equal(res.headers.get('location'), null)
    }
    // The page echoes the submitted email and PKCE values, so compare the verdict, not the bytes.
    const message = (html) => /<p>([^<]*)<\/p>/.exec(html)?.[1]
    assert.equal(message(await wrong.res.text()), 'Wrong email or password.')
    assert.equal(message(await unknown.res.text()), 'Wrong email or password.')
  })

  it('refuses a callback that is not the desktop loopback listener', async () => {
    for (const redirect of ['https://evil.example/cb', 'http://127.0.0.1.evil.example:80/auth/callback', 'http://localhost:5000/auth/callback']) {
      const { res } = await login('alice@example.com', PASSWORD, { ...pkce(), redirect })
      assert.equal(res.status, 400)
    }
  })

  it('binds a code to its PKCE verifier and spends it once', async () => {
    const { res, p } = await login('alice@example.com', PASSWORD)
    const code = new URL(res.headers.get('location')).searchParams.get('code')
    const exchange = (verifier) =>
      post('session', { code, codeVerifier: verifier, redirectUri: REDIRECT, state: p.state, nonce: 'n' })
    assert.equal((await exchange(b64u(randomBytes(32)))).status, 400)
    // The failed attempt spent the code, so even the right verifier is refused now.
    assert.equal((await exchange(p.verifier)).status, 400)
  })

  it('throttles an address after repeated failures and a hammered account with growing delays', async () => {
    for (let i = 0; i < 10; i += 1) assert.equal((await login(`nobody${i}@example.com`, 'x', { ...pkce(), ip: '192.0.2.9' })).res.status, 401)
    const blocked = await login('alice@example.com', PASSWORD, { ...pkce(), ip: '192.0.2.9' })
    assert.equal(blocked.res.status, 429)
    assert.ok(Number(blocked.res.headers.get('retry-after')) > 0)

    // A different address can still sign in, until that account has failed repeatedly.
    for (let i = 0; i < 6; i += 1) await login('bob@example.com', 'wrong', { ...pkce(), ip: `192.0.2.${20 + i}` })
    const delayed = await login('bob@example.com', PASSWORD, { ...pkce(), ip: '192.0.2.99' })
    assert.equal(delayed.res.status, 429)
    ctx.clock.t += 60_000
    assert.equal((await login('bob@example.com', PASSWORD, { ...pkce(), ip: '192.0.2.99' })).res.status, 302)
  })

  it('does not trust client-supplied forwarding entries for throttling', async () => {
    // The proxy appends the real peer last; spoofed leading entries must not dodge the limit.
    for (let i = 0; i < 10; i += 1) {
      const { res } = await login(`nobody${i}@example.com`, 'x', { ...pkce(), ip: '192.0.2.50' })
      assert.equal(res.status, 401)
    }
    const spoofed = await fetch(`${ctx.base}/v1/desktop/auth/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'x-forwarded-for': '203.0.113.200, 192.0.2.50' },
      body: new URLSearchParams({
        response_type: 'code', redirect_uri: REDIRECT, code_challenge: pkce().challenge,
        code_challenge_method: 'S256', state: 's', email: 'alice@example.com', password: PASSWORD
      })
    })
    assert.equal(spoofed.status, 429)
  })
})

describe('sign-in page', () => {
  // Chrome blocks a form submit whose redirect leaves the CSP form-action list. curl does not,
  // so check that the page's policy allows both the form's own origin and the loopback callback.
  function allows(csp, target, self) {
    const sources = /form-action ([^;]*)/.exec(csp)?.[1].split(/\s+/) ?? []
    const url = new URL(target)
    return sources.some((src) => {
      if (src === "'self'") return url.origin === self
      const m = /^(https?):\/\/([^:/]+):(\*|\d+)$/.exec(src)
      return m && url.protocol === `${m[1]}:` && url.hostname === m[2] && (m[3] === '*' || url.port === m[3])
    })
  }

  it('lets the browser submit the form and follow the redirect to the desktop callback', async () => {
    const { challenge } = pkce()
    const res = await fetch(`${ctx.base}/v1/desktop/auth/authorize?${new URLSearchParams({
      client_id: 'orca-desktop', response_type: 'code', redirect_uri: REDIRECT,
      code_challenge: challenge, code_challenge_method: 'S256', state: 's' })}`)
    const csp = res.headers.get('content-security-policy')
    assert.equal(res.status, 200)
    assert.ok(allows(csp, `${ctx.base}/v1/desktop/auth/authorize`, ctx.base), 'form posts to the same origin')
    assert.ok(allows(csp, `${REDIRECT}?code=c&state=s`, ctx.base), 'redirect to the loopback callback')
    assert.ok(!allows(csp, 'https://evil.example/cb', ctx.base))
    assert.ok(!allows(csp, 'http://localhost:53211/auth/callback', ctx.base))
  })
})

describe('refresh tokens', () => {
  const refresh = (token) => post('refresh', { refreshToken: token })

  it('rotates on every refresh', async () => {
    const s = await signIn()
    const r1 = await (await refresh(s.refreshToken)).json()
    assert.notEqual(r1.refreshToken, s.refreshToken)
    assert.equal((await refresh(r1.refreshToken)).status, 200)
  })

  it('lets the desktop retry a lost reply, then retires the token it never saw', async () => {
    const s = await signIn()
    const lost = await (await refresh(s.refreshToken)).json() // reply "lost"
    ctx.clock.t += 20_000
    const retry = await refresh(s.refreshToken)
    assert.equal(retry.status, 200)
    assert.equal((await refresh(lost.refreshToken)).status, 401)
    assert.equal((await refresh((await retry.json()).refreshToken)).status, 200)
  })

  it('ends the whole sign-in when a spent token is replayed after the grace window', async () => {
    const s = await signIn()
    const next = await (await refresh(s.refreshToken)).json()
    ctx.clock.t += 61_000
    assert.equal((await refresh(s.refreshToken)).status, 401)
    assert.equal((await refresh(next.refreshToken)).status, 401)
    assert.equal((await post('capabilities', {}, next.accessToken)).status, 401)
  })

  it('rejects expired refresh tokens', async () => {
    const s = await signIn()
    ctx.clock.t += 91 * 24 * 60 * 60 * 1000
    assert.equal((await refresh(s.refreshToken)).status, 401)
  })

  it('logout ends that sign-in only', async () => {
    const a = await signIn('alice@example.com')
    const a2 = await signIn('alice@example.com')
    assert.equal((await post('logout', { refreshToken: a.refreshToken }, a.accessToken)).status, 200)
    assert.equal((await refresh(a.refreshToken)).status, 401)
    assert.equal((await post('capabilities', {}, a.accessToken)).status, 401)
    assert.equal((await post('capabilities', {}, a2.accessToken)).status, 200)
  })

  it('refuses profile calls carrying another sign-in refresh token', async () => {
    const a = await signIn('alice@example.com')
    const b = await signIn('bob@example.com')
    assert.equal((await post('profile', { refreshToken: b.refreshToken }, a.accessToken)).status, 401)
  })
})

describe('legacy tokens', () => {
  it('answers 401, not 500, to a validly signed access token without a session id', async () => {
    // A previous deployment that shared the signing key issued tokens like this.
    const { privateKey } = ctx
    const legacy = signJwt(privateKey, 'k', {
      iss: ISSUER, sub: 'owner', typ: 'access', iat: ctx.clock.t / 1000, exp: ctx.clock.t / 1000 + 3600
    })
    for (const path of ['capabilities', 'org', 'relay-token']) {
      assert.equal((await post(path, {}, legacy)).status, 401, path)
    }
  })
})

describe('malformed input', () => {
  it('answers 4xx, never 500, to missing or non-string fields on every endpoint', async () => {
    const session = await signIn()
    const junk = [{}, { code: 123, codeVerifier: {}, redirectUri: [], state: 1 }, { refreshToken: 123 },
      { refreshToken: { a: 1 } }, { refreshToken: null }, { relayHostId: 5, hostPublicKeyB64: [] }, []]
    for (const path of ['session', 'refresh', 'logout', 'capabilities', 'org', 'profile', 'relay-token', 'nope']) {
      for (const body of junk) {
        for (const token of [undefined, session.accessToken, 'garbage']) {
          const res = await post(path, body, token)
          assert.ok(res.status >= 200 && res.status < 500, `${path} ${JSON.stringify(body)} -> ${res.status}`)
          await res.arrayBuffer()
        }
      }
    }
    const notJson = await fetch(`${ctx.base}/v1/desktop/auth/refresh`, { method: 'POST', body: '{nope' })
    assert.equal(notJson.status, 400)
  })

  it('answers 400, never 500, to a sign-in form with missing or repeated fields', async () => {
    const base = { response_type: 'code', redirect_uri: REDIRECT, code_challenge: pkce().challenge, code_challenge_method: 'S256', state: 's' }
    for (const extra of [{}, { email: 'alice@example.com' }, { password: 'x' }, { email: '', password: '' }]) {
      const res = await fetch(`${ctx.base}/v1/desktop/auth/authorize`, {
        method: 'POST', redirect: 'manual', body: new URLSearchParams({ ...base, ...extra })
      })
      assert.ok(res.status < 500, JSON.stringify(extra) + ' -> ' + res.status)
      await res.arrayBuffer()
    }
  })
})

describe('administration effects', () => {
  it('stops an existing session the moment the user is disabled', async () => {
    const s = await signIn()
    assert.equal((await post('capabilities', {}, s.accessToken)).status, 200)
    ctx.store.setDisabled(ctx.users['alice@example.com'].id, true)
    assert.equal((await post('capabilities', {}, s.accessToken)).status, 401)
    assert.equal((await post('refresh', { refreshToken: s.refreshToken })).status, 401)
    assert.equal((await login('alice@example.com', PASSWORD)).res.status, 401)
  })

  it('revokes every session of one user and leaves others', async () => {
    const a1 = await signIn('alice@example.com')
    const a2 = await signIn('alice@example.com')
    const b = await signIn('bob@example.com')
    assert.equal(ctx.store.revokeUserSessions(ctx.users['alice@example.com'].id, ctx.clock.t), 2)
    for (const s of [a1, a2]) assert.equal((await post('capabilities', {}, s.accessToken)).status, 401)
    assert.equal((await post('capabilities', {}, b.accessToken)).status, 200)
  })
})

describe('server sign-in', () => {
  const serverPost = (path, body) =>
    fetch(`${ctx.base}/v1/server-sign-in/${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body)
    })

  async function startRequest(overrides = {}) {
    const p = pkce()
    const res = await serverPost('requests', {
      clientId: 'orca-server',
      scope: 'relay',
      codeChallenge: p.challenge,
      codeChallengeMethod: 'S256',
      state: p.state,
      nonce: 'server-nonce',
      localProfileId: 'server-profile-1',
      machineLabel: 'steammachine',
      machinePlatform: 'linux',
      previousUserId: 'prev-user',
      previousEmail: 'prev@example.com',
      linkOwnerUserIds: ['owner-1'],
      linkedBotNames: ['bot-alpha'],
      ...overrides
    })
    return { res, p }
  }

  async function submitVerify(body, ip = '203.0.113.10') {
    return fetch(`${ctx.base}/v1/server-sign-in/verify`, {
      method: 'POST',
      headers: { 'x-forwarded-for': `198.51.100.1, ${ip}` },
      body: new URLSearchParams(body)
    })
  }

  /** Starts a request as a caller at `ip`, so a test can show that limits are per address. */
  const createFrom = (ip) =>
    fetch(`${ctx.base}/v1/server-sign-in/requests`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': `198.51.100.1, ${ip}` },
      body: JSON.stringify({
        clientId: 'orca-server',
        codeChallenge: pkce().challenge,
        codeChallengeMethod: 'S256',
        state: 'state-1'
      })
    })

  it('probes supported client IDs and rejects unknown clients', async () => {
    const okServer = await fetch(`${ctx.base}/v1/desktop/auth/clients/orca-server`)
    assert.equal(okServer.status, 200)
    assert.deepEqual(await okServer.json(), { ok: true, clientId: 'orca-server' })

    const okDesktop = await fetch(`${ctx.base}/v1/desktop/auth/clients/orca-desktop`)
    assert.equal(okDesktop.status, 200)
    assert.deepEqual(await okDesktop.json(), { ok: true, clientId: 'orca-desktop' })

    for (const path of ['unknown-client', '', 'orca-server/extra']) {
      const res = await fetch(`${ctx.base}/v1/desktop/auth/clients/${path}`)
      assert.equal(res.status, 404, path)
    }

    // Custom AUTH_SERVER_CLIENT_ID passed via createApp options is also accepted.
    const custom = await start({ serverClientId: 'custom-headless-client' })
    try {
      const res = await fetch(`${custom.base}/v1/desktop/auth/clients/custom-headless-client`)
      assert.equal(res.status, 200)
      assert.deepEqual(await res.json(), { ok: true, clientId: 'custom-headless-client' })
    } finally {
      await new Promise((resolve) => custom.server.close(resolve))
      custom.server.closeAllConnections?.()
      custom.store.close()
      rmSync(custom.dir, { recursive: true, force: true })
    }
  })

  it('completes the full headless sign-in flow through session exchange and relay token', async () => {
    const { res: startRes, p } = await startRequest({ machineLabel: 'steam<machine>' })
    assert.equal(startRes.status, 201)
    const started = await startRes.json()
    assert.ok(started.requestId)
    assert.ok(started.claimToken)
    assert.match(started.userCode, /^[A-Z0-9]{4}-[A-Z0-9]{4}$/)
    assert.ok(Number.isFinite(started.intervalSeconds) && started.intervalSeconds > 0)
    assert.ok(Number.isFinite(started.expiresInSeconds) && started.expiresInSeconds > 0)

    const verifyUrl = new URL(started.verificationUrl)
    assert.equal(verifyUrl.origin, ISSUER)
    assert.equal(verifyUrl.pathname, '/v1/server-sign-in/verify')
    assert.equal(verifyUrl.searchParams.get('code'), started.userCode)

    // Initial poll is pending.
    const pending = await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    assert.equal(pending.status, 200)
    assert.deepEqual(await pending.json(), { status: 'pending' })

    // Verification page renders safely with strict CSP and escaped machine label.
    const pageRes = await fetch(`${ctx.base}${verifyUrl.pathname}${verifyUrl.search}`)
    assert.equal(pageRes.status, 200)
    const csp = pageRes.headers.get('content-security-policy')
    assert.match(csp, /form-action 'self'/)
    assert.match(csp, /default-src 'none'/)
    const pageHtml = await pageRes.text()
    assert.ok(pageHtml.includes(started.userCode))
    assert.ok(pageHtml.includes('steam&#60;machine&#62;'))
    assert.ok(!pageHtml.includes('steam<machine>'))
    assert.ok(pageHtml.includes('linux'))

    // GET without ?code= renders an editable code input.
    const blankPage = await fetch(`${ctx.base}/v1/server-sign-in/verify`)
    assert.equal(blankPage.status, 200)
    assert.match(await blankPage.text(), /name="code"/)

    // Approve using normalized (lowercase, no hyphen) userCode.
    const approveRes = await submitVerify({
      code: started.userCode.toLowerCase().replace('-', ''),
      action: 'approve',
      email: 'alice@example.com',
      password: PASSWORD
    })
    assert.equal(approveRes.status, 200)
    assert.match(await approveRes.text(), /Approved/)

    // Poll returns approved with code and redirectUri.
    const approved = await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    assert.equal(approved.status, 200)
    const approvedBody = await approved.json()
    assert.equal(approvedBody.status, 'approved')
    assert.ok(approvedBody.code)
    assert.equal(approvedBody.redirectUri, `${ISSUER}/v1/desktop/auth/server-sign-in/code`)

    // Exchange code at /v1/desktop/auth/session with clientId: orca-server.
    const sessionRes = await post('session', {
      code: approvedBody.code,
      codeVerifier: p.verifier,
      redirectUri: approvedBody.redirectUri,
      clientId: 'orca-server',
      state: p.state,
      nonce: 'server-nonce',
      localProfileId: 'server-profile-1'
    })
    assert.equal(sessionRes.status, 200)
    const sessionBody = await sessionRes.json()
    assert.equal(sessionBody.cloud.email, 'alice@example.com')

    // Obtain relay token with the access token.
    const hostKey = randomBytes(32)
    const relayHostId = createHash('sha256').update(hostKey).digest('base64url').slice(0, 16)
    const relayRes = await post(
      'relay-token',
      { relayHostId, hostPublicKeyB64: hostKey.toString('base64') },
      sessionBody.accessToken
    )
    assert.equal(relayRes.status, 200)
    const { relayToken } = await relayRes.json()
    const claims = verifyJwt(ctx.publicKey, relayToken, ctx.clock.t / 1000)
    assert.equal(claims.iss, ISSUER)
    assert.equal(claims.aud, 'orca-relay')
    assert.equal(claims.purpose, 'host-control')
    assert.equal(claims.relayHostId, relayHostId)
    assert.equal(claims.sub, ctx.users['alice@example.com'].id)

    // Refresh works on the server sign-in session as well.
    const refreshed = await post('refresh', { refreshToken: sessionBody.refreshToken })
    assert.equal(refreshed.status, 200)
  })

  it('supports declining a request and blocks subsequent approval', async () => {
    const { res } = await startRequest()
    const started = await res.json()

    const denyRes = await submitVerify({ code: started.userCode, action: 'deny' })
    assert.equal(denyRes.status, 200)
    assert.match(await denyRes.text(), /Declined/)

    const polled = await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    assert.equal(polled.status, 200)
    assert.deepEqual(await polled.json(), { status: 'denied' })

    const retryApprove = await submitVerify({
      code: started.userCode,
      action: 'approve',
      email: 'alice@example.com',
      password: PASSWORD
    })
    assert.equal(retryApprove.status, 410)
  })

  it('reports expired requests and rejects verification after expiry', async () => {
    const { res } = await startRequest()
    const started = await res.json()
    ctx.clock.t += started.expiresInSeconds * 1000 + 1

    const polled = await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    assert.equal(polled.status, 200)
    assert.deepEqual(await polled.json(), { status: 'expired' })

    const getRes = await fetch(`${ctx.base}/v1/server-sign-in/verify?code=${started.userCode}`)
    assert.equal(getRes.status, 410)

    const postRes = await submitVerify({
      code: started.userCode,
      action: 'approve',
      email: 'alice@example.com',
      password: PASSWORD
    })
    assert.equal(postRes.status, 410)
  })

  it('closes/cancels requests and prevents exchanging cancelled codes', async () => {
    const { res, p } = await startRequest()
    const started = await res.json()

    const closeRes = await serverPost('requests/close', { requestId: started.requestId, claimToken: started.claimToken })
    assert.equal(closeRes.status, 200)
    assert.deepEqual(await closeRes.json(), { ok: true })

    assert.equal(
      (await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })).status,
      404
    )
    assert.equal(
      (await serverPost('requests/close', { requestId: started.requestId, claimToken: started.claimToken })).status,
      404
    )
    assert.equal((await fetch(`${ctx.base}/v1/server-sign-in/verify?code=${started.userCode}`)).status, 404)

    // Closing an already-approved request also invalidates its unspent auth code.
    const { res: res2 } = await startRequest()
    const started2 = await res2.json()
    await submitVerify({ code: started2.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD })
    const approved = await (
      await serverPost('requests/poll', { requestId: started2.requestId, claimToken: started2.claimToken })
    ).json()
    assert.equal(approved.status, 'approved')
    assert.equal(
      (await serverPost('requests/close', { requestId: started2.requestId, claimToken: started2.claimToken })).status,
      200
    )
    const exchange = await post('session', {
      code: approved.code,
      codeVerifier: p.verifier,
      redirectUri: approved.redirectUri,
      clientId: 'orca-server',
      state: p.state,
      nonce: 'server-nonce'
    })
    assert.equal(exchange.status, 400)
  })

  it('enforces claimToken checks, login throttling, disabled users, PKCE, and single-use codes', async () => {
    const { res, p } = await startRequest()
    const started = await res.json()

    // Wrong claimToken or unknown requestId returns 404 on poll and close.
    assert.equal((await serverPost('requests/poll', { requestId: started.requestId, claimToken: 'wrong' })).status, 404)
    assert.equal((await serverPost('requests/poll', { requestId: 'unknown', claimToken: started.claimToken })).status, 404)
    assert.equal((await serverPost('requests/close', { requestId: started.requestId, claimToken: 'wrong' })).status, 404)

    // Disabled user cannot approve.
    ctx.store.setDisabled(ctx.users['bob@example.com'].id, true)
    const disabledRes = await submitVerify(
      { code: started.userCode, action: 'approve', email: 'bob@example.com', password: PASSWORD },
      '192.0.2.70'
    )
    assert.equal(disabledRes.status, 401)
    assert.deepEqual(
      await (await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })).json(),
      { status: 'pending' }
    )

    // Wrong password triggers IP throttling (10 failures across distinct accounts) and account delay.
    for (let i = 0; i < 10; i += 1) {
      const bad = await submitVerify(
        { code: started.userCode, action: 'approve', email: `nobody${i}@example.com`, password: 'wrong' },
        '192.0.2.71'
      )
      assert.equal(bad.status, 401)
    }
    const throttledIp = await submitVerify(
      { code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD },
      '192.0.2.71'
    )
    assert.equal(throttledIp.status, 429)
    assert.ok(Number(throttledIp.headers.get('retry-after')) > 0)

    // Repeated failures for one account across distinct IPs trigger exponential account delay.
    for (let i = 0; i < 6; i += 1) {
      const bad = await submitVerify(
        { code: started.userCode, action: 'approve', email: 'alice@example.com', password: 'wrong' },
        `192.0.2.${80 + i}`
      )
      assert.equal(bad.status, 401)
    }
    const throttledAccount = await submitVerify(
      { code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD },
      '192.0.2.99'
    )
    assert.equal(throttledAccount.status, 429)
    ctx.clock.t += 60_000

    // Approve once backoff passes, then verify wrong codeVerifier spends the single-use code.
    const approvedRes = await submitVerify(
      { code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD },
      '192.0.2.99'
    )
    assert.equal(approvedRes.status, 200)
    const approved = await (
      await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    ).json()

    const wrongVerifier = await post('session', {
      code: approved.code,
      codeVerifier: b64u(randomBytes(32)),
      redirectUri: approved.redirectUri,
      clientId: 'orca-server',
      state: p.state,
      nonce: 'server-nonce'
    })
    assert.equal(wrongVerifier.status, 400)

    // Single-use code cannot be replayed even with the right verifier.
    const replay = await post('session', {
      code: approved.code,
      codeVerifier: p.verifier,
      redirectUri: approved.redirectUri,
      clientId: 'orca-server',
      state: p.state,
      nonce: 'server-nonce'
    })
    assert.equal(replay.status, 400)
  })

  it('rejects invalid or malformed server-sign-in inputs with 4xx', async () => {
    for (const badReq of [
      {},
      { clientId: 'unknown', codeChallenge: pkce().challenge, codeChallengeMethod: 'S256', state: 's' },
      { clientId: 'orca-server', codeChallenge: '', codeChallengeMethod: 'S256', state: 's' },
      { clientId: 'orca-server', codeChallenge: pkce().challenge, codeChallengeMethod: 'plain', state: 's' },
      { clientId: 'orca-server', codeChallenge: pkce().challenge, codeChallengeMethod: 'S256', state: '' },
      { clientId: 'orca-server', codeChallenge: pkce().challenge, codeChallengeMethod: 'S256', state: 's', machineLabel: 123 }
    ]) {
      const res = await serverPost('requests', badReq)
      assert.equal(res.status, 400, JSON.stringify(badReq))
    }

    for (const endpoint of ['requests/poll', 'requests/close']) {
      for (const badBody of [{}, { requestId: 123, claimToken: 'x' }, { requestId: 'x', claimToken: {} }]) {
        const res = await serverPost(endpoint, badBody)
        assert.equal(res.status, 400, `${endpoint} ${JSON.stringify(badBody)}`)
      }
    }
  })

  it('caps the pending requests one address may hold', async () => {
    for (let i = 0; i < 5; i += 1) assert.equal((await createFrom('203.0.113.20')).status, 201)
    const refused = await createFrom('203.0.113.20')
    assert.equal(refused.status, 429)
    assert.ok(Number(refused.headers.get('retry-after')) > 0)
    // Another address is unaffected: the cap is per caller, not global.
    assert.equal((await createFrom('203.0.113.21')).status, 201)
  })

  it('releases the pending slot when a request resolves', async () => {
    const ip = '203.0.113.50'
    // Five start-approve cycles in a row, the shape of a host running `orca auth login --switch`
    // repeatedly. Each approval must hand its slot back.
    for (let i = 0; i < 5; i += 1) {
      const started = await (await createFrom(ip)).json()
      assert.equal(
        (await submitVerify({ code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD }))
          .status,
        200
      )
    }
    // A sixth start only succeeds if the five resolved requests gave their slots back.
    assert.equal((await createFrom(ip)).status, 201)
  })

  it('releases the pending slot when a request is denied or closed', async () => {
    const deniedIp = '203.0.113.51'
    const denied = []
    for (let i = 0; i < 5; i += 1) denied.push(await (await createFrom(deniedIp)).json())
    assert.equal((await submitVerify({ code: denied[0].userCode, action: 'deny' })).status, 200)
    assert.equal((await createFrom(deniedIp)).status, 201)

    const closedIp = '203.0.113.52'
    const closed = []
    for (let i = 0; i < 5; i += 1) closed.push(await (await createFrom(closedIp)).json())
    const close = await serverPost('requests/close', { requestId: closed[0].requestId, claimToken: closed[0].claimToken })
    assert.equal(close.status, 200)
    assert.equal((await createFrom(closedIp)).status, 201)
  })

  it('counts per-address limits on the IPv6 /64', async () => {
    // Five requests from one address fill the cap for the whole /64, so an address elsewhere in
    // the same prefix is the same caller.
    for (let i = 0; i < 5; i += 1) assert.equal((await createFrom('2001:db8:7:1::1')).status, 201)
    assert.equal((await createFrom('2001:db8:7:1::abcd')).status, 429)
    // A neighbouring /64 is a different caller.
    assert.equal((await createFrom('2001:db8:7:2::1')).status, 201)
  })

  it('counts the login throttle on the IPv6 /64 but leaves IPv4 per address', async () => {
    for (let i = 0; i < 10; i += 1) {
      const bad = await login(`nobody${i}@example.com`, 'wrong', { ...pkce(), ip: '2001:db8:8:1::1' })
      assert.equal(bad.res.status, 401)
    }
    const samePrefix = await login('other@example.com', 'wrong', { ...pkce(), ip: '2001:db8:8:1::99' })
    assert.equal(samePrefix.res.status, 429)
    const otherPrefix = await login('other@example.com', 'wrong', { ...pkce(), ip: '2001:db8:8:2::1' })
    assert.equal(otherPrefix.res.status, 401)

    // IPv4 keeps its existing behaviour: one address failing does not spend another's budget.
    for (let i = 0; i < 10; i += 1) {
      const bad = await login(`v4-nobody${i}@example.com`, 'wrong', { ...pkce(), ip: '198.18.0.1' })
      assert.equal(bad.res.status, 401)
    }
    const otherAddress = await login('v4-other@example.com', 'wrong', { ...pkce(), ip: '198.18.0.2' })
    assert.equal(otherAddress.res.status, 401)
  })

  it('keys an IPv4-mapped IPv6 peer by its IPv4 address', () => {
    assert.equal(addressKey('2001:db8:0:1::5'), '2001:db8:0:1/64')
    assert.equal(addressKey('2001:DB8:0:1:ffff::9'), '2001:db8:0:1/64')
    assert.notEqual(addressKey('2001:db8:0:1::5'), addressKey('2001:db8:0:2::5'))
    assert.equal(addressKey('203.0.113.9'), '203.0.113.9')
    assert.equal(addressKey('::ffff:203.0.113.9'), '203.0.113.9')
    assert.equal(addressKey('fe80::1%eth0'), 'fe80:0:0:0/64')
    assert.equal(addressKey('::1'), '0:0:0:0/64')
    assert.equal(addressKey(''), 'unknown')
    assert.equal(addressKey('not-an-address'), 'not-an-address')
  })

  it('stops one address from starting requests without bound', async () => {
    for (let i = 0; i < 5; i += 1) assert.equal((await createFrom('203.0.113.30')).status, 201)
    // The pending window rolls over after the request lifetime, and each further start from the
    // same address then waits: the throttle counts a start the way it counts a failed sign-in.
    ctx.clock.t += 10 * 60 * 1000 + 1
    assert.equal((await createFrom('203.0.113.30')).status, 201)
    const throttled = await createFrom('203.0.113.30')
    assert.equal(throttled.status, 429)
    assert.ok(Number(throttled.headers.get('retry-after')) > 0)
    assert.equal((await createFrom('203.0.113.31')).status, 201)
  })

  it('refuses to start a request when the pending pool is full', async () => {
    const challenge = pkce().challenge
    for (let i = 0; i < 1000; i += 1) {
      ctx.store.createServerSignIn({
        id: `seed-${i}`,
        claimTokenHash: `seed-hash-${i}`,
        userCode: `SEED-${String(i).padStart(4, '0')}`,
        clientId: 'orca-server',
        codeChallenge: challenge,
        state: 'seed-state',
        now: ctx.clock.t,
        expiresAt: ctx.clock.t + 10 * 60 * 1000
      })
    }
    const res = await createFrom('203.0.113.40')
    assert.equal(res.status, 503)
    assert.deepEqual(await res.json(), { error: 'busy' })
  })

  it('lets exactly one of approve and deny resolve a request', async () => {
    const { res, p } = await startRequest()
    const started = await res.json()
    const [approved, denied] = await Promise.all([
      submitVerify({ code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD }),
      submitVerify({ code: started.userCode, action: 'deny' })
    ])
    assert.deepEqual([approved.status, denied.status].sort(), [200, 410])
    const polled = await (
      await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    ).json()
    if (polled.status === 'approved') {
      // Whichever won, the code handed out must be the one the winner's flow can redeem.
      const exchange = await post('session', {
        code: polled.code,
        codeVerifier: p.verifier,
        redirectUri: polled.redirectUri,
        clientId: 'orca-server',
        state: p.state,
        nonce: 'server-nonce'
      })
      assert.equal(exchange.status, 200)
    } else {
      assert.deepEqual(polled, { status: 'denied' })
    }
  })

  it('leaves nothing redeemable when a close races an approve', async () => {
    const { res } = await startRequest()
    const started = await res.json()
    const [approved, closed] = await Promise.all([
      submitVerify({ code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD }),
      serverPost('requests/close', { requestId: started.requestId, claimToken: started.claimToken })
    ])
    assert.equal(closed.status, 200)
    // 404 when close deleted the row before approve read it; 410 when close won mid-verification.
    assert.ok([200, 404, 410].includes(approved.status), String(approved.status))
    // Whatever the order, a closed request is gone and cannot be polled or closed again.
    assert.equal(
      (await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })).status,
      404
    )
    assert.equal(
      (await serverPost('requests/close', { requestId: started.requestId, claimToken: started.claimToken })).status,
      404
    )
  })

  it('rejects a verification post that comes from another site', async () => {
    const { res } = await startRequest()
    const started = await res.json()
    const postForm = (headers) =>
      fetch(`${ctx.base}/v1/server-sign-in/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
        body: new URLSearchParams({ code: started.userCode, action: 'deny' })
      })

    assert.equal((await postForm({ origin: 'https://evil.example' })).status, 403)
    assert.equal((await postForm({ referer: 'https://evil.example/page' })).status, 403)
    // Nothing was declined, so the third party achieved nothing.
    assert.deepEqual(
      await (await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })).json(),
      { status: 'pending' }
    )
    // A post from the approval page itself still declines.
    assert.equal((await postForm({ origin: ISSUER })).status, 200)
  })

  it('warns on the approval page when the host is moving accounts', async () => {
    const { res } = await startRequest({ previousEmail: 'old@example.com', linkedBotNames: ['bot-alpha', 'bot<beta>'] })
    const started = await res.json()
    const page = await (await fetch(`${ctx.base}/v1/server-sign-in/verify?code=${started.userCode}`)).text()
    // The starter is unauthenticated, so the page attributes the claim to the host rather than
    // stating it as fact.
    assert.match(page, /This host reports it is signed in as old@example\.com/)
    assert.ok(!page.includes('This host is signed in as'))
    assert.ok(page.includes('The host reports these bots are linked'))
    assert.ok(page.includes('bot-alpha'))
    assert.ok(page.includes('bot&#60;beta&#62;'))

    // The caps still bound what the page renders: 256 characters per field, five bot names.
    const long = await (
      await startRequest({ previousEmail: 'a'.repeat(300), linkedBotNames: ['b1', 'b2', 'b3', 'b4', 'b5', 'b6', 'b7'] })
    ).res.json()
    const longPage = await (await fetch(`${ctx.base}/v1/server-sign-in/verify?code=${long.userCode}`)).text()
    assert.ok(longPage.includes(`signed in as ${'a'.repeat(256)}.`))
    assert.ok(!longPage.includes('a'.repeat(257)))
    assert.ok(longPage.includes('b5'))
    assert.ok(!longPage.includes('b6'))

    const { res: plainRes } = await startRequest({
      previousUserId: null,
      previousEmail: null,
      linkOwnerUserIds: null,
      linkedBotNames: null
    })
    const plain = await plainRes.json()
    const plainPage = await (await fetch(`${ctx.base}/v1/server-sign-in/verify?code=${plain.userCode}`)).text()
    assert.ok(!plainPage.includes('signed in as'))
  })

  it('reports approved as expired once its code can no longer be redeemed', async () => {
    const { res, p } = await startRequest()
    const started = await res.json()
    await submitVerify({ code: started.userCode, action: 'approve', email: 'alice@example.com', password: PASSWORD })
    const first = await (
      await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })
    ).json()
    assert.equal(first.status, 'approved')
    const exchange = await post('session', {
      code: first.code,
      codeVerifier: p.verifier,
      redirectUri: first.redirectUri,
      clientId: 'orca-server',
      state: p.state,
      nonce: 'server-nonce'
    })
    assert.equal(exchange.status, 200)
    // The code is spent, which is what a restart between approval and exchange also looks like.
    assert.deepEqual(
      await (await serverPost('requests/poll', { requestId: started.requestId, claimToken: started.claimToken })).json(),
      { status: 'expired' }
    )
  })
})
