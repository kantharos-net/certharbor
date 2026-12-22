import { client } from '@kantharos-net/certharbor-client/client'

export type FakeSessionState = 'anonymous' | 'pendingMfa' | 'authenticated'

export interface FakeUser {
  id: number
  username: string
  role: string
  displayName: string
  email: string
  theme: string
}

export interface FakeCertificate {
  id: number
  name: string
  domain: string
  status: string
  keyType: string
  serial: string
  expiryStatus: string
  issuedAt: string
  expiresAt: string
}

export interface FakeAcmeCertificate {
  id: number
  domain: string
  email: string
  provider: string
  status: string
  lastError?: string
  autoRenew: boolean
  expiryStatus: string
  issuedAt?: string
  expiresAt?: string
}

export interface FakeApiState {
  session: FakeSessionState
  user: FakeUser
  contractSha: string
  oidcEnabled: boolean
  localLoginEnabled: boolean
  // When set, every request answers with this status instead of its normal reply.
  down: { status: number; body: string; contentType: string } | 'network' | undefined
  password: string
  // The stored password profile/password reauths against. Distinct from
  // `password` (the login credential helper), to let a test change one
  // without perturbing the other.
  profilePassword: string
  profileDown: boolean
  changePasswordFails: boolean
  mfaCode: string
  recoveryCode: string
  mfaRequired: boolean
  csrfCookie: string
  certificates: FakeCertificate[]
  acmeCertificates: FakeAcmeCertificate[]
  acmeCertificatesDown: boolean
  acmeOptionsDown: boolean
  importCandidates: { name: string; certFile: string; keyFile?: string }[]
  history: FakeHistoryEntry[]
  provisioners: { name: string; type: string }[]
  securityEvents: FakeSecurityEvent[]
  auditEvents: FakeSecurityEvent[]
  acmeSettings: FakeAcmeSettings
  acmeEvents: FakeAcmeEvent[]
  adminAbout: FakeAdminAbout
  adminIntegrity: FakeHealthCheck[]
  adminConsoleCommands: FakeConsoleCommand[]
  users: FakeManagedUser[]
  tempUsers: FakeTempUser[]
  // Narrower than `down`, which also breaks the session/config calls every
  // page depends on to render at all: these fail only their own endpoint.
  // Each operation gets its own flag rather than sharing one: reusing a
  // single flag across getSession/getConfig and a page endpoint once broke
  // the former for every test exercising the latter's error state.
  historyDown: boolean
  provisionersDown: boolean
  // Dedicated flags, not the shared `down`: see historyDown's note above.
  // Reusing the global `down` flag here would also break getSession/getConfig
  // and strand these pages' tests at the Splash screen forever.
  securityEventsDown: boolean
  auditEventsDown: boolean
  acmeSettingsDown: boolean
  acmeEventsDown: boolean
  dashboardDown: boolean
  adminAboutDown: boolean
  adminIntegrityDown: boolean
  adminConsoleCommandsDown: boolean
  // When set, POST /api/v1/admin/console/run always 422s, matching the
  // backend's rejection of an id outside the allowlist.
  adminConsoleRunFails: boolean
  usersDown: boolean
  tempUsersDown: boolean
  // Artificial delay (ms) before any response resolves, so tests asserting
  // on a transient loading state have a window to observe it.
  delayMs: number
  // The one token this fake recognizes as live. requestPasswordReset never
  // reveals whether the submitted email matched an account (no-enumeration,
  // 5.9); it always 202s. validate/confirm instead key off this token.
  resetToken: string
  resetTokenConsumed: boolean
  requestPasswordResetDown: boolean
  mfaEnabled: boolean
  mfaPendingEnrollment: boolean
  mfaSecret: string
  mfaConfirmCode: string
  mfaRecoveryCodes: string[]
  notifications: FakeNotifications
  // PATCH /admin/notifications answers 422 with these field errors when set.
  notificationsPatchErrors: { location: string; message: string }[] | undefined
  backups: FakeBackup[]
  // When set, POST /certificates/import/paths answers 200 with a per-item error result.
  importPathsError?: string
}

export interface FakeNotifications {
  webhookEnabled: boolean
  webhookUrl: string
  notifyExpiry: boolean
  expiryDays: number
  notifyFailures: boolean
  notifyAuthBurst: boolean
  smtpEnabled: boolean
  smtpHost: string
  smtpPort: number
  smtpSecurity: 'none' | 'starttls' | 'tls'
  smtpUsername: string
  smtpFrom: string
  // Write-only on the real API; kept here so tests can assert it was sent.
  smtpPassword?: string
}

export interface FakeBackup {
  id: string
  createdAt: string
  sizeBytes: number
  downloadUrl: string
}

export interface FakeHistoryEntry {
  id: number
  action: string
  certName: string
  domain: string
  details: string
  username: string
  role: string
  createdAt: string
}

export interface FakeAcmeSettings {
  email: string
  provider: string
  cfZoneId: string
  r53KeyId: string
  r53Region: string
}

export interface FakeAcmeEvent {
  id: number
  domain: string
  action: string
  message: string
  createdAt: string
}

export interface FakeSecurityEvent {
  id: number
  username: string
  ip: string
  outcome: 'success' | 'failure'
  reason: string
  createdAt: string
}

export interface FakeHealthCheck {
  name: string
  status: 'ok' | 'warn' | 'err'
  detail: string
  critical: boolean
}

export interface FakeAdminAbout {
  system: {
    version: string
    buildDate: string
    gitCommit: string
    startedAt: string
    uptime: string
    caUrl: string
    provisioner: string
    stepCaImage: string
    sessionSecure: boolean
  }
  checks: FakeHealthCheck[]
}

export interface FakeConsoleCommand {
  id: string
  label: string
  description: string
}

function healthSummary(checks: FakeHealthCheck[]) {
  return {
    ok: checks.filter((c) => c.status === 'ok').length,
    warnings: checks.filter((c) => c.status === 'warn').length,
    errors: checks.filter((c) => c.status === 'err').length,
  }
}

export interface FakeManagedUser {
  id: number
  username: string
  role: string
  isActive: boolean
  createdAt: string
  lastLogin?: string
  lastIp?: string
  failCount24h: number
}

export interface FakeTempUser {
  id: number
  username: string
  role: string
  note?: string
  createdAt: string
  expiresAt?: string
  status: 'active' | 'expired' | 'blocked'
}

export interface RecordedCall {
  method: string
  path: string
  csrf: string | null
  body: unknown
}

export type OperationKey = `${'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'} /api/v1/${string}`

const emptyPage = () => ({ items: [], page: 1, pageSize: 25, total: 0, totalPages: 1 })

const json = (body: unknown, status = 200, contentType = 'application/json') =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': contentType } })

const problem = (status: number, title: string, detail: string, type = 'about:blank') =>
  json({ status, title, detail, type }, status, 'application/problem+json')

export const ROLE_LEVELS = { viewer: 1, manager: 2, admin: 3 }

// A stand-in for the backend with just enough memory to drive the login flow:
// the discriminated session, the CSRF cookie and the two credential steps.
export function installFakeApi(
  overrides: Partial<Omit<FakeApiState, 'user'>> & { user?: Partial<FakeUser> } = {},
) {
  // user merges field-by-field with the default rather than being replaced
  // wholesale: existing callers across many page tests pass a partial user
  // (id/username/role only, predating displayName/email/theme), and a plain
  // top-level spread of `overrides` would silently drop those three fields.
  const defaultUser: FakeUser = {
    id: 1,
    username: 'alice',
    role: 'admin',
    displayName: 'Alice Admin',
    email: 'alice@example.com',
    theme: 'dark',
  }
  const state: FakeApiState = {
    session: 'anonymous',
    profilePassword: 'correct horse',
    profileDown: false,
    changePasswordFails: false,
    contractSha: 'abc',
    oidcEnabled: false,
    localLoginEnabled: true,
    down: undefined,
    password: 'correct horse',
    mfaCode: '123456',
    recoveryCode: 'RECOVERY-CODE',
    mfaRequired: false,
    csrfCookie: 'csrf-token',
    certificates: [
      {
        id: 1,
        name: 'example',
        domain: 'example.test',
        status: 'active',
        keyType: 'EC:P-256',
        serial: 'AA:BB:CC',
        expiryStatus: 'ok',
        issuedAt: '2026-01-01T00:00:00Z',
        expiresAt: '2027-01-01T00:00:00Z',
      },
    ],
    acmeCertificates: [
      {
        id: 1,
        domain: 'acme.example.test',
        email: 'ops@example.test',
        provider: 'http-01',
        status: 'active',
        autoRenew: true,
        expiryStatus: 'ok',
        issuedAt: '2026-01-01T00:00:00Z',
        expiresAt: '2027-01-01T00:00:00Z',
      },
    ],
    acmeCertificatesDown: false,
    acmeOptionsDown: false,
    importCandidates: [{ name: 'orphan', certFile: 'orphan.crt', keyFile: 'orphan.key' }],
    history: [
      {
        id: 1,
        action: 'issue',
        certName: 'example',
        domain: 'example.test',
        details: 'synthetic',
        username: 'alice',
        role: 'admin',
        createdAt: '2026-01-01T00:00:00Z',
      },
    ],
    provisioners: [{ name: 'admin', type: 'JWK' }],
    securityEvents: [
      {
        id: 1,
        username: 'alice',
        ip: '203.0.113.9',
        outcome: 'failure',
        reason: 'bad password',
        createdAt: '2026-01-01T00:00:00Z',
      },
    ],
    auditEvents: [
      {
        id: 1,
        username: 'alice',
        ip: '203.0.113.9',
        outcome: 'success',
        reason: 'login',
        createdAt: '2026-01-01T00:00:00Z',
      },
    ],
    acmeSettings: {
      email: 'acme@example.com',
      provider: 'http01',
      cfZoneId: '',
      r53KeyId: '',
      r53Region: '',
    },
    acmeEvents: [
      {
        id: 1,
        domain: 'acme.example.test',
        action: 'issue',
        message: 'Certificate issued successfully',
        createdAt: '2026-01-01T00:00:00Z',
      },
    ],
    adminAbout: {
      system: {
        version: '0.1.4',
        buildDate: '2026-01-01T00:00:00Z',
        gitCommit: 'abc1234',
        startedAt: '2026-01-01T00:00:00Z',
        uptime: '1h0m0s',
        caUrl: 'https://ca.test:9000',
        provisioner: 'admin',
        stepCaImage: 'step-ca:latest',
        sessionSecure: true,
      },
      checks: [{ name: 'database', status: 'ok', detail: 'reachable', critical: true }],
    },
    adminIntegrity: [{ name: 'root certificate', status: 'ok', detail: 'valid', critical: true }],
    adminConsoleCommands: [
      { id: 'pg_isready', label: 'pg_isready', description: 'Check database connectivity.' },
    ],
    users: [
      {
        id: 1,
        username: 'alice',
        role: 'admin',
        isActive: true,
        createdAt: '2026-01-01T00:00:00Z',
        lastLogin: '2026-01-02T00:00:00Z',
        lastIp: '203.0.113.9',
        failCount24h: 0,
      },
      {
        id: 2,
        username: 'bob',
        role: 'viewer',
        isActive: true,
        createdAt: '2026-01-01T00:00:00Z',
        failCount24h: 1,
      },
    ],
    tempUsers: [
      {
        id: 1,
        username: 'temp-xyz',
        role: 'viewer',
        note: 'vendor access',
        createdAt: '2026-01-01T00:00:00Z',
        expiresAt: '2027-01-01T00:00:00Z',
        status: 'active',
      },
    ],
    historyDown: false,
    provisionersDown: false,
    securityEventsDown: false,
    auditEventsDown: false,
    acmeSettingsDown: false,
    acmeEventsDown: false,
    dashboardDown: false,
    adminAboutDown: false,
    adminIntegrityDown: false,
    adminConsoleCommandsDown: false,
    adminConsoleRunFails: false,
    usersDown: false,
    tempUsersDown: false,
    delayMs: 0,
    resetToken: 'valid-reset-token',
    resetTokenConsumed: false,
    requestPasswordResetDown: false,
    mfaEnabled: false,
    mfaPendingEnrollment: false,
    mfaSecret: 'FAKESECRETFAKESECRET',
    mfaConfirmCode: '654321',
    mfaRecoveryCodes: ['AAAA-BBBB-CCCC', 'DDDD-EEEE-FFFF'],
    notifications: {
      webhookEnabled: true,
      webhookUrl: 'https://hooks.example.test/certharbor',
      notifyExpiry: true,
      expiryDays: 14,
      notifyFailures: false,
      notifyAuthBurst: false,
      smtpEnabled: false,
      smtpHost: 'smtp.example.test',
      smtpPort: 587,
      smtpSecurity: 'starttls',
      smtpUsername: 'mailer',
      smtpFrom: 'certharbor@example.test',
    },
    notificationsPatchErrors: undefined,
    backups: [
      {
        id: 'bk-1',
        createdAt: '2026-01-01T00:00:00Z',
        sizeBytes: 2048,
        downloadUrl: '/api/v1/admin/backups/bk-1/download',
      },
    ],
    ...overrides,
    // Re-applied after the ...overrides spread above: that spread would
    // otherwise overwrite the merged user back to overrides.user verbatim,
    // undoing the defaultUser merge above.
    user: { ...defaultUser, ...overrides.user },
  }
  const calls: RecordedCall[] = []
  // Per-operation replies installed by failWith/forbid/respondEmpty. They win
  // over the switch below, so one helper covers every operation instead of
  // needing a dedicated `xxxDown` flag in the state each time.
  const operationOverrides = new Map<string, () => Response>()
  let nextCertId = Math.max(0, ...state.certificates.map((c) => c.id)) + 1
  let nextAcmeCertId = Math.max(0, ...state.acmeCertificates.map((c) => c.id)) + 1
  let nextUserId = Math.max(0, ...state.users.map((u) => u.id)) + 1
  let nextTempUserId = Math.max(0, ...state.tempUsers.map((u) => u.id)) + 1

  // smtpPassword is writeOnly on the real API: never part of a reply.
  const readableNotifications = () => ({ ...state.notifications, smtpPassword: undefined })

  const sessionBody = () => ({
    state: state.session,
    ...(state.session === 'authenticated' ? { user: state.user } : {}),
  })

  const handler = async (input: URL | RequestInfo, init?: RequestInit): Promise<Response> => {
    const request = input instanceof Request ? input : new Request(input, init)
    const url = new URL(request.url)
    const method = request.method
    const text = method === 'GET' || method === 'DELETE' ? '' : await request.clone().text()
    // Multipart bodies (file uploads) are not JSON; they are read via
    // request.formData() by the handler that needs them, not parsed here.
    const isJsonBody = text && !request.headers.get('Content-Type')?.includes('multipart/form-data')
    const body: unknown = isJsonBody ? JSON.parse(text) : undefined
    calls.push({ method, path: url.pathname, csrf: request.headers.get('X-CSRF-Token'), body })

    if (state.delayMs > 0) await new Promise((resolve) => setTimeout(resolve, state.delayMs))

    if (state.down === 'network') throw new TypeError('Failed to fetch')
    if (state.down)
      return new Response(state.down.body, {
        status: state.down.status,
        headers: { 'Content-Type': state.down.contentType },
      })

    const key = `${method} ${url.pathname}`
    const operationOverride = operationOverrides.get(key)
    if (operationOverride) return operationOverride()
    switch (key) {
      case 'GET /api/v1/session':
        // codeql[js/clear-text-cookie] jsdom fake-API fixture, never transmitted over a network; simulates the backend setting the CSRF cookie so client-side tests can exercise the real flow.
        document.cookie = `certharbor-csrf=${state.csrfCookie}`
        return json(sessionBody())
      case 'GET /api/v1/config':
        return json({
          oidcEnabled: state.oidcEnabled,
          localLoginEnabled: state.localLoginEnabled,
          oidcButtonLabel: state.oidcEnabled ? 'Continue with SSO' : '',
          acmeEnabled: true,
          appVersion: '0.0.0',
          contractSha: state.contractSha,
          roleLevels: ROLE_LEVELS,
          sessionIdleTimeoutSeconds: 28800,
          expiringSoonDays: 30,
        })
      case 'POST /api/v1/session': {
        const credentials = body as { username: string; password: string }
        if (credentials.password !== state.password) {
          return problem(401, 'Unauthorized', 'Invalid credentials. Attempts remaining: 4')
        }
        state.session = state.mfaRequired ? 'pendingMfa' : 'authenticated'
        return json(sessionBody())
      }
      case 'POST /api/v1/session/mfa': {
        if (state.session !== 'pendingMfa') {
          return problem(
            401,
            'Unauthorized',
            'No sign-in is waiting for a code.',
            'https://certharbor/errors/mfa-expired',
          )
        }
        const submitted = body as { code: string; codeType: 'totp' | 'recovery' }
        const expected = submitted.codeType === 'recovery' ? state.recoveryCode : state.mfaCode
        if (submitted.code !== expected)
          return problem(401, 'Unauthorized', 'Invalid credentials. Attempts remaining: 4')
        state.session = 'authenticated'
        return json(sessionBody())
      }
      case 'DELETE /api/v1/session':
        state.session = 'anonymous'
        return new Response(null, { status: 204 })
      case 'GET /api/v1/ca':
        return json({
          subject: 'CN=Fake Root CA',
          fingerprintSha256: 'ff:ee:dd',
          notBefore: '2026-01-01T00:00:00Z',
          notAfter: '2036-01-01T00:00:00Z',
          reachable: true,
        })
      case 'GET /api/v1/ca/root':
      case 'GET /api/v1/ca/intermediate':
      case 'GET /api/v1/ca/chain':
        return new Response('fake-pem-bytes', {
          status: 200,
          headers: { 'Content-Type': 'application/x-pem-file' },
        })
      case 'GET /api/v1/certificates': {
        const q = (url.searchParams.get('q') ?? '').toLowerCase()
        const statusFilter = url.searchParams.get('status') ?? undefined
        const items = state.certificates.filter(
          (c) =>
            (!q || c.name.toLowerCase().includes(q) || c.domain.toLowerCase().includes(q)) &&
            (!statusFilter || c.status === statusFilter),
        )
        return json({ items, page: 1, pageSize: 25, total: items.length, totalPages: 1 })
      }
      case 'POST /api/v1/certificates': {
        const created = body as { name: string; domain: string; keyType?: string }
        const cert: FakeCertificate = {
          id: nextCertId++,
          name: created.name,
          domain: created.domain,
          status: 'active',
          keyType: created.keyType || 'EC:P-256',
          serial: 'NEW:SERIAL',
          expiryStatus: 'ok',
          issuedAt: new Date().toISOString(),
          expiresAt: new Date().toISOString(),
        }
        state.certificates.push(cert)
        return json(cert, 201)
      }
      case 'GET /api/v1/certificates/options':
        return json({
          templates: [
            {
              id: 'server',
              label: 'Server',
              description: 'Server cert',
              defaultDuration: '8760h',
              defaultKeyType: 'EC:P-256',
            },
          ],
          keyTypes: [{ id: 'EC:P-256', label: 'EC P-256' }],
          durations: [{ id: '8760h', label: '1 year' }],
          provisioners: [],
          allowedDomainSuffixes: [],
          defaultTemplate: 'server',
        })
      case 'GET /api/v1/certificates/import-candidates':
        return json(state.importCandidates)
      case 'GET /api/v1/acme/certificates': {
        if (state.acmeCertificatesDown)
          return problem(500, 'Internal Server Error', 'acme certificates unavailable')
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const start = (page - 1) * pageSize
        const items = state.acmeCertificates.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: state.acmeCertificates.length,
          totalPages: Math.max(1, Math.ceil(state.acmeCertificates.length / pageSize)),
        })
      }
      case 'GET /api/v1/acme/options':
        if (state.acmeOptionsDown) return problem(500, 'Internal Server Error', 'acme options unavailable')
        return json({
          providers: [
            { id: 'http-01', label: 'HTTP-01' },
            { id: 'dns-01', label: 'DNS-01' },
          ],
          defaultProvider: 'http-01',
          defaultEmail: 'ops@example.test',
          allowedDomainSuffixes: [],
          cloudflareConfigured: false,
          route53Configured: false,
        })
      case 'POST /api/v1/acme/certificates': {
        const created = body as { domain: string; email: string; provider?: string; autoRenew: boolean }
        const cert: FakeAcmeCertificate = {
          id: nextAcmeCertId++,
          domain: created.domain,
          email: created.email,
          provider: created.provider || 'http-01',
          status: 'pending',
          autoRenew: created.autoRenew,
          expiryStatus: 'ok',
        }
        state.acmeCertificates.push(cert)
        return json(cert, 201)
      }
      case 'GET /api/v1/history': {
        if (state.historyDown) return problem(500, 'Internal Server Error', 'history unavailable')
        const actions = url.searchParams.getAll('action').filter((a) => a !== '')
        const cert = url.searchParams.get('cert') ?? ''
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const filtered = state.history.filter(
          (e) => (actions.length === 0 || actions.includes(e.action)) && (!cert || e.certName === cert),
        )
        const start = (page - 1) * pageSize
        const items = filtered.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: filtered.length,
          totalPages: Math.max(1, Math.ceil(filtered.length / pageSize)),
        })
      }
      case 'GET /api/v1/provisioners':
        if (state.provisionersDown) return problem(500, 'Internal Server Error', 'provisioners unavailable')
        return json(state.provisioners)
      case 'GET /api/v1/acme/settings':
        if (state.acmeSettingsDown) return problem(500, 'Internal Server Error', 'ACME settings unavailable')
        return json(state.acmeSettings)
      case 'PATCH /api/v1/acme/settings': {
        if (state.acmeSettingsDown) return problem(500, 'Internal Server Error', 'ACME settings unavailable')
        const patch = body as Partial<FakeAcmeSettings> & { cfToken?: string; r53SecretKey?: string }
        // Merge-style: a field absent from the patch leaves state untouched,
        // including cfToken/r53SecretKey, which this fake never stores or
        // echoes back (writeOnly, 5.8).
        state.acmeSettings = { ...state.acmeSettings, ...patch }
        return json(state.acmeSettings)
      }
      case 'GET /api/v1/profile': {
        if (state.profileDown) return problem(500, 'Internal Server Error', 'profile unavailable')
        return json(state.user)
      }
      case 'PATCH /api/v1/profile': {
        if (state.profileDown) return problem(500, 'Internal Server Error', 'profile unavailable')
        const patch = body as Partial<Pick<FakeUser, 'displayName' | 'email'>>
        state.user = { ...state.user, ...patch }
        return json(state.user)
      }
      case 'PATCH /api/v1/profile/preferences': {
        if (state.profileDown) return problem(500, 'Internal Server Error', 'profile unavailable')
        const patch = body as Partial<Pick<FakeUser, 'theme'>>
        state.user = { ...state.user, ...patch }
        return json(state.user)
      }
      case 'POST /api/v1/profile/password': {
        const creds = body as { currentPassword: string; newPassword: string }
        if (state.changePasswordFails || creds.currentPassword !== state.profilePassword) {
          return problem(
            401,
            'Unauthorized',
            'current password is incorrect',
            'https://certharbor/errors/invalid-credentials',
          )
        }
        state.profilePassword = creds.newPassword
        return new Response(null, { status: 204 })
      }
      case 'GET /api/v1/acme/events': {
        if (state.acmeEventsDown) return problem(500, 'Internal Server Error', 'ACME events unavailable')
        const domain = url.searchParams.get('domain') ?? ''
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const filtered = state.acmeEvents.filter((e) => !domain || e.domain === domain)
        const start = (page - 1) * pageSize
        const items = filtered.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: filtered.length,
          totalPages: Math.max(1, Math.ceil(filtered.length / pageSize)),
        })
      }
      case 'GET /api/v1/security/events': {
        if (state.securityEventsDown)
          return problem(500, 'Internal Server Error', 'security events unavailable')
        const q = (url.searchParams.get('q') ?? '').toLowerCase()
        const outcomeFilter = url.searchParams.get('outcome') ?? ''
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const filtered = state.securityEvents.filter(
          (e) =>
            (!q || e.username.toLowerCase().includes(q) || e.ip.toLowerCase().includes(q)) &&
            (!outcomeFilter || e.outcome === outcomeFilter),
        )
        const start = (page - 1) * pageSize
        const items = filtered.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: filtered.length,
          totalPages: Math.max(1, Math.ceil(filtered.length / pageSize)),
        })
      }
      case 'GET /api/v1/audit-events': {
        if (state.auditEventsDown) return problem(500, 'Internal Server Error', 'audit events unavailable')
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const start = (page - 1) * pageSize
        const items = state.auditEvents.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: state.auditEvents.length,
          totalPages: Math.max(1, Math.ceil(state.auditEvents.length / pageSize)),
        })
      }
      case 'GET /api/v1/dashboard': {
        if (state.dashboardDown) return problem(500, 'Internal Server Error', 'dashboard unavailable')
        const byStatus = { ok: 0, warning: 0, expired: 0 } as Record<string, number>
        for (const c of state.certificates) byStatus[c.expiryStatus] = (byStatus[c.expiryStatus] ?? 0) + 1
        return json({
          certificates: {
            total: state.certificates.length,
            byStatus,
            expiringSoon: byStatus.warning ?? 0,
          },
          ca: {
            subject: 'CN=Fake Root CA',
            fingerprintSha256: 'ff:ee:dd',
            notBefore: '2026-01-01T00:00:00Z',
            notAfter: '2036-01-01T00:00:00Z',
            reachable: true,
          },
        })
      }
      case 'GET /api/v1/admin/notifications':
        return json(readableNotifications())
      case 'PATCH /api/v1/admin/notifications': {
        if (state.notificationsPatchErrors) {
          return json(
            {
              status: 422,
              title: 'Unprocessable Entity',
              detail: 'validation failed',
              type: 'validation',
              errors: state.notificationsPatchErrors,
            },
            422,
            'application/problem+json',
          )
        }
        // Merge-style, as the backend: absent fields keep their stored value.
        state.notifications = { ...state.notifications, ...(body as Partial<FakeNotifications>) }
        return json(readableNotifications())
      }
      case 'POST /api/v1/admin/notifications/test':
        return json({ ok: true })
      case 'GET /api/v1/admin/backups':
        return json(state.backups)
      case 'POST /api/v1/admin/backups': {
        const id = `bk-${state.backups.length + 1}`
        const backup = {
          id,
          createdAt: '2026-01-02T00:00:00Z',
          sizeBytes: 5 * 1024 * 1024,
          downloadUrl: `/api/v1/admin/backups/${id}/download`,
        }
        state.backups = [backup, ...state.backups]
        return json(backup, 201)
      }
      case 'GET /api/v1/admin/about': {
        if (state.adminAboutDown) return problem(500, 'Internal Server Error', 'about unavailable')
        return json({
          system: state.adminAbout.system,
          checks: state.adminAbout.checks,
          summary: healthSummary(state.adminAbout.checks),
        })
      }
      case 'GET /api/v1/admin/integrity': {
        if (state.adminIntegrityDown) return problem(500, 'Internal Server Error', 'integrity unavailable')
        return json({
          checks: state.adminIntegrity,
          summary: healthSummary(state.adminIntegrity),
        })
      }
      case 'GET /api/v1/admin/console/commands': {
        if (state.adminConsoleCommandsDown)
          return problem(500, 'Internal Server Error', 'console commands unavailable')
        return json(state.adminConsoleCommands)
      }
      case 'POST /api/v1/admin/console/run': {
        const { commandId } = body as { commandId: string }
        const cmd = state.adminConsoleCommands.find((c) => c.id === commandId)
        if (state.adminConsoleRunFails || !cmd) {
          return problem(
            422,
            'Unprocessable Entity',
            'unknown command_id: only allowlisted commands may be run',
            'validation',
          )
        }
        return json({
          commandLine: cmd.id,
          output: `${cmd.label}: ok`,
          exitCode: 0,
          duration: '12ms',
          timedOut: false,
          truncated: false,
          success: true,
        })
      }
      case 'POST /api/v1/certificates/import/paths': {
        const items = body as { name: string; domain: string; certPath: string }[]
        if (state.importPathsError) {
          const error = state.importPathsError
          return json({ results: items.map((i) => ({ ref: i.name, status: 'error' as const, error })) })
        }
        return json({ results: items.map((i) => ({ ref: i.name, status: 'ok' as const })) })
      }
      case 'GET /api/v1/users': {
        if (state.usersDown) return problem(500, 'Internal Server Error', 'users unavailable')
        const q = (url.searchParams.get('q') ?? '').toLowerCase()
        const page = Number(url.searchParams.get('page') ?? '1')
        const pageSize = Number(url.searchParams.get('pageSize') ?? '25')
        const filtered = state.users.filter((u) => !q || u.username.toLowerCase().includes(q))
        const start = (page - 1) * pageSize
        const items = filtered.slice(start, start + pageSize)
        return json({
          items,
          page,
          pageSize,
          total: filtered.length,
          totalPages: Math.max(1, Math.ceil(filtered.length / pageSize)),
        })
      }
      case 'POST /api/v1/users': {
        const created = body as { username: string; password: string; role: string }
        const user: FakeManagedUser = {
          id: nextUserId++,
          username: created.username,
          role: created.role,
          isActive: true,
          createdAt: new Date().toISOString(),
          failCount24h: 0,
        }
        state.users.push(user)
        return json(user, 201)
      }
      case 'GET /api/v1/temporary-users':
        if (state.tempUsersDown) return problem(500, 'Internal Server Error', 'temporary users unavailable')
        return json(state.tempUsers)
      case 'POST /api/v1/temporary-users': {
        const created = body as { role: string; note?: string; expiresAt: string }
        const username = `temp-${nextTempUserId}`
        const tempUser: FakeTempUser = {
          id: nextTempUserId++,
          username,
          role: created.role,
          note: created.note,
          createdAt: new Date().toISOString(),
          expiresAt: created.expiresAt,
          status: 'active',
        }
        state.tempUsers.push(tempUser)
        return json({ ...tempUser, passphrase: 'fake-one-time-passphrase' }, 201)
      }
      case 'GET /api/v1/profile/mfa':
        return json({ enabled: state.mfaEnabled, pendingEnrollment: state.mfaPendingEnrollment })
      case 'POST /api/v1/profile/mfa/enrollment':
        state.mfaPendingEnrollment = true
        return json({ manualEntryKey: state.mfaSecret }, 201)
      case 'GET /api/v1/profile/mfa/enrollment/qr':
        if (!state.mfaPendingEnrollment)
          return problem(422, 'Unprocessable Entity', 'no enrollment is pending')
        return new Response('fake-qr-png-bytes', { status: 200, headers: { 'Content-Type': 'image/png' } })
      case 'POST /api/v1/profile/mfa/enrollment/confirm': {
        const { code } = body as { code: string }
        if (!state.mfaPendingEnrollment)
          return problem(422, 'Unprocessable Entity', 'no enrollment is pending')
        if (code !== state.mfaConfirmCode) return problem(422, 'Unprocessable Entity', 'invalid code')
        state.mfaEnabled = true
        state.mfaPendingEnrollment = false
        return json({ recoveryCodes: state.mfaRecoveryCodes })
      }
      case 'POST /api/v1/profile/mfa/disable': {
        const { currentPassword, code } = body as { currentPassword: string; code: string }
        if (currentPassword !== state.password) return problem(401, 'Unauthorized', 'Invalid credentials.')
        if (code !== state.mfaConfirmCode) return problem(422, 'Unprocessable Entity', 'invalid code')
        state.mfaEnabled = false
        return new Response(null, { status: 204 })
      }
      case 'POST /api/v1/certificates/import/upload': {
        const form = await request.formData()
        const name = String(form.get('name') ?? 'uploaded')
        const domain = String(form.get('domain') ?? '')
        const cert: FakeCertificate = {
          id: nextCertId++,
          name,
          domain,
          status: 'active',
          keyType: 'EC:P-256',
          serial: 'UPLOAD:SERIAL',
          expiryStatus: 'ok',
          issuedAt: new Date().toISOString(),
          expiresAt: new Date().toISOString(),
        }
        state.certificates.push(cert)
        return json(cert, 201)
      }
      case 'POST /api/v1/password-reset/requests': {
        if (state.requestPasswordResetDown)
          return problem(500, 'Internal Server Error', 'password reset unavailable')
        // Always 202, regardless of body.email: no-enumeration (5.9).
        return new Response(null, { status: 202 })
      }
      case 'POST /api/v1/password-reset/validate': {
        const { token } = body as { token: string }
        if (token !== state.resetToken || state.resetTokenConsumed) {
          return problem(
            422,
            'Unprocessable Entity',
            'This reset link is invalid or has expired. Please request a new one.',
            'https://certharbor/errors/password-reset-token-invalid',
          )
        }
        // Validating never consumes the token.
        return new Response(null, { status: 204 })
      }
      case 'POST /api/v1/password-reset/confirm': {
        const { token, newPassword } = body as { token: string; newPassword: string }
        if (token !== state.resetToken || state.resetTokenConsumed) {
          return problem(
            422,
            'Unprocessable Entity',
            'This reset link is invalid or has expired. Please request a new one.',
            'https://certharbor/errors/password-reset-token-invalid',
          )
        }
        if (newPassword.length < 8) {
          return problem(
            422,
            'Unprocessable Entity',
            'newPassword: must be at least 8 characters',
            'validation',
          )
        }
        state.resetTokenConsumed = true
        state.password = newPassword
        return new Response(null, { status: 204 })
      }
      default:
        break
    }

    const ipBlockMatch = /^\/api\/v1\/security\/ip-blocks\/(.+)$/.exec(url.pathname)
    if (ipBlockMatch && method === 'DELETE') {
      // url.pathname is already decoded, so '::1' round-trips as '::1' here,
      // not '%3A%3A1' -- the encoding only matters on the wire, which is
      // exactly what the generated client is trusted to get right; this fake
      // only needs to accept whatever the real server would.
      const ip = decodeURIComponent(ipBlockMatch[1]!)
      state.securityEvents = state.securityEvents.filter((e) => e.ip !== ip)
      return new Response(null, { status: 204 })
    }

    const tempUserMatch = /^\/api\/v1\/temporary-users\/(\d+)$/.exec(url.pathname)
    if (tempUserMatch && method === 'DELETE') {
      const id = Number(tempUserMatch[1])
      if (!state.tempUsers.some((u) => u.id === id))
        return problem(404, 'Not Found', 'no such temporary user')
      state.tempUsers = state.tempUsers.filter((u) => u.id !== id)
      return new Response(null, { status: 204 })
    }

    const userMatch = /^\/api\/v1\/users\/(\d+)(\/password-reset)?$/.exec(url.pathname)
    if (userMatch) {
      const id = Number(userMatch[1])
      const action = userMatch[2]
      const user = state.users.find((u) => u.id === id)
      if (!user) return problem(404, 'Not Found', 'user not found')
      if (method === 'GET' && !action) {
        return json({
          ...user,
          email: `${user.username}@example.test`,
          displayName: `${user.username} display`,
          theme: 'dark',
          totpEnabled: false,
          ipBlocked: false,
        })
      }
      if (method === 'PATCH' && !action) {
        const patch = body as { role?: string; isActive?: boolean }
        if (patch.role !== undefined) user.role = patch.role
        if (patch.isActive !== undefined) user.isActive = patch.isActive
        return json(user)
      }
      if (method === 'DELETE' && !action) {
        state.users = state.users.filter((u) => u.id !== id)
        return new Response(null, { status: 204 })
      }
      if (method === 'POST' && action === '/password-reset') {
        return json(user)
      }
    }

    const idMatch = /^\/api\/v1\/certificates\/(\d+)(\/(certificate|key|renew|revoke))?$/.exec(url.pathname)
    if (idMatch) {
      const id = Number(idMatch[1])
      const action = idMatch[3]
      const cert = state.certificates.find((c) => c.id === id)
      if (!cert) return problem(404, 'Not Found', 'no such certificate')
      if (method === 'GET' && !action) {
        return json({
          daysLeft: 300,
          dnsNames: [cert.domain],
          extKeyUsage: ['serverAuth'],
          fingerprintSha1: 'sha1:fake',
          fingerprintSha256: 'sha256:fake',
          ipAddresses: [],
          issuer: 'CN=Fake Root CA',
          keyUsage: ['digitalSignature'],
          notAfter: cert.expiresAt,
          notBefore: cert.issuedAt,
          publicKey: 'fake-public-key',
          serialHex: cert.serial,
          signatureAlgorithm: 'ECDSA-SHA256',
          subject: `CN=${cert.domain}`,
          validations: [{ name: 'chain', status: 'ok', detail: 'Chain verifies.' }],
        })
      }
      if (method === 'GET' && (action === 'certificate' || action === 'key')) {
        return new Response('fake-pem-bytes', {
          status: 200,
          headers: { 'Content-Type': 'application/x-pem-file' },
        })
      }
      if (method === 'POST' && action === 'renew') {
        cert.issuedAt = new Date().toISOString()
        return json(cert)
      }
      if (method === 'POST' && action === 'revoke') {
        cert.status = 'revoked'
        return json(cert)
      }
    }

    const acmeMatch = /^\/api\/v1\/acme\/certificates\/(\d+)(\/(certificate|key|renew))?$/.exec(url.pathname)
    if (acmeMatch) {
      const id = Number(acmeMatch[1])
      const action = acmeMatch[3]
      const cert = state.acmeCertificates.find((c) => c.id === id)
      if (!cert) return problem(404, 'Not Found', 'no ACME certificate with that id')
      if (method === 'GET' && (action === 'certificate' || action === 'key')) {
        return new Response('fake-pem-bytes', {
          status: 200,
          headers: { 'Content-Type': 'application/x-pem-file' },
        })
      }
      if (method === 'POST' && action === 'renew') {
        cert.issuedAt = new Date().toISOString()
        return json(cert)
      }
      if (method === 'PATCH' && !action) {
        const patch = body as { autoRenew?: boolean }
        if (patch.autoRenew !== undefined) cert.autoRenew = patch.autoRenew
        return json(cert)
      }
      if (method === 'DELETE' && !action) {
        state.acmeCertificates = state.acmeCertificates.filter((c) => c.id !== id)
        return new Response(null, { status: 204 })
      }
    }

    return problem(404, 'Not Found', 'no operation matches this path')
  }

  client.setConfig({ baseUrl: 'http://localhost', fetch: handler })
  return {
    state,
    calls,
    // Answer one operation with a problem+json error (default 500).
    failWith(operation: OperationKey, status = 500, detail = 'forced failure') {
      operationOverrides.set(operation, () => problem(status, 'Error', detail))
    },
    // Answer one operation as the backend does for a caller below the required role.
    forbid(operation: OperationKey) {
      operationOverrides.set(operation, () =>
        problem(403, 'Forbidden', 'insufficient role', 'https://certharbor/errors/forbidden'),
      )
    },
    // Answer one operation with an empty collection: a paginated envelope, or
    // a bare array for the endpoints that return one.
    respondEmpty(operation: OperationKey, shape: 'page' | 'list' = 'page') {
      operationOverrides.set(operation, () => json(shape === 'page' ? emptyPage() : []))
    },
    // Answer one operation with an arbitrary JSON body, for replies the
    // stateful fake cannot produce (validation errors, odd statuses).
    respondWith(operation: OperationKey, body: unknown, status = 200) {
      operationOverrides.set(operation, () =>
        json(body, status, status >= 400 ? 'application/problem+json' : 'application/json'),
      )
    },
    // Drop every override installed by the helpers above.
    reset() {
      operationOverrides.clear()
    },
  }
}
