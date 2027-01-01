import { afterEach, describe, expect, it, vi } from 'vitest'
import { authApi } from './authApi.ts'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('authApi outgoing HTTP URLs', () => {
  it('calls exact /api/v1/auth/* endpoints without duplicate /v1 prefixes', async () => {
    const seen: string[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn((url: string) => {
        seen.push(url)
        return Promise.resolve(new Response('{}', { status: 200 }))
      }),
    )

    await authApi.status()
    await authApi.appleStatus()
    await authApi.appleUnlink()
    await authApi.passkeys()
    await authApi.renamePasskey('pk_1', 'Mac')
    await authApi.revokePasskey('pk_1')
    await authApi.sessions()
    await authApi.revokeSession('sess_1')
    await authApi.apiKeys()
    await authApi.createApiKey('CI', ['read'])
    await authApi.rotateApiKey('ak_1')
    await authApi.revokeApiKey('ak_1')
    await authApi.whoami()
    await authApi.cliList()
    await authApi.getCli('cli_1')
    await authApi.renameCli('cli_1', {
      installation_nickname: 'Mac Mini',
      credential_nickname: 'Personal CLI',
    })
    await authApi.revokeCli('cli_1')
    await authApi.revokeInstallation('inst_1')
    await authApi.lookupDevice('ABCD-1234')
    await authApi.approveDevice('ABCD-1234')
    await authApi.denyDevice('ABCD-1234')
    await authApi.audit(10)
    await authApi.logout()

    expect(seen).toEqual([
      '/api/v1/auth/status',
      '/api/v1/auth/apple/status',
      '/api/v1/auth/apple/unlink',
      '/api/v1/auth/passkeys',
      '/api/v1/auth/passkeys/pk_1',
      '/api/v1/auth/passkeys/pk_1',
      '/api/v1/auth/sessions',
      '/api/v1/auth/sessions/sess_1',
      '/api/v1/auth/api-keys',
      '/api/v1/auth/api-keys',
      '/api/v1/auth/api-keys/ak_1/rotate',
      '/api/v1/auth/api-keys/ak_1',
      '/api/v1/auth/whoami',
      '/api/v1/auth/cli',
      '/api/v1/auth/cli/cli_1',
      '/api/v1/auth/cli/cli_1',
      '/api/v1/auth/cli/cli_1',
      '/api/v1/auth/installations/inst_1',
      '/api/v1/auth/device/lookup?user_code=ABCD-1234',
      '/api/v1/auth/device/approve',
      '/api/v1/auth/device/deny',
      '/api/v1/auth/audit?limit=10',
      '/api/v1/auth/logout',
    ])
    for (const url of seen) {
      expect(url).not.toContain('/v1/v1/')
    }
  })
})
