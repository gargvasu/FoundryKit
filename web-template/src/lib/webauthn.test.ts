import { describe, expect, it } from 'vitest'
import { b64urlToBuffer, bufferToB64url } from './base64url.ts'
import {
  prepareCreationOptions,
  prepareRequestOptions,
  serializeAuthentication,
  serializeRegistration,
} from './webauthn.ts'

const bytes = (b: ArrayBuffer | ArrayBufferView) =>
  Array.from(
    b instanceof ArrayBuffer ? new Uint8Array(b) : new Uint8Array(b.buffer),
  )

describe('base64url', () => {
  it('round-trips bytes without padding or +/ characters', () => {
    const src = new Uint8Array([251, 255, 254, 0, 1, 2, 250])
    const enc = bufferToB64url(src)
    expect(enc).not.toMatch(/[+/=]/)
    expect(enc).toBe('-__-AAEC-g')
    expect(bytes(b64urlToBuffer(enc))).toEqual(Array.from(src))
  })

  it('handles the empty buffer', () => {
    expect(bufferToB64url(new ArrayBuffer(0))).toBe('')
    expect(b64urlToBuffer('').byteLength).toBe(0)
  })
})

describe('option preparation', () => {
  it('decodes challenge, user id and credential ids for registration', () => {
    const opts = prepareCreationOptions({
      publicKey: {
        rp: { id: 'example.com', name: 'DayPlan' },
        user: { id: 'AQID', name: 'owner', displayName: 'Owner' },
        challenge: 'BAUG',
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentials: [{ type: 'public-key', id: 'BwgJ' }],
        attestation: 'none',
      },
    })
    expect(bytes(opts.challenge)).toEqual([4, 5, 6])
    expect(bytes(opts.user.id)).toEqual([1, 2, 3])
    expect(
      bytes(opts.excludeCredentials?.[0]?.id ?? new ArrayBuffer(0)),
    ).toEqual([7, 8, 9])
    expect(opts.attestation).toBe('none')
  })

  it('decodes challenge and allowCredentials for login', () => {
    const opts = prepareRequestOptions({
      publicKey: {
        challenge: 'BAUG',
        allowCredentials: [{ type: 'public-key', id: 'AQID' }],
        userVerification: 'preferred',
      },
    })
    expect(bytes(opts.challenge)).toEqual([4, 5, 6])
    expect(bytes(opts.allowCredentials?.[0]?.id ?? new ArrayBuffer(0))).toEqual(
      [1, 2, 3],
    )
    expect(opts.userVerification).toBe('preferred')
  })
})

describe('credential serialization', () => {
  const buf = (...n: number[]) => new Uint8Array(n).buffer

  it('serializes a registration credential', () => {
    const cred = {
      id: 'AQID',
      rawId: buf(1, 2, 3),
      type: 'public-key',
      response: { attestationObject: buf(9), clientDataJSON: buf(8) },
    } as unknown as PublicKeyCredential
    expect(serializeRegistration(cred)).toEqual({
      id: 'AQID',
      rawId: 'AQID',
      type: 'public-key',
      response: { attestationObject: 'CQ', clientDataJSON: 'CA' },
      extensions: {},
    })
  })

  it('serializes an assertion and omits an empty userHandle', () => {
    const base = {
      id: 'AQID',
      rawId: buf(1, 2, 3),
      type: 'public-key',
    }
    const make = (userHandle: ArrayBuffer | null) =>
      ({
        ...base,
        response: {
          authenticatorData: buf(1),
          clientDataJSON: buf(2),
          signature: buf(3),
          userHandle,
        },
      }) as unknown as PublicKeyCredential
    expect(serializeAuthentication(make(null)).response).toEqual({
      authenticatorData: 'AQ',
      clientDataJSON: 'Ag',
      signature: 'Aw',
    })
    expect(serializeAuthentication(make(buf(4))).response.userHandle).toBe('BA')
  })
})
