/**
 * Hand-written WebAuthn JSON <-> ArrayBuffer conversion for the webauthn-rs wire format
 * (all binary fields are base64url strings).
 */
import { b64urlToBuffer, bufferToB64url } from './base64url.ts'

interface DescriptorJSON {
  type: PublicKeyCredentialType
  id: string
  transports?: AuthenticatorTransport[]
}

export interface CreationOptionsJSON {
  publicKey: {
    rp: PublicKeyCredentialRpEntity
    user: { id: string; name: string; displayName: string }
    challenge: string
    pubKeyCredParams: PublicKeyCredentialParameters[]
    timeout?: number
    excludeCredentials?: DescriptorJSON[] | null
    authenticatorSelection?: AuthenticatorSelectionCriteria | null
    attestation?: AttestationConveyancePreference | null
    extensions?: AuthenticationExtensionsClientInputs | null
    hints?: string[] | null
  }
}

export interface RequestOptionsJSON {
  publicKey: {
    challenge: string
    timeout?: number
    rpId?: string
    allowCredentials?: DescriptorJSON[] | null
    userVerification?: UserVerificationRequirement | null
    extensions?: AuthenticationExtensionsClientInputs | null
    hints?: string[] | null
  }
}

function descriptors(
  list: DescriptorJSON[] | null | undefined,
): PublicKeyCredentialDescriptor[] | undefined {
  return list?.map((d) => ({
    type: d.type,
    id: b64urlToBuffer(d.id),
    ...(d.transports ? { transports: d.transports } : {}),
  }))
}

export function prepareCreationOptions(
  o: CreationOptionsJSON,
): PublicKeyCredentialCreationOptions {
  const {
    challenge,
    user,
    excludeCredentials,
    authenticatorSelection,
    attestation,
    extensions,
    pubKeyCredParams,
    rp,
    timeout,
  } = o.publicKey
  return {
    rp,
    pubKeyCredParams,
    challenge: b64urlToBuffer(challenge),
    user: { ...user, id: b64urlToBuffer(user.id) },
    ...(timeout !== undefined ? { timeout } : {}),
    ...(excludeCredentials
      ? { excludeCredentials: descriptors(excludeCredentials) }
      : {}),
    ...(authenticatorSelection ? { authenticatorSelection } : {}),
    ...(attestation ? { attestation } : {}),
    ...(extensions ? { extensions } : {}),
  }
}

export function prepareRequestOptions(
  o: RequestOptionsJSON,
): PublicKeyCredentialRequestOptions {
  const {
    challenge,
    allowCredentials,
    rpId,
    timeout,
    userVerification,
    extensions,
  } = o.publicKey
  return {
    challenge: b64urlToBuffer(challenge),
    ...(timeout !== undefined ? { timeout } : {}),
    ...(rpId ? { rpId } : {}),
    ...(allowCredentials
      ? { allowCredentials: descriptors(allowCredentials) }
      : {}),
    ...(userVerification ? { userVerification } : {}),
    ...(extensions ? { extensions } : {}),
  }
}

export interface RegistrationCredentialJSON {
  id: string
  rawId: string
  type: string
  response: { attestationObject: string; clientDataJSON: string }
  extensions: Record<string, never>
}

export interface AuthenticationCredentialJSON {
  id: string
  rawId: string
  type: string
  response: {
    authenticatorData: string
    clientDataJSON: string
    signature: string
    userHandle?: string
  }
  extensions: Record<string, never>
}

export function serializeRegistration(
  cred: PublicKeyCredential,
): RegistrationCredentialJSON {
  const r = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    response: {
      attestationObject: bufferToB64url(r.attestationObject),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
    },
    extensions: {},
  }
}

export function serializeAuthentication(
  cred: PublicKeyCredential,
): AuthenticationCredentialJSON {
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: bufferToB64url(cred.rawId),
    type: cred.type,
    response: {
      authenticatorData: bufferToB64url(r.authenticatorData),
      clientDataJSON: bufferToB64url(r.clientDataJSON),
      signature: bufferToB64url(r.signature),
      ...(r.userHandle && r.userHandle.byteLength > 0
        ? { userHandle: bufferToB64url(r.userHandle) }
        : {}),
    },
    extensions: {},
  }
}
