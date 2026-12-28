// SPDX-License-Identifier: Apache-2.0
import type { Ed25519Jwk } from "./discovery.js";

export type DeskScope = "desk.message" | "desk.call";

export interface SignDeskDeviceAuthorizationOptions {
  privateKey: CryptoKey;
  publicJwk: Ed25519Jwk;
  deviceId: string;
  memberId: string;
  devicePublicKey: string;
  scopes?: readonly DeskScope[];
  issuedAt: number;
  expiresAt: number;
}

export interface VerifyDeskDeviceAuthorizationOptions {
  expectedRootPublicKeyX?: string;
  requiredScope?: DeskScope;
  allowExpired?: boolean;
}

export interface VerifiedDeskDeviceAuthorization {
  profile: "findmestill-desk-device-v0.1";
  identity: string;
  rootPublicKey: Ed25519Jwk;
  deviceId: string;
  memberId: string;
  devicePublicKey: string;
  scopes: DeskScope[];
  issuedAt: number;
  expiresAt: number;
  compactJws: string;
}

export interface MlsLeafIdentity {
  memberId: string;
  deviceId: string;
}

export const deskDeviceProfile: "findmestill-desk-device-v0.1";
export const maxAuthorizationBytes: 2048;
export const allowedDeskScopes: readonly DeskScope[];
export const envelopeBuckets: readonly [1024, 4096, 16384, 65536];

export function deriveContactId(jwk: Ed25519Jwk): Promise<string>;

export function signDeskDeviceAuthorization(
  options: SignDeskDeviceAuthorizationOptions,
): Promise<string>;

export function verifyDeskDeviceAuthorization(
  compactJws: string,
  expectedIdentity: string,
  now: number,
  options?: VerifyDeskDeviceAuthorizationOptions,
): Promise<VerifiedDeskDeviceAuthorization>;

export function parseMlsLeafIdentity(value: string): MlsLeafIdentity | null;

export function padEnvelopePayload(payload: Uint8Array): Uint8Array;

export function unpadEnvelopePayload(padded: Uint8Array): Uint8Array;
