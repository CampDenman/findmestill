export const ohttpProfile: "findmestill-ohttp-v1";
export const OHTTP_REQUEST_MEDIA_TYPE: "message/ohttp-req";
export const OHTTP_RESPONSE_MEDIA_TYPE: "message/ohttp-res";
export const OHTTP_ALG_P256_HKDF_SHA256_AES256GCM: 1;
export const maxOhttpBytes: number;

export interface OhttpKeyConfig {
  profile: "findmestill-ohttp-v1";
  keyId: number;
  algId: 1;
  publicKey: string;
}

export interface OhttpContext {
  sharedSecret: Uint8Array;
  header: Uint8Array;
  reqNonce: Uint8Array;
}

export interface OhttpInnerRequest {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  path: string;
  headers?: [string, string][] | Record<string, string>;
  body?: Uint8Array | string;
}

export interface OhttpInnerResponse {
  status: number;
  headers?: [string, string][] | Record<string, string>;
  body?: Uint8Array | string;
}

export class OhttpError extends Error {
  readonly code: string;
  constructor(code: string, message?: string);
}

export function generateOhttpGatewayKeyPair(keyId?: number): Promise<{
  keyId: number;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyConfig: OhttpKeyConfig;
}>;

export function exportOhttpKeyConfig(publicKey: CryptoKey, keyId?: number): Promise<OhttpKeyConfig>;
export function validateOhttpKeyConfig(config: unknown): { keyId: number; algId: number; rawPublicKey: Uint8Array };

export function encapsulateOhttpRequest(
  keyConfig: OhttpKeyConfig,
  request: OhttpInnerRequest,
): Promise<{ encapsulatedRequest: Uint8Array; clientContext: OhttpContext }>;

export function decapsulateOhttpRequest(
  gatewayPrivateKey: CryptoKey,
  expectedKeyId: number,
  encapsulatedRequest: Uint8Array,
): Promise<{
  request: { method: string; path: string; headers: [string, string][]; body: Uint8Array };
  serverContext: OhttpContext;
}>;

export function encapsulateOhttpResponse(
  serverContext: OhttpContext,
  response: OhttpInnerResponse,
): Promise<Uint8Array>;

export function decapsulateOhttpResponse(
  clientContext: OhttpContext,
  encapsulatedResponse: Uint8Array,
): Promise<{ status: number; headers: [string, string][]; body: Uint8Array }>;
