// SPDX-License-Identifier: Apache-2.0
export const profile: "findmestill-card-v0.1";
export const maxRecords: 64;
export const maxCardBytes: 4090;
export const maxDocumentBytes: 262144;
export const maxLifetime: number;
export const maxClockSkew: 300;

export type DiscoveryErrorCode =
  | "invalid_card"
  | "invalid_id"
  | "invalid_locator"
  | "invalid_clock"
  | "identity_mismatch"
  | "future_card"
  | "invalid_signature"
  | "invalid_chain"
  | "conflicting_cards"
  | "no_verified_card"
  | "expired_card"
  | "unavailable_document"
  | "document_too_large";

export class DiscoveryError extends Error {
  readonly code: DiscoveryErrorCode;
  constructor(code: DiscoveryErrorCode);
}

export interface VerifiedCard {
  readonly id: string;
  readonly key: string;
  readonly revision: number;
  readonly previous: string | null;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly primary: string;
  readonly backups: readonly string[];
  readonly jws: string;
  readonly digest: string;
}

export interface ContactLink {
  readonly id: string;
  readonly locator: string;
}

export interface CheckContactOptions {
  readonly id: string;
  readonly locator?: string;
  readonly pin?: string;
  readonly fetcher?: typeof fetch;
  readonly now?: number;
}

export interface CheckContactResult {
  readonly card: VerifiedCard;
  readonly confirmed: boolean;
}

export function encodeBase64Url(bytes: Uint8Array): string;
export function decodeBase64Url(segment: string, maxLength: number): Uint8Array;
export function validateContactId(id: string): string;
export function validateLocator(value: string): string;
export function parseContactLink(value: string): ContactLink;
export function verifyCard(jws: string, expectedId: string, now?: number): Promise<VerifiedCard>;
export function verifyDocument(records: readonly unknown[], id: string, now?: number): Promise<VerifiedCard[]>;
export function selectCard(
  id: string,
  documents: readonly unknown[],
  options?: { readonly pin?: string; readonly now?: number },
): Promise<VerifiedCard>;
export function readCardDocument(locator: string, fetcher?: typeof fetch): Promise<unknown>;
export function checkContact(options: CheckContactOptions): Promise<CheckContactResult>;
export function resolveContact(options: CheckContactOptions): Promise<VerifiedCard>;
