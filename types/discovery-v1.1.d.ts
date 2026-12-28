// SPDX-License-Identifier: Apache-2.0
import type { Ed25519Jwk } from "./discovery.js";

export type DelegationScope = "desk.device" | "move" | "renew" | "transport";
export type GovernanceEventKind = "genesis" | "delegate" | "revoke" | "pq-commit" | "recovery-policy";
export type EndpointKey = "bundle" | "calls" | "mailbox";

export interface DelegateDetails {
  expiresAt: number;
  notBefore: number;
  opKey: string;
  scopes: DelegationScope[];
}

export interface RevokeDetails {
  delegationDigest: string;
}

export interface PqCommitDetails {
  alg: "ML-DSA-65";
  publicKeySha256: string;
}

export interface RecoveryPolicyDetails {
  delaySeconds: number;
  guardians: string[];
  threshold: number;
}

export interface SignGovernanceEventOptions {
  rootPrivateKey: CryptoKey;
  rootPublicJwk: Ed25519Jwk;
  revision: number;
  previousJws?: string | null;
  issuedAt: number;
  kind: GovernanceEventKind;
  details?: Record<string, unknown>;
}

export interface VerifiedGovernanceEvent {
  profile: "findmestill-id-v1";
  identity: string;
  rootPublicKey: Ed25519Jwk;
  revision: number;
  previousDigest: string | null;
  issuedAt: number;
  kind: GovernanceEventKind;
  details: Record<string, unknown>;
  compactJws: string;
  digest: string;
}

export interface ActiveDelegation {
  digest: string;
  opKey: string;
  scopes: DelegationScope[];
  notBefore: number;
  expiresAt: number;
}

export interface VerifiedGovernanceState {
  identity: string;
  rootPublicKey: Ed25519Jwk;
  events: VerifiedGovernanceEvent[];
  head: VerifiedGovernanceEvent;
  activeDelegations: Map<string, ActiveDelegation>;
  revokedDelegations: Set<string>;
  pqCommit: PqCommitDetails | null;
  recoveryPolicy: RecoveryPolicyDetails | null;
}

export interface SignLocatorRecordOptions {
  signingPrivateKey: CryptoKey;
  identity: string;
  delegationDigest?: string | null;
  sequence: number;
  issuedAt: number;
  expiresAt: number;
  primary: string;
  backups?: readonly string[];
  endpoints?: Partial<Record<EndpointKey, string>>;
  previousPrimary?: string | null;
}

export interface VerifiedLocatorRecord {
  profile: "findmestill-loc-v1";
  identity: string;
  delegationDigest: string | null;
  signedByRoot: boolean;
  signerScopes: DelegationScope[];
  sequence: number;
  issuedAt: number;
  expiresAt: number;
  primary: string;
  backups: string[];
  endpoints: Partial<Record<EndpointKey, string>>;
  previousPrimary: string | null;
  compactJws: string;
  digest: string;
}

export interface DiscoveryV11Pin {
  identity: string;
  idHeadJws: string;
  locSequence: number;
  locDigest: string;
  locJws: string;
}

export interface DiscoveryV11Bundle {
  idChain: readonly string[];
  locator: string;
}

export interface SelectedDiscoveryV11 {
  identity: string;
  governance: VerifiedGovernanceState;
  locator: VerifiedLocatorRecord;
  pin: DiscoveryV11Pin;
}

export const governanceProfile: "findmestill-id-v1";
export const locatorProfile: "findmestill-loc-v1";
export const maxDelegationLifetime: number;
export const minRecoveryDelaySeconds: 86400;
export const allowedDelegationScopes: readonly DelegationScope[];
export const allowedEndpointKeys: readonly EndpointKey[];

export function signGovernanceEvent(options: SignGovernanceEventOptions): Promise<string>;
export function verifyGovernanceEvent(
  compactJws: string,
  expectedIdentity: string,
  now?: number,
): Promise<VerifiedGovernanceEvent>;
export function verifyGovernanceChain(
  records: readonly string[],
  expectedIdentity: string,
  now?: number,
): Promise<VerifiedGovernanceState>;
export function signLocatorRecord(options: SignLocatorRecordOptions): Promise<string>;
export function verifyLocatorRecord(
  compactJws: string,
  governanceState: VerifiedGovernanceState,
  now?: number,
  options?: { allowExpired?: boolean },
): Promise<VerifiedLocatorRecord>;
export function selectDiscoveryV11(
  identity: string,
  bundles: readonly DiscoveryV11Bundle[],
  options?: { pin?: Pick<DiscoveryV11Pin, "idHeadJws" | "locJws"> | null; now?: number },
): Promise<SelectedDiscoveryV11>;
