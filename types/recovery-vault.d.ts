// SPDX-License-Identifier: Apache-2.0
export type HistoryPolicy = "none" | "30d" | "all";

export interface VaultThreadRecord {
  threadId: string;
  identity: string;
  guestWriteCapability?: string;
  guestReadCapability?: string;
  mlsState?: string;
  mlsEpoch?: number;
  excludeHistory?: boolean;
}

export interface VaultHistoryEntry {
  threadId: string;
  seq: number;
  sender: "guest" | "desk";
  body: string;
  createdAt: string;
}

export interface RecoveryVaultPayload {
  v: 1;
  createdAt: number;
  historyPolicy: HistoryPolicy;
  pins: [string, string][];
  threads: VaultThreadRecord[];
  history: VaultHistoryEntry[];
}

export const maxVaultBytes: number;
export const allowedHistoryPolicies: readonly HistoryPolicy[];

export class RecoveryVaultError extends Error {
  readonly code: string;
  constructor(code: string, message?: string);
}

export function derivePrfVaultKey(
  prfOutput: Uint8Array,
  usage: "encrypt" | "decrypt",
): Promise<CryptoKey>;

export function exportRecoveryVault(
  payload: RecoveryVaultPayload,
  options?: { now?: number; prfOutput?: Uint8Array },
): Promise<{ file: Uint8Array; code: string | null }>;

export function importRecoveryVault(
  file: Uint8Array,
  options?: { code?: string; prfOutput?: Uint8Array; now?: number },
): Promise<RecoveryVaultPayload>;
