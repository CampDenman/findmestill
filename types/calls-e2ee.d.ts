export const callProfile: "findmestill-call-v0.1";
export const allowedCallKinds: readonly ["call-invite", "call-rekey", "call-end"];
export const maxCallGeneration: number;

export type CallControlKind = "call-invite" | "call-rekey" | "call-end";

export interface SignedCallControl {
  v: "findmestill-call-v0.1";
  threadId: string;
  kind: CallControlKind;
  room: string;
  generation: number;
  mediaKey: string | null;
  issuedAt: number;
  senderKey: string;
  sig: string;
}

export interface VerifiedCallControl {
  v: "findmestill-call-v0.1";
  threadId: string;
  kind: CallControlKind;
  room: string;
  generation: number;
  mediaKey: string | null;
  issuedAt: number;
  senderKey: string;
}

export class CallE2eeError extends Error {
  readonly code: string;
  constructor(code: string, message?: string);
}

export function generateCallMediaKey(): string;
export function createOpaqueCallRoom(): string;
export function createOpaqueCallSeat(): string;
export function validateOpaqueCallRoom(room: string): string;
export function validateOpaqueCallSeat(seat: string): string;
export function deriveCallGenerationKey(rootMediaKeyB64Url: string, generation: number): Promise<Uint8Array>;

export function signCallControl(input: {
  signingPrivateKey: CryptoKey;
  senderKey: string;
  threadId: string;
  kind: CallControlKind;
  room: string;
  generation: number;
  mediaKey?: string | null;
  issuedAt?: number;
}): Promise<SignedCallControl>;

export function verifyCallControl(
  control: unknown,
  options: {
    expectedThreadId: string;
    expectedSenderKey?: string;
    now?: number;
  },
): Promise<VerifiedCallControl>;
