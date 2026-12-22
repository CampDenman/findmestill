// SPDX-License-Identifier: Apache-2.0
export const maxBookBytes: 8388608;
export const maxContacts: 2048;

export type ContactBookErrorCode =
  | "invalid_code"
  | "invalid_book"
  | "book_too_large"
  | "invalid_contact_count"
  | "invalid_contact_entry"
  | "revision_limit_exceeded";

export class ContactBookError extends Error {
  readonly code: ContactBookErrorCode;
  constructor(code: ContactBookErrorCode, message?: string);
}

export type ContactBookRecord = readonly [id: string, jws: string];

export function exportBook(
  records: readonly ContactBookRecord[],
  now?: number,
): Promise<{ readonly file: Uint8Array; readonly code: string }>;

export function importBook(
  file: Uint8Array,
  code: string,
  now?: number,
): Promise<ContactBookRecord[]>;
