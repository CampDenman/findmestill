// SPDX-License-Identifier: Apache-2.0
export function publishPage(
  pageUrl: string,
  id: string,
  document: readonly unknown[],
  label?: string,
  now?: number,
  pin?: string,
): Promise<{ readonly html: string; readonly text: string }>;
