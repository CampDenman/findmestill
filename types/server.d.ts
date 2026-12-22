// SPDX-License-Identifier: Apache-2.0
import type { Server as HttpServer } from "node:http";
import type { Server as HttpsServer, ServerOptions as HttpsServerOptions } from "node:https";

export function createSite(root: string): HttpServer;
export function createSite(root: string, tls: HttpsServerOptions): HttpsServer;
