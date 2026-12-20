import * as http from "node:http";
import type { AddressInfo } from "node:net";

export interface WebhookEvent {
  type: string;
  severity: string;
  title: string;
  message: string;
  timestamp: string;
  source: string;
  version: string;
  meta?: Record<string, string>;
}

export interface Delivery {
  method: string;
  contentType: string;
  userAgent: string;
  event: WebhookEvent;
}

export interface WebhookReceiver {
  /** URL the backend container dials: the harness joins step-network with this alias. */
  url: string;
  deliveries: Delivery[];
  respondWith(status: number): void;
  close(): Promise<void>;
}

/**
 * Notifications are webhook-only (handlers/notifications.go), so the receiver
 * is an in-process HTTP server in the harness container, reachable from
 * certharbor-control through the harness's `e2e-harness` network alias.
 */
export async function startWebhookReceiver(): Promise<WebhookReceiver> {
  const deliveries: Delivery[] = [];
  let status = 200;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      try {
        deliveries.push({
          method: req.method ?? "",
          contentType: String(req.headers["content-type"] ?? ""),
          userAgent: String(req.headers["user-agent"] ?? ""),
          event: JSON.parse(Buffer.concat(chunks).toString("utf8")) as WebhookEvent,
        });
      } catch {
        res.statusCode = 400;
        res.end();
        return;
      }
      res.statusCode = status;
      res.end();
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "0.0.0.0", resolve));
  const port = (server.address() as AddressInfo).port;
  const host = process.env.E2E_WEBHOOK_HOST ?? "e2e-harness";
  return {
    url: `http://${host}:${port}/hook`,
    deliveries,
    respondWith: (s) => {
      status = s;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
