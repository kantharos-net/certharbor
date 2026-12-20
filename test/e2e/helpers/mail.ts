import { APIRequestContext, request } from "@playwright/test";
import { pollUntil } from "./poll.js";

/**
 * Client for the mailpit catcher in compose.e2e-mail.yml. The harness runs on
 * step-network, so the service name resolves; MAILPIT_API overrides it for a
 * host-side run. SMTP is configured at runtime through PATCH
 * /api/v1/admin/notifications (smtpHost = MAIL_SMTP_HOST), never through env.
 *
 * Mailpit is shared by every mail-consuming test in the oidc-mail leg, so each
 * test calls purgeMailbox() immediately before the step that expects delivery.
 */
export const MAILPIT_API = process.env.MAILPIT_API ?? "http://mailpit:8025";
export const MAIL_SMTP_HOST = process.env.MAIL_SMTP_HOST ?? "mailpit";
export const MAIL_SMTP_PORT = Number(process.env.MAIL_SMTP_PORT ?? "1025");

export interface MailSummary {
  ID: string;
  Subject: string;
  To: { Address: string }[];
}

export interface MailMessage extends MailSummary {
  Text: string;
}

async function api(): Promise<APIRequestContext> {
  return request.newContext({ baseURL: MAILPIT_API });
}

export async function purgeMailbox(): Promise<void> {
  const ctx = await api();
  try {
    const res = await ctx.delete("/api/v1/messages");
    if (res.status() !== 200) throw new Error(`mailpit purge returned ${res.status()}`);
  } finally {
    await ctx.dispose();
  }
}

export async function listMessages(): Promise<MailSummary[]> {
  const ctx = await api();
  try {
    const res = await ctx.get("/api/v1/messages");
    if (res.status() !== 200) throw new Error(`mailpit list returned ${res.status()}`);
    return ((await res.json()) as { messages?: MailSummary[] }).messages ?? [];
  } finally {
    await ctx.dispose();
  }
}

export async function readMessage(id: string): Promise<MailMessage> {
  const ctx = await api();
  try {
    const res = await ctx.get(`/api/v1/message/${id}`);
    if (res.status() !== 200) throw new Error(`mailpit message ${id} returned ${res.status()}`);
    return (await res.json()) as MailMessage;
  } finally {
    await ctx.dispose();
  }
}

/** Waits for at least `count` messages, then returns exactly what is there. */
export async function waitForMessages(count: number, timeoutMs = 20_000): Promise<MailSummary[]> {
  return pollUntil("mail delivery", listMessages, (m) => m.length >= count, { timeoutMs, intervalMs: 500 });
}

/** The reset token from the link in a message body, or undefined. */
export function resetTokenFrom(text: string): string | undefined {
  const m = /\/reset-password\?token=([^\s&]+)/.exec(text);
  return m?.[1] ? decodeURIComponent(m[1]) : undefined;
}
