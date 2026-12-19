import { getAcmeOptions, getAcmeSettings, listAcmeCertificates, listAcmeEvents, patchAcmeSettings } from "@kantharos-net/certharbor-client";
import { ApiSession, authedClient, newApiClient } from "../../helpers/apiClient.js";
import { FIXTURE_USERS } from "../../fixtures/test.js";
import { expect, test } from "@playwright/test";

// Rewritten from the retired /le HTML routes onto /api/v1/acme/*. Nothing here
// issues: LE_ACME_DIRECTORY_URL defaults to Let's Encrypt production on the base
// stack, so only the read and settings operations run. Issuance lives in the le leg.

let manager: ApiSession;
let viewer: ApiSession;

const EMAIL = "le-e2e@example.test";
const CF_CANARY = "CANARY-cf-token-7f3a91d2";
const R53_CANARY = "CANARY-r53-secret-4be0c8a6";

test.beforeAll(async () => {
  manager = await authedClient(FIXTURE_USERS.manager);
  viewer = await authedClient(FIXTURE_USERS.viewer);
});

test.afterAll(async () => {
  // Leave the shared stack on the default provider for later specs.
  await manager.call(() => patchAcmeSettings({ body: { provider: "http01" } }));
});

test("E2E-LE-01: ACME reads and the settings round trip work for a manager and are closed to others", { tag: "@pr" }, async () => {
  const opts = await manager.call(() => getAcmeOptions({}));
  expect(opts.error, "GET /acme/options").toBeUndefined();
  const ids = (opts.data?.providers ?? []).map((p: { id: string }) => p.id);
  expect(ids, "http01 and cloudflare are offered").toEqual(expect.arrayContaining(["http01", "cloudflare"]));
  expect(opts.data?.defaultProvider, "default provider is a listed one").toBeTruthy();

  const list = await manager.call(() => listAcmeCertificates({}));
  expect(list.error, "GET /acme/certificates").toBeUndefined();
  expect(Array.isArray(list.data?.items), "items is an array").toBe(true);
  expect(list.data?.total, "total matches the empty base stack list").toBe(list.data?.items.length);

  const events = await manager.call(() => listAcmeEvents({ query: { domain: "no-such-domain.e2e.test" } }));
  expect(events.error, "GET /acme/events").toBeUndefined();
  expect(events.data?.items, "an unknown domain filter matches nothing").toHaveLength(0);
  expect(events.data?.total).toBe(0);

  const patched = await manager.call(() => patchAcmeSettings({ body: { email: EMAIL, provider: "http01" } }));
  expect(patched.error, "PATCH /acme/settings").toBeUndefined();
  expect(patched.data?.email).toBe(EMAIL);
  expect(patched.data?.provider).toBe("http01");

  const read = await manager.call(() => getAcmeSettings({}));
  expect(read.data?.email, "email persisted").toBe(EMAIL);
  expect(read.data?.provider, "provider persisted").toBe("http01");
  const optsAfter = await manager.call(() => getAcmeOptions({}));
  expect(optsAfter.data?.defaultEmail, "options reflect the saved email").toBe(EMAIL);

  // Invalid input is a 422, never a 5xx.
  const bad = await manager.call(() => patchAcmeSettings({ body: { provider: "cloudflare" } }));
  expect(bad.response?.status, "cloudflare without a token is rejected").toBe(422);
  const after = await manager.call(() => getAcmeSettings({}));
  expect(after.data?.provider, "a rejected PATCH changes nothing").toBe("http01");

  const viewerRead = await viewer.call(() => getAcmeSettings({}));
  expect(viewerRead.response?.status, "viewer cannot read settings").toBe(403);
  const viewerPatch = await viewer.call(() => patchAcmeSettings({ body: { email: "x@example.test" } }));
  expect(viewerPatch.response?.status, "viewer cannot patch settings").toBe(403);
  const anon = newApiClient();
  const anonList = await anon.call(() => listAcmeCertificates({}));
  expect(anonList.response?.status, "no session, no access").toBe(401);
});

test("E2E-LE-04: DNS provider credentials are never echoed and survive a blank PATCH", { tag: "@pr" }, async () => {
  const set = await manager.call(() =>
    patchAcmeSettings({
      body: {
        email: EMAIL,
        provider: "cloudflare",
        cfToken: CF_CANARY,
        cfZoneId: "zone-e2e-1",
        r53KeyId: "AKIAE2EKEYID",
        r53SecretKey: R53_CANARY,
        r53Region: "eu-west-1",
      },
    }),
  );
  expect(set.error, "PATCH with both secrets").toBeUndefined();
  const patchRaw = JSON.stringify(set.data);
  expect(patchRaw, "positive control: the email is echoed").toContain(EMAIL);
  expect(patchRaw, "positive control: the route53 key id is echoed").toContain("AKIAE2EKEYID");
  expect(patchRaw).not.toContain(CF_CANARY);
  expect(patchRaw).not.toContain(R53_CANARY);

  const get = await manager.call(() => getAcmeSettings({}));
  // The client has already consumed the body; the parsed JSON keeps every field the server sent.
  const getRaw = JSON.stringify(get.data);
  expect(getRaw, "positive control for the search").toContain(EMAIL);
  expect(getRaw).not.toContain(CF_CANARY);
  expect(getRaw).not.toContain(R53_CANARY);
  const keys = Object.keys(get.data ?? {});
  expect(keys, "no secret-bearing property names").not.toContain("cfToken");
  expect(keys).not.toContain("r53SecretKey");

  // Blank (omitted) secrets leave the stored ones in place: switching to route53
  // would be rejected with 422 if the stored secret had been wiped.
  const again = await manager.call(() => patchAcmeSettings({ body: { email: "le-e2e-2@example.test", provider: "route53" } }));
  expect(again.error, "route53 accepted, so the stored secret survived").toBeUndefined();
  expect(again.data?.provider).toBe("route53");
  const cf = await manager.call(() => patchAcmeSettings({ body: { provider: "cloudflare" } }));
  expect(cf.error, "cloudflare accepted, so the stored token survived").toBeUndefined();
  const final = await manager.call(() => getAcmeSettings({}));
  expect(final.data?.email, "the other field changed").toBe("le-e2e-2@example.test");
  expect(JSON.stringify(final.data)).not.toContain(CF_CANARY);
});
