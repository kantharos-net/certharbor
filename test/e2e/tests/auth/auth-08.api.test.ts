import { psql } from "../../helpers/compose.js";
import { FLAGS } from "../../helpers/env.js";
import {
  authenticateAtIdP,
  beginOIDCLogin,
  completeCallback,
  mappedGroups,
  oidcLogin,
  tamperedStateCallback,
} from "../../helpers/oidc.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

// Every test on a flagged override stack skips with an explicit reason rather
// than passing silently when the stack is absent (Section 2.7.1).
test.describe("E2E-AUTH-08: OIDC login against a mock IdP", { tag: "@pr" }, () => {
  test.skip(!FLAGS.oidc, "E2E_OIDC_ENABLED is unset: no mock IdP on the network");

  const groups = mappedGroups();

  test("E2E-AUTH-08: a mapped subject completes login and is created with the mapped role", async () => {
    const subject = "oidc-manager";
    const result = await oidcLogin(subject, { groups: [groups.manager], email: `${subject}@example.com` });

    expect(result.status, "a mapped subject completes the round trip").toBe(302);
    expect(result.location, "success lands on / rather than back at /login").toBe("/");

    // The positive control for the step-5 absence assertion below: this run
    // proves UpsertOIDCUser does create a row when the group maps.
    const role = await psql(
      `SELECT role FROM users WHERE username = '${subject}@example.com' AND auth_source = 'oidc'`,
    );
    expect(role, "UpsertOIDCUser created the row with the mapped role").toBe("manager");
  });

  test("E2E-AUTH-08: a tampered state is refused and creates no session", async () => {
    const subject = "oidc-tampered";
    const { ctx, authorizeURL } = await beginOIDCLogin();
    const callback = await authenticateAtIdP(authorizeURL, subject, { groups: [groups.manager] });

    const result = await tamperedStateCallback(ctx, callback);
    expect(result.status).toBe(302);
    expect(result.location, "a state mismatch goes back to /login").toBe("/login?error=auth_failed");

    // The SPA maps the closed error code; the callback never renders a flash.
    const session = await ctx.get("/api/v1/session");
    expect(((await session.json()) as { state: string }).state, "no session exists").toBe("anonymous");
  });

  test("E2E-AUTH-08: an unmapped subject with no default role is denied and creates no user row", async () => {
    const subject = "oidc-unmapped-denied";
    const result = await oidcLogin(subject, { groups: ["a-group-nothing-maps"] });

    expect(result.location, "an unmapped subject is refused").toBe("/login?error=denied");

    // Asserted directly against the table rather than inferred from the
    // redirect: a refusal that still created the row is the regression.
    const count = await psql(`SELECT count(*) FROM users WHERE username LIKE '${subject}%'`);
    expect(count, "a denied subject leaves no users row behind").toBe("0");
  });

  test("E2E-AUTH-08: admin takes precedence when a subject maps to several roles", async () => {
    const subject = "oidc-multi";
    const result = await oidcLogin(subject, {
      groups: [groups.viewer, groups.admin],
      email: `${subject}@example.com`,
    });
    expect(result.location).toBe("/");

    // mapGroupsToRole checks admin first, so the highest mapping wins rather
    // than whichever group happens to come first in the claim.
    const role = await psql(
      `SELECT role FROM users WHERE username = '${subject}@example.com' AND auth_source = 'oidc'`,
    );
    expect(role, "admin outranks the other mappings").toBe("admin");
  });

  test("E2E-AUTH-08: a later login re-synchronises a manually changed role", async ({ admin }) => {
    const subject = "oidc-resync";
    const username = `${subject}@example.com`;

    const first = await oidcLogin(subject, { groups: [groups.manager], email: username });
    expect(first.location).toBe("/");
    expect(await psql(`SELECT role FROM users WHERE username = '${username}'`)).toBe("manager");

    const id = await psql(`SELECT id FROM users WHERE username = '${username}'`);
    const csrf = await admin.csrf("");
    const changed = await admin.send(() =>
      admin.ctx.patch(`/api/v1/users/${id}`, { data: { role: "viewer" }, headers: { "X-CSRF-Token": csrf } }),
    );
    expect(changed.status()).toBe(200);
    expect(await psql(`SELECT role FROM users WHERE username = '${username}'`)).toBe("viewer");

    // OIDC_SYNC_ROLE defaults to true, so the IdP is authoritative and the
    // manual demotion does not survive the next login.
    const second = await oidcLogin(subject, { groups: [groups.manager], email: username });
    expect(second.location).toBe("/");
    expect(
      await psql(`SELECT role FROM users WHERE username = '${username}'`),
      "the mapped role is restored on the next login",
    ).toBe("manager");
  });

  test("E2E-AUTH-08: a subject colliding with a local account is denied and leaves the local row untouched", async ({ admin }) => {
    const username = disposableName("oidc-collide");
    await createUser(admin, username, "Auth08-e2e-Local1!", "viewer");
    const hashBefore = await psql(`SELECT password_hash FROM users WHERE username = '${username}'`);

    const result = await oidcLogin(username, { groups: [groups.admin], preferred_username: username });
    expect(result.location, "a local-account collision is refused as denied").toBe("/login?error=denied");

    expect(await psql(`SELECT role || ':' || auth_source FROM users WHERE username = '${username}'`)).toBe("viewer:local");
    expect(await psql(`SELECT password_hash FROM users WHERE username = '${username}'`)).toBe(hashBefore);
  });

  test("E2E-AUTH-08: a deactivated OIDC account is refused as disabled and gets no session", async () => {
    // Unique per run: the row outlives the test and a rerun would otherwise
    // see it already inactive on the first login.
    const subject = disposableName("oidc-disabled");
    const username = `${subject}@example.com`;
    const first = await oidcLogin(subject, { groups: [groups.viewer], email: username });
    expect(first.location, "the first login provisions the account").toBe("/");

    await psql(`UPDATE users SET is_active = false WHERE username = '${username}'`);
    const second = await oidcLogin(subject, { groups: [groups.viewer], email: username });
    expect(second.location, "an inactive account is refused as disabled").toBe("/login?error=disabled");

    const session = await second.ctx.get("/api/v1/session");
    expect(((await session.json()) as { state: string }).state, "no session exists").toBe("anonymous");
  });

  test("E2E-AUTH-08: a bogus authorization code fails the token exchange as auth_failed", async () => {
    const { ctx, authorizeURL } = await beginOIDCLogin();
    const callback = new URL(await authenticateAtIdP(authorizeURL, "oidc-bogus-code", { groups: [groups.manager] }));
    callback.searchParams.set("code", "not-a-real-code");

    const result = await completeCallback(ctx, callback.toString());
    expect(result.status).toBe(302);
    expect(result.location, "the state is valid, so only the code exchange can fail").toBe("/login?error=auth_failed");

    const session = await ctx.get("/api/v1/session");
    expect(((await session.json()) as { state: string }).state, "no session exists").toBe("anonymous");
    expect(await psql(`SELECT count(*) FROM users WHERE username LIKE 'oidc-bogus-code%'`), "no row was created").toBe("0");
  });
});
