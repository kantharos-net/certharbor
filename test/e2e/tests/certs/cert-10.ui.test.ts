import { createCertificate, importCertificateUpload } from "@kantharos-net/certharbor-client";
import { expect, test } from "@playwright/test";
import { ApiSession, authedClient } from "../../helpers/apiClient.js";
import { BASE_URL } from "../../helpers/env.js";
import { selfSignedPair } from "../../helpers/openssl.js";
import { FIXTURE_USERS } from "../../fixtures/test.js";

// buildCertDetail is the only place the application verifies that a leaf chains
// to the CA, that its key matches, and that the domain is in the SAN. The
// foreign certificate is the negative control: without it "ok" proves nothing.

let manager: ApiSession;

test.beforeAll(async () => {
  manager = await authedClient(FIXTURE_USERS.manager);
});

test("E2E-CERT-10: the detail page validates the chain, key pair and name, and fails a foreign certificate", { tag: "@pr" }, async ({ page }) => {
  test.setTimeout(180_000);
  const suffix = Date.now().toString(36);

  const issuedName = `e2e-detail-ca-${suffix}`;
  const issued = await manager.call(() =>
    createCertificate({ body: { name: issuedName, domain: `${issuedName}.example.com`, template: "server", keyType: "EC:P-256", duration: "8760h" } }),
  );
  expect(issued.response?.status, "precondition issuance").toBe(201);

  const foreignName = `e2e-detail-foreign-${suffix}`;
  const { certPem, keyPem } = await selfSignedPair(`${foreignName}.example.com`, 365);
  const foreign = await manager.call(() =>
    importCertificateUpload({
      body: {
        name: foreignName,
        domain: `${foreignName}.example.com`,
        certFile: new File([certPem], "certificate.crt", { type: "application/octet-stream" }),
        keyFile: new File([keyPem], "private.key", { type: "application/octet-stream" }),
      },
    }),
  );
  expect(foreign.response?.status, "precondition import").toBe(201);

  const { username, password } = FIXTURE_USERS.manager;
  await page.goto(`${BASE_URL}/login`);
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: /Sign In/ }).click();
  await expect(page.getByTestId("page-dashboard")).toBeVisible();

  const check = (name: string) => page.getByRole("row").filter({ has: page.getByRole("cell", { name, exact: true }) });

  await page.goto(`${BASE_URL}/certificates/${issued.data!.id}`);
  await expect(page.getByTestId("page-certificate-detail")).toBeVisible();
  await expect(check("Hostname/IP match").locator(".badge")).toHaveText("ok");
  await expect(check("Private key pair")).toContainText("private key matches certificate public key");
  await expect(check("Private key pair").locator(".badge")).toHaveText("ok");
  await expect(check("CA chain")).toContainText("certificate verifies against intermediate/root CA");
  await expect(check("CA chain").locator(".badge")).toHaveText("ok");

  await page.goto(`${BASE_URL}/certificates/${foreign.data!.id}`);
  await expect(page.getByTestId("page-certificate-detail")).toBeVisible();
  await expect(check("CA chain").locator(".badge"), "a certificate from another issuer fails the chain check").toHaveText("err");
  await expect(check("Private key pair").locator(".badge"), "while its own key pair still matches").toHaveText("ok");
});
