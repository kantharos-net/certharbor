import { expect, test } from "@playwright/test";
import { listAcmCertificates, listAcmTags } from "../../helpers/acm.js";
import { certificateID } from "../../helpers/certs.js";
import { backendAddress } from "../../helpers/compose.js";
import { DLV_CERT, DLV_TARGET, ensureDeliveryStack, importRegistry, recordedArn, registryYaml } from "../../helpers/delivery.js";
import { pollUntil, sleep } from "../../helpers/poll.js";
import { adminCredentials } from "../../fixtures/test.js";
import { apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";

const FINGERPRINT_TAG = "certharbor-delivery:fingerprint";

async function acmCertsForDomain() {
  return (await listAcmCertificates()).filter((c) => c.DomainName === DLV_CERT.domain);
}

test.describe.serial("bootstrap: delivery ACM target", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    test.setTimeout(10 * 60_000);
    await ensureDeliveryStack();
    // Idempotent: the same binding E2E-DLV-02 creates, so this file also passes alone.
    await importRegistry(
      registryYaml(
        [{ name: DLV_TARGET, params: { region: "us-east-1" } }],
        [{ certificate: DLV_CERT.name, target: DLV_TARGET, enabled: true, params: { region: "us-east-1", tags: { managedBy: "e2e" } } }],
      ),
    );
  });

  test("E2E-DLV-03: an unchanged certificate is imported once, and a renewed one re-imports to the same ARN with a new fingerprint tag", async () => {
    test.setTimeout(6 * 60_000);
    const arn = await pollUntil("the first push to record an ARN", () => recordedArn(DLV_TARGET), (v) => v !== "", { timeoutMs: 90_000, intervalMs: 3000 });
    const firstTags = await listAcmTags(arn);
    const firstFingerprint = firstTags[FINGERPRINT_TAG];
    expect(firstFingerprint, "the push tags the certificate with the fingerprint it imported").toMatch(/^[0-9a-f]{64}$/);

    // Three ticks at 5s with nothing changed: the no-op check must hold the push back.
    await sleep(16_000);
    expect(await acmCertsForDomain(), "an unchanged certificate is not imported again").toHaveLength(1);
    expect((await listAcmTags(arn))[FINGERPRINT_TAG]).toBe(firstFingerprint);

    const id = await certificateID(DLV_CERT.name);
    const jar = await newJar(`https://${await backendAddress()}`);
    try {
      await loginOrThrow(jar, adminCredentials());
      const renewed = await apiMutation(jar, "POST", `/api/v1/certificates/${id}/renew`);
      expect(renewed.status(), `renew ${DLV_CERT.name}: ${await renewed.text()}`).toBe(200);
    } finally {
      await jar.dispose();
    }

    const changed = await pollUntil(
      "the fingerprint tag to follow the renewed certificate",
      async () => (await listAcmTags(arn))[FINGERPRINT_TAG],
      (v) => v !== undefined && v !== firstFingerprint,
      { timeoutMs: 90_000, intervalMs: 3000 },
    );
    expect(changed).toMatch(/^[0-9a-f]{64}$/);
    const after = await acmCertsForDomain();
    expect(after, "a renewal re-imports in place, it does not add a second ACM certificate").toHaveLength(1);
    expect(after[0]!.CertificateArn, "the ARN is stable across the renewal").toBe(arn);
    expect(await recordedArn(DLV_TARGET), "the binding still points at the same ARN").toBe(arn);
  });
});
