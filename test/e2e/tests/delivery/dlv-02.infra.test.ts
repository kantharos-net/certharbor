import { expect, test } from "@playwright/test";
import { listAcmCertificates, listAcmTags } from "../../helpers/acm.js";
import { DLV_CERT, DLV_TARGET, ensureDeliveryStack, importRegistry, recordedArn, registryYaml } from "../../helpers/delivery.js";
import { pollUntil } from "../../helpers/poll.js";

test.describe.serial("bootstrap: delivery reconcile loop", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    test.setTimeout(10 * 60_000);
    await ensureDeliveryStack();
  });

  test("E2E-DLV-02: an enabled binding is reconciled into ACM within a tick, with no restart and no manual trigger", async () => {
    test.setTimeout(4 * 60_000);
    // Negative control: before the binding exists, the worker has pushed nothing.
    expect(
      (await listAcmCertificates()).filter((c) => c.DomainName === DLV_CERT.domain),
      "nothing is in ACM before the binding is imported",
    ).toEqual([]);

    await importRegistry(
      registryYaml(
        [{ name: DLV_TARGET, params: { region: "us-east-1" } }],
        [{ certificate: DLV_CERT.name, target: DLV_TARGET, enabled: true, params: { region: "us-east-1", tags: { managedBy: "e2e" } } }],
      ),
    );

    const landed = await pollUntil(
      `${DLV_CERT.domain} to appear in ACM`,
      async () => (await listAcmCertificates()).filter((c) => c.DomainName === DLV_CERT.domain),
      (certs) => certs.length > 0,
      { timeoutMs: 90_000, intervalMs: 3000 },
    );
    expect(landed, "exactly one ACM certificate for the bound domain").toHaveLength(1);

    const arn = await pollUntil("the worker to record the ARN on the binding", () => recordedArn(DLV_TARGET), (v) => v !== "", { timeoutMs: 30_000, intervalMs: 2000 });
    expect(arn, "the ARN recorded for the next reconcile is the one ACM allocated").toBe(landed[0]!.CertificateArn);

    const tags = await listAcmTags(arn);
    expect(tags.managedBy, "binding tags reach ACM").toBe("e2e");
  });
});
