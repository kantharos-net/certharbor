import { expect, test } from "@playwright/test";
import { psql } from "../../helpers/compose.js";
import {
  DLV_CERT,
  DLV_ROUNDTRIP_TARGET,
  ensureDeliveryStack,
  exportRegistry,
  importRegistry,
  registryYaml,
} from "../../helpers/delivery.js";

test.describe.serial("bootstrap: delivery registry YAML", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    test.setTimeout(10 * 60_000);
    await ensureDeliveryStack();
  });

  test("E2E-DLV-01: a registry imported from YAML exports back unchanged and never carries a credentials reference", async () => {
    test.setTimeout(3 * 60_000);
    // Disabled, so the reconcile loop never pushes this binding: only the registry round trip is under test.
    const yaml = registryYaml(
      [{ name: DLV_ROUNDTRIP_TARGET, params: { region: "eu-west-1", tags: { managedBy: "certharbor-delivery" } } }],
      [{ certificate: DLV_CERT.name, target: DLV_ROUNDTRIP_TARGET, enabled: false, params: { region: "eu-west-1" } }],
    );

    const first = await importRegistry(yaml);
    expect(first, "a first import creates the target and the binding").toContain("targets: +1 created, 0 updated; bindings: +1 created, 0 updated");

    const rows = await psql(
      `SELECT t.type || '|' || (t.params->>'region') || '|' || b.enabled FROM delivery_targets t JOIN delivery_bindings b ON b.target_id = t.id WHERE t.name = '${DLV_ROUNDTRIP_TARGET}'`,
    );
    expect(rows, "the row holds what the YAML said, params decoded as JSON").toBe("aws-acm|eu-west-1|false");

    const exported = await exportRegistry();
    expect(exported, "the export names the imported target").toContain(DLV_ROUNDTRIP_TARGET);
    expect(exported, "the export names the bound certificate").toContain(DLV_CERT.name);
    expect(exported, "the export carries the not-the-source-of-truth header").toContain("NOT the live source of truth");
    expect(exported, "credential material and its pointer never leave the credential store").not.toMatch(/credentials?_ref/);

    // Importing the export reproduces it exactly: nothing created, everything updated in place.
    const second = await importRegistry(exported);
    expect(second, "re-importing the export changes no row set").toContain("+0 created");
    expect(await exportRegistry(), "export, import, export is a fixed point").toBe(exported);

    // A rejected import leaves the registry alone.
    const before = await psql("SELECT count(*) FROM delivery_bindings");
    const dangling = registryYaml([], [{ certificate: DLV_CERT.name, target: "e2e-no-such-target", enabled: true }]);
    await expect(importRegistry(dangling)).rejects.toThrow(/unknown target/);
    expect(await psql("SELECT count(*) FROM delivery_bindings"), "the rejected import left the bindings alone").toBe(before);
  });
});
