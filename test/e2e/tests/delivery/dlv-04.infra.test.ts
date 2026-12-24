import { expect, test } from "@playwright/test";
import { DLV_CERT, DLV_TARGET, ensureDeliveryStack, importRegistry, recordedArn, registryYaml, workerLogs } from "../../helpers/delivery.js";
import { psqlRows } from "../../helpers/compose.js";
import { pollUntil } from "../../helpers/poll.js";

test.describe.serial("bootstrap: delivery audit and metrics", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    test.setTimeout(10 * 60_000);
    await ensureDeliveryStack();
    await importRegistry(
      registryYaml(
        [{ name: DLV_TARGET, params: { region: "us-east-1" } }],
        [{ certificate: DLV_CERT.name, target: DLV_TARGET, enabled: true, params: { region: "us-east-1", tags: { managedBy: "e2e" } } }],
      ),
    );
  });

  test("E2E-DLV-04: a push writes its audit row and its slog metric lines", async () => {
    test.setTimeout(4 * 60_000);
    await pollUntil("the first push to record an ARN", () => recordedArn(DLV_TARGET), (v) => v !== "", { timeoutMs: 90_000, intervalMs: 3000 });

    // The audit trail is certharbor's own auth_log, written under the worker's actor name.
    const audit = await psqlRows(
      "SELECT success::text || '|' || reason FROM auth_log WHERE username = 'certharbor-delivery' ORDER BY id",
    );
    expect(
      audit.some((r) => r.startsWith("true|delivery push succeeded:") && r.includes(`target=${DLV_TARGET}`) && r.includes(`cert=${DLV_CERT.name}`)),
      `a success audit row names the target and the certificate; rows: ${audit.join(" // ")}`,
    ).toBe(true);
    expect(
      audit.some((r) => r.startsWith("true|delivery registry import applied:")),
      "the YAML import is audited too",
    ).toBe(true);
    // Negative control: nothing in this scenario made a push fail.
    expect(audit.filter((r) => r.startsWith("false|delivery push failed")), "no failed-push audit row on a healthy target").toEqual([]);

    // Metrics are slog lines, not a /metrics endpoint: the worker has no listener to scrape.
    const log = await workerLogs();
    const metricLines = log.split("\n").filter((l) => l.includes("delivery_metric"));
    expect(
      metricLines.some((l) => l.includes("delivery_push_attempts_total") && l.includes("result=success") && l.includes("target_type=aws-acm")),
      `a push-attempt counter line records the success; metric lines: ${metricLines.slice(0, 6).join(" // ")}`,
    ).toBe(true);
    expect(metricLines.some((l) => l.includes("delivery_days_remaining") && l.includes(`certificate_name=${DLV_CERT.name}`))).toBe(true);
    expect(
      metricLines.some((l) => l.includes("delivery_consecutive_failures") && /value=0\b/.test(l) && l.includes("alert=false")),
      "the failure gauge sits at zero after a success",
    ).toBe(true);
    expect(metricLines.filter((l) => l.includes("result=error")), "no error-result counter on a healthy target").toEqual([]);
  });
});
