import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { expect, test } from "@playwright/test";
import {
  backendAddress,
  captureBeforeRecreate,
  compose,
  composeOrThrow,
  countExact,
  cumulativeLog,
  exec,
  logs,
  resetCertharborVolumes,
  run,
  upStack,
  waitHealthy,
  waitForLogLine,
} from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { probeTLS } from "../../helpers/openssl.js";
import { apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { adminCredentials } from "../../fixtures/test.js";

// Three cases share one CA identity (Section 3.1's teardown table): tearing
// down step-ca-data between them would recompute the fingerprint and defeat
// E2E-BOOT-05's "wrong but well-formed" precondition. Only certharbor-control's own
// volumes are reset between cases.
test.describe.serial("bootstrap: fingerprint scenario", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    await composeOrThrow("down", "-v");
    await composeOrThrow("up", "-d", "--wait", "step-ca");
  });

  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  test("E2E-BOOT-01: stepca mode happy path from empty volumes via CA_FINGERPRINT", async () => {
    test.setTimeout(5 * 60_000);

    const fp = await exec("step-ca", "step", "certificate", "fingerprint", "/home/step/certs/root_ca.crt");
    expect(fp.code, `fingerprint command failed: ${fp.stderr}`).toBe(0);
    const fingerprint = fp.stdout.trim();
    expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);

    setEnvKeys({ UI_TLS_MODE: "stepca", CA_FINGERPRINT: fingerprint, CA_ROOT_CERT_PEM: undefined });
    await upStack();
    await waitHealthy("certharbor-control", 180_000);

    const log = await logs("certharbor-control");
    const iFetching = log.indexOf("fetching root CA certificate via CA_FINGERPRINT");
    const iFetched = log.indexOf("root CA certificate fetched and verified");
    const iIssued = log.indexOf("UI leaf certificate obtained");
    // test/e2e/compose.e2e-fingerprint.yml applied is what makes this line possible at
    // all: under the stock read-only mount, ensureRootCert early-returns and
    // CA_FINGERPRINT is never read.
    expect(iFetching, "missing 'fetching root CA certificate via CA_FINGERPRINT', was test/e2e/compose.e2e-fingerprint.yml applied?").toBeGreaterThanOrEqual(0);
    expect(iFetched, "missing 'root CA certificate fetched and verified'").toBeGreaterThan(iFetching);
    expect(iIssued, "missing 'UI leaf certificate obtained'").toBeGreaterThan(iFetched);

    const rootStat = await exec("certharbor-control", "test", "-s", "/opt/certharbor/data/root_ca.crt");
    expect(rootStat.code, "root cert missing or empty at the writable path").toBe(0);

    const cert = await probeTLS(await backendAddress());
    expect(cert.selfSigned, `issuer ${cert.issuer} should differ from subject ${cert.subject} for a step-ca-issued leaf`).toBe(false);

    const whichStep = await exec("certharbor-control", "which", "step");
    expect(whichStep.code, "the step binary must not be present in the runtime image").not.toBe(0);

    const grep = await run(["grep", "-cE", "(^|[^-[:alnum:]])step +(ca|certificate|version|crypto)([^-[:alnum:]]|$)", "backend/entrypoint.sh"]);
    expect(grep.stdout.trim(), "entrypoint.sh must not still invoke the step CLI").toBe("0");
  });

  test("E2E-BOOT-05: wrong CA_FINGERPRINT exhausts the root fetch and is reported distinctly", async () => {
    test.setTimeout(5 * 60_000);

    await captureBeforeRecreate("certharbor-control");
    await composeOrThrow("down");
    await resetCertharborVolumes();
    await composeOrThrow("up", "-d", "--wait", "step-ca");

    setEnvKeys({ UI_TLS_MODE: "stepca", CA_FINGERPRINT: "0".repeat(64), CA_ROOT_CERT_PEM: undefined });
    await upStack();

    const fetching = await waitForLogLine("certharbor-control", "fetching root CA certificate via CA_FINGERPRINT", { timeoutMs: 90_000 });
    const exhausted = await waitForLogLine(
      "certharbor-control",
      "could not fetch root CA certificate after retries, continuing without it",
      { timeoutMs: 90_000 },
    );
    const gapMs = timestampOf(exhausted).getTime() - timestampOf(fetching).getTime();
    expect(gapMs, `retry loop should span at least 28s, got ${gapMs}ms`).toBeGreaterThanOrEqual(28_000);

    const backend = await backendAddress();
    const [caPs, caHealth, rootStat, ready, login] = await Promise.all([
      compose("ps", "--format", "json", "step-ca"),
      exec("step-ca", "curl", "-sk", "https://localhost:9443/health"),
      exec("certharbor-control", "test", "-e", "/opt/certharbor/data/root_ca.crt"),
      run(["curl", "-sk", `https://${backend}/ready`]),
      run(["curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5", `https://${backend}/api/v1/session`]),
    ]);
    expect(caPs.stdout, "step-ca must stay healthy throughout").toContain('"Health":"healthy"');
    expect(caHealth.stdout.trim(), "step-ca's own /health must answer ok").toBe('{"status":"ok"}');
    expect(rootStat.code, "no root cert should ever have been written on a fingerprint mismatch").not.toBe(0);

    const readyBody = JSON.parse(ready.stdout) as { status: string; ca: string };
    expect(readyBody.ca).toBe("unreachable");
    expect(login.stdout.trim()).toBe("200");
  });

  test("E2E-BOOT-06: CA_ROOT_CERT_PEM inline root provisioning", async () => {
    test.setTimeout(5 * 60_000);

    await captureBeforeRecreate("certharbor-control");
    await composeOrThrow("down");
    await resetCertharborVolumes();
    await composeOrThrow("up", "-d", "--wait", "step-ca");

    const rootPEM = await exec("step-ca", "cat", "/home/step/certs/root_ca.crt");
    expect(rootPEM.code).toBe(0);
    expect(rootPEM.stdout).toContain("BEGIN CERTIFICATE");

    setEnvKeys({ UI_TLS_MODE: "stepca", CA_FINGERPRINT: undefined, CA_ROOT_CERT_PEM: rootPEM.stdout });
    await upStack();
    await waitHealthy("certharbor-control", 180_000);

    const log = await logs("certharbor-control");
    expect(log).toContain("wrote root CA certificate from CA_ROOT_CERT_PEM");
    expect(countExact(log, "fetching root CA certificate via CA_FINGERPRINT")).toBe(0);

    // Positive control: E2E-BOOT-01 produced that line earlier in this same
    // job, under the same override. Without this, a harness wired to always
    // report zero matches would pass the assertion above for the wrong reason.
    const cumulative = await cumulativeLog("certharbor-control");
    expect(countExact(cumulative, "fetching root CA certificate via CA_FINGERPRINT")).toBeGreaterThanOrEqual(1);

    const written = await exec("certharbor-control", "cat", "/opt/certharbor/data/root_ca.crt");
    expect(written.stdout.trim()).toBe(rootPEM.stdout.trim());

    expect(log).toContain("UI leaf certificate obtained");

    // Both leaves chain to the CA, so /ready names them as well as the status.
    const ready = await run(["curl", "-sk", `https://${await backendAddress()}/ready`]);
    expect(JSON.parse(ready.stdout)).toMatchObject({ status: "ready", backendCert: "ok", webCert: "ok" });
  });

  // The override drops /home/step, so the backup has nothing to archive for
  // step-ca-data. Pinned here because the main suite's E2E-BAK-01 runs on the
  // stock mount and cannot see this.
  test("E2E-BOOT-12: backup excludes step-ca-data on the fingerprint stack", async () => {
    test.setTimeout(5 * 60_000);

    const jar = await newJar(`https://${await backendAddress()}`);
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), "e2e-boot12-"));
    try {
      await loginOrThrow(jar, adminCredentials());
      const created = await apiMutation(jar, "POST", "/api/v1/admin/backups");
      expect(created.status(), `create backup: ${await created.text()}`).toBe(201);
      const backup = (await created.json()) as { id: string; downloadUrl: string };

      const res = await jar.get(backup.downloadUrl);
      expect(res.status(), "the download still succeeds without the CA data").toBe(200);
      const bundle = path.join(dir, "backup.tgz");
      await fs.writeFile(bundle, await res.body());

      const listed = await run(["tar", "tzf", bundle], { timeoutMs: 60_000 });
      expect(listed.code, `tar tzf: ${listed.stderr}`).toBe(0);
      const entries = listed.stdout.split("\n").map((l) => l.trim()).filter(Boolean);
      expect(entries).toContain("manifest.json");
      expect(entries, "no step-ca-data archive in the bundle").not.toContain("step-ca-data.tgz");

      const untar = await run(["tar", "xzf", bundle, "-C", dir, "manifest.json"], { timeoutMs: 60_000 });
      expect(untar.code, `tar xzf: ${untar.stderr}`).toBe(0);
      const manifest = JSON.parse(await fs.readFile(path.join(dir, "manifest.json"), "utf8")) as { components: { name: string }[] };
      const names = manifest.components.map((c) => c.name);
      expect(names, "manifest lacks the step-ca-data component").not.toContain("step-ca-data");
      expect(names, "the other components are still backed up").toEqual(expect.arrayContaining(["postgres", "certharbor-data", "certharbor-certs", "certharbor-uploads"]));
    } finally {
      await jar.dispose();
      await fs.rm(dir, { recursive: true, force: true });
    }
  });
});

function timestampOf(line: string): Date {
  const m = /\|\s*(\S+)/.exec(line);
  if (!m || !m[1]) throw new Error(`could not find a docker --timestamps prefix in: ${line}`);
  const d = new Date(m[1]);
  if (Number.isNaN(d.getTime())) throw new Error(`unparseable timestamp ${m[1]} in: ${line}`);
  return d;
}
