import { containerId, run } from "./compose.js";

/**
 * Client for the moto ACM mock in compose.e2e-delivery.yml. The infra tier runs
 * on the host, and moto publishes no port, so it is reached at its address on
 * step-network, which a Linux host routes to (same approach as backendAddress()).
 *
 * moto answers 500 to a call that carries no `Authorization: AWS4-HMAC-SHA256`
 * header, because it reads the region and access key out of the credential
 * scope. The signature itself is never checked, so a fixed dummy is enough.
 */
const AUTHORIZATION = "AWS4-HMAC-SHA256 Credential=e2e-dummy/20260101/us-east-1/acm/aws4_request, SignedHeaders=host, Signature=0";

export const MOTO_SERVICE = "moto";

export async function motoAddress(): Promise<string> {
  const id = await containerId(MOTO_SERVICE);
  const res = await run(["docker", "inspect", "--format", '{{with index .NetworkSettings.Networks "step-network"}}{{.IPAddress}}{{end}}', id]);
  const ip = res.stdout.trim();
  if (res.code !== 0 || ip === "") throw new Error(`no step-network address for ${MOTO_SERVICE} (${id}): ${res.stderr}`);
  return `${ip}:5000`;
}

async function acmCall<T>(action: string, body: Record<string, unknown>): Promise<T> {
  const res = await fetch(`http://${await motoAddress()}/`, {
    method: "POST",
    headers: {
      "Content-Type": "application/x-amz-json-1.1",
      "X-Amz-Target": `CertificateManager.${action}`,
      Authorization: AUTHORIZATION,
    },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  if (res.status !== 200) throw new Error(`moto ACM ${action} returned ${res.status}: ${text.slice(0, 400)}`);
  return JSON.parse(text) as T;
}

export interface AcmSummary {
  CertificateArn: string;
  DomainName: string;
}

/** Real ACM lists only RSA_2048 keys unless told otherwise; naming every type keeps the list independent of the key a test issues. */
const ALL_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"];

export async function listAcmCertificates(): Promise<AcmSummary[]> {
  const out = await acmCall<{ CertificateSummaryList?: AcmSummary[] }>("ListCertificates", { Includes: { keyTypes: ALL_KEY_TYPES } });
  return out.CertificateSummaryList ?? [];
}

export async function listAcmTags(arn: string): Promise<Record<string, string>> {
  const out = await acmCall<{ Tags?: { Key: string; Value?: string }[] }>("ListTagsForCertificate", { CertificateArn: arn });
  return Object.fromEntries((out.Tags ?? []).map((t) => [t.Key, t.Value ?? ""]));
}
