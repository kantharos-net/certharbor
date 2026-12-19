import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Ajv2020 } from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

/**
 * Contract-tier check for live traffic: validates a response body from the
 * real stack against the committed backend/openapi/openapi.json, so a handler
 * that drifts from its declared schema fails an e2e test even when the
 * generated client happily parses the payload.
 */
const SPEC_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "../../../backend/openapi/openapi.json");
const SPEC_ID = "certharbor-openapi";

// OpenAPI 3.1 is JSON Schema 2020-12, so Ajv2020 consumes the document as is.
// int64 and binary are OpenAPI format hints Ajv does not know; accept them as
// annotations (the type keyword still enforces integer or string).
const ajv = new Ajv2020({ strict: false, allErrors: true });
addFormats.default(ajv);
ajv.addFormat("int64", true);
ajv.addFormat("binary", true);
ajv.addSchema({ ...(JSON.parse(readFileSync(SPEC_PATH, "utf8")) as object), $id: SPEC_ID });

function pointerToken(s: string): string {
  return s.replace(/~/g, "~0").replace(/\//g, "~1");
}

/**
 * Throws, listing every violation, when `body` does not satisfy the schema the
 * spec declares for `method path` at `status` (falling back to `default`).
 */
export function assertMatchesSpec(method: string, path: string, status: number, body: unknown): void {
  const base = `${SPEC_ID}#/paths/${pointerToken(path)}/${method.toLowerCase()}/responses`;
  const suffix = "content/application~1json/schema";
  const validate = ajv.getSchema(`${base}/${status}/${suffix}`) ?? ajv.getSchema(`${base}/default/${suffix}`);
  if (!validate) {
    throw new Error(`openapi.json declares no JSON response schema for ${method.toUpperCase()} ${path} ${status}`);
  }
  if (!validate(body)) {
    throw new Error(
      `${method.toUpperCase()} ${path} ${status} violates openapi.json:\n` +
        (validate.errors ?? []).map((e) => `  ${e.instancePath || "/"} ${e.message}`).join("\n"),
    );
  }
}
