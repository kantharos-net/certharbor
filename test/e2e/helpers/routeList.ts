import * as fs from "node:fs";
import * as path from "node:path";
import { REPO_ROOT } from "./env.js";

export type RouteRole = "viewer" | "manager" | "admin";

export interface SpaRoute {
  layout: "auth" | "app" | "admin";
  path: string;
  name: string;
  title: string;
  /** Absent means every signed-in role may open the route. */
  requiredRole: RouteRole | undefined;
  /** A concrete address for a path with parameters. */
  smokePath: string;
}

/** frontend/src/routes/routeList.ts, the list the router is built from, read as text so the harness needs no frontend build. */
export function routeList(): SpaRoute[] {
  const src = fs.readFileSync(path.join(REPO_ROOT, "frontend", "src", "routes", "routeList.ts"), "utf8");
  const routes: SpaRoute[] = [];
  for (const call of src.matchAll(/^\s*entry\((.*)\),\s*$/gm)) {
    const args = [...(call[1] ?? "").matchAll(/'([^']*)'|"([^"]*)"|undefined/g)].map((m) => m[1] ?? m[2] ?? "");
    const [layout, routePath, name, title, requiredRole, smoke] = args;
    if (!layout || !routePath || !name) continue;
    routes.push({
      layout: layout as SpaRoute["layout"],
      path: routePath,
      name,
      title: title ?? "",
      requiredRole: (requiredRole || undefined) as RouteRole | undefined,
      smokePath: smoke || routePath,
    });
  }
  if (routes.length <= 20) {
    throw new Error(`routeList.ts parsed into only ${routes.length} routes; the sweep would be vacuous`);
  }
  return routes;
}
