import { fleetBaseUrl, originAllowed, readBoundedJson } from "../../../lib/requestGuard.ts";
import {
  clearAllCachedEmailSessions,
  clearCachedUserSession,
  resolveAuthorizedSession,
} from "../../../lib/session.ts";

export const runtime = "nodejs";
const MAX_BODY_BYTES = 16 * 1024;

function errorResponse(message: string, status: number): Response {
  return Response.json({ error: message }, { status });
}

export async function GET(request: Request): Promise<Response> {
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Login dashboard diperlukan", 401);
  if (user.role !== "admin") {
    return errorResponse("Akses ditolak: Hanya role 'admin' yang dapat mengelola pengguna", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN belum dikonfigurasi", 503);

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/users`, {
      method: "GET",
      headers: { Accept: "application/json", Authorization: `Bearer ${commandToken}` },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    return Response.json(await upstream.json(), { status: upstream.status });
  } catch (err) {
    return errorResponse(`Gagal menghubungi backend fleet: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}

export async function POST(request: Request): Promise<Response> {
  if (!originAllowed(request)) return errorResponse("Origin tidak diizinkan", 403);
  const user = await resolveAuthorizedSession(request);
  if (!user) return errorResponse("Login dashboard diperlukan", 401);
  if (user.role !== "admin") {
    return errorResponse("Akses ditolak: Hanya role 'admin' yang dapat mengelola pengguna", 403);
  }
  const commandToken = process.env.FLEET_COMMAND_TOKEN;
  if (!commandToken) return errorResponse("FLEET_COMMAND_TOKEN belum dikonfigurasi", 503);

  const parsed = await readBoundedJson(request, MAX_BODY_BYTES);
  if (!parsed.ok) return errorResponse(parsed.error, parsed.status);
  if (typeof parsed.data !== "object" || parsed.data === null || Array.isArray(parsed.data)) {
    return errorResponse("Body harus berupa object JSON", 400);
  }

  try {
    const upstream = await fetch(`${fleetBaseUrl()}/api/users`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: `Bearer ${commandToken}`,
      },
      body: JSON.stringify(parsed.data),
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    const resData = await upstream.json();
    if (upstream.ok) {
      const payloadObj = parsed.data as Record<string, unknown>;
      const action = typeof payloadObj.action === "string" ? payloadObj.action : "";
      if (action === "update" || action === "delete" || action === "reset_mfa") {
        const resUser = (resData as { user?: { email?: unknown; username?: unknown } })?.user;
        const targetEmail =
          typeof resUser?.email === "string"
            ? resUser.email
            : typeof payloadObj.email === "string"
              ? payloadObj.email
              : "";
        const targetUsername =
          typeof resUser?.username === "string"
            ? resUser.username
            : typeof payloadObj.username === "string"
              ? payloadObj.username
              : "";
        if (targetEmail || targetUsername) {
          clearCachedUserSession({ email: targetEmail, username: targetUsername });
        } else {
          clearAllCachedEmailSessions();
        }
      }
    }
    return Response.json(resData, { status: upstream.status });
  } catch (err) {
    return errorResponse(`Gagal menghubungi backend fleet: ${err instanceof Error ? err.message : String(err)}`, 502);
  }
}
