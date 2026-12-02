import { resolveSessionState } from "../../../../lib/session.ts";

export const runtime = "nodejs";

export async function GET(request: Request): Promise<Response> {
  const state = await resolveSessionState(request);
  if (!state.user) {
    return Response.json({ authenticated: false, mfa_required: false, user: null }, { status: 200 });
  }

  const publicUser = {
    username: state.user.username,
    role: state.user.role,
    email: state.user.email || "",
    name: state.user.name || state.user.username,
    totp_enabled: Boolean(state.user.totpEnabled || state.mfaPending),
  };

  if (state.mfaPending) {
    return Response.json(
      {
        authenticated: false,
        mfa_required: true,
        auth_source: state.authSource,
        user: publicUser,
      },
      { status: 200 },
    );
  }

  return Response.json(
    {
      authenticated: true,
      mfa_required: false,
      auth_source: state.authSource,
      user: publicUser,
    },
    { status: 200 },
  );
}
