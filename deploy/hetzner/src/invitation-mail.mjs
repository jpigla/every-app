import { createHmac } from "node:crypto";
import { INVITE_PATH, inviteCode, inviteEmail } from "./workspace-invites.mjs";

// Same transport as EveryApp's Resend adapter. The operator sets credentials,
// never the tool caller, and the destination is not configurable.
const ENDPOINT = "https://api.resend.com/emails";

export function parseInvitationMail(raw) {
  const values = JSON.parse(raw);
  if (!values || Object.keys(values).length !== 2 ||
      !inviteEmail(values.from) || !/^re_[a-zA-Z0-9_-]{8,240}$/.test(values.apiKey ?? "") ||
      typeof values.apiKey !== "string") {
    throw new Error("Invitation mail needs a verified sender and a Resend API key");
  }
  return { from: values.from, apiKey: values.apiKey };
}

export function createInvitationMailer(settings, portalOrigin, reserve, fetchMail = fetch) {
  const page = new URL(INVITE_PATH, portalOrigin).href;
  return async ({ email, code }) => {
    if (!inviteEmail(email) || !inviteCode.test(code)) return false;
    try {
      const recipientKey = createHmac("sha256", settings.apiKey).update("ard-invitation-mail:" + email.toLowerCase()).digest("hex");
      if (!await reserve(recipientKey)) return false;
      const response = await fetchMail(ENDPOINT, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(5_000),
        headers: { authorization: `Bearer ${settings.apiKey}`, "content-type": "application/json" },
        body: JSON.stringify({
          from: settings.from, to: [email], subject: "Einladung zur ARD SEO-Toolbox",
          text: `Öffne ${page} und gib diesen Einmalcode ein:\n\n${code}\n\nMelde dich anschließend mit der eingeladenen E-Mail-Adresse an.`,
        }),
      });
      // The response can contain external metadata. Do not retain or log it.
      if (response.body) void response.body.cancel().catch(() => {});
      return response.ok;
    } catch { return false; }
  };
}

export async function tryMailInvitation(db, member, invitation, mailer) {
  if (!mailer) return false;
  try {
    const code = await db.invites.rotateCode(member, invitation.id);
    return code ? await mailer({ email: invitation.email, code }) === true : false;
  } catch {
    // The committed invitation remains usable through manual handoff.
    return false;
  }
}
