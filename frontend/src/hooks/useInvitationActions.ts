/**
 * Resend / revoke flow shared by Team Members (Organisation Admin) and
 * Platform → Organisations (Super Admin), 2026-11-25: one pending action
 * behind a confirmation, the server's record merged into the list, a refresh,
 * toasts, and — in development without SMTP — the new link to copy.
 * Gating and wording come from utils/invitations.ts (unit-tested).
 */
import { useState } from "react";
import type { Invitation, InvitationCreated } from "../services/organization";
import {
  invitationActions, invitationErrorMessage, resendConfirmation, resendSuccessMessage, revokeConfirmation, revokeSuccessMessage,
  type InvitationScope,
} from "../utils/invitations";
import { useAuth } from "./useAuth";
import { useToast } from "./useToast";

export type InvitationAction = "resend" | "revoke";

export interface DevInviteLink {
  email: string;
  url: string;
}

interface Options {
  scope: InvitationScope;
  resend: (id: string) => Promise<InvitationCreated>;
  revoke: (id: string) => Promise<Invitation>;
  /** The server's record after a successful action (merge it into the list). */
  onUpdated: (updated: Invitation) => void;
  /** Called after every attempt, successful or not, to reload the list. */
  onRefresh: () => void;
  /** Optional: the full resend result (e.g. to keep a development link per row). */
  onResent?: (created: InvitationCreated) => void;
}

export function useInvitationActions<I extends Invitation & { organization_name?: string }>({ scope, resend, revoke, onUpdated, onRefresh, onResent }: Options) {
  const { user } = useAuth();
  const currentRole = user?.role ?? null;
  const toast = useToast();
  const [pending, setPending] = useState<{ invitation: I; action: InvitationAction } | null>(null);
  const [busy, setBusy] = useState(false);
  const [devLink, setDevLink] = useState<DevInviteLink | null>(null);

  const request = (invitation: I, action: InvitationAction) => {
    // The table only offers allowed actions; this keeps any other caller honest too.
    if (!invitationActions(invitation, currentRole, scope)[action]) return;
    setPending({ invitation, action });
  };

  const confirm = async () => {
    if (!pending) return;
    const { invitation, action } = pending;
    setBusy(true);
    try {
      if (action === "resend") {
        const created = await resend(invitation.id);
        onUpdated(created.invitation);
        onResent?.(created);
        setDevLink(created.dev_invite_url ? { email: created.invitation.email, url: created.dev_invite_url } : null);
        const msg = resendSuccessMessage(created);
        toast[msg.kind](msg.title, msg.detail);
      } else {
        const updated = await revoke(invitation.id);
        onUpdated(updated);
        if (devLink?.email === updated.email) setDevLink(null);
        const msg = revokeSuccessMessage(updated);
        toast[msg.kind](msg.title, msg.detail);
      }
    } catch (err) {
      toast.error(action === "resend" ? "Invitation not resent" : "Invitation not revoked", invitationErrorMessage(err, action));
    } finally {
      onRefresh();
      setBusy(false);
      setPending(null);
    }
  };

  const confirmation = pending
    ? (pending.action === "resend" ? resendConfirmation(pending.invitation) : revokeConfirmation(pending.invitation))
    : null;

  return {
    currentRole, scope, busy, pending, confirmation, request, confirm,
    cancel: () => setPending(null),
    devLink, dismissDevLink: () => setDevLink(null),
  };
}

export type InvitationActionsState<I extends Invitation = Invitation> = ReturnType<typeof useInvitationActions<I>>;
