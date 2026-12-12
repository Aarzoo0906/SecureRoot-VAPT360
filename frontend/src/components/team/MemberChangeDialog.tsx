/**
 * Confirmation for a change to an employee's account (2026-11-26): role
 * change (with a stronger confirmation for promotion to Organisation Admin;
 * `confirm_admin: true` is only sent after it is ticked), deactivation and
 * reactivation. PATCH /organization/users/{id} is made by the caller.
 */
import { useState } from "react";
import type { UserRole } from "../../services/auth";
import type { UserAdminUpdate } from "../../services/organization";
import { ROLE_LABELS, roleDescription, roleLabel, TENANT_ROLES } from "../../utils/roles";
import { ADMIN_ACK, displayName, roleChangeBody, roleChangeConfirmation, type TeamRow } from "../../utils/teamMembers";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { FormField, Select } from "../ui/FormField";

export type MemberChange =
  | { kind: "role"; row: TeamRow }
  | { kind: "active"; row: TeamRow; active: boolean };

interface Props {
  change: MemberChange | null;
  busy: boolean;
  onCancel: () => void;
  onConfirm: (body: UserAdminUpdate) => void;
}

const ROLE_OPTIONS = TENANT_ROLES.map((value) => ({ value: value as UserRole, label: ROLE_LABELS[value] }));

export function MemberChangeDialog({ change, busy, onCancel, onConfirm }: Props) {
  const [target, setTarget] = useState<UserRole | "">("");
  const [acknowledged, setAcknowledged] = useState(false);
  const [forKey, setForKey] = useState<string | null>(null);
  const key = change ? `${change.kind}:${change.row.key}` : null;
  if (key !== forKey) {
    setForKey(key);
    setTarget(change?.kind === "role" ? (change.row.role as UserRole) : "");
    setAcknowledged(false);
  }

  if (change?.kind === "active") {
    const name = displayName(change.row);
    return (
      <ConfirmDialog open busy={busy} onCancel={onCancel} onConfirm={() => onConfirm({ is_active: change.active })}
                     tone={change.active ? "default" : "danger"}
                     title={change.active ? "Activate employee?" : "Deactivate employee?"}
                     confirmLabel={change.active ? "Activate" : "Deactivate"}>
        {change.active
          ? <>{name} ({change.row.email}) will be able to sign in again with their previous role and project access.</>
          : <>{name} ({change.row.email}) will be signed out and unable to sign in until reactivated. Their history is kept.</>}
      </ConfirmDialog>
    );
  }

  const row = change?.kind === "role" ? change.row : null;
  const changed = Boolean(row && target && target !== row.role);
  const confirmation = row && target && changed ? roleChangeConfirmation(displayName(row), row.role, target, roleLabel) : null;
  const promotion = confirmation?.promotion ?? false;

  return (
    <ConfirmDialog open={row !== null} busy={busy} onCancel={onCancel}
                   onConfirm={() => { if (target) onConfirm(roleChangeBody(target, acknowledged)); }}
                   title={confirmation?.title ?? "Change role?"} confirmLabel={confirmation?.confirmLabel ?? "Change role"}
                   tone={promotion ? "danger" : "default"}
                   confirmDisabled={!changed || (promotion && !acknowledged)}>
      {row && (
        <div className="space-y-3">
          <p>Choose a new role for {displayName(row)} ({row.email}). They are {roleLabel(row.role)} now.</p>
          <FormField label="New role" hint={target ? roleDescription(target) : undefined}>
            {(field) => <Select<UserRole> {...field} value={target} options={ROLE_OPTIONS} disabled={busy}
                                          onChange={(v) => { setTarget(v); setAcknowledged(false); }} />}
          </FormField>
          {confirmation && <p className="text-text-main">{confirmation.body}</p>}
          {promotion && (
            <label className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-fg">
              <input type="checkbox" checked={acknowledged} onChange={(e) => setAcknowledged(e.target.checked)} disabled={busy} className="mt-0.5" />
              <span>{ADMIN_ACK}</span>
            </label>
          )}
        </div>
      )}
    </ConfirmDialog>
  );
}
