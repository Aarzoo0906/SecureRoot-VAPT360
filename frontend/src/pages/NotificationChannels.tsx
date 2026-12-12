/**
 * Notification channels of the organisation (optional module "notifications"; Organisation Admins only).
 *
 * A channel says where to send which events: email, Slack, Microsoft Teams, Zoho Cliq or Jira. Webhook URLs and
 * tokens are never entered, stored or shown here: a channel names a secret file the platform operator mounts.
 * Messages are sent by the operator's dispatcher (`python -m app.cli notify-dispatch`), not by this page.
 */
import { History, Pencil, Plus, RefreshCw, Send, Trash2 } from "lucide-react";
import { useState, type FormEvent } from "react";
import { SbomPageHeader } from "../components/sbom/SbomCommon";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer } from "../components/ui/Drawer";
import { FormField, Input, Select } from "../components/ui/FormField";
import { EmptyState, ResourceState } from "../components/ui/States";
import { Table, type Column } from "../components/ui/Table";
import { useResource } from "../hooks/useResource";
import { useToast } from "../hooks/useToast";
import {
  createChannel, deleteChannel, getNotificationMeta, listChannels, listDeliveries, testChannel, updateChannel,
  type NotificationChannel, type NotificationMeta,
} from "../services/notifications";
import { formatDateTime } from "../utils/findings";
import {
  channelBody, channelTarget, EMPTY_CHANNEL_FORM, formFromChannel, KIND_LABEL, notificationErrorMessage, validateChannelForm,
  type ChannelForm, type ChannelKind, type ChannelSeverity,
} from "../utils/notifications";

type Editor = { mode: "create" } | { mode: "edit"; channel: NotificationChannel };
const errorCode = (error: unknown): string | null => (error instanceof Error ? error.message : null);
const title = (text: string): string => text.charAt(0).toUpperCase() + text.slice(1);

export function NotificationChannelsPage() {
  const toast = useToast();
  const channels = useResource("notification-channels", (signal) => listChannels(signal), { keepPreviousOnReload: true });
  const meta = useResource("notification-meta", (signal) => getNotificationMeta(signal));
  const [editor, setEditor] = useState<Editor | null>(null);
  const [removing, setRemoving] = useState<NotificationChannel | null>(null);
  const [history, setHistory] = useState<NotificationChannel | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const info = meta.data;
  const eventLabel = (key: string): string => info?.events.find((e) => e.key === key)?.label ?? key;

  const sendTest = async (channel: NotificationChannel) => {
    setBusy(channel.id);
    try {
      const result = await testChannel(channel.id);
      if (result.ok) toast.success(`Test message sent to ${channel.name}.`);
      else toast.error(`Test not delivered. ${notificationErrorMessage(result.error_code, "The channel refused the message.")}`);
    } catch (error) {
      toast.error(notificationErrorMessage(errorCode(error), "The test message could not be sent."));
    } finally {
      setBusy(null);
    }
  };

  const remove = async () => {
    if (!removing) return;
    setBusy(removing.id);
    try {
      await deleteChannel(removing.id);
      toast.success(`Channel ${removing.name} removed.`);
      setRemoving(null);
      channels.reload();
    } catch (error) {
      toast.error(notificationErrorMessage(errorCode(error), "The channel could not be removed."));
    } finally {
      setBusy(null);
    }
  };

  const columns: Column<NotificationChannel>[] = [
    { key: "name", header: "Channel", render: (c) => (
      <div className="min-w-0"><p className="truncate font-medium text-text-main">{c.name}</p>
        <p className="truncate text-xs text-text-muted">{KIND_LABEL[c.kind]} · {channelTarget(c)}</p></div>) },
    { key: "events", header: "Events", hideBelow: "lg", render: (c) => (
      <ul className="space-y-0.5 text-xs text-text-muted">{c.events.map((key) => <li key={key} title={eventLabel(key)}>{key}</li>)}</ul>) },
    { key: "severity", header: "Minimum severity", hideBelow: "md", render: (c) => (
      c.events.includes("findings.new") ? `${title(c.min_severity)} and above` : <span className="text-text-muted">Not used</span>) },
    { key: "state", header: "State", render: (c) => (
      <div className="flex flex-col text-xs">
        <span className={c.is_enabled ? "text-success-fg" : "text-text-muted"}>{c.is_enabled ? "Enabled" : "Disabled"}</span>
        <span className={c.secret_available ? "text-success-fg" : "text-warning-fg"}>
          {c.kind === "email" ? (c.secret_available ? "SMTP configured" : "SMTP not configured")
            : (c.secret_available ? "Secret mounted" : "Secret not mounted")}</span>
      </div>) },
    { key: "actions", header: <span className="sr-only">Actions</span>, align: "right", render: (c) => (
      <div className="flex justify-end gap-1">
        <Button size="sm" variant="ghost" aria-label={`Send a test to ${c.name}`} disabled={busy !== null} onClick={() => sendTest(c)}
                icon={<Send className="h-3.5 w-3.5" aria-hidden="true" />}>{busy === c.id ? "Sending" : "Send test"}</Button>
        <Button size="sm" variant="ghost" aria-label={`Deliveries of ${c.name}`} title="Deliveries" onClick={() => setHistory(c)}
                icon={<History className="h-3.5 w-3.5" aria-hidden="true" />}><span className="hidden 2xl:inline">Deliveries</span></Button>
        <Button size="sm" variant="ghost" aria-label={`Edit ${c.name}`} title="Edit" onClick={() => setEditor({ mode: "edit", channel: c })}
                icon={<Pencil className="h-3.5 w-3.5" aria-hidden="true" />}><span className="hidden 2xl:inline">Edit</span></Button>
        <Button size="sm" variant="ghost" aria-label={`Remove ${c.name}`} title="Remove" onClick={() => setRemoving(c)}
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}><span className="hidden 2xl:inline">Remove</span></Button>
      </div>) },
  ];

  return (
    <div className="space-y-4">
      <SbomPageHeader title="Notifications"
        description="Send new findings, failed scans, reports and authorisation changes to email, Slack, Microsoft Teams, Zoho Cliq or Jira. Webhook URLs and tokens are kept by the platform operator and are never entered here."
        actions={(
          <>
            <Button size="sm" variant="ghost" onClick={channels.reload}
                    icon={<RefreshCw className={`h-3.5 w-3.5 ${channels.refreshing ? "animate-spin" : ""}`} aria-hidden="true" />}>Refresh</Button>
            <Button size="sm" variant="primary" disabled={!info} onClick={() => setEditor({ mode: "create" })}
                    icon={<Plus className="h-3.5 w-3.5" aria-hidden="true" />}>Add channel</Button>
          </>
        )} />
      {info && <OperatorNotes meta={info} />}
      <Card className="overflow-hidden">
        <ResourceState state={channels.state} onRetry={channels.reload} isEmpty={(rows) => rows.length === 0}
                       empty={<EmptyState title="No notification channels"
                                          action={<Button size="sm" variant="primary" disabled={!info} onClick={() => setEditor({ mode: "create" })}>Add channel</Button>}>
                         Add a channel to be told about new findings, failed scans, reports and authorisation changes.
                       </EmptyState>}>
          {(rows) => <Table rows={rows} rowKey={(c) => c.id} columns={columns} caption="Notification channels" />}
        </ResourceState>
      </Card>
      <p className="text-xs text-text-muted">
        Messages carry titles, severities, project and asset names and a link back to AutoInspect; never evidence.
        A failed delivery is recorded and not retried automatically.
      </p>
      {editor && info && <ChannelDrawer editor={editor} meta={info} onClose={() => setEditor(null)}
                                        onSaved={() => { setEditor(null); channels.reload(); }} />}
      {history && <DeliveriesDrawer channel={history} onClose={() => setHistory(null)} />}
      <ConfirmDialog open={removing !== null} title={`Remove ${removing?.name ?? "channel"}?`} tone="danger" busy={busy !== null}
                     confirmLabel="Remove" onConfirm={remove} onCancel={() => setRemoving(null)}>
        Nothing more is sent to this channel and its delivery history is deleted. The operator's secret file is not touched.
      </ConfirmDialog>
    </div>
  );
}

/** What the platform operator has (not) configured; each line explains why some channels cannot deliver yet. */
function OperatorNotes({ meta }: { meta: NotificationMeta }) {
  const notes = [
    !meta.email_configured && "Outgoing email (SMTP) is not configured, so email channels cannot deliver.",
    !meta.secrets_configured && "No secrets directory is configured, so Slack, Teams, Zoho Cliq and Jira channels cannot deliver.",
    meta.egress_allowlist_empty && "The allowlist of destination hosts is empty, so no webhook or Jira call is made.",
  ].filter((note): note is string => typeof note === "string");
  if (notes.length === 0) return null;
  return (
    <Card className="p-4">
      <div role="status">
        <p className="text-sm font-medium text-warning-fg">Not yet configured by the platform operator</p>
        <ul className="mt-1 list-disc space-y-0.5 pl-5 text-sm text-text-muted">{notes.map((note) => <li key={note}>{note}</li>)}</ul>
      </div>
    </Card>
  );
}

function ChannelDrawer({ editor, meta, onClose, onSaved }: { editor: Editor; meta: NotificationMeta; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const editing = editor.mode === "edit" ? editor.channel : null;
  const [form, setForm] = useState<ChannelForm>(editing ? formFromChannel(editing) : EMPTY_CHANNEL_FORM);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof ChannelForm>(key: K, value: ChannelForm[K]) => setForm((f) => ({ ...f, [key]: value }));
  const toggleEvent = (key: string) =>
    setForm((f) => ({ ...f, events: f.events.includes(key) ? f.events.filter((e) => e !== key) : [...f.events, key] }));

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    const found = validateChannelForm(form);
    setErrors(found);
    if (Object.keys(found).length) return;
    setBusy(true);
    try {
      if (editing) await updateChannel(editing.id, channelBody(form));
      else await createChannel(channelBody(form));
      toast.success(editing ? "Channel updated." : "Channel added.");
      onSaved();
    } catch (error) {
      toast.error(notificationErrorMessage(errorCode(error), "The channel could not be saved."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer open onClose={onClose} title={editing ? `Edit ${editing.name}` : "Add notification channel"} closeDisabled={busy}
            description="A channel receives only events that happen after it is added or re-enabled."
            footer={<div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
              <Button variant="primary" type="submit" form="channel-form" disabled={busy}>{editing ? "Save" : "Add channel"}</Button>
            </div>}>
      <form id="channel-form" onSubmit={submit} className="space-y-4" noValidate>
        <FormField label="Name" required error={errors.name}>
          {(field) => <Input {...field} value={form.name} maxLength={100} onChange={(e) => set("name", e.target.value)} />}
        </FormField>
        <FormField label="Send to" hint={editing ? "The kind of channel cannot be changed." : undefined}>
          {(field) => <Select {...field} value={form.kind} disabled={editing !== null} onChange={(v) => { if (v) set("kind", v as ChannelKind); }}
                              options={meta.kinds.map((kind) => ({ value: kind, label: KIND_LABEL[kind] ?? kind }))} />}
        </FormField>
        {form.kind === "email" ? (
          <FormField label="Recipients" required error={errors.recipients} hint="Up to 10 addresses, separated by commas.">
            {(field) => <Input {...field} value={form.recipients} autoComplete="off" spellCheck={false}
                               onChange={(e) => set("recipients", e.target.value)} />}
          </FormField>
        ) : (
          <FormField label="Secret name" required error={errors.secret_ref}
                     hint="The name the operator gave the mounted secret file (for example sec-alerts). Never the webhook URL or a token.">
            {(field) => <Input {...field} value={form.secret_ref} autoComplete="off" spellCheck={false}
                               onChange={(e) => set("secret_ref", e.target.value)} />}
          </FormField>
        )}
        {form.kind === "jira" && (
          <div className="grid gap-4 sm:grid-cols-2">
            <FormField label="Jira project key" required error={errors.project_key}>
              {(field) => <Input {...field} value={form.project_key} autoComplete="off" spellCheck={false}
                                 onChange={(e) => set("project_key", e.target.value.toUpperCase())} />}
            </FormField>
            <FormField label="Issue type" error={errors.issue_type} hint="One issue is created per event.">
              {(field) => <Input {...field} value={form.issue_type} onChange={(e) => set("issue_type", e.target.value)} />}
            </FormField>
          </div>
        )}
        <fieldset>
          <legend className="text-sm font-medium text-text-main">Events</legend>
          <div className="mt-2 space-y-1.5">
            {meta.events.map((item) => (
              <label key={item.key} className="flex items-start gap-2 text-sm text-text-main">
                <input type="checkbox" className="mt-0.5" checked={form.events.includes(item.key)} onChange={() => toggleEvent(item.key)} />
                <span>{item.label}</span>
              </label>
            ))}
          </div>
          {errors.events && <p className="mt-1 text-xs text-critical-fg" role="alert">{errors.events}</p>}
        </fieldset>
        <FormField label="Minimum severity for new findings" hint="Applies to the new-findings event only.">
          {(field) => <Select {...field} value={form.min_severity} onChange={(v) => { if (v) set("min_severity", v as ChannelSeverity); }}
                              options={meta.severities.map((s) => ({ value: s, label: `${title(s)} and above` }))} />}
        </FormField>
        <label className="flex items-center gap-2 text-sm text-text-main">
          <input type="checkbox" checked={form.is_enabled} onChange={(e) => set("is_enabled", e.target.checked)} />
          Enabled
        </label>
      </form>
    </Drawer>
  );
}

const STATUS_TONE = { sent: "text-success-fg", failed: "text-critical-fg", skipped: "text-text-muted" } as const;

function DeliveriesDrawer({ channel, onClose }: { channel: NotificationChannel; onClose: () => void }) {
  const deliveries = useResource(`notification-deliveries-${channel.id}`, (signal) => listDeliveries(channel.id, signal));
  return (
    <Drawer open onClose={onClose} title={`Deliveries of ${channel.name}`} description="The 20 most recent events considered for this channel.">
      <ResourceState state={deliveries.state} onRetry={deliveries.reload} isEmpty={(rows) => rows.length === 0}
                     empty={<EmptyState title="No deliveries yet">
                       Nothing has been dispatched to this channel. Test messages are not listed here.
                     </EmptyState>}>
        {(rows) => (
          <ul className="divide-y divide-border text-sm" aria-label="Recent deliveries">
            {rows.map((d) => (
              <li key={d.id} className="py-2">
                <div className="flex items-baseline justify-between gap-3">
                  <span className="font-medium text-text-main">{d.event_key}</span>
                  <span className={`text-xs font-medium uppercase tracking-wide ${STATUS_TONE[d.status]}`}>{d.status}</span>
                </div>
                <p className="text-xs text-text-muted">{formatDateTime(d.attempted_at)}</p>
                {d.error_code && <p className="text-xs text-text-muted">{notificationErrorMessage(d.error_code, d.error_code)}</p>}
              </li>
            ))}
          </ul>
        )}
      </ResourceState>
    </Drawer>
  );
}
