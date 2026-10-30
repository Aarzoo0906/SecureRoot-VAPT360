import { Construction } from "lucide-react";
import { findNavItem } from "../components/navigation/navigation";
import { Card } from "../components/ui/Card";
import type { PageKey } from "../types";

/** Roadmap day on which each page gains real functionality. */
const plannedDay: Partial<Record<PageKey, string>> = {
  clients: "Day 5",
  projects: "Day 5",
  assets: "Day 6",
  "scan-center": "Day 8",
  "web-security": "Days 12–13",
  "api-security": "Days 15–16",
  "mobile-security": "Days 17–18",
  "network-security": "Days 11 and 23",
  "public-cloud": "Days 19–20",
  "private-cloud": "Days 21–22",
  vulnerabilities: "Days 14 and 24",
  "scan-history": "Day 26",
  reports: "Day 25",
  settings: "Day 4 onwards",
};

/**
 * Honest stub for pages whose backend does not exist yet. Each will be
 * replaced by a real page in its roadmap phase; nothing here is simulated.
 */
export function PlaceholderPage({ page }: { page: PageKey }) {
  const item = findNavItem(page);
  const Icon = item?.icon ?? Construction;

  return (
    <Card className="mx-auto max-w-xl p-10 text-center">
      <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-surface-raised text-text-muted ring-1 ring-inset ring-border-strong">
        <Icon className="h-6 w-6" aria-hidden="true" />
      </div>
      <h2 className="mt-4 text-lg font-semibold text-text-main">{item?.label ?? "Page"}</h2>
      <p className="mt-2 text-sm text-text-muted">
        This module is not implemented yet. The interface and backend for it are scheduled
        for <span className="text-text-main">{plannedDay[page] ?? "a later phase"}</span> of
        the 30-day roadmap.
      </p>
    </Card>
  );
}
