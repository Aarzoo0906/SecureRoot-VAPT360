import { Construction } from "lucide-react";
import { findNavItem } from "../components/navigation/navigation";
import { Card } from "../components/ui/Card";
import type { PageKey } from "../types";

/**
 * Where each page stands. "backend ready" means the API exists (Days 4–13)
 * and only the screen is missing; the day is when the screen is scheduled.
 */
const plannedDay: Partial<Record<PageKey, string>> = {
  "web-security": "Days 19–20 (ZAP and Nuclei adapters ready)",
  "api-security": "Days 21–22 (Nuclei ready; OpenAPI import pending)",
  "mobile-security": "a later phase (MobSF planned)",
  "network-security": "Days 19–20 (Nmap adapter ready)",
  "public-cloud": "a later phase (Prowler planned)",
  "private-cloud": "a later phase (Kubescape / import planned)",
  reports: "Day 25",
  settings: "Day 23",
};

/**
 * Honest stub for screens that do not exist yet. Each will be replaced by a
 * real page in its roadmap phase; nothing here is simulated.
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
        This screen is not implemented yet. It is scheduled for{" "}
        <span className="text-text-main">{plannedDay[page] ?? "a later phase"}</span> of the 30-day roadmap.
      </p>
    </Card>
  );
}
