import { ArrowRight, Wrench } from "lucide-react";
import type { PageKey, SecurityModule } from "../../types";
import { findNavItem } from "../navigation/navigation";
import { Card } from "../ui/Card";
import { StatusBadge } from "../ui/StatusBadge";

const modulePageMap: Record<SecurityModule["key"], PageKey> = {
  web: "web-security",
  api: "api-security",
  mobile: "mobile-security",
  network: "network-security",
  "public-cloud": "public-cloud",
  "private-cloud": "private-cloud",
};

interface SecurityModuleCardProps {
  module: SecurityModule;
  onNavigate: (page: PageKey) => void;
}

export function SecurityModuleCard({ module, onNavigate }: SecurityModuleCardProps) {
  const page = modulePageMap[module.key];
  const Icon = findNavItem(page)?.icon;

  return (
    <Card className="flex flex-col p-5 transition-colors hover:border-border-strong">
      <div className="flex items-start justify-between gap-3">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-surface-raised text-secondary ring-1 ring-inset ring-border-strong">
          {Icon && <Icon className="h-5 w-5" aria-hidden="true" />}
        </div>
        <StatusBadge status={module.status} />
      </div>

      <h3 className="mt-4 text-sm font-semibold text-text-main">{module.name}</h3>
      <p className="mt-1 flex-1 text-xs leading-relaxed text-text-muted">
        {module.description}
      </p>

      <div className="mt-4 flex items-center justify-between gap-2 border-t border-border pt-3">
        <span className="flex items-center gap-1.5 text-xs text-text-muted">
          <Wrench className="h-3.5 w-3.5 text-text-dim" aria-hidden="true" />
          {module.tools}
        </span>
        <button
          type="button"
          onClick={() => onNavigate(page)}
          className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:text-blue-300"
        >
          View module
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>
    </Card>
  );
}
