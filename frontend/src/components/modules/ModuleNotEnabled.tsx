import { PackageX } from "lucide-react";
import { Card } from "../ui/Card";
import { EmptyState } from "../ui/States";

/** Shown for a module page (e.g. a bookmarked #/sbom-… link) while that module is not enabled on the server. */
export function ModuleNotEnabled() {
  return (
    <Card className="mx-auto max-w-xl">
      <EmptyState icon={<PackageX className="h-6 w-6" aria-hidden="true" />} title="This module is not enabled">
        This feature is not available on this installation. Ask your platform operator if you expected to see it.
      </EmptyState>
    </Card>
  );
}
