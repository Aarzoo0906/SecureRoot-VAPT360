/**
 * Lazy entry points for the SBOM charts: the chunk is downloaded per attempt
 * (the pattern of dashboard/LazyCharts.tsx), so Retry really retries and a
 * failed chunk download offers a page reload.
 */
import { useEffect, useState, type ReactNode } from "react";
import { isChunkLoadError } from "../../utils/chunkErrors";
import { Button } from "../ui/Button";
import { SkeletonChart } from "../ui/Skeleton";
import { ErrorState } from "../ui/States";

type ChartsModule = typeof import("./charts/SbomCharts");
type ModuleState = { kind: "loading" } | { kind: "ready"; module: ChartsModule } | { kind: "error"; error: unknown };

function useSbomCharts(): { state: ModuleState; retry: () => void } {
  const [attempt, setAttempt] = useState(0);
  const [state, setState] = useState<ModuleState>({ kind: "loading" });
  useEffect(() => {
    let alive = true;
    import("./charts/SbomCharts").then(
      (module) => { if (alive) setState({ kind: "ready", module }); },
      (error: unknown) => { if (alive) setState({ kind: "error", error }); },
    );
    return () => { alive = false; };
  }, [attempt]);
  return { state, retry: () => { setState({ kind: "loading" }); setAttempt((a) => a + 1); } };
}

function Frame({ render }: { render: (m: ChartsModule) => ReactNode }) {
  const { state, retry } = useSbomCharts();
  if (state.kind === "loading") return <SkeletonChart label="Loading chart" className="h-full" />;
  if (state.kind === "error") {
    const chunk = isChunkLoadError(state.error);
    return (
      <div className="flex h-full flex-col items-center justify-center gap-2">
        <ErrorState compact title="Chart could not be loaded" message={chunk ? "The chart code could not be downloaded." : "The chart could not be drawn."}
                    onRetry={retry} />
        {chunk && <Button size="sm" variant="ghost" onClick={() => window.location.reload()}>Reload page</Button>}
      </div>
    );
  }
  return <div className="h-full">{render(state.module)}</div>;
}

export function LazyStatusDonut({ data }: { data: Array<{ key: string; label: string; value: number }> }) {
  return <Frame render={(m) => <m.StatusDonut data={data} />} />;
}

export function LazyFormatBars({ data }: { data: Array<{ label: string; value: number }> }) {
  return <Frame render={(m) => <m.FormatBars data={data} />} />;
}
