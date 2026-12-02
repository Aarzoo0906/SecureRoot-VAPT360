/**
 * Bounded asset filter for the SBOM component inventory (checkpoint 5C.3).
 *
 * GET /projects/{id}/assets returns a plain array (no total, no search) with
 * at most 200 rows per request, ordered by asset type then name. So this
 * picker loads ONE page of at most 200 assets at a time, with Previous / Next
 * controls; only the current page is held in memory and nothing ever asks
 * for more than 200 (the 4B finding). The end is reached when a page has
 * fewer than 200 assets.
 *
 * The text box narrows the options of the LOADED page only (the endpoint has
 * no search) and says so. A selected asset that is not on the loaded page
 * keeps its id: it is shown as "Selected asset" (or its name, if it was
 * picked here), so moving between pages never drops the filter.
 */
import { ChevronLeft, ChevronRight } from "lucide-react";
import { useState } from "react";
import { useResource } from "../../hooks/useResource";
import { listProjectAssets, MAX_ASSET_PAGE, type Asset } from "../../services/assets";
import { Button } from "../ui/Button";
import { FormField, Input, Select } from "../ui/FormField";

/** One request never asks for more than the backend's maximum (200). */
const ASSET_FILTER_PAGE = Math.min(200, MAX_ASSET_PAGE);

interface Props {
  projectId: string;
  /** Selected asset id, or "" for all assets. */
  value: string;
  onChange: (assetId: string) => void;
}

export function SbomAssetFilter({ projectId, value, onChange }: Props) {
  const [offset, setOffset] = useState(0);
  const [find, setFind] = useState("");
  // The name of an asset picked here, so it stays readable on other pages (one label, not a list).
  const [picked, setPicked] = useState<{ id: string; name: string } | null>(null);
  const assets = useResource(`sbom-asset-filter:${projectId}:${offset}`,
                             (signal) => listProjectAssets(projectId, { limit: ASSET_FILTER_PAGE, offset }, signal));
  const page: Asset[] = assets.data ?? [];
  const hasNext = page.length === ASSET_FILTER_PAGE;
  const needle = find.trim().toLowerCase();
  const visible = needle ? page.filter((a) => a.name.toLowerCase().includes(needle) || a.target.toLowerCase().includes(needle)) : page;
  const options = visible.map((a) => ({ value: a.id, label: `${a.name} (${a.target})` }));
  if (value && !visible.some((a) => a.id === value)) {
    const onPage = page.find((a) => a.id === value);
    const label = onPage ? `${onPage.name} (${onPage.target})` : picked?.id === value ? picked.name : "Selected asset";
    options.unshift({ value, label });
  }
  const loading = assets.state.kind === "loading";
  const failed = assets.state.kind === "error";
  const placeholder = loading ? "Loading assets…" : failed ? "Assets unavailable" : "All assets";
  const range = page.length ? `Assets ${offset + 1}–${offset + page.length}` : offset ? "No more assets" : "No assets in this project";

  const choose = (id: string) => {
    const asset = page.find((a) => a.id === id);
    if (asset) setPicked({ id, name: `${asset.name} (${asset.target})` });
    onChange(id);
  };
  const go = (next: number) => { setFind(""); setOffset(Math.max(0, next)); };

  return (
    <div className="flex flex-col gap-1.5" data-testid="sbom-asset-filter">
      <FormField label="Asset" hint={failed ? undefined : "Find on page searches only the assets loaded on this page (200 per page)."}>
        {(field) => (
          <Select {...field} value={value} onChange={choose} options={options} placeholder={placeholder} className="md:min-w-[14rem]" />
        )}
      </FormField>
      {failed ? (
        <div className="flex items-center gap-2 text-[11px] text-critical-fg" role="alert">
          Could not load assets.
          <Button size="sm" variant="ghost" onClick={assets.reload}>Retry</Button>
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-1.5">
          <div className="w-36">
            <Input aria-label="Find on this asset page" placeholder="Find on page" value={find} onChange={(e) => setFind(e.target.value)}
                   maxLength={100} disabled={loading || page.length === 0} />
          </div>
          <Button size="sm" variant="ghost" aria-label="Previous assets" disabled={loading || offset === 0}
                  onClick={() => go(offset - ASSET_FILTER_PAGE)} icon={<ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />} />
          <Button size="sm" variant="ghost" aria-label="Next assets" disabled={loading || !hasNext}
                  onClick={() => go(offset + ASSET_FILTER_PAGE)} icon={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />} />
          <span className="text-[11px] text-text-dim" aria-live="polite">{loading ? "Loading…" : range}</span>
        </div>
      )}
    </div>
  );
}
