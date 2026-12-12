/**
 * Data table with typed columns, optional sortable headers, row selection and
 * responsive column hiding.
 *
 *   <Table
 *     rows={page.items}
 *     rowKey={(r) => r.id}
 *     columns={[
 *       { key: "title", header: "Finding", render: (r) => r.title, sortable: true },
 *       { key: "severity", header: "Severity", render: (r) => <SeverityBadge … />, hideBelow: "md" },
 *     ]}
 *     sort={{ key: "title", order: "asc" }} onSort={…}
 *     onRowClick={(r) => select(r.id)} selectedKey={selectedId}
 *   />
 *
 * Narrow screens: the wrapper scrolls horizontally and columns marked
 * `hideBelow` disappear below that breakpoint, so the primary column stays
 * readable without a second mobile layout. Keyboard: clickable rows are
 * focusable and activate with Enter/Space; sortable headers are buttons.
 */
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react";
import type { KeyboardEvent, ReactNode } from "react";

export type SortOrder = "asc" | "desc";
export interface SortSpec<K extends string = string> {
  key: K;
  order: SortOrder;
}

type Breakpoint = "sm" | "md" | "lg" | "xl";
const hiddenBelow: Record<Breakpoint, string> = {
  sm: "hidden sm:table-cell",
  md: "hidden md:table-cell",
  lg: "hidden lg:table-cell",
  xl: "hidden xl:table-cell",
};

export interface Column<Row, K extends string = string> {
  key: K;
  header: ReactNode;
  render: (row: Row) => ReactNode;
  sortable?: boolean;
  align?: "left" | "right";
  /** Hide this column below the breakpoint. */
  hideBelow?: Breakpoint;
  /** Extra classes for body cells (e.g. "font-mono", "max-w-md"). */
  className?: string;
  /** Extra classes for the header cell. */
  headerClassName?: string;
}

interface TableProps<Row, K extends string> {
  rows: ReadonlyArray<Row>;
  columns: ReadonlyArray<Column<Row, K>>;
  rowKey: (row: Row) => string;
  sort?: SortSpec<K>;
  onSort?: (sort: SortSpec<K>) => void;
  onRowClick?: (row: Row) => void;
  selectedKey?: string | null;
  /** Accessible description of the table. */
  caption?: string;
  /** Visually show the caption (default: screen-reader only). */
  showCaption?: boolean;
  dense?: boolean;
  className?: string;
}

export function Table<Row, K extends string = string>({
  rows, columns, rowKey, sort, onSort, onRowClick, selectedKey = null, caption, showCaption = false, dense = false, className = "",
}: TableProps<Row, K>) {
  const cellPad = dense ? "px-3 py-1.5" : "px-4 py-2.5";

  const toggleSort = (column: Column<Row, K>) => {
    if (!column.sortable || !onSort) return;
    const order: SortOrder = sort?.key === column.key && sort.order === "asc" ? "desc" : "asc";
    onSort({ key: column.key, order });
  };

  const onRowKeyDown = (event: KeyboardEvent<HTMLTableRowElement>, row: Row) => {
    if (!onRowClick) return;
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onRowClick(row);
    }
  };

  return (
    <div className={`overflow-x-auto ${className}`}>
      <table className="w-full text-left text-xs">
        {caption && <caption className={showCaption ? "px-4 py-2 text-left text-xs text-text-muted" : "sr-only"}>{caption}</caption>}
        <thead className="border-y border-border bg-surface-raised text-[11px] uppercase tracking-wide text-text-muted">
          <tr>
            {columns.map((column) => {
              const active = sort?.key === column.key;
              const ariaSort = active ? (sort.order === "asc" ? "ascending" : "descending") : undefined;
              const alignClass = column.align === "right" ? "text-right" : "";
              const hide = column.hideBelow ? hiddenBelow[column.hideBelow] : "";
              return (
                // `relative` keeps sr-only (absolutely positioned) header text inside the
                // scrolling wrapper; otherwise it anchors to the viewport and widens the page.
                <th key={column.key} scope="col" aria-sort={ariaSort}
                    className={`relative ${cellPad} font-semibold ${alignClass} ${hide} ${column.headerClassName ?? ""}`}>
                  {column.sortable && onSort ? (
                    <button type="button" onClick={() => toggleSort(column)}
                            className="inline-flex items-center gap-1 uppercase tracking-wide hover:text-text-main">
                      {column.header}
                      {active ? (
                        sort.order === "asc"
                          ? <ArrowUp className="h-3 w-3" aria-hidden="true" />
                          : <ArrowDown className="h-3 w-3" aria-hidden="true" />
                      ) : <ArrowUpDown className="h-3 w-3 opacity-50" aria-hidden="true" />}
                    </button>
                  ) : column.header}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {rows.map((row) => {
            const key = rowKey(row);
            const selected = selectedKey !== null && key === selectedKey;
            const clickable = Boolean(onRowClick);
            return (
              <tr key={key}
                  tabIndex={clickable ? 0 : undefined}
                  aria-selected={clickable ? selected : undefined}
                  onClick={clickable ? () => onRowClick?.(row) : undefined}
                  onKeyDown={clickable ? (e) => onRowKeyDown(e, row) : undefined}
                  className={`${clickable ? "cursor-pointer hover:bg-primary/5 focus-visible:bg-primary/5" : ""} ${selected ? "bg-primary/10 shadow-[inset_3px_0_0_var(--color-primary)]" : ""}`}>
                {columns.map((column) => {
                  const alignClass = column.align === "right" ? "text-right tabular-nums" : "";
                  const hide = column.hideBelow ? hiddenBelow[column.hideBelow] : "";
                  return (
                    <td key={column.key} className={`${cellPad} ${alignClass} ${hide} ${column.className ?? ""}`}>
                      {column.render(row)}
                    </td>
                  );
                })}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
