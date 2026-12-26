import { useState } from 'react';
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from '@tanstack/react-table';
import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';

export interface DataTableProps<TData> {
  data: TData[];
  columns: ColumnDef<TData, unknown>[];
  emptyTitle?: string;
  emptyDescription?: string;
  onRowClick?: (row: TData) => void;
  getRowId?: (row: TData, index: number) => string;
  selectedRowId?: string | null;
  highlightedRowIds?: Set<string>;
  maxHeight?: string;
  initialSorting?: SortingState;
  ariaLabel?: string;
  initialState?: {
    sorting?: SortingState;
  };
}

export function DataTable<TData>({
  data,
  columns,
  emptyTitle,
  emptyDescription,
  onRowClick,
  getRowId,
  selectedRowId,
  highlightedRowIds,
  maxHeight,
  initialSorting,
  ariaLabel,
  initialState,
}: DataTableProps<TData>) {
  const [sorting, setSorting] = useState<SortingState>(
    initialSorting ?? initialState?.sorting ?? [],
  );

  const table = useReactTable<TData>({
    data,
    columns,
    state: {
      sorting,
    },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    ...(getRowId ? { getRowId } : {}),
  });

  return (
    <div
      className="arena-glass relative w-full overflow-auto rounded-md border border-[var(--border-subtle)] text-[var(--text-primary)]"
      style={maxHeight ? { maxHeight } : undefined}
    >
      {data.length === 0 ? (
        <div className="flex min-h-32 flex-col items-center justify-center px-4 py-8 text-center">
          <p className="text-sm font-medium text-[var(--text-secondary)]">
            {emptyTitle ?? 'No data'}
          </p>
          {emptyDescription ? (
            <p className="mt-1 max-w-md text-xs text-[var(--text-muted)]">
              {emptyDescription}
            </p>
          ) : null}
        </div>
      ) : (
        <table
          aria-label={ariaLabel}
          className="w-full border-collapse text-left text-xs"
        >
          <thead className="sticky top-0 z-10 bg-[var(--bg-elevated)] border-b border-[var(--border-subtle)] text-[11px] uppercase tracking-wider text-[var(--text-muted)] font-mono-num">
            {table.getHeaderGroups().map((headerGroup) => (
              <tr key={headerGroup.id}>
                {headerGroup.headers.map((header) => {
                  const canSort = header.column.getCanSort();
                  const sortDirection = header.column.getIsSorted();
                  const content = header.isPlaceholder
                    ? null
                    : flexRender(header.column.columnDef.header, header.getContext());

                  return (
                    <th
                      key={header.id}
                      scope="col"
                      aria-sort={
                        !canSort
                          ? undefined
                          : sortDirection === 'asc'
                            ? 'ascending'
                            : sortDirection === 'desc'
                              ? 'descending'
                              : 'none'
                      }
                      className="whitespace-nowrap px-3 py-2 text-left font-medium"
                    >
                      {canSort ? (
                        <button
                          type="button"
                          className="flex w-full items-center gap-1.5 text-left text-[var(--text-muted)] transition-colors hover:text-[var(--text-primary)]"
                          onClick={() => {
                            header.column.toggleSorting();
                          }}
                        >
                          <span>{content}</span>
                          {sortDirection === 'asc' ? (
                            <ArrowUp
                              aria-hidden="true"
                              size={12}
                              strokeWidth={1.75}
                              className="shrink-0 text-[var(--text-primary)]"
                            />
                          ) : sortDirection === 'desc' ? (
                            <ArrowDown
                              aria-hidden="true"
                              size={12}
                              strokeWidth={1.75}
                              className="shrink-0 text-[var(--text-primary)]"
                            />
                          ) : (
                            <ArrowUpDown
                              aria-hidden="true"
                              size={12}
                              strokeWidth={1.75}
                              className="shrink-0 opacity-70"
                            />
                          )}
                        </button>
                      ) : (
                        <div>{content}</div>
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody className="divide-y divide-[var(--border-subtle)]">
            {table.getRowModel().rows.map((row) => {
              const isSelected = selectedRowId != null && selectedRowId === row.id;
              const isHighlighted = highlightedRowIds?.has(row.id) ?? false;
              const rowStateClass = isSelected
                ? 'border-l-2 border-l-[var(--accent-primary)] bg-[var(--accent-primary-subtle)]'
                : isHighlighted
                  ? 'bg-[rgba(48,209,88,0.08)]'
                  : '';

              return (
                <tr
                  key={row.id}
                  onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                  className={[
                    'transition-colors hover:bg-[var(--bg-active)]',
                    onRowClick ? 'cursor-pointer' : '',
                    rowStateClass,
                  ]
                    .filter(Boolean)
                    .join(' ')}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td
                      key={cell.id}
                      className="px-3 py-2 text-xs align-middle text-[var(--text-primary)]"
                    >
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}

export default DataTable;