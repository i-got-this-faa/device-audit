"use client"

// Generic form of the shadcn dashboard-01 data table: view tabs, column toggle,
// search, sortable headers and the rows-per-page pager.
import * as React from "react"
import {
  columnFilteringFeature,
  columnVisibilityFeature,
  createColumnHelper,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFn_includesString,
  FlexRender,
  rowPaginationFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  tableFeatures,
  useTable,
  type ColumnDef,
  type ColumnFiltersState,
  type ColumnVisibilityState,
  type RowData,
  type SortingState,
} from "@tanstack/react-table"
import {
  ArrowDownIcon,
  ArrowUpDownIcon,
  ArrowUpIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ChevronsLeftIcon,
  ChevronsRightIcon,
  Columns3Icon,
  ChevronDownIcon,
  SearchIcon,
} from "lucide-react"
import { cn } from "cn"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"

export const tableFeatureSet = tableFeatures({
  columnFilteringFeature,
  columnVisibilityFeature,
  rowPaginationFeature,
  rowSortingFeature,
  filterFns: { includesString: filterFn_includesString },
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic },
  filteredRowModel: createFilteredRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  sortedRowModel: createSortedRowModel(),
})
type Features = typeof tableFeatureSet

export function columnsFor<T extends RowData>() {
  return createColumnHelper<Features, T>()
}

export type TableView = { value: string; label: string; count?: number }

export function DataTable<T extends RowData>({
  label,
  data,
  columns,
  getRowId,
  search,
  statusNote,
  views,
  view,
  onViewChange,
  toolbar,
  align = {},
  columnLabels = {},
  server,
  pageSize = 10,
  empty = "No results.",
  className,
}: {
  label: string
  data: T[]
  columns: ColumnDef<Features, T, any>[]
  getRowId: (row: T) => string
  search?: { column: string; placeholder: string; value?: string; onChange?: (value: string) => void; serverSide?: boolean }
  statusNote?: string
  views?: TableView[]
  view?: string
  onViewChange?: (value: string) => void
  toolbar?: React.ReactNode
  align?: Record<string, "right">
  columnLabels?: Record<string, string>
  server?: {
    total: number
    sorting: SortingState
    pagination: { pageIndex: number; pageSize: number }
    onSortingChange: React.Dispatch<React.SetStateAction<SortingState>>
    onPaginationChange: React.Dispatch<React.SetStateAction<{ pageIndex: number; pageSize: number }>>
  }
  pageSize?: number
  empty?: React.ReactNode
  className?: string
}) {
  const [localSorting, setSorting] = React.useState<SortingState>([])
  const [columnFilters, setColumnFilters] = React.useState<ColumnFiltersState>([])
  const [columnVisibility, setColumnVisibility] = React.useState<ColumnVisibilityState>({})
  const [localPagination, setPagination] = React.useState({ pageIndex: 0, pageSize })

  const sorting = server?.sorting ?? localSorting
  const pagination = server?.pagination ?? localPagination
  const table = useTable({
    manualPagination: !!server,
    manualSorting: !!server,
    rowCount: server?.total,
    features: tableFeatureSet,
    data,
    columns,
    getRowId,
    state: { sorting, columnFilters, columnVisibility, pagination },
    onSortingChange: server?.onSortingChange ?? setSorting,
    onColumnFiltersChange: setColumnFilters,
    onColumnVisibilityChange: setColumnVisibility,
    onPaginationChange: server?.onPaginationChange ?? setPagination,
    enableMultiSort: false,
    autoResetPageIndex: !server,
  })

  const searchColumn = search ? table.getColumn(search.column) : undefined
  const controlledSearch = search?.onChange !== undefined
  const query = controlledSearch ? (search?.value ?? "") : ((searchColumn?.getFilterValue() ?? "") as string)
  const hideable = table.getAllColumns().filter((column) => column.getCanHide() && columnLabels[column.id])
  const rows = table.getRowModel().rows
  const pages = table.getPageCount()
  const filtered = table.getFilteredRowModel().rows.length

  return (
    <div className={cn("flex min-w-0 flex-col gap-4", className)}>
      {(views || search || toolbar || hideable.length > 0) && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            {views && view !== undefined && onViewChange && (
              <>
                <Label htmlFor={`${label}-view`} className="sr-only">View</Label>
                <Select value={view} onValueChange={onViewChange}>
                  <SelectTrigger className="flex w-fit @4xl/main:hidden" size="sm" id={`${label}-view`}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {views.map((item) => (
                        <SelectItem key={item.value} value={item.value}>
                          {item.label}{item.count !== undefined && ` (${item.count})`}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <Tabs value={view} onValueChange={onViewChange} className="hidden @4xl/main:flex">
                  <TabsList className="border border-border/70 bg-card/85 backdrop-blur-xs **:data-[slot=badge]:h-4.5 **:data-[slot=badge]:min-w-4.5 **:data-[slot=badge]:rounded-full **:data-[slot=badge]:bg-foreground/10 **:data-[slot=badge]:px-1.5 **:data-[slot=badge]:text-[11px] **:data-[slot=badge]:font-medium **:data-[slot=badge]:text-foreground/80">
                    {views.map((item) => (
                      <TabsTrigger key={item.value} value={item.value} className="text-xs">
                        {item.label}
                        {item.count !== undefined && item.count > 0 && <Badge variant="secondary">{item.count}</Badge>}
                      </TabsTrigger>
                    ))}
                  </TabsList>
                </Tabs>
              </>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {search && searchColumn && (
              <div className="relative">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 z-10 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  type="search"
                  aria-label={search.placeholder}
                  placeholder={search.placeholder}
                  value={query}
                  onChange={(event) => {
                    const next = event.target.value
                    if (controlledSearch) {
                      search?.onChange?.(next)
                      if (!search?.serverSide) searchColumn?.setFilterValue(next)
                    } else {
                      searchColumn.setFilterValue(next)
                    }
                  }}
                  className="h-8 w-48 bg-card/90 pl-8 backdrop-blur-xs lg:w-64"
                />
              </div>
            )}
            {hideable.length > 0 && (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" size="sm">
                    <Columns3Icon data-icon="inline-start" />
                    <span className="hidden lg:inline">Columns</span>
                    <ChevronDownIcon data-icon="inline-end" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-40">
                  {hideable.map((column) => (
                    <DropdownMenuCheckboxItem
                      key={column.id}
                      checked={column.getIsVisible()}
                      onCheckedChange={(value) => column.toggleVisibility(!!value)}
                      onSelect={(event) => event.preventDefault()}
                    >
                      {columnLabels[column.id]}
                    </DropdownMenuCheckboxItem>
                  ))}
                </DropdownMenuContent>
              </DropdownMenu>
            )}
            {toolbar}
          </div>
        </div>
      )}
      <div className="overflow-hidden rounded-xl border bg-card/88 shadow-2xs backdrop-blur-[2px]">
        <Table aria-label={label}>
          <TableHeader className="bg-muted/50">
            {table.getHeaderGroups().map((group) => (
              <TableRow key={group.id} className="hover:bg-transparent">
                {group.headers.map((header) => {
                  const sorted = header.column.getIsSorted()
                  const SortIcon = sorted === "asc" ? ArrowUpIcon : sorted === "desc" ? ArrowDownIcon : ArrowUpDownIcon
                  return (
                    <TableHead
                      key={header.id}
                      colSpan={header.colSpan}
                      aria-sort={sorted === "asc" ? "ascending" : sorted === "desc" ? "descending" : undefined}
                      className={cn("h-9 text-xs font-medium text-muted-foreground first:pl-4 last:pr-4", align[header.column.id] === "right" && "text-right")}
                    >
                      {header.isPlaceholder ? null : header.column.getCanSort() ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          className={cn("-mx-2.5 h-7 text-xs font-medium text-muted-foreground hover:text-foreground", sorted && "text-foreground", align[header.column.id] === "right" && "flex-row-reverse")}
                          onClick={header.column.getToggleSortingHandler()}
                        >
                          <FlexRender header={header} />
                          <SortIcon className={sorted ? "size-3.5 text-chart-1" : "size-3.5 text-muted-foreground/70"} />
                        </Button>
                      ) : (
                        <FlexRender header={header} />
                      )}
                    </TableHead>
                  )
                })}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {rows.length ? (
              rows.map((row) => (
                <TableRow key={row.id} data-row-id={row.id} className="hover:bg-muted/35">
                  {row.getAllCells().map((cell) => (
                    <TableCell
                      key={cell.id}
                      className={cn("py-2.5 first:pl-4 last:pr-4", align[cell.column.id] === "right" && "text-right tabular-nums")}
                    >
                      <FlexRender cell={cell} />
                    </TableCell>
                  ))}
                </TableRow>
              ))
            ) : (
              <TableRow>
                <TableCell colSpan={table.getVisibleLeafColumns().length} className="h-24 text-center text-muted-foreground">
                  {query ? "No matching rows." : empty}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      {(pages > 1 || query || statusNote) && (
        <div className="flex items-center justify-between gap-4 px-1">
          <div className="flex-1 text-sm text-muted-foreground tabular-nums" role="status">
            {statusNote ?? (query ? `${filtered} of ${data.length} rows match` : `${data.length} rows`)}
          </div>
          {pages > 1 && (
            <div className="flex w-full items-center gap-8 lg:w-fit">
              <div className="hidden items-center gap-2 lg:flex">
                <Label htmlFor={`${label}-rows`} className="text-sm font-medium">Rows per page</Label>
                <Select value={`${pagination.pageSize}`} onValueChange={(value) => table.setPageSize(Number(value))}>
                  <SelectTrigger size="sm" className="w-20" id={`${label}-rows`}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent side="top">
                    <SelectGroup>
                      {[10, 20, 50, 100].map((size) => (
                        <SelectItem key={size} value={`${size}`}>{size}</SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </div>
              <div className="flex w-fit items-center justify-center text-sm font-medium tabular-nums">
                Page {pagination.pageIndex + 1} of {pages}
              </div>
              <div className="ml-auto flex items-center gap-2 lg:ml-0">
                <Button variant="outline" size="icon" className="hidden size-8 lg:flex" onClick={() => table.setPageIndex(0)} disabled={!table.getCanPreviousPage()}>
                  <span className="sr-only">Go to first page</span><ChevronsLeftIcon />
                </Button>
                <Button variant="outline" size="icon" className="size-8" onClick={() => table.previousPage()} disabled={!table.getCanPreviousPage()}>
                  <span className="sr-only">Go to previous page</span><ChevronLeftIcon />
                </Button>
                <Button variant="outline" size="icon" className="size-8" onClick={() => table.nextPage()} disabled={!table.getCanNextPage()}>
                  <span className="sr-only">Go to next page</span><ChevronRightIcon />
                </Button>
                <Button variant="outline" size="icon" className="hidden size-8 lg:flex" onClick={() => table.setPageIndex(pages - 1)} disabled={!table.getCanNextPage()}>
                  <span className="sr-only">Go to last page</span><ChevronsRightIcon />
                </Button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
