import * as React from "react";
import { cn } from "@/lib/utils";

// shadcn/ui Table (new-york-v4).
function Table({ className, ...props }: React.ComponentProps<"table">) {
  return (
    <div data-slot="table-container" className="relative w-full overflow-x-auto">
      <table data-slot="table" className={cn("w-full caption-bottom text-sm", className)} {...props} />
    </div>
  );
}
function TableHeader({ className, ...props }: React.ComponentProps<"thead">) {
  return <thead data-slot="table-header" className={cn("[&_tr]:border-b sticky top-0 z-10 bg-card", className)} {...props} />;
}
function TableBody({ className, ...props }: React.ComponentProps<"tbody">) {
  return <tbody data-slot="table-body" className={cn("[&_tr:last-child]:border-0", className)} {...props} />;
}
function TableRow({ className, ...props }: React.ComponentProps<"tr">) {
  return (
    <tr data-slot="table-row"
      className={cn("border-b border-line-soft transition-colors hover:bg-panel-2/70 data-[state=selected]:bg-panel-2", className)}
      {...props} />
  );
}
function TableHead({ className, ...props }: React.ComponentProps<"th">) {
  return (
    <th data-slot="table-head"
      className={cn("text-faint h-9 px-3 text-left align-middle text-[10.5px] font-semibold uppercase tracking-[0.08em] whitespace-nowrap", className)}
      {...props} />
  );
}
function TableCell({ className, ...props }: React.ComponentProps<"td">) {
  return <td data-slot="table-cell" className={cn("px-3 py-2.5 align-middle", className)} {...props} />;
}

export { Table, TableHeader, TableBody, TableHead, TableRow, TableCell };
