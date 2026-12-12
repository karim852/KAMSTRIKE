import { cn } from "@/lib/utils";

// shadcn/ui Skeleton.
function Skeleton({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="skeleton" className={cn("bg-panel-2 animate-pulse rounded-md", className)} {...props} />;
}

export { Skeleton };
