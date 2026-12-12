import * as React from "react";
import * as ProgressPrimitive from "@radix-ui/react-progress";
import { cn } from "@/lib/utils";

// shadcn/ui Progress (new-york-v4).
function Progress({ className, value, ...props }: React.ComponentProps<typeof ProgressPrimitive.Root>) {
  return (
    <ProgressPrimitive.Root data-slot="progress"
      className={cn("bg-panel-3 relative h-1.5 w-full overflow-hidden rounded-full", className)} {...props}>
      <ProgressPrimitive.Indicator className="bg-brand h-full w-full flex-1 transition-all duration-500"
        style={{ transform: `translateX(-${100 - (value || 0)}%)` }} />
    </ProgressPrimitive.Root>
  );
}

export { Progress };
