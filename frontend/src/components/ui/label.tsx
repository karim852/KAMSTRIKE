import * as React from "react";
import * as LabelPrimitive from "@radix-ui/react-label";
import { cn } from "@/lib/utils";

// shadcn/ui Label (new-york-v4).
function Label({ className, ...props }: React.ComponentProps<typeof LabelPrimitive.Root>) {
  return (
    <LabelPrimitive.Root data-slot="label"
      className={cn("flex items-center gap-2 text-[13px] leading-none font-medium text-fg-dim select-none peer-disabled:cursor-not-allowed peer-disabled:opacity-50", className)}
      {...props} />
  );
}

export { Label };
