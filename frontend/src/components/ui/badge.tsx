import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

// shadcn/ui Badge (new-york-v4) plus KamStrike tones.
const badgeVariants = cva(
  "inline-flex items-center justify-center rounded-md border px-2 py-0.5 text-[11px] font-medium w-fit whitespace-nowrap shrink-0 [&>svg]:size-3 gap-1 [&>svg]:pointer-events-none",
  {
    variants: {
      variant: {
        default: "border-transparent bg-primary text-primary-foreground",
        secondary: "border-transparent bg-panel-2 text-fg-dim",
        outline: "text-muted-foreground bg-panel-2/60",
        ok: "border-brand-dim/60 text-brand bg-brand/10",
        warn: "border-high/50 text-high bg-high/10",
        live: "border-record/50 text-record bg-record/10",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

function Badge({
  className, variant, asChild = false, ...props
}: React.ComponentProps<"span"> & VariantProps<typeof badgeVariants> & { asChild?: boolean }) {
  const Comp = asChild ? Slot : "span";
  return <Comp data-slot="badge" className={cn(badgeVariants({ variant }), className)} {...props} />;
}

export { Badge, badgeVariants };
