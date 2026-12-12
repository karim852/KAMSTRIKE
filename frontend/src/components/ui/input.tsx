import * as React from "react";
import { cn } from "@/lib/utils";

// shadcn/ui Input + Textarea + a styled native Select (keeps the bundle small and is
// fully keyboard accessible without a custom listbox).
const field =
  "w-full min-w-0 rounded-md border bg-panel-2 px-3 py-1 text-sm text-foreground placeholder:text-faint transition-[color,box-shadow] outline-none focus-visible:border-brand focus-visible:ring-[3px] focus-visible:ring-brand/20 disabled:opacity-50";

function Input({ className, ...props }: React.ComponentProps<"input">) {
  return <input data-slot="input" className={cn(field, "h-9", className)} {...props} />;
}
function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return <textarea data-slot="textarea" className={cn(field, "min-h-16 py-2", className)} {...props} />;
}
function NativeSelect({ className, ...props }: React.ComponentProps<"select">) {
  return <select data-slot="select" className={cn(field, "h-9 pr-8 cursor-pointer", className)} {...props} />;
}

export { Input, Textarea, NativeSelect };
