import { useEffect, useState } from "react";
import { AlertTriangle, KeyRound, Loader2, Rocket } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input, NativeSelect, Textarea } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import { useApp } from "@/lib/context";
import { navigate } from "@/lib/router";

const STAGES = [
  ["checks", "Vendor checks", true], ["templates", "Templates", true], ["creds", "Default credentials", true],
  ["streams", "Media discovery", true], ["login_discovery", "Login surfaces", true],
  ["screenshots", "Screenshots", false], ["geoip", "Geolocation lookup", false],
] as const;

const TOKEN_KEY = "kamstrike-token";

export default function NewScan({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const { meta, reloadScans } = useApp();
  const [targets, setTargets] = useState("");
  const [label, setLabel] = useState("");
  const [operator, setOperator] = useState("");
  const [profile, setProfile] = useState("quick");
  const [ports, setPorts] = useState("");
  const [minSev, setMinSev] = useState("info");
  const [credN, setCredN] = useState(8);
  const [stages, setStages] = useState<Record<string, boolean>>(Object.fromEntries(STAGES.map(([k, , d]) => [k, d])));
  const [exploit, setExploit] = useState(false);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => { try { setToken(localStorage.getItem(TOKEN_KEY) || ""); } catch { /* storage blocked */ } }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    try {
      const res = await api<{ id: string; hosts: number }>("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-KAMSTRIKE-Token": token.trim() },
        body: JSON.stringify({
          targets: targets.split(/[\s,]+/).filter(Boolean), label, operator, profile, ports,
          min_severity: minSev, cred_attempts: credN, ...stages, exploit,
        }),
      });
      try { localStorage.setItem(TOKEN_KEY, token.trim()); } catch { /* storage blocked */ }
      onOpenChange(false);
      reloadScans();
      navigate("scans", res.id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="sm:max-w-[560px]">
        <SheetHeader>
          <SheetTitle>New scan</SheetTitle>
          <SheetDescription>Only scan devices you are authorised to test.</SheetDescription>
        </SheetHeader>
        <form onSubmit={submit} className="flex flex-col gap-5 px-5 pb-8">
          <Field label="Targets" hint="IP, CIDR, 10.0.0.1-50 range or hostname; comma or space separated">
            <Textarea required value={targets} onChange={(e) => setTargets(e.target.value)} placeholder="192.168.1.0/24, 10.0.5.10" className="font-mono" rows={2} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Label"><Input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="job, ticket…" /></Field>
            <Field label="Operator"><Input value={operator} onChange={(e) => setOperator(e.target.value)} placeholder="your name" /></Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Port profile">
              <NativeSelect value={profile} onChange={(e) => setProfile(e.target.value)}>
                {Object.entries(meta?.profiles || { quick: 0 }).map(([k, n]) => <option key={k} value={k}>{k} · {n} ports</option>)}
              </NativeSelect>
            </Field>
            <Field label="Explicit ports"><Input value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="80,443,8000" className="font-mono" /></Field>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Minimum severity">
              <NativeSelect value={minSev} onChange={(e) => setMinSev(e.target.value)}>
                {(meta?.severities || ["info"]).map((s) => <option key={s} value={s}>{s}</option>)}
              </NativeSelect>
            </Field>
            <Field label="Credential attempts per surface">
              <Input type="number" min={0} max={40} value={credN} onChange={(e) => setCredN(+e.target.value)} />
            </Field>
          </div>
          <Separator />
          <fieldset>
            <legend className="mb-3 text-[11px] font-semibold tracking-[0.09em] text-faint uppercase">Stages</legend>
            <div className="grid grid-cols-2 gap-x-4 gap-y-3">
              {STAGES.map(([k, l]) => {
                const disabled = k === "screenshots" && meta && !meta.screenshots.available;
                return (
                  <Label key={k} className="cursor-pointer" title={disabled ? meta!.screenshots.reason : undefined}>
                    <Checkbox checked={stages[k]} disabled={!!disabled} onCheckedChange={(v) => setStages((s) => ({ ...s, [k]: !!v }))} />{l}
                  </Label>
                );
              })}
            </div>
            {stages.geoip && <p className="mt-2 text-[12px] text-muted-foreground">Geolocation sends each responding IP to a lookup service and places devices on the world map.</p>}
          </fieldset>
          <Label className="cursor-pointer items-start rounded-lg border border-critical/40 bg-critical/5 p-3 leading-snug">
            <Checkbox checked={exploit} onCheckedChange={(v) => setExploit(!!v)} className="mt-0.5" />
            <span><span className="flex items-center gap-1.5 font-semibold text-critical"><AlertTriangle className="size-3.5" />Allow --exploit</span>
              <span className="mt-1 block font-normal text-muted-foreground">State-changing verification: command execution and marker files. Off by default.</span></span>
          </Label>
          <Field label="Dashboard token" hint="Printed in the terminal when the dashboard started. Remembered in this browser.">
            <div className="relative">
              <KeyRound className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-faint" />
              <Input required value={token} onChange={(e) => setToken(e.target.value)} placeholder="paste token" className="pl-8 font-mono" type="password" autoComplete="off" />
            </div>
          </Field>
          {error && <p role="alert" className="rounded-md border border-critical/40 bg-critical/10 px-3 py-2 text-sm text-critical">{error}</p>}
          <Button type="submit" size="lg" disabled={busy}>{busy ? <Loader2 className="animate-spin" /> : <Rocket />}Start scan</Button>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <span className="text-[11px] font-semibold tracking-[0.08em] text-faint uppercase">{label}</span>
      {children}
      {hint && <span className="text-[11.5px] text-faint">{hint}</span>}
    </div>
  );
}
