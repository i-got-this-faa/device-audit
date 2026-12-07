"use client";

import { LoaderCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { HardwareBackdrop } from "@/components/hardware-backdrop";
import { signInTarget } from "@/lib/console-routes";

export type AccessState = "checking" | "anonymous" | "expired" | "signed-out" | "denied" | "unavailable" | "unconfigured";

const copy = {
  anonymous: ["Sign in to Device Audit", "Use your organization’s GitHub account."],
  expired: ["Session expired", "Sign in again to continue."],
  "signed-out": ["Signed out", ""],
  denied: ["Sign-in denied", "Contact your administrator for access."],
  unavailable: ["Sign-in service unavailable", "Try again in a moment."],
  unconfigured: ["Sign-in is not configured", "Configure GitHub OAuth and the controller database to open the console."],
};

export function ConsoleAccess({ state, returnTo = "/console/dashboard", retry }: {
  state: AccessState; returnTo?: string; retry?: () => void;
}) {
  if (state === "checking") return <main className="grid min-h-svh place-items-center p-4">
    <p className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
      <LoaderCircle className="size-4 motion-safe:animate-spin" aria-hidden="true" /> Checking session…
    </p>
    <noscript><p>The console needs JavaScript to check your session and load device data.</p></noscript>
  </main>;

  const [title, description] = copy[state];
  const canTryAgain = retry && (state === "unavailable" || state === "unconfigured");

  return <main className="relative grid min-h-svh place-items-center bg-background p-4">
    <HardwareBackdrop />
    <div className="relative z-10 flex w-full max-w-sm flex-col items-center gap-6">
      <div className="flex size-12 items-center justify-center rounded-2xl border border-border/70 bg-card/85 text-foreground shadow-2xs backdrop-blur-xs" aria-hidden="true">
        <svg viewBox="0 0 32 32" fill="currentColor" className="size-6">
          <path d="M4 5h24l-5 5H9v3h12l-5 5H9v3h14l5 5H4z" />
          <path d="m24 14 4 4h-8z" />
        </svg>
      </div>
      <Card className="w-full bg-card/90 shadow-sm backdrop-blur-sm" aria-labelledby="access-title">
        <CardHeader>
          <CardTitle><h1 id="access-title" className="text-xl font-semibold">{title}</h1></CardTitle>
          {description && <CardDescription>{description}</CardDescription>}
        </CardHeader>
        <CardContent>
          {canTryAgain ? <Button onClick={retry}>Try again</Button> :
            <Button asChild className="w-full" size="lg"><a href={signInTarget(returnTo)}>Continue with GitHub</a></Button>}
        </CardContent>
      </Card>
    </div>
  </main>;
}
