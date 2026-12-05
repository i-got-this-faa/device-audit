"use client";

import { LoaderCircle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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

  return <main className="grid min-h-svh place-items-center bg-muted/40 p-4">
    <Card className="w-full max-w-sm" aria-labelledby="access-title">
      <CardHeader>
        <CardTitle><h1 id="access-title" className="text-xl font-semibold">{title}</h1></CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent>
        {canTryAgain ? <Button onClick={retry}>Try again</Button> :
          <Button asChild className="w-full" size="lg"><a href={signInTarget(returnTo)}>Continue with GitHub</a></Button>}
      </CardContent>
    </Card>
  </main>;
}
