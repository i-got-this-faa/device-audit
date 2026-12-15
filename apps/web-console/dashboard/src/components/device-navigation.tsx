"use client";

import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { useConsoleWorkspace } from "@/components/console-workspace";
import { LinkTabs } from "@/components/link-tabs";
import { deviceViews } from "@/lib/console-routes";

export function DeviceNavigation({ device }: { device: string }) {
  const { view } = useParams<{ view?: string[] }>();
  const query = useSearchParams();
  const { session } = useConsoleWorkspace();
  if (query.has("fixture")) return null;
  const base = "/console/devices/" + device;
  const tabs = deviceViews
    .filter(({ segment }) => segment !== "lifecycle" || session.role === "admin")
    .map(({ segment, label }) => ({ href: segment ? `${base}/${segment}` : base, label, current: (view?.[0] ?? "") === segment }));
  return <div className="relative z-10 flex items-end justify-between gap-3 bg-card/75 px-4 pt-1 backdrop-blur-xs lg:px-6">
    <LinkTabs label="Device views" variant="underline" tabs={tabs} />
    <Link href={"/console/assistant?" + new URLSearchParams({ device })} className="shrink-0 pb-2 text-sm underline">Ask the assistant</Link>
  </div>;
}
