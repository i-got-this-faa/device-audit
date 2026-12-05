import type { Metadata } from "next";
import { headers } from "next/headers";
import { ContentNonceProvider } from "@/components/content-nonce";
import { TooltipProvider } from "@/components/ui/tooltip";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Device Audit · Operations console",
  description: "Fleet telemetry and device lifecycle operations.",
  robots: { index: false, follow: false },
};

export default async function Layout({ children }: Readonly<{ children: React.ReactNode }>) {
  const nonce = (await headers()).get("X-Nonce") ?? undefined;
  return <html lang="en"><body><ContentNonceProvider nonce={nonce}><TooltipProvider>{children}</TooltipProvider></ContentNonceProvider></body></html>;
}
