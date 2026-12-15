import { Suspense } from "react";
import { FleetAssistant } from "@/components/fleet-assistant";

// The assistant reads an optional ?device= selection from the URL.
export default function Page() {
  return <Suspense><FleetAssistant /></Suspense>;
}
