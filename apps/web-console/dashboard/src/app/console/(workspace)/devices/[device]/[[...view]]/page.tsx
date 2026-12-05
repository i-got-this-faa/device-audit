import { notFound } from "next/navigation";
import { ConsoleRoute } from "@/components/console-route";
import { consoleIdentifier, consoleScreen } from "@/lib/console-routes";

export default async function Page({ params }: { params: Promise<{ device: string; view?: string[] }> }) {
  const { device: segment, view = [] } = await params;
  const device = consoleIdentifier(segment);
  if (!device) notFound();
  const screen = consoleScreen(["devices", device, ...view]);
  if (!screen) notFound();
  return <ConsoleRoute screen={screen} device={device} />;
}
