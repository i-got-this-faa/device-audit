import { notFound } from "next/navigation";
import { ConsoleRoute } from "@/components/console-route";
import { consoleScreen } from "@/lib/console-routes";

export default async function Page({ params }: { params: Promise<{ view: string[] }> }) {
  const { view } = await params;
  const screen = consoleScreen(view);
  if (!screen) notFound();
  return <ConsoleRoute screen={screen} />;
}
