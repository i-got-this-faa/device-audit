import { DeviceNavigation } from "@/components/device-navigation";
import { notFound } from "next/navigation";
import { consoleIdentifier } from "@/lib/console-routes";

export default async function Layout({ children, params }: {
  children: React.ReactNode; params: Promise<{ device: string }>;
}) {
  const device = consoleIdentifier((await params).device);
  if (!device) notFound();
  return <><DeviceNavigation device={device} />{children}</>;
}
