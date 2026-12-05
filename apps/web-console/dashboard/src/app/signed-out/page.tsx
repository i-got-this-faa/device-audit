import { ConsoleAccess } from "@/components/console-access";

export default async function Page({ searchParams }: { searchParams: Promise<{ reason?: string | string[] }> }) {
  const { reason } = await searchParams;
  return <ConsoleAccess state={reason === "expired" ? "expired" : "signed-out"} />;
}
