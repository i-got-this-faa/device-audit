import { ConsoleAccess } from "@/components/console-access";

export default async function Page({ searchParams }: {
  searchParams: Promise<{ state?: string | string[]; return_to?: string | string[] }>;
}) {
  const query = await searchParams;
  const state = query.state === "denied" || query.state === "unavailable" || query.state === "expired" ? query.state : "anonymous";
  return <ConsoleAccess state={state} returnTo={typeof query.return_to === "string" ? query.return_to : undefined} />;
}
