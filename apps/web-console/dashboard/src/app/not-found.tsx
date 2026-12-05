import Link from "next/link";
import { Button } from "@/components/ui/button";

export default function NotFound() {
  return <main className="mx-auto grid max-w-lg gap-4 p-8">
    <h1 className="text-2xl font-semibold">Page not found</h1>
    <Button asChild variant="outline" className="w-fit"><Link href="/console/dashboard">Open dashboard</Link></Button>
  </main>;
}
