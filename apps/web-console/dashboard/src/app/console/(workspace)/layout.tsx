import { ConsoleWorkspace } from "@/components/console-workspace";

export default function Layout({ children }: { children: React.ReactNode }) {
  return <ConsoleWorkspace>{children}</ConsoleWorkspace>;
}
