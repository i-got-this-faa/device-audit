import { PartPrices } from "@/components/part-prices";

export default async function Page({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const query = await searchParams;
  const maker = typeof query.maker === "string" && /^[A-Za-z0-9][A-Za-z0-9 .&()-]{1,63}$/.test(query.maker) ? query.maker : "";
  const model = typeof query.model === "string" && /^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$/.test(query.model) ? query.model : "";
  return <PartPrices key={maker + ":" + model} maker={maker} model={model} />;
}
