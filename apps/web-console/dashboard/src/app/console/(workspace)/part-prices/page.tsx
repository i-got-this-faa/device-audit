import { PartPrices } from "@/components/part-prices";

export default async function Page({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const query = await searchParams;
  const maker = typeof query.maker === "string" && /^[A-Za-z0-9][A-Za-z0-9 .&()-]{1,63}$/.test(query.maker) ? query.maker : "";
  const model = typeof query.model === "string" && /^[A-Za-z0-9][A-Za-z0-9._/-]{2,63}$/.test(query.model) ? query.model : "";
  const device = typeof query.device_id === "string" && query.device_id.length <= 128 ? query.device_id : "";
  return <PartPrices key={JSON.stringify([maker, model, device])} device={device} maker={maker} model={model} />;
}
