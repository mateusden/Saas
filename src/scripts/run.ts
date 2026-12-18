// Uso: SUPABASE_ACCESS_TOKEN=... PROJECT_REF=... npx tsx run.ts
import { createManagementClient, runScan } from "@/lib/scanner";

async function main() {
  const { SUPABASE_ACCESS_TOKEN: token, PROJECT_REF: ref } = process.env;
  if (!token || !ref) throw new Error("Defina SUPABASE_ACCESS_TOKEN e PROJECT_REF.");

  const r = await runScan(createManagementClient(token, ref));
  console.log(`Nota: ${r.score}/100\n`);
  for (const f of r.findings) console.log(`[${f.level}] ${f.title}\n  ${f.detail}${f.fix ? `\n  Correção: ${f.fix}` : ""}\n`);
  if (r.notChecked.length) console.log("Não verificado:\n- " + r.notChecked.join("\n- "));
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1)
})
