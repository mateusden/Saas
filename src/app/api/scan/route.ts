// app/api/scan/route.ts
import { createManagementClient, runScan } from "../../../lib/scanner";

export const maxDuration = 60;

const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { "Cache-Control": "no-store" } });

// O token só vive nesta requisição: não é gravado nem logado.
export async function POST(req: Request) {
  let body: { token?: unknown; ref?: unknown };
  try {
    body = await req.json();
  } catch {
    return json({ error: "Corpo da requisição inválido." }, 400);
  }
  const token = typeof body.token === "string" ? body.token.trim() : "";
  const ref = typeof body.ref === "string" ? body.ref.trim() : "";
  if (!token.startsWith("sbp_")) return json({ error: "O token deve começar com sbp_." }, 400);
  if (!/^[a-z0-9]{20}$/.test(ref)) return json({ error: "O ref deve ter 20 letras minúsculas e números." }, 400);

  const result = await runScan(createManagementClient(token, ref));
  // Se nada foi verificado, não devolva nota 100: seria falsa segurança.
  if (result.findings.length === 0 && result.notChecked.length > 0) {
    return json({ error: `Não consegui consultar o projeto. ${result.notChecked[0]}` }, 502);
  }
  return json(result);
}
