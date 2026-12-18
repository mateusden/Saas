// lib/scanner.ts
// Scanner de saúde para projetos Supabase.
// Três partes: (1) QUERIES: o SQL exato que roda, (2) checks: análise pura, sem rede,
// (3) cliente da Management API + runScan. Sem dependências.

// ---------- Tipos ----------

export type Level = "critico" | "atencao" | "info";

export interface Finding {
  id: string; // estável, bom para histórico e alertas ("o que mudou desde a última vez")
  level: Level;
  title: string;
  detail: string;
  fix?: string;
}

export interface ScanResult {
  score: number; // 0 a 100, regra provisória (ver computeScore)
  findings: Finding[];
  notChecked: string[]; // o que não deu para verificar, com o motivo
  scannedAt: string;
}

export interface BackupInfo {
  walg_enabled?: boolean;
  pitr_enabled?: boolean;
  backups?: Array<Record<string, unknown>>;
}

export interface ScannerClient {
  query(sql: string): Promise<Record<string, unknown>[]>;
  backups(): Promise<BackupInfo>;
}

export interface TableRow { tabela: string }
export interface ColumnRow { table_name: string; column_name: string }
export interface PolicyRow {
  tablename: string;
  policyname: string;
  cmd: string;
  roles: string | null; // "public,anon"
  qual: string | null;
  with_check: string | null;
}
export interface BucketRow {
  id: string;
  public: boolean;
  file_size_limit: number | string | null;
  allowed_mime_types: string | null; // "image/png,image/jpeg"
}
export interface ViewRow { view: string }
export interface FunctionRow { proname: string; args: string | null; proconfig: string | null }

// ---------- 1) SQL exato (mostre isto ao usuário: é a base da confiança) ----------
// Só catálogos do Postgres e storage.buckets. Nenhuma consulta lê linhas de tabelas do usuário.
// O endpoint read-only exige nomes qualificados com o schema.

export const QUERIES = {
  tablesWithoutRls: `
    select c.relname as tabela
    from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p') and not c.relrowsecurity
    order by 1`,
  tablesRlsWithoutPolicy: `
    select c.relname as tabela
    from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p') and c.relrowsecurity
      and not exists (select 1 from pg_catalog.pg_policies p
                      where p.schemaname = 'public' and p.tablename = c.relname)
    order by 1`,
  columns: `
    select table_name, column_name
    from information_schema.columns
    where table_schema = 'public'`,
  policies: `
    select tablename, policyname, cmd, array_to_string(roles, ',') as roles, qual, with_check
    from pg_catalog.pg_policies where schemaname = 'public'
    order by tablename, policyname`,
  storageExists: `select 1 as existe from pg_catalog.pg_namespace where nspname = 'storage'`,
  buckets: `
    select id, public, file_size_limit, array_to_string(allowed_mime_types, ',') as allowed_mime_types
    from storage.buckets order by id`,
  viewsWithoutInvoker: `
    select c.relname as view
    from pg_catalog.pg_class c join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind = 'v'
      and not coalesce(array_to_string(c.reloptions, ',') like '%security_invoker=true%', false)
    order by 1`,
  securityDefinerFunctions: `
    select p.proname, pg_catalog.pg_get_function_identity_arguments(p.oid) as args,
           array_to_string(p.proconfig, ' | ') as proconfig
    from pg_catalog.pg_proc p join pg_catalog.pg_namespace n on n.oid = p.pronamespace
    where n.nspname = 'public' and p.prosecdef
    order by 1`,
} as const;

// ---------- 2) Análise pura ----------

const WRITE_CMDS = new Set(["INSERT", "UPDATE", "DELETE", "ALL"]);
const SENSITIVE_READ =
  /(e_?mail|phone|telefone|celular|cpf|cnpj|senha|password|token|secret|birth|nascimento|address|endereco|cep)/i;
const SENSITIVE_PERMISSION =
  /^(role|is_admin|admin|plan|plano|credits|creditos|balance|saldo|is_verified|verified|is_premium|premium)$/i;

// Nomes vêm do banco do usuário: nunca coloque em SQL de correção sem aspas.
export const quoteIdent = (name: string) => `"${name.replace(/"/g, '""')}"`;
const splitList = (v: string | null | undefined) => (v ? v.split(",").filter(Boolean) : []);

export function checkRls(noRls: TableRow[], noPolicy: TableRow[]): Finding[] {
  const out: Finding[] = [];
  for (const { tabela } of noRls) {
    out.push({
      id: `rls-off:${tabela}`,
      level: "critico",
      title: `Tabela sem RLS: ${tabela}`,
      detail: "Qualquer pessoa com a chave pública pode ler e alterar os dados desta tabela.",
      fix: `Crie as políticas primeiro e depois rode: alter table public.${quoteIdent(tabela)} enable row level security; (ligar sem políticas bloqueia o app)`,
    });
  }
  for (const { tabela } of noPolicy) {
    out.push({
      id: `rls-no-policy:${tabela}`,
      level: "info",
      title: `RLS ligado sem política: ${tabela}`,
      detail:
        "Ninguém acessa esta tabela pela API. É o esperado para tabelas internas (como admins); se o app deveria usá-la, falta uma política.",
    });
  }
  return out;
}

export function checkPolicies(policies: PolicyRow[], columns: ColumnRow[]): Finding[] {
  const out: Finding[] = [];
  const colsByTable = new Map<string, string[]>();
  for (const c of columns) {
    const list = colsByTable.get(c.table_name) ?? [];
    list.push(c.column_name);
    colsByTable.set(c.table_name, list);
  }

  const publicRead = new Set<string>();
  const ownerUpdates = new Set<string>();

  for (const p of policies) {
    const roles = splitList(p.roles);
    const open = roles.includes("public") || roles.includes("anon");
    const qual = (p.qual ?? "").trim().toLowerCase();
    const wc = (p.with_check ?? "").trim().toLowerCase();
    const where = `${p.tablename} / ${p.policyname}`;

    if (WRITE_CMDS.has(p.cmd)) {
      if (qual === "true" || wc === "true") {
        out.push({
          id: `write-open:${p.tablename}:${p.policyname}`,
          level: "critico",
          title: `Política de escrita liberada: ${where}`,
          detail: `O comando ${p.cmd} tem condição "true": ${
            open ? "qualquer pessoa, mesmo sem login," : "qualquer usuário logado"
          } pode alterar dados.`,
          fix: "Troque a condição por algo como (user_id = (select auth.uid())).",
        });
        continue;
      }
      const text = `${p.qual ?? ""} ${p.with_check ?? ""}`;
      if (open && !/auth\.uid\(\)|is_admin\(/i.test(text)) {
        out.push({
          id: `write-no-owner:${p.tablename}:${p.policyname}`,
          level: "atencao",
          title: `Escrita aberta sem verificação de dono: ${where}`,
          detail: `A política de ${p.cmd} vale para o papel público/anon e não vi auth.uid() nem is_admin() na condição.`,
          fix: "Confirme se a condição realmente exige login e dono do registro.",
        });
      }
      if ((p.cmd === "UPDATE" || p.cmd === "ALL") && !/is_admin\(/i.test(text)) {
        ownerUpdates.add(p.tablename);
      }
    } else if (p.cmd === "SELECT" && qual === "true") {
      publicRead.add(p.tablename);
    }
  }

  for (const t of publicRead) {
    const sens = (colsByTable.get(t) ?? []).filter((c) => SENSITIVE_READ.test(c));
    if (sens.length) {
      out.push({
        id: `public-read-sensitive:${t}`,
        level: "atencao",
        title: `Leitura pública com coluna possivelmente sensível: ${t}`,
        detail: `Qualquer pessoa pode ler esta tabela e ela tem as colunas: ${sens.join(", ")}.`,
        fix: "Mova os dados privados para uma tabela com leitura só do dono.",
      });
    } else {
      out.push({
        id: `public-read:${t}`,
        level: "info",
        title: `Leitura pública: ${t}`,
        detail:
          "Qualquer pessoa pode ler esta tabela. Normal para catálogos e perfis públicos; não vi colunas com nome sensível.",
      });
    }
  }

  for (const t of ownerUpdates) {
    const sens = (colsByTable.get(t) ?? []).filter((c) => SENSITIVE_PERMISSION.test(c));
    if (sens.length) {
      out.push({
        id: `self-edit-permission:${t}`,
        level: "atencao",
        title: `Usuário pode editar coluna de permissão: ${t}`,
        detail: `O dono pode atualizar a própria linha e a tabela tem: ${sens.join(", ")}. Ele pode conseguir mudar isso sozinho.`,
        fix: "Restrinja as colunas editáveis (grants por coluna ou trigger) ou mova esses campos para outra tabela.",
      });
    }
  }
  return out;
}

export function checkBuckets(buckets: BucketRow[]): Finding[] {
  const out: Finding[] = [];
  for (const b of buckets) {
    if (!b.public) continue;
    const missing: string[] = [];
    if (!b.file_size_limit) missing.push("limite de tamanho");
    if (splitList(b.allowed_mime_types).length === 0) missing.push("tipos de arquivo permitidos");
    if (missing.length) {
      out.push({
        id: `bucket-no-limits:${b.id}`,
        level: "atencao",
        title: `Bucket público sem limites: ${b.id}`,
        detail: `Falta definir: ${missing.join(" e ")}. Usuários logados podem enviar arquivos grandes ou de tipos inesperados.`,
        fix: "Defina file_size_limit e allowed_mime_types no bucket.",
      });
    } else {
      out.push({
        id: `bucket-public:${b.id}`,
        level: "info",
        title: `Bucket público: ${b.id}`,
        detail: "Arquivos acessíveis por link. Tem limite de tamanho e de tipos, o que é bom.",
      });
    }
  }
  return out;
}

export function checkViews(views: ViewRow[]): Finding[] {
  return views.map(({ view }) => ({
    id: `view-no-invoker:${view}`,
    level: "atencao" as const,
    title: `View sem security_invoker: ${view}`,
    detail: "A view roda com as permissões do dono e pode ignorar a RLS das tabelas que ela lê.",
    fix: `alter view public.${quoteIdent(view)} set (security_invoker = true);`,
  }));
}

export function checkFunctions(funcs: FunctionRow[]): Finding[] {
  const out: Finding[] = [];
  for (const f of funcs) {
    const sig = `public.${quoteIdent(f.proname)}(${f.args ?? ""})`;
    const sp = (f.proconfig ?? "").split(" | ").find((c) => c.startsWith("search_path="));
    if (!sp) {
      out.push({
        id: `secdef-no-path:${f.proname}(${f.args ?? ""})`,
        level: "atencao",
        title: `Função SECURITY DEFINER sem search_path: ${f.proname}`,
        detail:
          "Roda com permissões altas e sem search_path fixo, o que abre espaço para ataque por substituição de objetos.",
        fix: `alter function ${sig} set search_path = '';  (e use nomes completos, como public.tabela, dentro da função)`,
      });
    } else if (/=\s*"?public"?\s*$/.test(sp)) {
      out.push({
        id: `secdef-path-public:${f.proname}(${f.args ?? ""})`,
        level: "info",
        title: `Função SECURITY DEFINER com search_path=public: ${f.proname}`,
        detail: "Funciona, mas o mais seguro é search_path vazio com nomes completos no corpo da função.",
        fix: `alter function ${sig} set search_path = '';  (confira antes se o corpo usa nomes completos)`,
      });
    }
  }
  return out;
}

export function checkBackups(info: BackupInfo): Finding[] {
  const list = Array.isArray(info.backups) ? info.backups : [];
  if (list.length === 0 && !info.pitr_enabled) {
    return [
      {
        id: "backup-none",
        level: "critico",
        title: "Nenhum backup disponível",
        detail:
          "A API não lista nenhum backup para este projeto e a recuperação ponto-a-ponto (PITR) está desligada. Se o banco for apagado ou corrompido, pode não haver como voltar. Projetos no plano Free não têm backups automáticos diários.",
        fix: "Exporte o banco regularmente (pg_dump) ou faça upgrade para um plano com backups. Os backups nativos também não cobrem os arquivos do Storage.",
      },
    ];
  }
  const dates = list
    .map((b) => (b.inserted_at ?? b.created_at ?? b.timestamp) as string | undefined)
    .filter((d): d is string => Boolean(d))
    .sort();
  const last = dates.length ? dates[dates.length - 1] : null;
  return [
    {
      id: "backup-status",
      level: "info",
      title: "Situação do backup",
      detail: `Backups listados: ${list.length}. Último: ${last ?? "sem data na resposta"}. PITR: ${
        info.pitr_enabled ? "ligado" : "desligado"
      }. Isto não prova que a restauração funciona, e os backups nativos não cobrem os arquivos do Storage.`,
    },
  ];
}

// Regra provisória: só para dar uma noção. Calibre depois com projetos reais.
export function computeScore(findings: Finding[]): number {
  let score = 100;
  for (const f of findings) {
    if (f.level === "critico") score -= 30;
    else if (f.level === "atencao") score -= 10;
  }
  return Math.max(0, score);
}

// ---------- 3) Cliente da Management API + execução ----------

const REF_RE = /^[a-z0-9]{20}$/;

// Funciona com token pessoal com escopo (sbp_fc...) e com token OAuth: os dois vão em Bearer.
export function createManagementClient(token: string, ref: string): ScannerClient {
  if (!REF_RE.test(ref)) throw new Error("Ref do projeto inválido (esperado 20 letras/números).");
  const base = `https://api.supabase.com/v1/projects/${ref}`;

  async function call(path: string, init?: RequestInit): Promise<unknown> {
    const res = await fetch(base + path, {
      ...init,
      signal: AbortSignal.timeout(20_000),
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`HTTP ${res.status} em ${path}: ${text.slice(0, 200) || "(corpo vazio)"}`);
    try {
      return JSON.parse(text);
    } catch {
      return text;
    }
  }

  return {
    async query(sql) {
      const r = (await call("/database/query/read-only", {
        method: "POST",
        body: JSON.stringify({ query: sql }),
      })) as unknown;
      if (Array.isArray(r)) return r as Record<string, unknown>[];
      const o = r as { result?: unknown; rows?: unknown };
      return ((o?.result ?? o?.rows ?? []) as Record<string, unknown>[]);
    },
    async backups() {
      return (await call("/database/backups")) as BackupInfo;
    },
  };
}

export async function runScan(client: ScannerClient): Promise<ScanResult> {
  const findings: Finding[] = [];
  const notChecked: string[] = [];

  // Um passo que falha não derruba os outros; vira "não verificado" com o motivo.
  async function step(name: string, fn: () => Promise<Finding[]>) {
    try {
      findings.push(...(await fn()));
    } catch (e) {
      notChecked.push(`${name}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  const q = <T>(sql: string) => client.query(sql) as Promise<T[]>;

  await step("RLS", async () =>
    checkRls(await q<TableRow>(QUERIES.tablesWithoutRls), await q<TableRow>(QUERIES.tablesRlsWithoutPolicy))
  );
  await step("políticas", async () =>
    checkPolicies(await q<PolicyRow>(QUERIES.policies), await q<ColumnRow>(QUERIES.columns))
  );
  await step("storage", async () => {
    const has = await q<{ existe: number }>(QUERIES.storageExists);
    return has.length ? checkBuckets(await q<BucketRow>(QUERIES.buckets)) : [];
  });
  await step("views", async () => checkViews(await q<ViewRow>(QUERIES.viewsWithoutInvoker)));
  await step("funções", async () => checkFunctions(await q<FunctionRow>(QUERIES.securityDefinerFunctions)));
  await step("backup", async () => checkBackups(await client.backups()));

  const order: Record<Level, number> = { critico: 0, atencao: 1, info: 2 };
  findings.sort((a, b) => order[a.level] - order[b.level]);

  return { score: computeScore(findings), findings, notChecked, scannedAt: new Date().toISOString() };
}
