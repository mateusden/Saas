
"use client";
import { useState } from "react";

type Level = "critico" | "atencao" | "info";
type Finding = { id: string; level: Level; title: string; detail: string; fix?: string };
type Result = { score: number; findings: Finding[]; notChecked: string[] };

const LEVELS: Record<Level, { label: string; badge: string; bar: string }> = {
  critico: {
    label: "Crítico",
    badge: "bg-[#D65353]/10 text-[#B83E3E] dark:bg-[#D65353]/15 dark:text-[#F08080]",
    bar: "border-l-[#D65353]",
  },
  atencao: {
    label: "Atenção",
    badge: "bg-[#D5A044]/15 text-[#956B20] dark:bg-[#D5A044]/15 dark:text-[#E5B85F]",
    bar: "border-l-[#D5A044]",
  },
  info: {
    label: "Informação",
    badge: "bg-[#69776D]/10 text-[#526454] dark:bg-[#B5C3B9]/10 dark:text-[#B5C3B9]",
    bar: "border-l-[#69776D]",
  },
};

const input =
  "mt-1 w-full rounded-lg border border-[#DCE2DB] bg-white px-3 py-2 text-sm outline-none focus:border-[#83B99A] focus:ring-2 focus:ring-[#83B99A]/20 dark:border-[#3B493F] dark:bg-[#2B382F] dark:text-[#F3F5F0] dark:placeholder:text-[#87958A]";

function Score({ value }: { value: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  const color = value >= 80 ? "#15966A" : value >= 50 ? "#D5A044" : "#D65353";
  return (
    <div className="relative h-32 w-32 shrink-0">
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" strokeWidth="10" className="stroke-[#E2E8E0] dark:stroke-[#3B493F]" />
        <circle
          cx="60"
          cy="60"
          r={r}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          stroke={color}
          strokeDasharray={c}
          strokeDashoffset={c * (1 - value / 100)}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-bold">{value}</span>
        <span className="text-xs text-[#69776D] dark:text-[#B5C3B9]">de 100</span>
      </div>
    </div>
  );
}

function Copy({ text }: { text: string }) {
  const [ok, setOk] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setOk(true);
          setTimeout(() => setOk(false), 1500);
        } catch {}
      }}
      className="shrink-0 rounded-md border border-[#DCE2DB] px-2 py-1 text-xs hover:bg-[#EDF2EC] dark:border-[#3B493F] dark:hover:bg-[#344238]"
    >
      {ok ? "Copiado" : "Copiar"}
    </button>
  );
}

function Card({ f }: { f: Finding }) {
  const l = LEVELS[f.level];
  return (
    <article
      className={`rounded-lg border border-l-4 border-[#E2E8E0] bg-white p-4 dark:border-[#3B493F] dark:bg-[#2B382F] ${l.bar}`}
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${l.badge}`}>{l.label}</span>
        <h3 className="text-sm font-semibold">{f.title}</h3>
      </div>
      <p className="mt-2 text-sm text-[#69776D] dark:text-[#B5C3B9]">{f.detail}</p>
      {f.fix && (
        <div className="mt-3 flex items-start gap-2 rounded-md bg-[#F3F5F0] p-3 dark:bg-[#202923]">
          <div className="min-w-0 flex-1">
            <div className="text-xs font-medium text-[#69776D] dark:text-[#B5C3B9]">Como corrigir</div>
            <code className="mt-1 block whitespace-pre-wrap break-words font-mono text-xs">{f.fix}</code>
          </div>
          <Copy text={f.fix} />
        </div>
      )}
    </article>
  );
}

export default function Home() {
  const [token, setToken] = useState("");
  const [ref, setRef] = useState("");
  const [res, setRes] = useState<Result | null>(null);
  const [erro, setErro] = useState("");
  const [loading, setLoading] = useState(false);

  async function scan(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setErro("");
    setRes(null);
    try {
      const r = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, ref }),
      });
      const data = await r.json();
      if (r.ok) setRes(data);
      else setErro(data.error ?? "Erro inesperado.");
    } catch {
      setErro("Falha de rede.");
    }
    setLoading(false);
  }

  const by = (lv: Level) => (res ? res.findings.filter((f) => f.level === lv) : []);
  const criticos = by("critico");
  const atencoes = by("atencao");
  const infos = by("info");

  return (
    <main className="min-h-screen bg-[#F3F5F0] font-sans text-[#202923] dark:bg-[#202923] dark:text-[#F3F5F0]">
      <div className="mx-auto max-w-2xl px-4 py-12">
        <p className="text-sm font-medium text-[#648F72] dark:text-[#83B99A]">Supabase · saúde e segurança</p>
        <h1 className="mt-1 text-3xl font-semibold tracking-tight">Seu banco está protegido?</h1>
        <p className="mt-2 text-[#69776D] dark:text-[#B5C3B9]">
          Verificamos RLS, políticas, buckets, funções e backups, e explicamos cada problema em português, com a
          correção pronta para copiar.
        </p>

        <form
          onSubmit={scan}
          className="mt-8 rounded-xl border border-[#E2E8E0] bg-white p-5 shadow-sm dark:border-[#3B493F] dark:bg-[#2B382F]"
        >
          <label className="block text-sm font-medium">
            Token de acesso
            <input
              className={input}
              type="password"
              autoComplete="off"
              placeholder="sbp_fc..."
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </label>
          <p className="mt-1 text-xs text-[#69776D] dark:text-[#B5C3B9]">
            Gere em Account → Access Tokens, limitado a este projeto, com leitura de Database, Backups e Storage. Ele é
            usado só nesta verificação e não é gravado pelo código.
          </p>
          <label className="mt-4 block text-sm font-medium">
            Ref do projeto
            <input
              className={input}
              placeholder="20 letras e números, na URL do Dashboard"
              value={ref}
              onChange={(e) => setRef(e.target.value)}
            />
          </label>
          <button
            disabled={loading || !token || !ref}
            className="mt-5 w-full rounded-lg bg-[#83B99A] px-4 py-2.5 text-sm font-medium text-[#202923] hover:bg-[#72A989] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? "Verificando..." : "Verificar meu projeto"}
          </button>
        </form>

        {erro && (
          <p className="mt-6 rounded-lg border border-[#D65353]/25 bg-[#D65353]/10 p-3 text-sm text-[#B83E3E] dark:border-[#D65353]/30 dark:bg-[#D65353]/10 dark:text-[#F08080]">
            {erro}
          </p>
        )}

        {res && (
          <section className="mt-10">
            <div className="flex items-center gap-6 rounded-xl border border-[#E2E8E0] bg-white p-5 dark:border-[#3B493F] dark:bg-[#2B382F]">
              <Score value={res.score} />
              <div>
                <h2 className="text-lg font-semibold">Resultado</h2>
                <div className="mt-2 flex flex-wrap gap-2 text-xs">
                  <span className={`rounded-full px-2 py-1 ${LEVELS.critico.badge}`}>{criticos.length} crítico(s)</span>
                  <span className={`rounded-full px-2 py-1 ${LEVELS.atencao.badge}`}>{atencoes.length} atenção</span>
                  <span className={`rounded-full px-2 py-1 ${LEVELS.info.badge}`}>{infos.length} informação</span>
                </div>
                {criticos.length + atencoes.length === 0 && (
                  <p className="mt-3 text-sm text-[#15966A] dark:text-[#55C69B]">
                    Nenhum problema crítico nas verificações feitas.
                  </p>
                )}
              </div>
            </div>

            <div className="mt-4 space-y-3">
              {[...criticos, ...atencoes].map((f) => (
                <Card key={f.id} f={f} />
              ))}
            </div>

            {infos.length > 0 && (
              <details className="mt-4">
                <summary className="cursor-pointer text-sm font-medium text-[#69776D] dark:text-[#B5C3B9]">
                  Ver {infos.length} informação(ões) sem risco
                </summary>
                <div className="mt-3 space-y-3">
                  {infos.map((f) => (
                    <Card key={f.id} f={f} />
                  ))}
                </div>
              </details>
            )}

            {res.notChecked.length > 0 && (
              <p className="mt-4 rounded-lg bg-[#D5A044]/15 p-3 text-sm text-[#956B20] dark:bg-[#D5A044]/10 dark:text-[#E5B85F]">
                <strong>Não consegui verificar:</strong> {res.notChecked.join("; ")}
              </p>
            )}

            <p className="mt-6 text-xs text-[#69776D] dark:text-[#B5C3B9]">
              Este relatório reduz o risco, mas não garante segurança. Não cobre chaves expostas no código do site nem
              configurações de autenticação.
            </p>
          </section>
        )}
      </div>
    </main>
  );
}
