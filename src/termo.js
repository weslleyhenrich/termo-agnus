// Acesso protegido por senha ao gerador de Termo LGPD (/termo e /api/enviar).
//
// A senha vem do segredo TERMO_SENHA no Cloudflare; se ele não existir, vale ADMIN_SENHA.
// Nada de senha no código. Depois do login o navegador recebe um cookie HttpOnly assinado
// (HMAC), válido por 12 horas, igual ao da área administrativa.

import { hmac, iguais, lerCookie } from "./admin.js";

const COOKIE = "agnus_termo";
const SESSAO_SEGUNDOS = 12 * 60 * 60;

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extraHeaders },
  });
}

function senhaTermo(env) {
  return env.TERMO_SENHA || env.ADMIN_SENHA || "";
}

/** true se o navegador tem um cookie de acesso válido ao gerador de termo. */
export async function termoLiberado(request, env) {
  const senha = senhaTermo(env);
  const valor = lerCookie(request, COOKIE);
  if (!senha || !valor) return false;
  const [exp, assinatura] = valor.split(".");
  if (!/^\d+$/.test(exp || "") || Number(exp) < Date.now() / 1000) return false;
  return iguais(assinatura, await hmac(senha, "termo:" + exp));
}

async function login(request, env) {
  const senha = senhaTermo(env);
  if (!senha) {
    return json({ ok: false, error: "Senha do termo não configurada (segredo TERMO_SENHA no Cloudflare)." }, 500);
  }
  let body;
  try { body = await request.json(); } catch { body = {}; }
  const digitada = typeof body.senha === "string" ? body.senha : "";
  const ok = iguais(await hmac("cmp", digitada), await hmac("cmp", senha));
  if (!ok) {
    await new Promise(r => setTimeout(r, 800)); // freia tentativas em sequência
    return json({ ok: false, error: "Senha incorreta." }, 401);
  }
  const exp = Math.floor(Date.now() / 1000) + SESSAO_SEGUNDOS;
  const valor = exp + "." + (await hmac(senha, "termo:" + exp));
  return json({ ok: true }, 200, {
    "Set-Cookie": `${COOKIE}=${valor}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSAO_SEGUNDOS}`,
  });
}

/** Trata /api/termo/* e a página /termo. Devolve null se a rota não for daqui. */
export async function rotaTermo(request, env, url) {
  const p = url.pathname;
  if (p === "/api/termo/login" && request.method === "POST") return login(request, env);
  if (p === "/api/termo/logout" && request.method === "POST") {
    return json({ ok: true }, 200, { "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0` });
  }
  if (p === "/termo" || p === "/termo.html" || p === "/termo/") {
    // Sem acesso, a mesma URL mostra a tela de senha (o gerador nem é entregue).
    const alvo = (await termoLiberado(request, env)) ? "/termo" : "/termo-acesso";
    const resp = await env.ASSETS.fetch(new Request(new URL(alvo, url), { method: "GET", headers: request.headers }));
    const h = new Headers(resp.headers);
    h.set("Cache-Control", "no-store");
    return new Response(resp.body, { status: resp.status === 307 || resp.status === 308 ? 200 : resp.status, headers: h });
  }
  return null;
}
