// Declaração de Saúde (DPS) Amil respondida pelo segurado.
//
// Fluxo:
//  1. A corretora cadastra titular, CPF e dependentes (página /declaracao, sem senha) e gera o
//     link /dps/<token>. O token é um pacote criptografado (AES-GCM) com o cadastro e a validade:
//     nada fica guardado no site, como no resto do sistema.
//  2. O segurado abre o link, responde os Quadros I a IV e o navegador dele preenche o formulário
//     oficial da Amil (PDF).
//  3. O PDF volta por /api/dps/enviar e segue para o Autentique: assinam o segurado e o
//     intermediário. O acompanhamento (quem já assinou) fica na área administrativa, com senha.
//
// As respostas de saúde NÃO passam por nenhum armazenamento: só existem na memória do navegador
// e no PDF enviado ao Autentique.
//
// Segredos: AUTENTIQUE_TOKEN (o mesmo do termo LGPD) e ADMIN_SENHA (também usada para derivar
// a chave dos links; se existir LINK_SEGREDO, ele é usado no lugar). Opcionais:
// AUTENTIQUE_SIGNATARIO_DPS (padrão adm@aglb.com.br) e AUTENTIQUE_SANDBOX=true.

const AUTENTIQUE_URL = "https://api.autentique.com.br/v2/graphql";
const VALIDADE_DIAS = 7;
const SIGNATARIO_PADRAO = "adm@aglb.com.br";
const PDF_MAX_BYTES = 4 * 1024 * 1024;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const CPF_RE = /^\d{3}\.?\d{3}\.?\d{3}-?\d{2}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{40,3000}$/;

const enc = new TextEncoder();
const dec = new TextDecoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export function emailIntermediario(env) {
  return ((env && env.AUTENTIQUE_SIGNATARIO_DPS) || SIGNATARIO_PADRAO).trim().toLowerCase();
}

// ------------------------------------------------------------------ token

function b64url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function desb64url(texto) {
  const b64 = texto.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (texto.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function chave(env) {
  const segredo = ((env.LINK_SEGREDO || env.ADMIN_SENHA) || "").trim();
  if (!segredo) return null;
  const hash = await crypto.subtle.digest("SHA-256", enc.encode("dps-link:" + segredo));
  return crypto.subtle.importKey("raw", hash, "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function criarToken(env, dados) {
  const k = await chave(env);
  if (!k) return null;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cifrado = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, k, enc.encode(JSON.stringify(dados))));
  const out = new Uint8Array(iv.length + cifrado.length);
  out.set(iv, 0);
  out.set(cifrado, iv.length);
  return b64url(out);
}

/** Devolve { dados } ou { erro, status }. */
async function lerToken(env, token) {
  if (typeof token !== "string" || !TOKEN_RE.test(token)) {
    return { erro: "Este link não é válido. Confira se ele foi copiado por inteiro.", status: 404 };
  }
  const k = await chave(env);
  if (!k) return { erro: "Servidor sem senha configurada (segredo ADMIN_SENHA).", status: 500 };
  let dados;
  try {
    const bytes = desb64url(token);
    const claro = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.subarray(0, 12) }, k, bytes.subarray(12));
    dados = JSON.parse(dec.decode(claro));
  } catch {
    return { erro: "Este link não é válido. Confira se ele foi copiado por inteiro.", status: 404 };
  }
  if (!dados || typeof dados.x !== "number" || dados.x < Date.now()) {
    return { erro: "Este link expirou. Peça um novo link à corretora.", status: 410 };
  }
  return { dados };
}

function mascararCpf(cpf) {
  const d = String(cpf).replace(/\D/g, "");
  return d.length === 11 ? `***.${d.slice(3, 6)}.${d.slice(6, 9)}-**` : "";
}

function formatarCpf(cpf) {
  const d = String(cpf).replace(/\D/g, "");
  return d.replace(/(\d{3})(\d{3})(\d{3})(\d{2})/, "$1.$2.$3-$4");
}

// ------------------------------------------------------------------ rotas

async function criarLink(request, env, url) {
  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Requisição inválida." }, 400); }
  const nome = String(body.nome || "").trim().toUpperCase();
  const cpf = String(body.cpf || "").trim();
  const empresa = String(body.empresa || "").trim().slice(0, 120);
  const dependentes = Array.isArray(body.dependentes) ? body.dependentes.map((d) => String(d || "").trim().toUpperCase()) : [];

  if (nome.length < 2 || nome.length > 70) return json({ ok: false, error: "Informe o nome completo do titular." }, 400);
  if (!CPF_RE.test(cpf)) return json({ ok: false, error: "Informe um CPF válido do titular." }, 400);
  if (dependentes.length > 3) return json({ ok: false, error: "No máximo 3 dependentes." }, 400);
  if (dependentes.some((d) => d.length < 2 || d.length > 70)) {
    return json({ ok: false, error: "Confira o nome dos dependentes." }, 400);
  }

  const expira = Date.now() + VALIDADE_DIAS * 86_400_000;
  const dados = {
    n: nome,
    c: formatarCpf(cpf),
    d: dependentes,
    e: empresa,
    t: body.teste === true ? 1 : 0,
    x: expira,
    j: b64url(crypto.getRandomValues(new Uint8Array(6))), // referência curta do link
  };
  const token = await criarToken(env, dados);
  if (!token) {
    return json({ ok: false, error: "Servidor sem senha configurada (segredo ADMIN_SENHA no Cloudflare)." }, 500);
  }
  return json({ ok: true, link: `${url.origin}/dps/${token}`, expiraEm: new Date(expira).toISOString(), teste: !!dados.t });
}

async function info(request, env, url) {
  const r = await lerToken(env, url.searchParams.get("token"));
  if (r.erro) return json({ ok: false, error: r.erro }, r.status);
  const d = r.dados;
  return json({
    ok: true,
    nome: d.n,
    cpf: d.c,
    cpfMascarado: mascararCpf(d.c),
    empresa: d.e || "",
    dependentes: d.d || [],
    expiraEm: new Date(d.x).toISOString(),
  });
}

async function autentique(token, query) {
  const resp = await fetch(AUTENTIQUE_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables: {} }),
  });
  const corpo = await resp.json().catch(() => ({}));
  if (!resp.ok || (corpo.errors && corpo.errors.length) || !corpo.data) {
    throw new Error((corpo.errors || []).map((e) => e.message).filter(Boolean).join(" | ") || "Autentique HTTP " + resp.status);
  }
  return corpo.data;
}

async function enviar(request, env) {
  const token = env.AUTENTIQUE_TOKEN;
  if (!token) {
    return json({ ok: false, error: "Token do Autentique não configurado no servidor (variável AUTENTIQUE_TOKEN)." }, 500);
  }
  let body;
  try { body = await request.json(); } catch { return json({ ok: false, error: "Requisição inválida." }, 400); }

  const lido = await lerToken(env, body.token);
  if (lido.erro) return json({ ok: false, error: lido.erro }, lido.status);
  const d = lido.dados;

  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 254) return json({ ok: false, error: "E-mail do signatário inválido." }, 400);

  const pdfBase64 = body.pdfBase64;
  if (!pdfBase64 || typeof pdfBase64 !== "string" || pdfBase64.length > PDF_MAX_BYTES * 1.4) {
    return json({ ok: false, error: "PDF ausente ou grande demais." }, 400);
  }
  let bytes;
  try {
    const bin = atob(pdfBase64);
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch {
    return json({ ok: false, error: "PDF corrompido (base64 inválido)." }, 400);
  }
  if (bytes.length > PDF_MAX_BYTES || bytes.length < 5 || bytes[0] !== 0x25 || bytes[1] !== 0x50 || bytes[2] !== 0x44 || bytes[3] !== 0x46) {
    return json({ ok: false, error: "O arquivo enviado não é um PDF válido." }, 400);
  }

  // Uso único: cada link tem uma referência (#xxxx) gravada no nome do documento. Se já existe um
  // documento recente com essa referência, o link já foi respondido.
  const ref = "#" + d.j;
  try {
    const dados = await autentique(token, "query { documents(limit: 60, page: 1) { data { name } } }");
    const jaEnviado = ((dados.documents && dados.documents.data) || []).some((x) => (x.name || "").endsWith(ref));
    if (jaEnviado) {
      return json({ ok: false, error: "Esta declaração já foi respondida. Confira seu e-mail para assinar." }, 409);
    }
  } catch (e) {
    // A conferência é uma proteção extra: se o Autentique não responder aqui, o envio segue.
    console.error("dps: falha ao conferir documentos recentes:", e && e.message);
  }

  const sandbox = d.t === 1 || String(env.AUTENTIQUE_SANDBOX || "").toLowerCase() === "true";
  const nomeDoc = ["Declaração de Saúde Amil", d.n, d.e].filter(Boolean).join(" - ") + " " + ref;

  const query =
    "mutation CreateDocumentMutation($document: DocumentInput!, $signers: [SignerInput!]!, $file: Upload!) {" +
    "  createDocument(" + (sandbox ? "sandbox: true, " : "") + "document: $document, signers: $signers, file: $file) {" +
    "    id name" +
    "  }" +
    "}";
  // Posições das assinaturas (percentual da página, canto superior esquerdo do campo).
  // Medidas sobre o modelo oficial: pág. 1 rubrica do proponente, pág. 2 intermediário e
  // proponente, pág. 4 proponente.
  const pos = (x, y, z) => ({ x: String(x), y: String(y), z, angle: 0, scale: 0.6, element: "SIGNATURE" });
  const signers = [{
    email, name: d.n, action: "SIGN",
    positions: [pos(8.0, 80.5, 1), pos(60.0, 52.5, 2), pos(51.0, 79.0, 4)],
  }];
  const intermediario = emailIntermediario(env);
  if (intermediario !== email) {
    signers.push({ email: intermediario, name: "Weslley Henrich", action: "SIGN", positions: [pos(16.5, 52.5, 2)] });
  }

  const form = new FormData();
  form.append("operations", JSON.stringify({ query, variables: { document: { name: nomeDoc }, signers, file: null } }));
  form.append("map", JSON.stringify({ file: ["variables.file"] }));
  form.append("file", new Blob([bytes], { type: "application/pdf" }), "declaracao-saude-amil.pdf");

  let resposta;
  try {
    const r = await fetch(AUTENTIQUE_URL, { method: "POST", headers: { Authorization: "Bearer " + token }, body: form });
    resposta = await r.json();
  } catch (e) {
    return json({ ok: false, error: "Não foi possível conectar ao Autentique. Tente de novo em alguns minutos." }, 502);
  }
  if (resposta && Array.isArray(resposta.errors) && resposta.errors.length) {
    console.error("dps: Autentique recusou o documento:", resposta.errors.map((e) => e.message).join(" | "));
    return json({ ok: false, error: "Não foi possível enviar a declaração para assinatura agora. Tente de novo em alguns minutos." }, 502);
  }
  if (!(resposta && resposta.data && resposta.data.createDocument)) {
    return json({ ok: false, error: "Resposta inesperada do Autentique." }, 502);
  }
  return json({ ok: true, email, teste: sandbox });
}

/** Trata /api/dps/*. Devolve null se a rota não for desta área. */
export async function rotaDps(request, env, url) {
  const p = url.pathname;
  if (!p.startsWith("/api/dps/")) return null;
  if (p === "/api/dps/link" && request.method === "POST") return criarLink(request, env, url);
  if (p === "/api/dps/info" && request.method === "GET") return info(request, env, url);
  if (p === "/api/dps/enviar" && request.method === "POST") return enviar(request, env);
  return json({ ok: false, error: "Rota não encontrada." }, 404);
}
