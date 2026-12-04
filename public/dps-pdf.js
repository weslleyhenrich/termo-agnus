/*
 * Declaração de Saúde (DPS) Amil: perguntas e preenchimento do formulário oficial (4 páginas, A4).
 * Roda no navegador do segurado (pdf-lib carregado antes, como window.PDFLib): as respostas
 * de saúde só existem na memória da página e no PDF enviado ao Autentique.
 * Coordenadas (pt) medidas no PDF original, origem no canto inferior esquerdo.
 */
(function (global) {
  const PERGUNTAS = [
    "Doenças do aparelho cardiocirculatório (angina, infarto, pressão alta, arritmias, aneurisma de aorta, cirurgias cardíacas, doenças congênitas).",
    "Doenças endócrinas e metabólicas (diabetes, hipertireoidismo e hipotireoidismo, obesidade, entre outras).",
    "Doenças do sangue, imunológicas, do colágeno ou autoimunes (anemias, púrpuras, HIV/AIDS, lúpus, esclerose múltipla, artrite reumatoide).",
    "Doenças do sistema nervoso e cerebrovasculares (derrame, aneurisma cerebral, Parkinson, Alzheimer, epilepsia).",
    "Doenças crônicas do aparelho respiratório e/ou do ouvido, nariz e garganta (asma, bronquite, enfisema, sinusite, desvio de septo).",
    "Doenças ortopédicas (artrose, hérnia de disco, osteoporose, lesão ligamentar ou de tendão, desvios de coluna, fraturas de repetição).",
    "Doenças ou tumorizações malignas (leucemia, mieloma múltiplo, carcinoma, melanoma, linfoma e todos os tipos de câncer).",
    "Doenças do aparelho urinário e do aparelho reprodutor (cálculo renal, insuficiência renal, próstata, cistos de ovário, mioma, nódulos de mama).",
    "Qualquer outra doença que não se encontre descrita nos itens anteriores, que tenha gerado ou não internação.",
  ];

  const MAX_ESCLARECIMENTOS = 5;
  const LOCAL_PADRAO = "SÃO PAULO";
  const INTERMEDIARIO_NOME = "Weslley Henrich";
  const INTERMEDIARIO_CPF = "475.735.298-05";

  const COL_X = [401, 445, 488, 530]; // Titular, Dep.1, Dep.2, Dep.3 (Quadro I)
  const ROW_Y = [439.9, 406.9, 370.2, 326.7, 289.9, 256.9, 217.9, 184.9, 147.4]; // Quadro I
  const COL3_X = [117, 237, 347, 457]; // Quadro III
  const CHECK_Y = { "1": 388.5, "2": 350.5, "3": 313.5 };
  const QII_ROWS_Y = [645.5, 625.7, 605.8, 586.0, 566.1];

  /** Data de hoje (AAAA-MM-DD) no horário de Brasília. */
  function hojeISO() {
    return new Intl.DateTimeFormat("en-CA", { timeZone: "America/Sao_Paulo" }).format(new Date());
  }
  function fmtData(iso) {
    if (!iso) return "";
    const [y, m, d] = iso.split("-");
    return y && m && d ? `${d}/${m}/${y}` : iso;
  }
  function splitData(iso) {
    if (!iso) return ["", "", ""];
    const [y, m, d] = iso.split("-");
    return [d || "", m || "", y || ""];
  }

  /**
   * dados = {
   *   cpfTitular, nomeTitular, dependentes: [nome],
   *   pessoas: [{ respostas: ["S"|"N" x9], peso, altura }]  // titular primeiro, depois os dependentes
   *   esclarecimentos: [{ row, pessoaIdx (-1 = titular), data, texto }],
   *   entrevista: "1" | "2" | "3"
   * }
   */
  async function gerarDeclaracaoPdf(dados, modeloBytes) {
    const { PDFDocument, StandardFonts, rgb } = global.PDFLib;
    const pdf = await PDFDocument.load(modeloBytes);
    const font = await pdf.embedFont(StandardFonts.Helvetica);
    const [p1, p2, p3, p4] = pdf.getPages();
    const black = rgb(0, 0, 0);

    const draw = (page, text, x, y, size = 10.5, center = false) => {
      if (!text) return;
      const w = font.widthOfTextAtSize(text, size);
      page.drawText(text, { x: center ? x - w / 2 : x, y, size, font, color: black });
    };

    const hoje = hojeISO();
    const deps = dados.dependentes.slice(0, 3);

    // Página 1
    draw(p1, dados.cpfTitular, 490, 741.5, 9.5);
    draw(p1, dados.nomeTitular, 200, 714.6, 10);
    deps.forEach((nome, i) => draw(p1, nome, 200, [687.4, 660.5, 633.3][i], 10));

    // Página 2: assinatura do titular e do intermediário
    const [ad, am, ay] = splitData(hoje);
    draw(p2, LOCAL_PADRAO, 305, 438, 10);
    draw(p2, ad, 450, 438, 10);
    draw(p2, am, 481, 438, 10);
    draw(p2, ay, 510, 438, 10);
    draw(p2, dados.nomeTitular, 332, 405.5, 10);
    draw(p2, dados.cpfTitular, 325, 383.5, 10);

    draw(p2, LOCAL_PADRAO, 47, 438, 10);
    draw(p2, ad, 192, 438, 10);
    draw(p2, am, 223, 438, 10);
    draw(p2, ay, 252, 438, 10);
    draw(p2, INTERMEDIARIO_NOME, 74, 405.5, 10);
    draw(p2, INTERMEDIARIO_CPF, 66, 383.5, 10);

    // Página 3: Quadro I
    dados.pessoas.slice(0, 4).forEach((pessoa, col) => {
      pessoa.respostas.forEach((resp, row) => {
        if (!resp) return;
        draw(p3, resp === "S" ? "SIM" : "NÃO", COL_X[col], ROW_Y[row], 9, true);
      });
    });

    // Página 4: Quadros II, III e IV
    dados.esclarecimentos.slice(0, MAX_ESCLARECIMENTOS).forEach((esc, i) => {
      const y = QII_ROWS_Y[i];
      draw(p4, String(esc.row + 1).padStart(2, "0"), 60, y, 9);
      draw(p4, esc.pessoaIdx === -1 ? "Titular" : `Dep. ${esc.pessoaIdx + 1}`, 92, y, 9);
      draw(p4, fmtData(esc.data), 140, y, 9);
      draw(p4, esc.texto.slice(0, 90), 228, y, 9);
    });

    dados.pessoas.slice(0, 4).forEach((pessoa, col) => {
      draw(p4, pessoa.peso, COL3_X[col], 491.3, 10.5);
      draw(p4, pessoa.altura, COL3_X[col], 470.3, 10.5);
    });

    draw(p4, "X", 54.8, CHECK_Y[dados.entrevista], 10.5);
    draw(p4, [LOCAL_PADRAO, fmtData(hoje)].filter(Boolean).join(", "), 54.8, 158, 11);

    return pdf.save();
  }

  /** Pendências do preenchimento; lista vazia quando pode gerar o PDF. */
  function pendencias(dados) {
    const erros = [];
    const t = dados.pessoas[0];
    if (!t.peso.trim()) erros.push("Peso do titular");
    if (!t.altura.trim()) erros.push("Altura do titular");
    dados.pessoas.forEach((p, i) => {
      if (p.respostas.some((r) => !r)) {
        erros.push(i === 0 ? "Todas as 9 respostas do titular" : `Respostas do dependente ${i}`);
      }
    });
    if (dados.esclarecimentos.some((e) => !e.texto.trim())) erros.push("Esclarecimento de toda resposta “Sim”");
    if (dados.esclarecimentos.length > MAX_ESCLARECIMENTOS) {
      erros.push(`No máximo ${MAX_ESCLARECIMENTOS} respostas “Sim” (limite do formulário da Amil)`);
    }
    return erros;
  }

  function bytesParaBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  global.DpsPdf = { PERGUNTAS, MAX_ESCLARECIMENTOS, gerarDeclaracaoPdf, pendencias, bytesParaBase64 };
})(typeof window !== "undefined" ? window : globalThis);
