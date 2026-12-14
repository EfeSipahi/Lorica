// Builds docs/rapor/Lorica-Proje-Raporu.docx from docs/rapor/lorica-rapor.md.
//
// Usage: node build_report.js <out.docx> [pages.json]
// pages.json maps heading text -> page number for the table of contents (made by
// build_report.sh from a first PDF pass). Needs the npm package "docx" (9.x).
//
// Markdown subset: "# " chapter (new page), "## " section, "### " subsection, paragraphs,
// Chapters continue on the same page (keeps the report short); "Çizelge: <caption>" (optional
// "{cols=3,2,5}" column weights at the end) followed by a pipe table, "![caption](file){width=<cm>}" figures,
// "[n] ..." reference lines, inline `code` and **bold**.
"use strict";
const fs = require("fs");
const path = require("path");
const {
  AlignmentType, BorderStyle, Document, Footer, HeadingLevel, ImageRun, LeaderType, Packer,
  PageNumber, Paragraph, ShadingType, Table, TableCell, TableRow, TabStopType, TextRun,
  VerticalAlign, WidthType, TableLayoutType,
} = require("docx");

const HERE = __dirname;
const SRC = path.join(HERE, "lorica-rapor.md");
const OUT = process.argv[2] || path.join(HERE, "Lorica-Proje-Raporu.docx");
const PAGES = process.argv[3] ? JSON.parse(fs.readFileSync(process.argv[3], "utf8")) : {};

const FONT = "Times New Roman";
const MONO = "Courier New";
const PAGE_W = 11906, PAGE_H = 16838;                   // A4 in twips
const MARGIN = { top: 1418, bottom: 1418, left: 1701, right: 1418 };  // 2,5 / 3 / 2,5 cm
const TEXT_W = PAGE_W - MARGIN.left - MARGIN.right;
const BODY = { line: 360, after: 120 };                  // 1,5 line spacing

// ---------------------------------------------------------------- inline text
function runs(text, opts = {}) {
  const out = [];
  for (const part of text.split(/(`[^`]+`|\*\*[^*]+\*\*)/)) {
    if (!part) continue;
    if (part.startsWith("`") && part.endsWith("`")) {
      out.push(new TextRun({ text: part.slice(1, -1), font: MONO, size: (opts.size || 24) - 2 }));
    } else if (part.startsWith("**") && part.endsWith("**")) {
      out.push(new TextRun({ text: part.slice(2, -2), bold: true, font: FONT, size: opts.size }));
    } else {
      out.push(new TextRun({ text: part, font: FONT, size: opts.size, bold: opts.bold, italics: opts.italics }));
    }
  }
  return out;
}

function body(text) {
  return new Paragraph({
    children: runs(text), alignment: AlignmentType.JUSTIFIED,
    spacing: BODY, indent: { firstLine: 709 },
  });
}

// ---------------------------------------------------------------- tables
const NUMERIC = /^[%\d.,\s/()+\-]+$/;
const thin = { style: BorderStyle.SINGLE, size: 4, color: "7A8CA0" };
const BORDERS = { top: thin, bottom: thin, left: thin, right: thin };

function table(rows, hint) {
  const n = rows[0].length;
  const weight = [];
  for (let c = 0; c < n; c++) {
    if (hint) { weight.push(hint[c]); continue; }
    const longest = Math.max(...rows.map((r) => (r[c] || "").replace(/[`*]/g, "").length));
    const headWord = Math.max(...(rows[0][c] || "").trim().split(/\s+/).map((w) => w.length));
    weight.push(Math.min(Math.max(longest, 7, headWord + 3), 48));
  }
  // Smallest width of a column: its longest word on one line (about 100 DXA a character at
  // 10 pt, plus the cell margins), at least 1000 and at most 2400 DXA.
  const minW = [];
  for (let c = 0; c < n; c++) {
    const word = Math.max(...rows.map((r) => Math.max(...(r[c] || "").replace(/[`*]/g, "")
      .trim().split(/\s+/).map((w) => w.length))));
    minW.push(Math.min(Math.max(1000, word * 100 + 220), 2400));
  }
  // Share the width by weight; a column under its minimum gets the minimum and the rest is
  // shared again among the other columns, until no column is under its minimum.
  const fixed = new Array(n).fill(false);
  let widths;
  for (;;) {
    const free = TEXT_W - minW.reduce((a, m, c) => a + (fixed[c] ? m : 0), 0);
    const freeWeight = weight.reduce((a, w, c) => a + (fixed[c] ? 0 : w), 0);
    widths = weight.map((w, c) => (fixed[c] ? minW[c] : Math.floor((free * w) / freeWeight)));
    const under = widths.map((w, c) => !fixed[c] && w < minW[c]);
    if (!under.some(Boolean)) break;
    under.forEach((u, c) => { if (u) fixed[c] = true; });
  }
  widths[widths.length - 1] += TEXT_W - widths.reduce((a, b) => a + b, 0);
  const center = [];
  for (let c = 0; c < n; c++) {
    center.push(c > 0 && rows.slice(1).every((r) => NUMERIC.test((r[c] || "").trim())));
  }
  const trs = rows.map((r, i) => new TableRow({
    tableHeader: i === 0, cantSplit: true,
    children: r.map((cell, c) => new TableCell({
      width: { size: widths[c], type: WidthType.DXA }, borders: BORDERS,
      verticalAlign: VerticalAlign.CENTER,
      margins: { top: 50, bottom: 50, left: 90, right: 90 },
      shading: i === 0 ? { fill: "DCE6F0", type: ShadingType.CLEAR, color: "auto" } : undefined,
      children: [new Paragraph({
        children: runs(cell.trim(), { size: 20, bold: i === 0 }),
        alignment: i === 0 || center[c] ? AlignmentType.CENTER : AlignmentType.LEFT,
        spacing: { line: 240, before: 0, after: 0 },
      })],
    })),
  }));
  // A table with given column weights keeps them (fixed layout); others fit their content.
  return new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: widths, rows: trs,
    layout: hint ? TableLayoutType.FIXED : undefined });
}

function caption(kind, number, text, keepNext) {
  return new Paragraph({
    alignment: AlignmentType.CENTER, keepNext,
    spacing: { before: kind === "Şekil" ? 60 : 200, after: kind === "Şekil" ? 240 : 100, line: 276 },
    children: [new TextRun({ text: `${kind} ${number}. `, bold: true, font: FONT, size: 22 }),
      new TextRun({ text, font: FONT, size: 22 })],
  });
}

// ---------------------------------------------------------------- figures
function pngSize(buf) {
  return { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20) };
}

function figure(file, cm) {
  const data = fs.readFileSync(path.join(HERE, file));
  const { w, h } = pngSize(data);
  const width = Math.round(cm * 37.795);
  return new Paragraph({
    alignment: AlignmentType.CENTER, keepNext: true, spacing: { before: 120, after: 0 },
    children: [new ImageRun({ type: "png", data, transformation: { width, height: Math.round((width * h) / w) } })],
  });
}

// ---------------------------------------------------------------- parse the source
function parse() {
  const lines = fs.readFileSync(SRC, "utf8").split("\n");
  const blocks = [], toc = [];
  let chapter = 0, nTable = 0, nFig = 0, i = 0, para = [];
  const flush = () => { if (para.length) { blocks.push(body(para.join(" "))); para = []; } };
  while (i < lines.length) {
    const line = lines[i].trimEnd();
    let m;
    if (!line.trim()) { flush(); i++; continue; }
    if ((m = line.match(/^(#{1,3}) (.*)$/))) {
      flush();
      const level = m[1].length, text = m[2].trim();
      if (level === 1) {
        if (/^\d+\./.test(text)) chapter = parseInt(text, 10);
        nTable = 0; nFig = 0;
      }
      if (level <= 2) toc.push({ level, text });
      const unnumbered = level === 1 && !/^\d/.test(text);
      blocks.push(new Paragraph({
        heading: [HeadingLevel.HEADING_1, HeadingLevel.HEADING_2, HeadingLevel.HEADING_3][level - 1],
        keepNext: true, spacing: level === 1 ? { before: 480, after: 240, line: 360 } : undefined,
        alignment: unnumbered ? AlignmentType.CENTER : AlignmentType.LEFT,
        children: [new TextRun({ text, font: FONT })],
      }));
      i++; continue;
    }
    if ((m = line.match(/^Çizelge: (.*?)(?:\s*\{cols=([\d.,]+)\})?$/))) {
      flush();
      blocks.push(caption("Çizelge", `${chapter}.${++nTable}`, m[1].trim(), true));
      i++;
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        const cells = lines[i].trim().replace(/^\|/, "").replace(/\|$/, "").split("|");
        if (!cells.every((c) => /^\s*:?-+:?\s*$/.test(c))) rows.push(cells);
        i++;
      }
      blocks.push(table(rows, m[2] ? m[2].split(",").map(Number) : undefined));
      blocks.push(new Paragraph({ spacing: { before: 0, after: 120 }, children: [] }));
      continue;
    }
    if ((m = line.match(/^!\[(.*)\]\((.*)\)\{width=([\d.]+)\}$/))) {
      flush();
      blocks.push(figure(m[2], parseFloat(m[3])));
      blocks.push(caption("Şekil", `${chapter}.${++nFig}`, m[1], false));
      i++; continue;
    }
    if ((m = line.match(/^\$\$ (.*?)\s+\((\d+\.\d+)\)$/))) {
      // "$$ formula (3.1)": centred formula, number on the right
      flush();
      blocks.push(new Paragraph({
        tabStops: [{ type: TabStopType.CENTER, position: Math.floor(TEXT_W / 2) },
          { type: TabStopType.RIGHT, position: TEXT_W }],
        spacing: { before: 120, after: 120, line: 276 }, keepLines: true,
        children: [new TextRun({ text: "\t", font: FONT }), ...runs(m[1], { italics: true }),
          new TextRun({ text: `\t(${m[2]})`, font: FONT })],
      }));
      i++; continue;
    }
    if ((m = line.match(/^\[(\d+)\] (.*)$/))) {
      flush();
      blocks.push(new Paragraph({
        alignment: AlignmentType.LEFT, indent: { left: 567, hanging: 567 },
        spacing: { line: 276, after: 100 },
        children: [new TextRun({ text: `[${m[1]}]\t`, font: FONT, size: 22 }), ...runs(m[2], { size: 22 })],
      }));
      i++; continue;
    }
    para.push(line.trim());
    i++;
  }
  flush();
  return { blocks, toc };
}

// ---------------------------------------------------------------- cover and contents
function centered(text, opts = {}) {
  return new Paragraph({
    alignment: AlignmentType.CENTER, spacing: { before: opts.before || 0, after: opts.after || 0, line: 360 },
    children: [new TextRun({ text, bold: opts.bold, font: FONT, size: opts.size || 24 })],
  });
}

function cover() {
  const logo = fs.readFileSync(path.join(HERE, "sekiller", "trakya-logo.png"));
  return [
    new Paragraph({
      alignment: AlignmentType.CENTER, spacing: { before: 600, after: 480 },
      children: [new ImageRun({ type: "png", data: logo, transformation: { width: 170, height: 170 } })],
    }),
    centered("TRAKYA ÜNİVERSİTESİ", { bold: true, size: 28 }),
    centered("MÜHENDİSLİK FAKÜLTESİ", { bold: true, size: 28 }),
    centered("BİLGİSAYAR MÜHENDİSLİĞİ BÖLÜMÜ", { bold: true, size: 28, after: 720 }),
    centered("MAKİNE ÖĞRENMESİ", { bold: true, size: 28 }),
    centered("PROJE RAPORU", { bold: true, size: 28, after: 600 }),
    centered("PROJE ADI:", { bold: true }),
    centered("Lorica: HTTP Değer Modeli ve Saldırı Türüne Özel Akış Modelleriyle Çok Katmanlı Saldırı Tespiti", { after: 600 }),
    centered("PROJE EKİBİ:", { bold: true }),
    centered("Efe [Soyad] – [Öğrenci No]"),
    centered("Tuna [Soyad] – [Öğrenci No]"),
    centered("Yiğit [Soyad] – [Öğrenci No]", { after: 600 }),
    centered("PROJE DANIŞMANI:", { bold: true }),
    centered("Dr. Öğr. Üyesi Turgut DOĞAN", { after: 900 }),
    centered("Edirne - 2026"),
  ];
}

function contents(toc) {
  const out = [new Paragraph({
    pageBreakBefore: true, alignment: AlignmentType.CENTER, spacing: { after: 360 },
    children: [new TextRun({ text: "İÇİNDEKİLER", bold: true, font: FONT, size: 28 })],
  })];
  for (const { level, text } of toc) {
    out.push(new Paragraph({
      indent: { left: level === 2 ? 425 : 0 }, spacing: { line: 300, after: level === 1 ? 60 : 20, before: level === 1 ? 80 : 0 },
      tabStops: [{ type: TabStopType.RIGHT, position: TEXT_W, leader: LeaderType.DOT }],
      children: [new TextRun({ text, font: FONT, size: 24, bold: level === 1 }),
        new TextRun({ text: `\t${PAGES[text] || 0}`, font: FONT, size: 24, bold: level === 1 })],
    }));
  }
  return out;
}

// ---------------------------------------------------------------- document
const { blocks, toc } = parse();
const page = { size: { width: PAGE_W, height: PAGE_H }, margin: MARGIN };
const doc = new Document({
  creator: "Lorica ekibi", title: "Lorica Proje Raporu", language: "tr-TR",
  styles: {
    default: {
      document: { run: { font: FONT, size: 24 } },
      heading1: { run: { font: FONT, size: 28, bold: true, color: "000000" },
        paragraph: { spacing: { before: 0, after: 240, line: 360 }, keepNext: true } },
      heading2: { run: { font: FONT, size: 24, bold: true, color: "000000" },
        paragraph: { spacing: { before: 240, after: 120, line: 360 }, keepNext: true } },
      heading3: { run: { font: FONT, size: 24, bold: true, italics: true, color: "000000" },
        paragraph: { spacing: { before: 180, after: 100, line: 360 }, keepNext: true } },
    },
  },
  sections: [
    { properties: { page }, children: [...cover(), ...contents(toc)] },
    {
      properties: { page: { ...page, pageNumbers: { start: 1 } } },
      footers: { default: new Footer({ children: [new Paragraph({
        alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], font: FONT, size: 22 })],
      })] }) },
      children: blocks,
    },
  ],
});
Packer.toBuffer(doc).then((buf) => {
  fs.writeFileSync(OUT, buf);
  console.log("wrote", OUT);
});
