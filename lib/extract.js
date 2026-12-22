'use strict';

// Pull plain text out of documents so they can be redacted before an AI sees them.
// PDF uses pdftotext (poppler) and Word uses unzip, if they're installed.
// Returns null when the file type isn't supported or the tool is missing.

const { execFileSync } = require('child_process');

const DOC_TYPES = ['.pdf', '.docx'];
const IMAGE_TYPES = ['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.tiff', '.tif', '.webp', '.heic', '.heif'];

function decodeXml(s) {
  return s
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&amp;/g, '&');
}

function extractText(absPath) {
  const lower = absPath.toLowerCase();
  try {
    if (lower.endsWith('.pdf')) {
      return extractPdf(absPath);
    }
    if (IMAGE_TYPES.some((ext) => lower.endsWith(ext))) {
      return ocrImage(absPath);
    }
    if (lower.endsWith('.docx')) {
      const xml = execFileSync('unzip', ['-p', absPath, 'word/document.xml'], { encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 32 * 1024 * 1024 });
      return decodeXml(
        xml
          .replace(/<w:tab\/>/g, '\t')
          .replace(/<w:br[^>]*\/>/g, '\n')
          .replace(/<\/w:p>/g, '\n')
          .replace(/<[^>]+>/g, '')
      );
    }
  } catch (e) {
    return null;
  }
  return null;
}

function isDocument(p) {
  const lower = String(p).toLowerCase();
  return DOC_TYPES.some((ext) => lower.endsWith(ext)) || IMAGE_TYPES.some((ext) => lower.endsWith(ext));
}

function isImage(p) {
  const lower = String(p).toLowerCase();
  return IMAGE_TYPES.some((ext) => lower.endsWith(ext));
}

// PDF: try text extraction first, fall back to OCR for scanned pages.
function extractPdf(absPath) {
  // Try text extraction first (fast, works for PDFs with a text layer).
  try {
    const text = execFileSync('pdftotext', ['-layout', absPath, '-'], {
      encoding: 'utf8', timeout: 20000, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 32 * 1024 * 1024,
    });
    if (text && text.trim().length > 20) return text;
  } catch (e) { /* pdftotext not installed or failed */ }

  // Text layer is empty or missing — try rendering pages to images and OCR.
  return ocrPdf(absPath);
}

// Render PDF pages to images with pdftoppm, then OCR each page.
function ocrPdf(absPath) {
  const path = require('path');
  const fs = require('fs');
  const os = require('os');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pawsoff-pdf-ocr-'));
  try {
    const prefix = path.join(tmpDir, 'page');
    execFileSync('pdftoppm', ['-png', '-r', '300', absPath, prefix], {
      timeout: 60000, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024,
    });
    const pages = fs.readdirSync(tmpDir).filter(f => f.endsWith('.png')).sort();
    if (pages.length === 0) return null;
    const texts = [];
    for (const page of pages) {
      const text = ocrImage(path.join(tmpDir, page));
      if (text) texts.push(text);
    }
    return texts.length > 0 ? texts.join('\n\n') : null;
  } catch (e) {
    return null; // pdftoppm not installed or failed
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
  }
}

// OCR: extract text from an image. Tries Tesseract first (cross-platform,
// fast), then falls back to macOS Vision framework. Returns null if neither
// is available or recognition fails.
function ocrImage(absPath) {
  // Try Tesseract first
  try {
    const text = execFileSync('tesseract', [absPath, 'stdout', '--psm', '3', '-l', 'eng'], {
      encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 8 * 1024 * 1024,
    }).trim();
    if (text) return text;
  } catch (e) { /* tesseract not installed or failed — try Vision */ }

  // Fallback: macOS Vision framework
  if (process.platform !== 'darwin') return null;
  try {
    // Use macOS Vision framework via a Swift one-liner through osascript
    const script = `
      import Vision
      import Foundation
      let url = URL(fileURLWithPath: ${JSON.stringify(absPath)})
      guard let img = CGImageSourceCreateWithURL(url as CFURL, nil),
            let cgImg = CGImageSourceCreateImageAtIndex(img, 0, nil) else { exit(1) }
      let req = VNRecognizeTextRequest()
      req.recognitionLevel = .accurate
      try VNImageRequestHandler(cgImage: cgImg).perform([req])
      let text = (req.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: "\\n")
      print(text)
    `;
    return execFileSync('swift', ['-e', script], {
      encoding: 'utf8', timeout: 15000, stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 8 * 1024 * 1024,
    }).trim() || null;
  } catch (e) {
    return null;
  }
}

module.exports = { extractText, isDocument, isImage, ocrImage, DOC_TYPES, IMAGE_TYPES };
