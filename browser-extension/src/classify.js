// Phân loại văn bản được dán ngay trong trang. Văn bản không rời khỏi đây, chỉ loại và số dòng được gửi đi.
// Cùng ý tưởng với `classify_text` trong dlp-core.
const SECRETS = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bgh[pousr]_[A-Za-z0-9]{30,}/,
  /\bgithub_pat_[A-Za-z0-9_]{30,}/,
  /\bglpat-[A-Za-z0-9_-]{20,}/,
  /\bAIza[0-9A-Za-z_-]{35}/,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
  /\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b["']?\s*[:=]\s*["']?[^\s"']{8,}/i,
];
const STARTS = /^(?:fn|def|class|import|from|#include|using|func|function|public|private|const|let|var|return|if \(|for |SELECT |\/\/|\/\*|\* |@)/;

function classifyText(text) {
  const sample = text.slice(0, 200_000);
  const lines = sample.split('\n').map((l) => l.trim()).filter(Boolean);
  if (SECRETS.some((r) => r.test(sample))) return { class: 'secret', lines: lines.length };
  const code = lines.filter((l) => STARTS.test(l) || /^(?:\}|\{|end|\}\);)$/.test(l) || (/[;{}):,]$/.test(l) && /[({}=;<]/.test(l)));
  const source = lines.length >= 3 && code.length * 2 >= lines.length;
  return { class: source ? 'source_code' : 'other', lines: lines.length };
}
