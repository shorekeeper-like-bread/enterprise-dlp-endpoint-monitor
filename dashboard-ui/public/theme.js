// Tải trước CSS để không nháy màu. Để file riêng vì CSP chặn script viết trong trang.
try {
  const t = localStorage.getItem("theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch {}
