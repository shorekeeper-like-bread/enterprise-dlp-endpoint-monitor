// Bắt ở capture phase trên window để trang không chặn được trước. Chỉ ghi, không ngăn (Phase 2).
(() => {
  const MAX_FILES = 500;

  const report = async (message) => {
    try {
      await chrome.runtime.sendMessage(message);
    } catch {
      // Extension vừa được cập nhật: trang cũ mất liên lạc cho tới khi tải lại.
    }
  };

  const files = (how, list) => {
    if (!list?.length) return;
    report({ type: 'upload', how, files: Array.from(list, (f) => ({ name: f.name, size: f.size })).slice(0, MAX_FILES) });
  };

  // Thả hoặc dán cả thư mục thì `files` chỉ có tên thư mục, phải tự mở ra xem bên trong.
  const transferred = async (how, data) => {
    if (!data) return;
    // Hai thứ này chỉ đọc được ngay trong lúc sự kiện đang chạy.
    const loose = Array.from(data.files);
    const folders = Array.from(data.items ?? [], (i) => i.webkitGetAsEntry?.()).filter((e) => e?.isDirectory);
    if (!folders.length) return files(how, loose);
    const names = new Set(folders.map((e) => e.name));
    const list = loose.filter((f) => !names.has(f.name));
    while (folders.length && list.length < MAX_FILES) {
      const reader = folders.shift().createReader();
      // Mỗi lần đọc trả tối đa 100 mục, hết thì trả mảng rỗng. Thư mục không đọc được thì bỏ qua.
      const next = () => new Promise((resolve) => reader.readEntries(resolve, () => resolve([])));
      for (let part = await next(); part.length && list.length < MAX_FILES; part = await next()) {
        for (const e of part) {
          if (e.isDirectory) folders.push(e);
          else list.push(await new Promise((resolve) => e.file(resolve, () => resolve({ name: e.name, size: 0 }))));
        }
      }
    }
    files(how, list);
  };

  // Hộp chọn file kiểu mới do picker.js nghe trong trang. Hai bên bắt tay ngay, trước khi mã của trang chạy.
  const channel = `dlp-${crypto.getRandomValues(new Uint32Array(4)).join('-')}`;
  addEventListener(channel, (e) => files(e.detail.how, e.detail.files), true);
  const greet = () => dispatchEvent(new CustomEvent('dlp-channel', { detail: channel }));
  addEventListener('dlp-ready', greet, { once: true });
  greet();

  // isTrusted: bỏ sự kiện do chính trang tạo ra, vì lần thả hoặc dán thật đã được ghi rồi.
  addEventListener('change', (e) => {
    const input = e.composedPath()[0];
    if (e.isTrusted && input instanceof HTMLInputElement && input.type === 'file') files('input', input.files);
  }, true);

  addEventListener('drop', (e) => {
    if (e.isTrusted) transferred('drop', e.dataTransfer);
  }, true);

  addEventListener('paste', (e) => {
    if (!e.isTrusted) return;
    transferred('paste', e.clipboardData);
    const text = e.clipboardData?.getData('text/plain');
    if (!text) return;
    const result = classifyText(text);
    if (result.class !== 'other') report({ type: 'pasted', ...result });
  }, true);
})();
