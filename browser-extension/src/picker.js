// Chạy trong thế giới của trang: `showOpenFilePicker` và `showDirectoryPicker` không sinh sự kiện `change` nào,
// nên phải nghe ngay tại hàm. Không đổi kết quả trang nhận được, chỉ lấy tên và kích thước.
(() => {
  const MAX_FILES = 500;
  // Giữ bản gốc trước khi mã của trang kịp thay.
  const target = window;
  const { CustomEvent } = target;
  const { apply } = Reflect;
  const { dispatchEvent } = EventTarget.prototype;
  const { getFile } = globalThis.FileSystemFileHandle?.prototype ?? {};
  const { values } = globalThis.FileSystemDirectoryHandle?.prototype ?? {};
  // Tên sự kiện ngẫu nhiên do content.js cấp trước khi mã của trang chạy, để trang không giả được tin tải file.
  // Nhận xong phải báo `dlp-ready` lần nữa: content.js chỉ trả lời một lần, không để lần đó lại cho trang hỏi.
  let channel = null;
  const ready = () => target.dispatchEvent(new CustomEvent('dlp-ready'));
  target.addEventListener('dlp-channel', (e) => { channel = e.detail; ready(); }, { once: true });
  ready();
  if (!getFile) return; // chỉ có trên trang HTTPS

  const report = (how, files) => {
    if (channel && files.length) apply(dispatchEvent, target, [new CustomEvent(channel, { detail: { how, files } })]);
  };

  async function describe(handle) {
    const file = await apply(getFile, handle, []);
    return { name: file.name, size: file.size };
  }

  async function walk(root) {
    const files = [];
    const folders = [root];
    while (folders.length && files.length < MAX_FILES) {
      for await (const entry of apply(values, folders.shift(), [])) {
        if (entry.kind === 'directory') folders.push(entry);
        else files.push(await describe(entry).catch(() => ({ name: entry.name, size: 0 })));
        if (files.length >= MAX_FILES) break;
      }
    }
    return files;
  }

  const watch = (name, how, read) => {
    if (typeof target[name] !== 'function') return;
    target[name] = new Proxy(target[name], {
      apply(original, self, args) {
        const picked = apply(original, self, args);
        (async () => {
          try {
            report(how, await read(await picked));
          } catch {
            // Người dùng bấm Hủy, hoặc trang không được phép mở hộp chọn: trang tự nhận lỗi từ `picked`.
          }
        })();
        return picked;
      },
    });
  };
  watch('showOpenFilePicker', 'picker', (handles) => Promise.all(Array.from(handles).slice(0, MAX_FILES).map(describe)));
  watch('showDirectoryPicker', 'folder_picker', walk);
})();
