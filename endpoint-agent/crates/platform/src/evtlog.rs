//! Đọc Windows Event Log theo kiểu đăng ký, có bookmark để đọc bù những gì xảy ra lúc agent không chạy.

use std::{ffi::c_void, sync::mpsc::SyncSender};

use anyhow::{Context, Result};
use windows::{
    Win32::{
        Foundation::{ERROR_EVT_QUERY_RESULT_STALE, ERROR_INSUFFICIENT_BUFFER},
        System::EventLog::{
            EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION, EvtClose, EvtCreateBookmark, EvtRender, EvtRenderBookmark, EvtRenderEventXml, EvtSubscribe,
            EvtSubscribeActionDeliver, EvtSubscribeStartAfterBookmark, EvtSubscribeToFutureEvents, EvtUpdateBookmark,
        },
    },
    core::{HSTRING, PCWSTR},
};

pub struct Record {
    pub channel: String,
    pub xml: String,
    /// Lưu lại sau khi đã ghi event vào spool; lần sau truyền vào `subscribe`.
    pub bookmark: String,
}

struct Context_ {
    channel: String,
    bookmark: EVT_HANDLE,
    send: SyncSender<Record>,
}

pub struct Subscription {
    handle: EVT_HANDLE,
    context: *mut Context_,
}

unsafe impl Send for Subscription {}

/// `query` là XPath, ví dụ `*[System[(EventID=7045)]]`.
pub fn subscribe(channel: &str, query: &str, bookmark: Option<&str>, send: SyncSender<Record>) -> Result<Subscription> {
    let saved = bookmark.map(HSTRING::from);
    let context = |bookmark| Box::into_raw(Box::new(Context_ { channel: channel.to_owned(), bookmark, send: send.clone() }));
    let open = |from: Option<&HSTRING>| unsafe {
        let mark = EvtCreateBookmark(from.map_or(PCWSTR::null(), |h| PCWSTR(h.as_ptr())))?;
        let ctx = context(mark);
        let flags = if from.is_some() { EvtSubscribeStartAfterBookmark } else { EvtSubscribeToFutureEvents };
        EvtSubscribe(None, None, &HSTRING::from(channel), &HSTRING::from(query), from.map(|_| mark), Some(ctx.cast::<c_void>()), Some(on_event), flags.0)
            .map(|handle| Subscription { handle, context: ctx })
            .inspect_err(|_| drop_context(ctx))
    };
    // Bookmark cũ có thể trỏ vào log đã bị xóa; khi đó bắt đầu lại từ hiện tại.
    match saved.as_ref().map(|h| open(Some(h))) {
        Some(Ok(s)) => Ok(s),
        _ => open(None).with_context(|| format!("đăng ký kênh {channel}")),
    }
}

unsafe fn drop_context(ctx: *mut Context_) {
    unsafe {
        let c = Box::from_raw(ctx);
        let _ = EvtClose(c.bookmark);
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe {
            // EvtClose chờ callback đang chạy xong rồi mới trả về.
            let _ = EvtClose(self.handle);
            drop_context(self.context);
        }
    }
}

unsafe extern "system" fn on_event(action: EVT_SUBSCRIBE_NOTIFY_ACTION, context: *const c_void, event: EVT_HANDLE) -> u32 {
    let c = unsafe { &*context.cast::<Context_>() };
    if action != EvtSubscribeActionDeliver {
        // Khi action là lỗi, `event` mang mã lỗi chứ không phải handle.
        if event.0 as u32 == ERROR_EVT_QUERY_RESULT_STALE.0 {
            let _ = c.send.try_send(Record { channel: c.channel.clone(), xml: String::new(), bookmark: String::new() });
        }
        return 0;
    }
    let rendered = unsafe {
        EvtUpdateBookmark(c.bookmark, event)
            .and_then(|()| Ok((render(event, EvtRenderEventXml.0)?, render(c.bookmark, EvtRenderBookmark.0)?)))
    };
    if let Ok((xml, bookmark)) = rendered {
        // Hàng đợi đầy thì chờ: log đọc lại được, không cần bỏ.
        let _ = c.send.send(Record { channel: c.channel.clone(), xml, bookmark });
    }
    0
}

unsafe fn render(h: EVT_HANDLE, flags: u32) -> windows::core::Result<String> {
    let mut buf = vec![0u16; 4096];
    loop {
        let (mut used, mut props) = (0, 0);
        match unsafe { EvtRender(None, h, flags, (buf.len() * 2) as u32, Some(buf.as_mut_ptr().cast()), &mut used, &mut props) } {
            Ok(()) => return Ok(crate::str::wide(&buf)),
            Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => buf.resize(used as usize / 2 + 1, 0),
            Err(e) => return Err(e),
        }
    }
}
