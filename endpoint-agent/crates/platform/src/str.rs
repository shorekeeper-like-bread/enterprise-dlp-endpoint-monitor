//! Chuyển đổi chuỗi Win32.

/// Chuỗi ANSI kết thúc bằng 0 bắt đầu tại `at`; trả thêm vị trí ngay sau byte 0.
pub fn until_nul_a(d: &[u8], at: usize) -> Option<(String, usize)> {
    let tail = d.get(at..)?;
    let len = tail.iter().position(|b| *b == 0)?;
    Some((String::from_utf8_lossy(&tail[..len]).into_owned(), at + len + 1))
}

/// Như trên với UTF-16LE. Chấp nhận thiếu ký tự 0 ở cuối dữ liệu.
pub fn until_nul_w(d: &[u8], at: usize) -> Option<(String, usize)> {
    let units: Vec<u16> = d.get(at..)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|u| *u != 0).collect();
    Some((String::from_utf16_lossy(&units), at + units.len() * 2 + 2))
}

pub fn wide(buf: &[u16]) -> String {
    String::from_utf16_lossy(&buf[..buf.iter().position(|u| *u == 0).unwrap_or(buf.len())])
}

/// # Safety
/// `p` là null hoặc trỏ tới chuỗi UTF-16 kết thúc bằng 0.
pub unsafe fn from_pwstr(p: windows::core::PWSTR) -> String {
    if p.is_null() { String::new() } else { unsafe { p.to_string() }.unwrap_or_default() }
}
