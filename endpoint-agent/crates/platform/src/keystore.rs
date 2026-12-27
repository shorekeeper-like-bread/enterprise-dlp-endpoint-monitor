//! Khóa thiết bị trong TPM và bọc khóa spool. Khóa không xuất ra được, nên chép ổ đĩa sang máy khác
//! không giả được máy này.

use anyhow::{Context, Result, anyhow, ensure};
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree, NTE_BAD_KEYSET, NTE_EXISTS},
        Security::Cryptography::{
            BCRYPT_ECCPUBLIC_BLOB, CERT_KEY_SPEC, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
            MS_KEY_STORAGE_PROVIDER, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
            NCRYPT_LENGTH_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM, NCRYPT_SILENT_FLAG,
            NCryptCreatePersistedKey, NCryptDecrypt, NCryptEncrypt, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey,
            NCryptOpenStorageProvider, NCryptSetProperty, NCryptSignHash,
        },
    },
    core::{HSTRING, PCWSTR},
};

const FLAGS: NCRYPT_FLAGS = NCRYPT_FLAGS(NCRYPT_MACHINE_KEY_FLAG.0 | NCRYPT_SILENT_FLAG.0);
/// Phần đầu cố định của SubjectPublicKeyInfo cho P-256, theo sau là điểm không nén 65 byte.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

#[derive(Debug)]
struct Key(NCRYPT_KEY_HANDLE);

// Handle CNG dùng được từ nhiều luồng.
unsafe impl Send for Key {}
unsafe impl Sync for Key {}

impl Drop for Key {
    fn drop(&mut self) {
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(self.0.0)) };
    }
}

/// Mở khóa đã có hoặc tạo mới. Ưu tiên TPM; máy không có TPM dùng kho khóa phần mềm của Windows.
fn open_or_create(name: &str, algorithm: PCWSTR, bits: Option<u32>) -> Result<(Key, bool)> {
    let name = HSTRING::from(name);
    let mut last = None;
    for (provider, tpm) in [(MS_PLATFORM_CRYPTO_PROVIDER, true), (MS_KEY_STORAGE_PROVIDER, false)] {
        match unsafe { open_in(provider, &name, algorithm, bits) } {
            Ok(k) => return Ok((k, tpm)),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap()).context("không tạo được khóa thiết bị")
}

unsafe fn open_in(provider: PCWSTR, name: &HSTRING, algorithm: PCWSTR, bits: Option<u32>) -> windows::core::Result<Key> {
    unsafe {
        let mut prov = NCRYPT_PROV_HANDLE::default();
        NCryptOpenStorageProvider(&mut prov, provider, 0)?;
        let result = (|| {
            let mut key = NCRYPT_KEY_HANDLE::default();
            match NCryptOpenKey(prov, &mut key, name, CERT_KEY_SPEC(0), FLAGS) {
                Ok(()) => return Ok(Key(key)),
                Err(e) if e.code() == NTE_BAD_KEYSET => {}
                Err(e) => return Err(e),
            }
            match NCryptCreatePersistedKey(prov, &mut key, algorithm, name, CERT_KEY_SPEC(0), FLAGS) {
                Err(e) if e.code() == NTE_EXISTS => return NCryptOpenKey(prov, &mut key, name, CERT_KEY_SPEC(0), FLAGS).map(|()| Key(key)),
                r => r?,
            }
            let key = Key(key);
            if let Some(bits) = bits {
                NCryptSetProperty(NCRYPT_HANDLE(key.0.0), NCRYPT_LENGTH_PROPERTY, &bits.to_le_bytes(), NCRYPT_SILENT_FLAG)?;
            }
            NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG)?;
            Ok(key)
        })();
        let _ = NCryptFreeObject(NCRYPT_HANDLE(prov.0));
        result
    }
}

#[derive(Debug)]
pub struct DeviceKey {
    key: Key,
    spki: Vec<u8>,
    pub in_tpm: bool,
}

impl DeviceKey {
    pub fn open_or_create(name: &str) -> Result<DeviceKey> {
        let (key, in_tpm) = open_or_create(name, NCRYPT_ECDSA_P256_ALGORITHM, None)?;
        let mut blob = [0; 128];
        let mut len = 0;
        unsafe { NCryptExportKey(key.0, None, BCRYPT_ECCPUBLIC_BLOB, None, Some(&mut blob), &mut len, NCRYPT_SILENT_FLAG)? };
        // BCRYPT_ECCKEY_BLOB: magic, độ dài, rồi X và Y mỗi bên 32 byte.
        ensure!(len == 72, "khóa công khai không phải P-256");
        let spki = [&P256_SPKI_PREFIX[..], &[4], &blob[8..72]].concat();
        Ok(DeviceKey { key, spki, in_tpm })
    }
}

impl dlp_link::DeviceKey for DeviceKey {
    fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let mut raw = [0; 64];
        let mut len = 0;
        unsafe { NCryptSignHash(self.key.0, None, digest, Some(&mut raw), &mut len, NCRYPT_SILENT_FLAG)? };
        ensure!(len == 64, "chữ ký dài {len} byte");
        Ok(p256::ecdsa::Signature::from_slice(&raw)?.to_der().as_bytes().to_vec())
    }
}

/// Bọc một khóa nhỏ. Byte đầu ghi cách bọc: 1 là RSA trong TPM, 0 là DPAPI theo tài khoản đang chạy (SYSTEM).
pub fn wrap(name: &str, secret: &[u8]) -> Result<Vec<u8>> {
    let (key, tpm) = open_or_create(name, NCRYPT_RSA_ALGORITHM, Some(2048))?;
    if !tpm {
        return Ok([&[0], dpapi(secret, true)?.as_slice()].concat());
    }
    let mut out = vec![0; 256];
    let mut len = 0;
    unsafe { NCryptEncrypt(key.0, Some(secret), None, Some(&mut out), &mut len, NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG)? };
    out.truncate(len as usize);
    Ok([&[1], out.as_slice()].concat())
}

pub fn unwrap(name: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
    match wrapped.split_first() {
        Some((0, blob)) => dpapi(blob, false),
        Some((1, blob)) => {
            let key = unsafe { open_in(MS_PLATFORM_CRYPTO_PROVIDER, &HSTRING::from(name), NCRYPT_RSA_ALGORITHM, Some(2048))? };
            let mut out = vec![0; 256];
            let mut len = 0;
            unsafe { NCryptDecrypt(key.0, Some(blob), None, Some(&mut out), &mut len, NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG)? };
            out.truncate(len as usize);
            Ok(out)
        }
        _ => Err(anyhow!("khóa bọc hỏng")),
    }
}

/// Cho dữ liệu dài hơn một khối RSA, bằng DPAPI theo tài khoản SYSTEM. Hồ sơ ghi danh không chứa khóa máy.
pub fn wrap_large(data: &[u8]) -> Result<Vec<u8>> {
    dpapi(data, true)
}

pub fn unwrap_large(blob: &[u8]) -> Result<Vec<u8>> {
    dpapi(blob, false)
}

/// Không dùng `CRYPTPROTECT_LOCAL_MACHINE`: cờ đó cho mọi tiến trình trên máy giải mã.
fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if protect {
            CryptProtectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)?;
        }
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip() {
        let secret = vec![7; 5000];
        let blob = wrap_large(&secret).unwrap();
        assert!(!blob.windows(16).any(|w| w == [7; 16]));
        assert_eq!(unwrap_large(&blob).unwrap(), secret);
        assert!(unwrap("x", &[9, 9]).is_err() && unwrap("x", &[]).is_err());
    }
}
