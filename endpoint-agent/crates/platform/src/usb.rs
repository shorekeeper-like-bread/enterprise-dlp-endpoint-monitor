//! Ổ đĩa ngoài: loại bus, VID/PID, serial, dung lượng.

use std::mem::size_of;

use windows::{
    Win32::{
        Devices::{
            DeviceAndDriverInstallation::{
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_IDW, CM_Get_Device_Interface_List_SizeW, CM_Get_Device_Interface_ListW,
                CM_Get_Device_Interface_PropertyW, CM_Get_Parent, CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CR_SUCCESS,
            },
            Properties::{DEVPKEY_Device_InstanceId, DEVPROP_TYPE_STRING},
        },
        Storage::FileSystem::{
            BusTypeFileBackedVirtual, BusTypeSd, BusTypeUsb, CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, GetLogicalDrives, GetVolumeInformationW,
            OPEN_EXISTING, STORAGE_BUS_TYPE,
        },
        System::{
            IO::DeviceIoControl,
            Ioctl::{
                DISK_GEOMETRY_EX, GUID_DEVINTERFACE_DISK, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR,
                STORAGE_DEVICE_NUMBER, STORAGE_PROPERTY_QUERY, StorageDeviceProperty,
            },
        },
    },
    core::{HSTRING, PCWSTR},
};

use crate::{
    str::{until_nul_a, wide},
    sys::Handle,
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Drive {
    /// `E:`
    pub volume: String,
    pub label: String,
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
    pub product: String,
    pub bus: &'static str,
    pub size_bytes: u64,
}

fn open(path: &str) -> Option<Handle> {
    // Quyền 0 đủ để hỏi thuộc tính và không làm thiết bị bận.
    unsafe { CreateFileW(&HSTRING::from(path), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, FILE_FLAGS_AND_ATTRIBUTES(0), None) }.ok().map(Handle)
}

fn descriptor(h: &Handle) -> Option<(STORAGE_BUS_TYPE, String, String)> {
    let query = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, ..Default::default() };
    let (mut buf, mut n) = ([0u64; 128], 0);
    unsafe {
        DeviceIoControl(
            h.0,
            IOCTL_STORAGE_QUERY_PROPERTY,
            Some((&raw const query).cast()),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            Some(buf.as_mut_ptr().cast()),
            size_of_val(&buf) as u32,
            Some(&mut n),
            None,
        )
        .ok()?;
        let d = &*buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>();
        let bytes = std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize);
        let text = |at: u32| if at == 0 { String::new() } else { until_nul_a(bytes, at as usize).map(|(s, _)| s.trim().to_owned()).unwrap_or_default() };
        Some((d.BusType, format!("{} {}", text(d.VendorIdOffset), text(d.ProductIdOffset)).trim().to_owned(), text(d.SerialNumberOffset)))
    }
}

/// Các ổ gắn trong máy kèm dung lượng tính theo GB của nhà sản xuất. Ổ USB và ổ ảo không phải cấu hình máy nên bỏ qua.
pub fn internal_disks() -> Vec<(String, u32)> {
    (0..32)
        .filter_map(|n| {
            let h = open(&format!(r"\\.\PhysicalDrive{n}"))?;
            let (bus, model, _) = descriptor(&h)?;
            if [BusTypeUsb, BusTypeFileBackedVirtual].contains(&bus) {
                return None;
            }
            let (mut g, mut read) = (DISK_GEOMETRY_EX::default(), 0);
            unsafe { DeviceIoControl(h.0, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, None, 0, Some((&raw mut g).cast()), size_of::<DISK_GEOMETRY_EX>() as u32, Some(&mut read), None) }.ok()?;
            Some((model, u32::try_from((g.DiskSize + 500_000_000) / 1_000_000_000).ok()?))
        })
        .collect()
}

fn device_number(h: &Handle) -> Option<(i32, u32)> {
    let (mut out, mut n) = (STORAGE_DEVICE_NUMBER::default(), 0);
    unsafe { DeviceIoControl(h.0, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, 0, Some((&raw mut out).cast()), size_of::<STORAGE_DEVICE_NUMBER>() as u32, Some(&mut n), None) }.ok()?;
    Some((out.DeviceType as i32, out.DeviceNumber))
}

/// Mã PnP `USB\VID_0781&PID_5581\SERIAL` của thiết bị USB chứa đĩa này.
fn usb_instance(number: (i32, u32)) -> Option<String> {
    unsafe {
        let mut len = 0;
        if CM_Get_Device_Interface_List_SizeW(&mut len, &GUID_DEVINTERFACE_DISK, PCWSTR::null(), CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS {
            return None;
        }
        let mut list = vec![0u16; len as usize];
        if CM_Get_Device_Interface_ListW(&GUID_DEVINTERFACE_DISK, PCWSTR::null(), &mut list, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) != CR_SUCCESS {
            return None;
        }
        let disk = list.split(|u| *u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).find(|p| open(p).and_then(|h| device_number(&h)) == Some(number))?;

        let (mut buf, mut size, mut kind) = ([0u16; 512], 1024, DEVPROP_TYPE_STRING);
        if CM_Get_Device_Interface_PropertyW(&HSTRING::from(disk), &DEVPKEY_Device_InstanceId, &mut kind, Some(buf.as_mut_ptr().cast()), &mut size, 0) != CR_SUCCESS {
            return None;
        }
        let mut node = 0;
        if CM_Locate_DevNodeW(&mut node, PCWSTR(buf.as_ptr()), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS {
            return None;
        }
        // Đĩa nằm dưới USBSTOR hoặc UASP, thiết bị USB là cha hoặc ông của nó.
        for _ in 0..3 {
            let mut parent = 0;
            if CM_Get_Parent(&mut parent, node, 0) != CR_SUCCESS {
                return None;
            }
            node = parent;
            let mut id = [0u16; 256];
            if CM_Get_Device_IDW(node, &mut id, 0) == CR_SUCCESS {
                let id = wide(&id);
                if id.starts_with(r"USB\VID_") {
                    return Some(id);
                }
            }
        }
        None
    }
}

/// `(vid, pid, serial)`. Windows tự đặt serial có `&` khi thiết bị không có serial thật.
fn parse_instance(id: &str) -> Option<(String, String, String)> {
    let mut parts = id.split('\\').skip(1);
    let (ids, serial) = (parts.next()?, parts.next().unwrap_or_default());
    let field = |name: &str| ids.split('&').find_map(|p| p.strip_prefix(name)).unwrap_or_default().to_ascii_lowercase();
    Some((field("VID_"), field("PID_"), if serial.contains('&') { String::new() } else { serial.to_owned() }))
}

pub fn letters() -> u32 {
    unsafe { GetLogicalDrives() }
}

/// Thông tin ổ nếu nó là USB hoặc thẻ nhớ, kể cả ổ cứng USB mà Windows coi là ổ cố định.
pub fn external(letter: char) -> Option<Drive> {
    let volume = format!("{letter}:");
    let h = open(&format!(r"\\.\{volume}"))?;
    let (bus, product, serial) = descriptor(&h)?;
    let bus = match bus {
        b if b == BusTypeUsb => "usb",
        b if b == BusTypeSd => "sd",
        _ => return None,
    };
    let (mut label, mut size) = ([0u16; 64], 0);
    unsafe {
        let root = HSTRING::from(format!("{volume}\\"));
        let _ = GetVolumeInformationW(&root, Some(&mut label), None, None, None, None);
        let _ = GetDiskFreeSpaceExW(&root, None, Some(&mut size), None);
    }
    let (vendor_id, product_id, usb_serial) = device_number(&h).and_then(usb_instance).as_deref().and_then(parse_instance).unwrap_or_default();
    let serial = if usb_serial.is_empty() { serial } else { usb_serial };
    Some(Drive { volume, label: wide(&label), vendor_id, product_id, serial, product, bus, size_bytes: size })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_instance_id() {
        assert_eq!(parse_instance(r"USB\VID_0781&PID_5581\4C530001230512118392").unwrap(), ("0781".into(), "5581".into(), "4C530001230512118392".into()));
        assert_eq!(parse_instance(r"USB\VID_AB12&PID_00FF&MI_00\6&2f&0").unwrap(), ("ab12".into(), "00ff".into(), String::new()));
    }

    #[test]
    fn system_drive_is_internal() {
        assert!(letters() & 4 != 0);
        assert_eq!(external('C'), None);
    }
}
