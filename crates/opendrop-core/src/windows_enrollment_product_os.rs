use crate::{windows_enrollment_boundary::LeaseCompletion, windows_identity_enrollment::Fault};
use sha2::{Digest, Sha256};
use std::{
    cell::Cell,
    ffi::c_void,
    marker::PhantomData,
    mem::{offset_of, size_of},
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
};
use windows::{
    core::{BOOL, HRESULT, PCWSTR, PWSTR},
    Win32::{
        Foundation::{
            CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, HANDLE, HLOCAL,
            WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Security::{
            self,
            Authorization::{
                ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                GetSecurityInfo, SE_KERNEL_OBJECT,
            },
        },
        Storage::Packaging::Appx::{
            GetCurrentApplicationUserModelId, GetCurrentPackageFamilyName, GetCurrentPackageId,
            GetCurrentPackagePath, PACKAGE_ID,
        },
        System::{
            Threading::{
                CreateMutexExW, GetCurrentProcess, GetCurrentThread, GetCurrentThreadId,
                OpenProcessToken, OpenThreadToken, ReleaseMutex, WaitForSingleObject,
            },
            WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED},
        },
    },
};

const NAME: &str = "org.opendrop.OpenDrop";
const FAMILY: &str = "org.opendrop.OpenDrop_7m2fv85nznh1c";
const AUMID: &str = "org.opendrop.OpenDrop_7m2fv85nznh1c!App";
const EXE: &str = "OpenDrop.Windows.exe";
const ACCESS: u32 = 0x0012_0001; // SYNCHRONIZE | READ_CONTROL | MUTEX_MODIFY_STATE
static BUSY: AtomicBool = AtomicBool::new(false);
static POISONED: AtomicBool = AtomicBool::new(false);

pub(super) fn poisoned() -> bool {
    POISONED.load(Ordering::Acquire)
}
pub(super) fn poison() {
    POISONED.store(true, Ordering::Release);
}

type Stage<T> = Result<T, &'static str>;
fn ok<T>(r: windows::core::Result<T>, stage: &'static str) -> Stage<T> {
    r.map_err(|_| stage)
}
fn require(test: bool, stage: &'static str) -> Stage<()> {
    if test {
        Ok(())
    } else {
        Err(stage)
    }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn in_range(base: usize, size: usize, ptr: usize, need: usize) -> bool {
    ptr >= base
        && ptr
            .checked_add(need)
            .zip(base.checked_add(size))
            .is_some_and(|(end, limit)| end <= limit)
}

pub(super) struct OwnedHandle(HANDLE);
impl OwnedHandle {
    fn new(h: HANDLE) -> Stage<Self> {
        require(!h.is_invalid(), "bad-handle")?;
        Ok(Self(h))
    }
}
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        let _ = unsafe { CloseHandle(self.0) };
    }
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(Some(HLOCAL(self.0)));
            }
        }
    }
}

fn package_string(
    call: unsafe fn(*mut u32, Option<PWSTR>) -> windows::Win32::Foundation::WIN32_ERROR,
) -> Stage<String> {
    let mut count = 0;
    require(
        unsafe { call(&mut count, None) } == ERROR_INSUFFICIENT_BUFFER
            && (2..=32768).contains(&count),
        "package-string-size",
    )?;
    let mut buf = vec![0u16; count as usize];
    require(
        unsafe { call(&mut count, Some(PWSTR(buf.as_mut_ptr()))) }.0 == 0
            && count > 1
            && count as usize <= buf.len()
            && buf[count as usize - 1] == 0,
        "package-string-read",
    )?;
    let value = &buf[..count as usize - 1];
    require(!value.contains(&0), "package-string-nul")?;
    String::from_utf16(value).map_err(|_| "package-string-utf16")
}

fn id_text(buf: &[usize], size: usize, value: PWSTR) -> Stage<String> {
    let base = buf.as_ptr() as usize;
    let ptr = value.0 as usize;
    require(
        ptr % 2 == 0 && in_range(base, size, ptr, 2),
        "package-id-pointer",
    )?;
    let n = (base + size - ptr) / 2;
    let chars = unsafe { std::slice::from_raw_parts(value.0, n) };
    let end = chars.iter().position(|c| *c == 0).ok_or("package-id-nul")?;
    String::from_utf16(&chars[..end]).map_err(|_| "package-id-text")
}

fn exact_package() -> Stage<()> {
    let mut needed = 0;
    require(
        unsafe { GetCurrentPackageId(&mut needed, None) } == ERROR_INSUFFICIENT_BUFFER
            && needed as usize >= size_of::<PACKAGE_ID>()
            && needed <= 4096,
        "package-id-size",
    )?;
    let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let capacity = needed as usize;
    require(
        unsafe { GetCurrentPackageId(&mut needed, Some(buf.as_mut_ptr().cast())) }.0 == 0
            && needed as usize >= size_of::<PACKAGE_ID>()
            && needed as usize <= capacity,
        "package-id-read",
    )?;
    let id = unsafe { &*buf.as_ptr().cast::<PACKAGE_ID>() };
    let version = unsafe { id.version.Anonymous.Anonymous };
    let resource_id = id.resourceId;
    require(
        id.processorArchitecture == 9
            && (
                version.Major,
                version.Minor,
                version.Build,
                version.Revision,
            ) == (0, 1, 0, 1)
            && id_text(&buf, needed as usize, id.name)? == NAME
            && id_text(&buf, needed as usize, id.publisher)? == "CN=OpenDropDevelopment"
            && (resource_id.is_null() || id_text(&buf, needed as usize, resource_id)?.is_empty())
            && id_text(&buf, needed as usize, id.publisherId)? == "7m2fv85nznh1c",
        "package-identity",
    )?;
    require(
        package_string(GetCurrentPackageFamilyName)? == FAMILY,
        "package-family",
    )?;
    require(
        package_string(GetCurrentApplicationUserModelId)? == AUMID,
        "package-aumid",
    )?;
    let path = PathBuf::from(package_string(GetCurrentPackagePath)?).join(EXE);
    require(
        std::env::current_exe().map_err(|_| "exe-query")? == path,
        "package-executable",
    )
}

fn no_thread_token() -> Stage<()> {
    let mut token = HANDLE::default();
    match unsafe { OpenThreadToken(GetCurrentThread(), Security::TOKEN_QUERY, true, &mut token) } {
        Err(e) if e.code() == HRESULT::from_win32(ERROR_NO_TOKEN.0) && token.0.is_null() => Ok(()),
        Ok(()) => {
            let _ = OwnedHandle::new(token);
            Err("thread-token")
        }
        _ => Err("thread-token-query"),
    }
}

struct Sid {
    words: [u64; 9],
}
impl Sid {
    fn ptr(&self) -> Security::PSID {
        Security::PSID(self.words.as_ptr().cast_mut().cast())
    }
    fn well_known(kind: Security::WELL_KNOWN_SID_TYPE) -> Stage<Self> {
        let mut result = Self { words: [0; 9] };
        let mut len = 72u32;
        ok(
            unsafe {
                Security::CreateWellKnownSid(
                    kind,
                    None,
                    Some(Security::PSID(result.words.as_mut_ptr().cast())),
                    &mut len,
                )
            },
            "well-known-sid",
        )?;
        require(
            (8..=68).contains(&len) && unsafe { Security::IsValidSid(result.ptr()).as_bool() },
            "well-known-sid-length",
        )?;
        Ok(result)
    }
    fn from_token(token: HANDLE) -> Stage<Self> {
        let mut needed = 0;
        let r = unsafe {
            Security::GetTokenInformation(token, Security::TokenUser, None, 0, &mut needed)
        };
        require(
            r.is_err_and(|e| e.code() == HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0))
                && (size_of::<Security::TOKEN_USER>() as u32..=4096).contains(&needed),
            "token-user-size",
        )?;
        let mut buf = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let capacity = needed;
        ok(
            unsafe {
                Security::GetTokenInformation(
                    token,
                    Security::TokenUser,
                    Some(buf.as_mut_ptr().cast()),
                    capacity,
                    &mut needed,
                )
            },
            "token-user",
        )?;
        require(
            needed >= size_of::<Security::TOKEN_USER>() as u32 && needed <= capacity,
            "token-user-length",
        )?;
        let user = unsafe { &*buf.as_ptr().cast::<Security::TOKEN_USER>() };
        let sid = user.User.Sid;
        let base = buf.as_ptr() as usize;
        require(
            ((sid.0 as usize) % 4 == 0) && in_range(base, needed as usize, sid.0 as usize, 8),
            "token-sid-pointer",
        )?;
        // SID subauthority count bounds the required SID bytes before native validation.
        let sub = unsafe { *sid.0.cast::<u8>().add(1) } as usize;
        let len = 8 + sub * 4;
        require(
            len <= 68
                && in_range(base, needed as usize, sid.0 as usize, len)
                && unsafe { Security::IsValidSid(sid).as_bool() }
                && unsafe { Security::GetLengthSid(sid) } as usize == len,
            "token-sid-bounds",
        )?;
        let mut result = Self { words: [0; 9] };
        unsafe {
            std::ptr::copy_nonoverlapping(
                sid.0.cast::<u8>(),
                result.words.as_mut_ptr().cast::<u8>(),
                len,
            )
        };
        Ok(result)
    }
    fn text(&self) -> Stage<String> {
        let mut ptr = PWSTR::null();
        ok(
            unsafe { ConvertSidToStringSidW(self.ptr(), &mut ptr) },
            "sid-string",
        )?;
        let allocation = Local(ptr.0.cast());
        require(!allocation.0.is_null(), "sid-string-null")?;
        let text = unsafe { ptr.to_string() }.map_err(|_| "sid-string-text")?;
        require(
            text.len() <= 184
                && text.starts_with("S-1-")
                && text[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-'),
            "sid-string-format",
        )?;
        Ok(text)
    }
    fn same(&self, other: Security::PSID) -> bool {
        !other.is_invalid() && unsafe { Security::EqualSid(self.ptr(), other).is_ok() }
    }
}

fn own_primary_sid() -> Stage<Sid> {
    no_thread_token()?;
    let mut token = HANDLE::default();
    ok(
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                Security::TOKEN_QUERY | Security::TOKEN_DUPLICATE,
                &mut token,
            )
        },
        "process-token",
    )?;
    let token = OwnedHandle::new(token)?;
    let mut kind = Security::TOKEN_TYPE::default();
    let mut length = 0;
    ok(
        unsafe {
            Security::GetTokenInformation(
                token.0,
                Security::TokenType,
                Some((&mut kind as *mut Security::TOKEN_TYPE).cast()),
                size_of::<Security::TOKEN_TYPE>() as u32,
                &mut length,
            )
        },
        "token-type",
    )?;
    require(
        kind == Security::TokenPrimary && length == size_of::<Security::TOKEN_TYPE>() as u32,
        "primary-token",
    )?;
    let sid = Sid::from_token(token.0)?;
    require(
        !unsafe { Security::IsWellKnownSid(sid.ptr(), Security::WinLocalSystemSid).as_bool() }
            && !unsafe { Security::IsWellKnownSid(sid.ptr(), Security::WinAnonymousSid).as_bool() },
        "user-sid",
    )?;
    let mut member_token = HANDLE::default();
    ok(
        unsafe {
            Security::DuplicateTokenEx(
                token.0,
                Security::TOKEN_QUERY,
                None,
                Security::SecurityIdentification,
                Security::TokenImpersonation,
                &mut member_token,
            )
        },
        "guest-token",
    )?;
    let member_token = OwnedHandle::new(member_token)?;
    require(
        sid.same(Sid::from_token(member_token.0)?.ptr()),
        "guest-token-sid",
    )?;
    let guest = Sid::well_known(Security::WinBuiltinGuestsSid)?;
    let mut member = BOOL(0);
    ok(
        unsafe { Security::CheckTokenMembership(Some(member_token.0), guest.ptr(), &mut member) },
        "guest-membership",
    )?;
    require(!member.as_bool(), "guest-user")?;
    no_thread_token()?;
    Ok(sid)
}

pub(super) struct Apartment(PhantomData<Rc<()>>);
impl Apartment {
    pub(super) fn enter() -> Stage<Self> {
        ok(unsafe { RoInitialize(RO_INIT_MULTITHREADED) }, "winrt-init")?;
        Ok(Self(PhantomData))
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe { RoUninitialize() }
    }
}

fn current_sid_matches(expected: &Sid) -> bool {
    let mut raw = HANDLE::default();
    if unsafe { OpenProcessToken(GetCurrentProcess(), Security::TOKEN_QUERY, &mut raw) }.is_err() {
        return false;
    }
    let Ok(token) = OwnedHandle::new(raw) else {
        return false;
    };
    Sid::from_token(token.0).is_ok_and(|actual| expected.same(actual.ptr()))
}
pub(super) struct Owner {
    sid: Sid,
    name: Vec<u16>,
    sddl: Vec<u16>,
    thread: u32,
    identity: Rc<()>,
    completion: Rc<Cell<LeaseCompletion>>,
}
impl Owner {
    pub(super) fn admit() -> Stage<Self> {
        exact_package()?;
        let sid = own_primary_sid()?;
        let text = sid.text()?;
        let digest = Sha256::digest(format!("{text}|{FAMILY}").as_bytes());
        let hex = digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>();
        Ok(Self {
            sid,
            name: wide(&format!("Global\\OpenDrop.IdentityEnrollment.v1.{hex}")),
            sddl: wide(&format!(
                "O:{text}D:P(A;;0x120001;;;SY)(A;;0x120001;;;{text})"
            )),
            thread: unsafe { GetCurrentThreadId() },
            identity: Rc::new(()),
            completion: Rc::new(Cell::new(LeaseCompletion::NotClaimed)),
        })
    }
    pub(super) fn current(&self) -> bool {
        !poisoned()
            && self.thread == unsafe { GetCurrentThreadId() }
            && no_thread_token().is_ok()
            && current_sid_matches(&self.sid)
    }
    fn open(&self) -> Stage<OwnedHandle> {
        require(self.current(), "owner-thread")?;
        let mut raw = Security::PSECURITY_DESCRIPTOR::default();
        ok(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(self.sddl.as_ptr()),
                    1,
                    &mut raw,
                    None,
                )
            },
            "descriptor-create",
        )?;
        let _descriptor = Local(raw.0);
        require(!raw.is_invalid(), "descriptor-null")?;
        let attributes = Security::SECURITY_ATTRIBUTES {
            nLength: size_of::<Security::SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: raw.0,
            bInheritHandle: BOOL(0),
        };
        let handle = OwnedHandle::new(ok(
            unsafe { CreateMutexExW(Some(&attributes), PCWSTR(self.name.as_ptr()), 0, ACCESS) },
            "mutex-open",
        )?)?;
        self.validate_acl(handle.0)?;
        Ok(handle)
    }
    fn validate_acl(&self, handle: HANDLE) -> Stage<()> {
        let mut owner = Security::PSID::default();
        let mut dacl = std::ptr::null_mut();
        let mut desc = Security::PSECURITY_DESCRIPTOR::default();
        let result = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                Security::OWNER_SECURITY_INFORMATION | Security::DACL_SECURITY_INFORMATION,
                Some(&mut owner),
                None,
                Some(&mut dacl),
                None,
                Some(&mut desc),
            )
        };
        let _alloc = Local(desc.0);
        require(
            result.0 == 0 && !desc.is_invalid() && !owner.is_invalid() && !dacl.is_null(),
            "mutex-security",
        )?;
        let size = unsafe { Security::GetSecurityDescriptorLength(desc) } as usize;
        let base = desc.0 as usize;
        require(
            (20..=4096).contains(&size)
                && in_range(base, size, owner.0 as usize, 8)
                && (dacl as usize) % std::mem::align_of::<Security::ACL>() == 0
                && in_range(base, size, dacl as usize, size_of::<Security::ACL>()),
            "descriptor-size",
        )?;
        let owner_len = 8 + unsafe { *owner.0.cast::<u8>().add(1) } as usize * 4;
        require(
            owner_len <= 68
                && in_range(base, size, owner.0 as usize, owner_len)
                && unsafe { Security::IsValidSid(owner).as_bool() }
                && self.sid.same(owner),
            "mutex-owner",
        )?;
        let mut control = 0u16;
        let mut revision = 0;
        ok(
            unsafe { Security::GetSecurityDescriptorControl(desc, &mut control, &mut revision) },
            "descriptor-control",
        )?;
        let required = Security::SE_DACL_PROTECTED.0 | Security::SE_DACL_PRESENT.0;
        require(
            revision == 1 && control & required == required,
            "mutex-dacl",
        )?;
        let acl_size = unsafe { (*dacl).AclSize } as usize;
        require(in_range(base, size, dacl as usize, acl_size), "acl-range")?;
        let mut info = Security::ACL_SIZE_INFORMATION::default();
        ok(
            unsafe {
                Security::GetAclInformation(
                    dacl,
                    (&mut info as *mut Security::ACL_SIZE_INFORMATION).cast(),
                    size_of::<Security::ACL_SIZE_INFORMATION>() as u32,
                    Security::AclSizeInformation,
                )
            },
            "acl-info",
        )?;
        require(
            info.AceCount == 2 && info.AclBytesInUse as usize <= acl_size,
            "acl-count",
        )?;
        let system = Sid::well_known(Security::WinLocalSystemSid)?;
        let mut seen_user = false;
        let mut seen_system = false;
        for i in 0..2 {
            let mut ace = std::ptr::null_mut();
            ok(unsafe { Security::GetAce(dacl, i, &mut ace) }, "ace-read")?;
            require(
                (ace as usize) % std::mem::align_of::<Security::ACCESS_ALLOWED_ACE>() == 0
                    && in_range(
                        dacl as usize,
                        acl_size,
                        ace as usize,
                        size_of::<Security::ACCESS_ALLOWED_ACE>(),
                    ),
                "ace-bounds",
            )?;
            let allowed = unsafe { &*ace.cast::<Security::ACCESS_ALLOWED_ACE>() };
            let len = allowed.Header.AceSize as usize;
            let sid_offset = offset_of!(Security::ACCESS_ALLOWED_ACE, SidStart);
            require(
                allowed.Header.AceType == 0
                    && allowed.Header.AceFlags == 0
                    && allowed.Mask == ACCESS
                    && len >= sid_offset + 8
                    && in_range(dacl as usize, acl_size, ace as usize, len),
                "ace-policy",
            )?;
            let sid = Security::PSID(unsafe { ace.cast::<u8>().add(sid_offset).cast() });
            let sid_len = 8 + unsafe { *sid.0.cast::<u8>().add(1) } as usize * 4;
            require(
                sid_len <= 68
                    && sid_offset + sid_len == len
                    && unsafe { Security::IsValidSid(sid).as_bool() },
                "ace-sid",
            )?;
            if self.sid.same(sid) && !seen_user {
                seen_user = true;
            } else if system.same(sid) && !seen_system {
                seen_system = true;
            } else {
                return Err("ace-principal");
            }
        }
        require(seen_user && seen_system, "ace-missing")
    }
    pub(super) fn completion(&self) -> LeaseCompletion {
        self.completion.get()
    }
    pub(super) fn claim(&self) -> Result<Lease, Fault> {
        if !self.current() || self.completion.get() != LeaseCompletion::NotClaimed {
            return Err(Fault::Fenced);
        }
        if BUSY.swap(true, Ordering::AcqRel) {
            return Err(Fault::Busy);
        }
        let result = (|| {
            let handle = self.open().map_err(|_| Fault::Store)?;
            let wait = unsafe { WaitForSingleObject(handle.0, 0) };
            if wait == WAIT_OBJECT_0 {
                self.completion.set(LeaseCompletion::Held);
                return Ok(Lease {
                    handle: Some(handle),
                    thread: self.thread,
                    identity: self.identity.clone(),
                    completion: self.completion.clone(),
                });
            }
            if wait == WAIT_ABANDONED {
                // The wait granted ownership but another owner died. Refuse this
                // process rather than treating a repeated request as recovery.
                self.completion.set(LeaseCompletion::Uncertain);
                if unsafe { ReleaseMutex(handle.0) }.is_err() {
                    // Do not close a possibly owned object on a failed release.
                    // Retain only this exact handle until normal process exit.
                    std::mem::forget(handle);
                }
                poison();
                return Err(Fault::Uncertain);
            }
            if wait == WAIT_TIMEOUT {
                Err(Fault::Busy)
            } else {
                Err(Fault::Store)
            }
        })();
        if result.is_err() && !poisoned() {
            BUSY.store(false, Ordering::Release);
        }
        result
    }
}
pub(super) struct Lease {
    handle: Option<OwnedHandle>,
    thread: u32,
    identity: Rc<()>,
    completion: Rc<Cell<LeaseCompletion>>,
}
impl Lease {
    pub(super) fn current(&self, owner: &Owner) -> bool {
        BUSY.load(Ordering::Acquire)
            && owner.current()
            && self.handle.is_some()
            && self.completion.get() == LeaseCompletion::Held
            && self.thread == owner.thread
            && Rc::ptr_eq(&self.identity, &owner.identity)
            && Rc::ptr_eq(&self.completion, &owner.completion)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        let Some(handle) = self.handle.take() else {
            self.completion.set(LeaseCompletion::Uncertain);
            poison();
            return;
        };
        if self.thread != unsafe { GetCurrentThreadId() }
            || unsafe { ReleaseMutex(handle.0) }.is_err()
        {
            self.completion.set(LeaseCompletion::Uncertain);
            // No claim about current ownership; keep exact handle open and
            // refuse all further operations in this process.
            std::mem::forget(handle);
            poison();
            return;
        }
        self.completion.set(LeaseCompletion::Released);
        BUSY.store(false, Ordering::Release);
        // Normal handle close occurs only after exact release succeeded.
    }
}
