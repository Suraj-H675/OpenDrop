//! Product enrollment adapter. No network, transfer, or generic key API.
#[path = "windows_enrollment_product_os.rs"]
mod os;

use crate::{
    guest::{GuestSpkiFingerprint, P256Spki},
    identity::DeviceId,
    windows_cng,
    windows_enrollment_boundary::{settle, Report},
    windows_identity_enrollment::{
        self as enrollment, Backend, EnrollmentStatus, Fault, Identity, Marker, Presence, Provider,
    },
};
use os::{Apartment, Lease, Owner};
use ring::rand::{SecureRandom, SystemRandom};
use windows::{
    core::{Interface, HSTRING},
    Foundation::{IPropertyValue, PropertyType, PropertyValue},
    Storage::{ApplicationData, ApplicationDataCompositeValue, ApplicationDataContainer},
};

const MARKER: &str = "identity_enrollment_v1";
type Stage<T> = Result<T, &'static str>;
fn require(b: bool, stage: &'static str) -> Stage<()> {
    if b {
        Ok(())
    } else {
        Err(stage)
    }
}
fn ok<T>(r: windows::core::Result<T>, stage: &'static str) -> Stage<T> {
    r.map_err(|_| stage)
}
fn store<T>(r: windows::core::Result<T>) -> Result<T, Fault> {
    r.map_err(|_| Fault::Store)
}
fn hs(s: &str) -> HSTRING {
    HSTRING::from(s)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut result = [0; N];
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        result[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(result)
}
fn field(c: &ApplicationDataCompositeValue, k: &str) -> Option<String> {
    let value = c.Lookup(&hs(k)).ok()?.cast::<IPropertyValue>().ok()?;
    if value.Type().ok()? != PropertyType::String {
        return None;
    }
    let value = value.GetString().ok()?;
    String::from_utf16(&value).ok()
}
fn decode_marker(c: &ApplicationDataCompositeValue) -> Option<Marker> {
    if field(c, "schema")? != "1" || field(c, "provider")? != "software" {
        return None;
    }
    let nonce = decode::<16>(&field(c, "nonce")?)?;
    if nonce == [0; 16] {
        return None;
    }
    match field(c, "state")?.as_str() {
        "pending" if c.Size().ok()? == 4 => Some(Marker::Pending {
            nonce,
            provider: Provider::Software,
        }),
        "ready" if c.Size().ok()? == 6 => {
            let fingerprint_text = field(c, "fingerprint")?;
            decode::<32>(&fingerprint_text)?;
            let fingerprint = GuestSpkiFingerprint::from_hex(&fingerprint_text).ok()?;
            let device = field(c, "device")?;
            decode::<16>(&device)?;
            let device_id = DeviceId::parse(&device).ok()?;
            Some(Marker::Ready {
                nonce,
                provider: Provider::Software,
                identity: Identity {
                    fingerprint,
                    device_id,
                },
            })
        }
        _ => None,
    }
}
fn read_marker(c: &ApplicationDataContainer) -> Result<Marker, Fault> {
    let values = store(c.Values())?;
    let key = hs(MARKER);
    if !store(values.HasKey(&key))? {
        return Ok(Marker::Absent);
    }
    let raw = store(values.Lookup(&key))?;
    let Ok(composite) = raw.cast::<ApplicationDataCompositeValue>() else {
        return Ok(Marker::Malformed);
    };
    Ok(decode_marker(&composite).unwrap_or(Marker::Malformed))
}
// Composite Insert boolean is non-discriminating on the qualified local runtime.
// Preserve exact fresh-field and whole-object readbacks; HRESULT alone is insufficient.
fn encode_marker(marker: &Marker) -> Stage<(ApplicationDataCompositeValue, u8)> {
    let c = ok(ApplicationDataCompositeValue::new(), "codec-new")?;
    require(
        ok(c.Size(), "codec-initial-size")? == 0,
        "codec-initial-size",
    )?;
    let (state, nonce, identity) = match marker {
        Marker::Pending {
            nonce,
            provider: Provider::Software,
        } => ("pending", nonce, None),
        Marker::Ready {
            nonce,
            provider: Provider::Software,
            identity,
        } => ("ready", nonce, Some(identity)),
        _ => return Err("codec-schema"),
    };
    require(*nonce != [0; 16], "codec-nonce")?;
    let mut count = 0u32;
    let mut observed_mask = 0u8;
    let mut put = |key: &str, value: &str| -> Stage<()> {
        require(
            ok(c.Size(), "codec-pre-size")? == count && !ok(c.HasKey(&hs(key)), "codec-pre-key")?,
            "codec-pre-state",
        )?;
        let obj = ok(PropertyValue::CreateString(&hs(value)), "codec-box")?;
        let prop = ok(obj.cast::<IPropertyValue>(), "codec-box-type")?;
        require(
            ok(prop.Type(), "codec-box-type")? == PropertyType::String
                && &*ok(prop.GetString(), "codec-box-text")? == &*hs(value),
            "codec-box-witness",
        )?;
        // The documented generic return value is not reliable for this implementation.
        let observed = ok(c.Insert(&hs(key), &obj), "codec-insert")?;
        if observed {
            observed_mask |= 1u8 << count;
        }
        count += 1;
        require(
            ok(c.Size(), "codec-post-size")? == count
                && ok(c.HasKey(&hs(key)), "codec-post-key")?
                && field(&c, key).as_deref() == Some(value),
            "codec-post-state",
        )?;
        Ok(())
    };
    put("schema", "1")?;
    put("provider", "software")?;
    put("state", state)?;
    put("nonce", &hex(nonce))?;
    if let Some(id) = identity {
        put("fingerprint", &id.fingerprint.to_hex())?;
        put("device", id.device_id.as_str())?;
    }
    require(
        decode_marker(&c).as_ref() == Some(marker),
        "codec-full-readback",
    )?;
    Ok((c, observed_mask))
}
fn replacement_allowed(previous: &Marker, next: &Marker) -> bool {
    match (previous, next) {
        (
            Marker::Absent,
            Marker::Pending {
                nonce,
                provider: Provider::Software,
            },
        ) => *nonce != [0; 16],
        (
            Marker::Pending {
                nonce,
                provider: Provider::Software,
            },
            Marker::Ready {
                nonce: n,
                provider: Provider::Software,
                ..
            },
        ) => nonce == n && *nonce != [0; 16],
        _ => false,
    }
}

struct ProductBackend {
    owner: Owner,
    retained: Option<ApplicationDataContainer>,
}
impl ProductBackend {
    fn container(&mut self, lease: &Lease) -> Result<ApplicationDataContainer, Fault> {
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        if self.retained.is_none() {
            self.retained = Some(store(store(ApplicationData::Current())?.LocalSettings())?);
        }
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        self.retained.clone().ok_or(Fault::Store)
    }
}
impl Backend for ProductBackend {
    type Lease = Lease;
    fn product_admitted(&mut self) -> bool {
        self.owner.current()
    }
    fn claim(&mut self) -> Result<Lease, Fault> {
        self.owner.claim()
    }
    fn current(&self, lease: &Lease) -> bool {
        lease.current(&self.owner)
    }
    fn read_marker(&mut self, lease: &Lease) -> Result<Marker, Fault> {
        let actual = read_marker(&self.container(lease)?)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        Ok(actual)
    }
    fn replace_marker(
        &mut self,
        lease: &Lease,
        previous: &Marker,
        next: &Marker,
    ) -> Result<(), Fault> {
        let c = self.container(lease)?;
        let actual = read_marker(&c)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        if actual != *previous {
            return Err(Fault::Mismatch);
        }
        if !replacement_allowed(previous, next) {
            return Err(Fault::Refused);
        }
        let (encoded, _field_mask) = encode_marker(next).map_err(|_| Fault::Store)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        let value = encoded
            .cast::<windows::core::IInspectable>()
            .map_err(|_| Fault::Store)?;
        let values = store(c.Values())?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        // On the qualified Windows implementation this Boolean is
        // non-discriminating; exact guarded pre/post state is the authority.
        let _observed = store(values.Insert(&hs(MARKER), &value))?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        let actual = read_marker(&c)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        if actual != *next {
            return Err(Fault::Mismatch);
        }
        Ok(())
    }
    fn lookup(&mut self, lease: &Lease, provider: Provider) -> Result<Presence, Fault> {
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        let actual = windows_cng::lookup_enrollment(provider).map_err(|_| Fault::Key)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        Ok(actual.map_or(Presence::Absent, Presence::Present))
    }
    fn fresh_nonce(&mut self, lease: &Lease) -> Result<[u8; 16], Fault> {
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        let mut nonce = [0; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Fault::Key)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        Ok(nonce)
    }
    fn create_verified_software(&mut self, lease: &Lease) -> Result<P256Spki, Fault> {
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        // The model has already written and independently read back Pending.
        if !matches!(
            self.read_marker(lease)?,
            Marker::Pending {
                provider: Provider::Software,
                ..
            }
        ) {
            return Err(Fault::Refused);
        }
        let key = windows_cng::create_enrollment_software().map_err(|_| Fault::Uncertain)?;
        if !self.current(lease) {
            return Err(Fault::Uncertain);
        }
        Ok(key)
    }
    fn verify_expected_software(
        &mut self,
        lease: &Lease,
        expected: &P256Spki,
    ) -> Result<P256Spki, Fault> {
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        let key = windows_cng::verify_enrollment_software(expected).map_err(|_| Fault::Key)?;
        if !self.current(lease) {
            return Err(Fault::Fenced);
        }
        Ok(key)
    }
}

fn run(create: bool) -> Report {
    if os::poisoned() {
        return Report::Uncertain;
    }
    // Exact package identity and own non-impersonated primary token precede
    // every WinRT settings or CNG call.
    let Ok(owner) = Owner::admit() else {
        return Report::Blocked;
    };
    let Ok(_apartment) = Apartment::enter() else {
        return Report::Blocked;
    };
    let mut backend = ProductBackend {
        owner,
        retained: None,
    };
    let result = if create {
        enrollment::create(&mut backend).map(EnrollmentStatus::Ready)
    } else {
        enrollment::status(&mut backend)
    };
    // The model's RAII Lease is now dropped. It records checked release into
    // Owner completion. Never publish success before that exact terminal result.
    settle(result, backend.owner.completion(), os::poisoned())
}
fn boundary(create: bool) -> u32 {
    match std::panic::catch_unwind(|| run(create)) {
        Ok(report) => report as u32,
        Err(_) => {
            os::poison();
            Report::Uncertain as u32
        }
    }
}

// These are the only packaged bridge exports. No arguments or raw identities.
#[no_mangle]
pub extern "C" fn opendrop_identity_status_v1() -> u32 {
    boundary(false)
}
#[no_mangle]
pub extern "C" fn opendrop_identity_setup_v1() -> u32 {
    boundary(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpackaged_test_process_cannot_enter_product_enrollment() {
        // A synthetic cargo test executable is neither the admitted package
        // nor OpenDrop.Windows.exe. Check that gate before any entry call.
        assert!(Owner::admit().is_err());
        assert_eq!(opendrop_identity_status_v1(), Report::Blocked as u32);
        assert_eq!(opendrop_identity_setup_v1(), Report::Blocked as u32);
    }
}
