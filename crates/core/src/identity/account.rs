//! Cross-platform Xiaomi Lyra identity, pure-Rust P-256 device certificates, and multi-account store.
use super::http::{account_post, build_no_redirect_client, required};
use crate::{
    Result,
    common::{ensure_private_dir_sync, epoch_secs, save_private, write_private_file_sync},
};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use der::{
    Any, Decode, DecodePem, Encode, EncodePem, Tag, Tagged,
    asn1::{BitString, Utf8StringRef},
    oid::ObjectIdentifier,
    pem::LineEnding,
};
use ecdsa::signature::{Signer, Verifier};
use p256::{
    ecdsa::{DerSignature, SigningKey, VerifyingKey},
    elliptic_curve::Generate,
};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spki::{AlgorithmIdentifierOwned, DecodePublicKey, EncodePublicKey, SubjectPublicKeyInfoOwned};
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use x509_cert::{
    Certificate,
    attr::AttributeTypeAndValue,
    name::{Name, RdnSequence, RelativeDistinguishedName},
    request::{CertReq, CertReqInfo, Version as CsrVersion},
};

const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

fn device_subject(uid: &str, device_id: &str, device_type: u32) -> String {
    let device = URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes()));
    let account = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{device}{uid}").as_bytes()));
    format!("lyra.{account}.{device}.{device_type}")
}

fn validate_dates(cert: &Certificate) -> Result<()> {
    let now = SystemTime::now();
    let nb = cert
        .tbs_certificate()
        .validity()
        .not_before
        .to_system_time();
    let na = cert.tbs_certificate().validity().not_after.to_system_time();
    ensure!(
        now >= nb && now <= na,
        "account certificate is expired or not yet valid"
    );
    Ok(())
}

pub(crate) fn extract_common_name(cert: &Certificate) -> Result<String> {
    let mut found: Option<String> = None;
    for rdn in cert.tbs_certificate().subject().iter_rdn() {
        for atv in rdn.iter() {
            if atv.oid == OID_CN {
                ensure!(found.is_none(), "certificate has multiple CN attributes");
                let tag = atv.value.tag();
                let value = if matches!(
                    tag,
                    Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::TeletexString
                ) {
                    std::str::from_utf8(atv.value.value())?.to_owned()
                } else {
                    String::from_utf8_lossy(atv.value.value()).into_owned()
                };
                found = Some(value);
            }
        }
    }
    found.context("certificate missing CN")
}

pub(crate) fn extract_verifying_key(cert: &Certificate) -> Result<VerifyingKey> {
    let spki_der = cert.tbs_certificate().subject_public_key_info().to_der()?;
    VerifyingKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow::anyhow!("invalid peer P-256 public key in cert: {e}"))
}

pub(crate) fn verify_cert_signature(cert: &Certificate, issuer_key: &VerifyingKey) -> Result<()> {
    let tbs_der = cert.tbs_certificate().to_der()?;
    let sig_bytes = cert
        .signature()
        .as_bytes()
        .context("certificate signature not byte-aligned")?;
    let sig = DerSignature::from_bytes(sig_bytes)
        .map_err(|e| anyhow::anyhow!("invalid DER ECDSA signature in cert: {e}"))?;
    issuer_key
        .verify(&tbs_der, &sig)
        .map_err(|e| anyhow::anyhow!("certificate signature verification failed: {e}"))?;
    Ok(())
}

pub(crate) fn build_csr_pem(cn: &str, signing_key: &SigningKey) -> Result<String> {
    // Xiaomi's native CN exceeds X.520's 64-character PrintableString limit, so use UTF8String.
    let cn_val = Any::from(Utf8StringRef::new(cn)?);
    let atv = AttributeTypeAndValue {
        oid: OID_CN,
        value: cn_val,
    };
    let rdn = RelativeDistinguishedName::try_from(vec![atv])?;
    let mut rdn_seq = RdnSequence::default();
    rdn_seq.push(rdn);
    let subject = Name::from_der(&rdn_seq.to_der()?)?;

    let verifying_key = signing_key.verifying_key();
    let spki_doc = verifying_key
        .to_public_key_der()
        .map_err(|e| anyhow::anyhow!("encode SPKI failed: {e}"))?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_doc.as_bytes())?;

    let info = CertReqInfo {
        version: CsrVersion::V1,
        subject,
        public_key: spki,
        attributes: Default::default(),
    };
    let info_der = info.to_der()?;
    let sig: DerSignature = signing_key.sign(&info_der);
    let csr = CertReq {
        info,
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_ECDSA_WITH_SHA256,
            parameters: None,
        },
        signature: BitString::from_bytes(&sig.to_bytes())?,
    };
    Ok(csr.to_pem(LineEnding::LF)?)
}

/// Supported local PC identity profiles (`PC(4)` and `OTHER_PC(21)` coexist equally).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProfile {
    #[default]
    Pc,
    OtherPc,
}

impl DeviceProfile {
    pub fn device_type(self) -> u32 {
        match self {
            Self::Pc => Account::PC_DEVICE_TYPE,
            Self::OtherPc => Account::OTHER_PC_DEVICE_TYPE,
        }
    }

    pub fn from_device_type(device_type: u32) -> Option<Self> {
        match device_type {
            Account::PC_DEVICE_TYPE => Some(Self::Pc),
            Account::OTHER_PC_DEVICE_TYPE => Some(Self::OtherPc),
            _ => None,
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Pc => "pc",
            Self::OtherPc => "other-pc",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pc" | "4" => Some(Self::Pc),
            "other_pc" | "other-pc" | "21" => Some(Self::OtherPc),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pc => "PC (4)",
            Self::OtherPc => "OTHER_PC (21)",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceRegion {
    #[default]
    Cn,
    Sg,
    De,
    Ru,
    I2,
    Us,
}

impl ServiceRegion {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Cn => "cn",
            Self::Sg => "sg",
            Self::De => "de",
            Self::Ru => "ru",
            Self::I2 => "i2",
            Self::Us => "us",
        }
    }

    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "cn" => Some(Self::Cn),
            "sg" | "global" => Some(Self::Sg),
            "de" | "eu" => Some(Self::De),
            "ru" => Some(Self::Ru),
            "i2" | "in" => Some(Self::I2),
            "us" => Some(Self::Us),
            _ => None,
        }
    }

    pub fn idm_origin(self) -> &'static str {
        match self {
            Self::Cn => "https://idm.api.io.mi.com",
            Self::Sg => "https://sg-idm.api.io.mi.com",
            Self::De => "https://de-idm.api.io.mi.com",
            Self::Ru => "https://ru-idm.api.io.mi.com",
            Self::I2 => "https://i2-idm.api.io.mi.com",
            Self::Us => "https://us-idm.api.io.mi.com",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub sid: String,
    pub user_id: String,
    pub c_user_id: String,
    pub security: String,
    pub service_token: String,
    #[serde(default)]
    pub region: ServiceRegion,
}

impl Credentials {
    pub async fn load(directory: impl AsRef<Path>) -> Result<Self> {
        let path = directory.as_ref().join("credentials.json");
        let raw = tokio::fs::read(&path)
            .await
            .context("read account credentials")?;
        let was_protected = super::secret_store::is_protected(&raw);
        let plain = super::secret_store::unprotect(&raw)?;
        let creds: Self = serde_json::from_slice(&plain)?;
        if !was_protected
            && let Ok(protected) = super::secret_store::protect(&plain)
            && super::secret_store::is_protected(&protected)
        {
            let _ = save_private(&path, &protected).await;
        }
        Ok(creds)
    }

    pub fn cookie(&self) -> String {
        format!(
            "serviceToken={}; cUserId={}",
            self.service_token, self.c_user_id
        )
    }
}

#[derive(Clone)]
pub struct Account {
    pub directory: PathBuf,
    pub uid: String,
    pub device_id: String,
    pub device_type: u32,
    pub region: ServiceRegion,
    pub pkey: SigningKey,
    pub cert2: Certificate,
    pub cert3: Certificate,
}

impl Account {
    pub const PC_DEVICE_TYPE: u32 = 4;
    pub const OTHER_PC_DEVICE_TYPE: u32 = 21;

    pub fn profile(&self) -> DeviceProfile {
        DeviceProfile::from_device_type(self.device_type).unwrap_or(DeviceProfile::Pc)
    }

    pub fn account_key(&self) -> String {
        format!("{}-{}", self.uid, self.profile().slug())
    }

    pub async fn load_profile(
        directory: impl AsRef<Path>,
        expected: DeviceProfile,
    ) -> Result<Self> {
        let account = Self::load(directory).await?;
        ensure!(
            account.profile() == expected,
            "profile in directory is {}, expected {}",
            account.profile().label(),
            expected.label()
        );
        Ok(account)
    }

    pub async fn load(directory: impl AsRef<Path>) -> Result<Self> {
        let directory = directory.as_ref().to_path_buf();
        let credentials = Credentials::load(&directory).await?;
        ensure!(
            credentials.sid == "miconnect",
            "device certificate requires a miconnect account directory"
        );
        let device: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(directory.join("device.json")).await?)?;
        let device_id = required(&device, "device_id")?.to_string();
        let device_type = device["device_type"]
            .as_u64()
            .context("missing device_type")? as u32;
        ensure!(
            matches!(
                device_type,
                Self::PC_DEVICE_TYPE | Self::OTHER_PC_DEVICE_TYPE
            ),
            "local profile must be PC (4) or OTHER_PC (21)"
        );
        let key_path = directory.join("device-key.pem");
        let raw_key = tokio::fs::read(&key_path).await?;
        let was_protected = super::secret_store::is_protected(&raw_key);
        let key_pem = String::from_utf8(super::secret_store::unprotect(&raw_key)?)
            .map_err(|e| anyhow::anyhow!("invalid stored private key UTF-8: {e}"))?;
        let pkey = SigningKey::from_pkcs8_pem(&key_pem)
            .map_err(|e| anyhow::anyhow!("failed to parse PKCS#8 device private key: {e}"))?;
        if !was_protected
            && let Ok(protected) = super::secret_store::protect(key_pem.as_bytes())
            && super::secret_store::is_protected(&protected)
        {
            let _ = save_private(&key_path, &protected).await;
        }
        let cert2 = Certificate::from_pem(&tokio::fs::read(directory.join("cert2.pem")).await?)?;
        let cert3 = Certificate::from_pem(&tokio::fs::read(directory.join("cert3.pem")).await?)?;
        let account = Self {
            directory,
            uid: credentials.user_id,
            device_id,
            device_type,
            region: credentials.region,
            pkey,
            cert2,
            cert3,
        };
        account.validate()?;
        Ok(account)
    }

    pub fn short_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.device_id.as_bytes()))[..8].to_string()
    }

    pub fn full_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.device_id.as_bytes()))
    }

    pub fn account_id(&self) -> String {
        hex::encode_upper(Sha256::digest(self.uid.as_bytes()))
    }

    pub(crate) fn validate_peer_certificate(
        &self,
        cert: &Certificate,
        peer_type: u32,
        expected_short: Option<&str>,
    ) -> Result<String> {
        validate_dates(cert)?;
        let account_public = extract_verifying_key(&self.cert2)?;
        verify_cert_signature(cert, &account_public)
            .context("invalid peer certificate account signature")?;
        let cn = extract_common_name(cert)?;
        let parts: Vec<_> = cn.split('.').collect();
        ensure!(
            (parts.len() == 4 || parts.len() == 5)
                && parts[0] == "lyra"
                && parts[3].parse::<u32>()? == peer_type,
            "peer certificate device type mismatch"
        );
        ensure!(
            parts[1]
                == URL_SAFE_NO_PAD.encode(Sha256::digest(
                    format!("{}{}", parts[2], self.uid).as_bytes()
                )),
            "peer does not belong to the same Xiaomi account"
        );
        ensure!(
            parts.len() != 5 || parts[4].parse::<u32>()? & 1 == 0,
            "peer requested unsupported IoT certificate branch"
        );
        let short = hex::encode_upper(URL_SAFE_NO_PAD.decode(parts[2])?);
        ensure!(short.len() >= 8, "certificate device hash is too short");
        let short = short[..8].to_owned();
        if let Some(expected) = expected_short {
            ensure!(
                expected == short,
                "peer certificate does not match Physical identity"
            );
        }
        Ok(short)
    }

    fn peer_certificate_path(&self, peer_short: &str, peer_type: u32) -> Result<PathBuf> {
        ensure!(
            peer_short.len() == 8 && peer_short.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid cached phone certificate identity"
        );
        Ok(self
            .directory
            .join("peer-certificates")
            .join(format!("{peer_short}-{peer_type}.pem")))
    }

    pub(crate) fn cache_peer_certificate(
        &self,
        cert: &Certificate,
        peer_short: &str,
        peer_type: u32,
    ) -> Result<()> {
        let path = self.peer_certificate_path(peer_short, peer_type)?;
        let pem = cert.to_pem(LineEnding::LF)?;
        write_private_file_sync(&path, pem.as_bytes())
            .context("save verified phone certificate cache")
    }

    pub(crate) fn load_peer_public_key(
        &self,
        peer_short: &str,
        peer_type: u32,
    ) -> Result<Option<VerifyingKey>> {
        let path = self.peer_certificate_path(peer_short, peer_type)?;
        let pem = match std::fs::read(path) {
            Ok(pem) => pem,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("read phone certificate cache"),
        };
        let cert = Certificate::from_pem(&pem).context("parse phone certificate cache")?;
        self.validate_peer_certificate(&cert, peer_type, Some(peer_short))
            .context("cached phone certificate verification failed")?;
        Ok(Some(extract_verifying_key(&cert)?))
    }

    fn validate(&self) -> Result<()> {
        validate_dates(&self.cert2)?;
        validate_dates(&self.cert3)?;
        ensure!(
            self.cert3.tbs_certificate().issuer() == self.cert2.tbs_certificate().subject(),
            "device certificate issuer does not match account certificate subject"
        );
        let name = extract_common_name(&self.cert3)?;
        ensure!(
            name == device_subject(&self.uid, &self.device_id, self.device_type),
            "device certificate does not match local identity"
        );
        let cert_pub = extract_verifying_key(&self.cert3)?;
        ensure!(
            &cert_pub == self.pkey.verifying_key(),
            "device certificate does not match local private key"
        );
        let account_public = extract_verifying_key(&self.cert2)?;
        verify_cert_signature(&self.cert3, &account_public)
            .context("invalid device certificate account signature")?;
        Ok(())
    }

    pub async fn register_profile(
        directory: impl AsRef<Path>,
        profile: DeviceProfile,
    ) -> Result<Self> {
        let directory = directory.as_ref();
        let credentials = Credentials::load(directory).await?;
        ensure!(
            credentials.sid == "miconnect",
            "device registration requires miconnect credentials"
        );
        let device_path = directory.join("device.json");
        if device_path.exists() {
            let existing: serde_json::Value =
                serde_json::from_slice(&tokio::fs::read(&device_path).await?)?;
            let existing_type = existing["device_type"]
                .as_u64()
                .context("missing device_type")? as u32;
            ensure!(
                existing_type == profile.device_type(),
                "directory is already registered as device type {existing_type}"
            );
        }
        let client = build_no_redirect_client(Duration::from_secs(25))?;
        let cert2_resp = account_post(
            &client,
            &credentials,
            "/appgateway/miot/miconnect_server/MiconnectService/common/lv2Cert",
            b"{}",
        )
        .await?;
        let cert2_pem = required(&cert2_resp, "cert")?;
        let parsed_cert2 = Certificate::from_pem(cert2_pem.as_bytes())
            .context("invalid lv2Cert PEM returned by Xiaomi server")?;
        validate_dates(&parsed_cert2)?;
        if !device_path.exists() {
            let prefix = if cfg!(windows) { "win" } else { "linux" };
            let value = serde_json::json!({
                "device_id": format!("{prefix}-{}", uuid::Uuid::new_v4().simple()),
                "device_type": profile.device_type(),
                "created_epoch": epoch_secs()
            });
            save_private(&device_path, &serde_json::to_vec_pretty(&value)?).await?;
        }
        let device: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&device_path).await?)?;
        let device_id = required(&device, "device_id")?;
        let device_type = device["device_type"]
            .as_u64()
            .context("missing device_type")? as u32;
        ensure!(
            matches!(
                device_type,
                Self::PC_DEVICE_TYPE | Self::OTHER_PC_DEVICE_TYPE
            ),
            "local profile must be PC (4) or OTHER_PC (21)"
        );
        let key_path = directory.join("device-key.pem");
        let pkey = if key_path.exists() {
            let raw = tokio::fs::read(&key_path).await?;
            let was_protected = super::secret_store::is_protected(&raw);
            let plain = super::secret_store::unprotect(&raw)?;
            let pem = String::from_utf8(plain)
                .map_err(|e| anyhow::anyhow!("invalid stored private key UTF-8: {e}"))?;
            let key = SigningKey::from_pkcs8_pem(&pem)
                .map_err(|e| anyhow::anyhow!("invalid stored private key: {e}"))?;
            if !was_protected
                && let Ok(protected) = super::secret_store::protect(pem.as_bytes())
                && super::secret_store::is_protected(&protected)
            {
                let _ = save_private(&key_path, &protected).await;
            }
            key
        } else {
            let pkey = SigningKey::generate();
            let pem = pkey
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| anyhow::anyhow!("encode private key PEM failed: {e}"))?;
            let encoded = super::secret_store::protect(pem.as_bytes())?;
            save_private(&key_path, &encoded).await?;
            pkey
        };
        let csr = build_csr_pem(
            &device_subject(&credentials.user_id, device_id, device_type),
            &pkey,
        )?;
        save_private(&directory.join("device.csr.pem"), csr.as_bytes()).await?;
        let payload = serde_json::json!({
            "did": URL_SAFE_NO_PAD.encode(Sha256::digest(device_id.as_bytes())),
            "deviceType": device_type,
            "csr": csr
        });
        let mut json = serde_json::to_vec(&payload)?;
        json.push(b'\n');
        let cert3_resp = account_post(
            &client,
            &credentials,
            "/appgateway/miot/miconnect_server/MiconnectService/common/lyra/getCert",
            &json,
        )
        .await?;
        let cert3_pem = required(&cert3_resp, "cert")?;
        let parsed_cert3 = Certificate::from_pem(cert3_pem.as_bytes())
            .context("invalid device cert PEM returned by Xiaomi server")?;
        // Validate cert2 + cert3 chain in memory before writing either PEM to disk.
        let candidate = Self {
            directory: directory.to_path_buf(),
            uid: credentials.user_id,
            device_id: device_id.to_owned(),
            device_type,
            region: credentials.region,
            pkey,
            cert2: parsed_cert2,
            cert3: parsed_cert3,
        };
        candidate.validate()?;
        save_private(&directory.join("cert2.pem"), cert2_pem.as_bytes()).await?;
        save_private(&directory.join("cert3.pem"), cert3_pem.as_bytes()).await?;
        Ok(candidate)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub user_id: String,
    pub profile: DeviceProfile,
    #[serde(default)]
    pub region: ServiceRegion,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub avatar_path: Option<PathBuf>,
}

impl AccountRecord {
    pub fn display_name(&self) -> String {
        if self.label.trim().is_empty() {
            format!("UID {}", self.user_id)
        } else {
            self.label.clone()
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct AccountIndex {
    active_id: Option<String>,
    accounts: Vec<AccountRecord>,
}

#[derive(Clone, Debug)]
pub struct AccountStore {
    root: PathBuf,
}

impl AccountStore {
    pub fn default_store() -> Self {
        Self::new(crate::paths::accounts_dir())
    }

    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn account_dir(&self, id: &str) -> Result<PathBuf> {
        validate_account_id(id)?;
        Ok(self.root.join(id))
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn load_index(&self) -> Result<AccountIndex> {
        crate::common::verify_private_dir_if_exists(&self.root)?;
        let path = self.index_path();
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(AccountIndex::default());
            }
            Err(err) => return Err(err).context("failed to read multi-account index"),
        };
        serde_json::from_slice(&bytes).context("failed to parse multi-account index.json")
    }

    fn save_index(&self, index: &AccountIndex) -> Result<()> {
        let json = serde_json::to_vec_pretty(index)?;
        write_private_file_sync(&self.index_path(), &json)
            .context("failed to save multi-account index")
    }

    pub fn list(&self) -> Result<Vec<AccountRecord>> {
        Ok(self.load_index()?.accounts)
    }

    pub fn active_id(&self) -> Result<Option<String>> {
        let index = self.load_index()?;
        if let Some(id) = index.active_id
            && index.accounts.iter().any(|rec| rec.id == id)
        {
            return Ok(Some(id));
        }
        Ok(index.accounts.first().map(|rec| rec.id.clone()))
    }

    pub fn get(&self, id: &str) -> Result<Option<AccountRecord>> {
        Ok(self.load_index()?.accounts.into_iter().find(|r| r.id == id))
    }

    pub fn active_record(&self) -> Result<Option<AccountRecord>> {
        let Some(id) = self.active_id()? else {
            return Ok(None);
        };
        self.get(&id)
    }

    pub fn set_active(&self, id: &str) -> Result<AccountRecord> {
        let mut index = self.load_index()?;
        let record = index
            .accounts
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .with_context(|| format!("account record not found: {id}"))?;
        index.active_id = Some(record.id.clone());
        self.save_index(&index)?;
        Ok(record)
    }

    pub fn update_profile(
        &self,
        id: &str,
        label: String,
        avatar_path: Option<PathBuf>,
    ) -> Result<()> {
        let mut index = self.load_index()?;
        if let Some(rec) = index.accounts.iter_mut().find(|r| r.id == id) {
            if !label.trim().is_empty() {
                rec.label = label.trim().to_owned();
            }
            if avatar_path.is_some() {
                rec.avatar_path = avatar_path;
            }
            self.save_index(&index)?;
        }
        Ok(())
    }

    pub fn new_staging_dir(&self) -> Result<PathBuf> {
        let dir = self
            .root
            .join(".staging")
            .join(uuid::Uuid::new_v4().simple().to_string());
        ensure_private_dir_sync(&dir)?;
        Ok(dir)
    }

    pub fn new_staging_guard(&self) -> Result<StagingDirGuard> {
        self.new_staging_dir().map(StagingDirGuard::new)
    }

    pub async fn commit_credentials(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
    ) -> Result<AccountRecord> {
        self.commit_credentials_if(staging_dir, credentials, profile, || true)
            .await?
            .context("credential commit unexpectedly cancelled")
    }

    pub async fn commit_credentials_if<F>(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
        allow_commit: F,
    ) -> Result<Option<AccountRecord>>
    where
        F: Fn() -> bool,
    {
        if !allow_commit() {
            let _ = tokio::fs::remove_dir_all(staging_dir).await;
            return Ok(None);
        }
        ensure!(
            !credentials.user_id.trim().is_empty(),
            "account credentials missing user_id"
        );
        let id = format!("{}-{}", credentials.user_id.trim(), profile.slug());
        let target_dir = self.account_dir(&id)?;
        ensure_private_dir_sync(&target_dir)?;
        let encoded_creds = super::secret_store::protect(&serde_json::to_vec_pretty(credentials)?)?;
        save_private(&target_dir.join("credentials.json"), &encoded_creds).await?;
        let _ = tokio::fs::remove_dir_all(staging_dir).await;
        if !allow_commit() {
            return Ok(None);
        }

        let mut index = self.load_index()?;
        let record = AccountRecord {
            id: id.clone(),
            user_id: credentials.user_id.trim().to_owned(),
            profile,
            region: credentials.region,
            label: String::new(),
            avatar_path: None,
        };
        if let Some(existing) = index.accounts.iter_mut().find(|r| r.id == id) {
            existing.user_id = record.user_id.clone();
            existing.profile = profile;
            existing.region = credentials.region;
        } else {
            index.accounts.push(record.clone());
        }
        index.active_id = Some(id);
        self.save_index(&index)?;
        Ok(Some(record))
    }

    pub async fn complete_login(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
    ) -> Result<(AccountRecord, Account)> {
        self.complete_login_if(staging_dir, credentials, profile, || true)
            .await?
            .context("login completion unexpectedly cancelled")
    }

    pub async fn complete_login_if<F>(
        &self,
        staging_dir: &Path,
        credentials: &Credentials,
        profile: DeviceProfile,
        allow_commit: F,
    ) -> Result<Option<(AccountRecord, Account)>>
    where
        F: Fn() -> bool,
    {
        if !allow_commit() {
            let _ = tokio::fs::remove_dir_all(staging_dir).await;
            return Ok(None);
        }
        ensure!(
            !credentials.user_id.trim().is_empty(),
            "account credentials missing user_id"
        );
        let id = format!("{}-{}", credentials.user_id.trim(), profile.slug());
        let target_dir = self.account_dir(&id)?;
        let existed_before = target_dir.exists();
        ensure_private_dir_sync(&target_dir)?;
        let encoded_creds = super::secret_store::protect(&serde_json::to_vec_pretty(credentials)?)?;
        save_private(&target_dir.join("credentials.json"), &encoded_creds).await?;
        let account = match Account::register_profile(&target_dir, profile).await {
            Ok(account) => account,
            Err(err) => {
                if !existed_before {
                    let _ = tokio::fs::remove_dir_all(&target_dir).await;
                }
                return Err(err);
            }
        };
        let _ = tokio::fs::remove_dir_all(staging_dir).await;
        // Re-check epoch after network registration before publishing `active_id` in `index.json`.
        if !allow_commit() {
            if !existed_before {
                let _ = tokio::fs::remove_dir_all(&target_dir).await;
            }
            return Ok(None);
        }
        let mut index = self.load_index()?;
        let record = AccountRecord {
            id: id.clone(),
            user_id: credentials.user_id.trim().to_owned(),
            profile,
            region: credentials.region,
            label: String::new(),
            avatar_path: None,
        };
        if let Some(existing) = index.accounts.iter_mut().find(|r| r.id == id) {
            existing.user_id = record.user_id.clone();
            existing.profile = profile;
            existing.region = credentials.region;
        } else {
            index.accounts.push(record.clone());
        }
        index.active_id = Some(id);
        self.save_index(&index)?;
        Ok(Some((record, account)))
    }

    pub async fn load_active(&self) -> Result<Option<(AccountRecord, Account)>> {
        let Some(record) = self.active_record()? else {
            return Ok(None);
        };
        let dir = self.account_dir(&record.id)?;
        let account = Account::load_profile(&dir, record.profile).await?;
        Ok(Some((record, account)))
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        let dir = self.account_dir(id)?;
        let mut index = self.load_index()?;
        let before = index.accounts.len();
        index.accounts.retain(|r| r.id != id);
        ensure!(
            index.accounts.len() < before,
            "account record not found: {id}"
        );
        if index.active_id.as_deref() == Some(id) {
            index.active_id = index.accounts.first().map(|r| r.id.clone());
        }
        self.save_index(&index)?;
        if dir.exists() {
            std::fs::remove_dir_all(&dir).context("failed to remove account directory")?;
        }
        Ok(())
    }
}

/// RAII guard removing a temporary login staging directory on drop unless disarmed.
pub struct StagingDirGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingDirGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        meta.file_type().is_symlink()
    }
}

fn cleanup_stale_staging_dirs_in(staging_root: &Path) -> usize {
    let Ok(root_meta) = std::fs::symlink_metadata(staging_root) else {
        return 0;
    };
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(staging_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if uuid::Uuid::parse_str(name_str).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) || !meta.is_dir() {
            continue;
        }
        if std::fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Removes orphaned login staging directories under `<accounts_dir>/.staging`.
pub fn cleanup_stale_staging_dirs() -> usize {
    cleanup_stale_staging_dirs_in(&crate::paths::accounts_dir().join(".staging"))
}

fn validate_account_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id != "."
            && id != ".."
            && !id.starts_with('.')
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
        "invalid account id: {id}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csr_allows_long_utf8_cn() {
        let key = SigningKey::generate();
        let cn = device_subject("1234567890", "win-0123456789abcdef", 4);
        assert!(cn.len() > 64);
        let pem = build_csr_pem(&cn, &key).expect("CSR generation must succeed");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    }

    #[test]
    fn device_profile_and_region_roundtrip() {
        assert_eq!(ServiceRegion::default(), ServiceRegion::Cn);
        assert_eq!(ServiceRegion::parse_slug("eu"), Some(ServiceRegion::De));
        assert_eq!(DeviceProfile::Pc.device_type(), 4);
        assert_eq!(DeviceProfile::OtherPc.device_type(), 21);
    }

    #[test]
    fn staging_dir_guard_cleans_up_unless_disarmed_and_sweeps_orphans() {
        let root = std::env::temp_dir().join(format!("mhc-staging-{}", uuid::Uuid::new_v4()));
        let store = AccountStore::new(&root);

        let dropped_path = {
            let guard = store.new_staging_guard().unwrap();
            let p = guard.path().to_path_buf();
            std::fs::write(p.join("credentials.json"), b"temp").unwrap();
            assert!(p.exists());
            p
        };
        assert!(!dropped_path.exists());

        let kept_path = {
            let mut guard = store.new_staging_guard().unwrap();
            let p = guard.path().to_path_buf();
            std::fs::write(p.join("qr.png"), b"png").unwrap();
            guard.disarm();
            p
        };
        assert!(kept_path.exists());
        assert_eq!(cleanup_stale_staging_dirs_in(&root.join(".staging")), 1);
        assert!(!kept_path.exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
