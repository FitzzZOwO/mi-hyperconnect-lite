//! Explicit user-initiated QR login and Xiaomi public profile (`usersCard`) lookup.
use super::{
    account::{Credentials, ServiceRegion},
    http::{
        build_trusted_client, build_trusted_client_with_cookies, http_error, is_trusted_xiaomi_url,
        json_response, read_bytes_limited, required,
    },
};
use crate::{Result, common::save_private};
use anyhow::{Context, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{
    Client,
    cookie::{CookieStore, Jar},
};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

fn normalize_qr_locale(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return "zh_CN".to_owned();
    }
    trimmed.replace('-', "_")
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct XiaomiUserProfile {
    pub nickname: String,
    pub avatar_url: String,
    pub avatar_path: Option<PathBuf>,
}

/// Fetch nickname & fresh avatar URL via Xiaomi's public `usersCard` API
/// (avoids stale 404 URLs from legacy desktop logs).
pub async fn fetch_user_profile(user_id: &str, icons_dir: &Path) -> Result<XiaomiUserProfile> {
    let uid = user_id.trim();
    ensure!(!uid.is_empty(), "empty user_id");
    let client = build_trusted_client(Duration::from_secs(12))?;
    let resp = client
        .get("https://api.account.xiaomi.com/pass/usersCard")
        .query(&[("ids", uid)])
        .send()
        .await
        .map_err(http_error)?;
    let body = json_response(resp).await?;
    let list = body["data"]["list"]
        .as_array()
        .context("usersCard response missing data.list")?;
    let first = list.first().context("usersCard returned empty list")?;
    let nickname = first["miliaoNick"]
        .as_str()
        .or_else(|| first["aliasNick"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let avatar_url = first["miliaoIcon"]
        .as_str()
        .or_else(|| first["miliaoIcon_orig"].as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let mut avatar_path = None;
    if !avatar_url.is_empty() && is_trusted_xiaomi_url(&avatar_url) {
        let mut hasher = sha2::Sha256::new();
        hasher.update(avatar_url.as_bytes());
        let hash_hex = hex::encode(hasher.finalize());
        let short = &hash_hex[..10];
        let dest = icons_dir.join(format!("avatar_{short}.png"));
        if dest.is_file() {
            avatar_path = Some(dest);
        } else if let Ok(img_resp) = client.get(&avatar_url).send().await
            && let Ok(img_resp) = img_resp.error_for_status()
            && let Ok(bytes) = read_bytes_limited(img_resp).await
            && let Ok(resized) = resize_avatar_png(&bytes, 192)
            && save_private(&dest, &resized).await.is_ok()
        {
            avatar_path = Some(dest);
        }
    }

    Ok(XiaomiUserProfile {
        nickname,
        avatar_url,
        avatar_path,
    })
}

fn resize_avatar_png(bytes: &[u8], max_dim: u32) -> Result<Vec<u8>> {
    let img = crate::common::decode_image_limited(bytes)?;
    let scaled = if img.width() > max_dim || img.height() > max_dim {
        img.thumbnail(max_dim, max_dim)
    } else {
        img
    };
    let mut out = std::io::Cursor::new(Vec::new());
    scaled.write_to(&mut out, image::ImageFormat::Png)?;
    Ok(out.into_inner())
}

pub struct QrLogin {
    pub image_path: PathBuf,
    pub qr_bytes: Vec<u8>,
    pub login_url: String,
    pub expires_in: Duration,
    directory: PathBuf,
    sid: String,
    region: ServiceRegion,
    polling_url: String,
    client: Client,
    cookies: Arc<Jar>,
    deadline: tokio::time::Instant,
}

impl QrLogin {
    pub async fn begin_with_options(
        directory: impl AsRef<Path>,
        sid: &str,
        region: ServiceRegion,
        locale: &str,
    ) -> Result<Self> {
        ensure!(
            ["miconnect", "micloud", "deviceinfo"].contains(&sid),
            "unknown Xiaomi service SID"
        );
        let cookies = Arc::new(Jar::default());
        let client =
            build_trusted_client_with_cookies(Duration::from_secs(15), Some(cookies.clone()))?;
        let initial = json_response(
            client
                .get("https://account.xiaomi.com/pass/serviceLogin")
                .query(&[("sid", sid), ("_json", "true")])
                .send()
                .await
                .map_err(http_error)?,
        )
        .await?;
        let mut params = Vec::new();
        for key in ["sid", "qs", "callback", "serviceParam", "_sign"] {
            params.push((key, required(&initial, key)?.to_string()));
        }
        params.extend([
            ("_qrsize", "400".into()),
            ("_locale", normalize_qr_locale(locale)),
            ("_hasLogo", "false".into()),
        ]);
        let qr = json_response(
            client
                .get("https://account.xiaomi.com/longPolling/loginUrl")
                .query(&params)
                .send()
                .await
                .map_err(http_error)?,
        )
        .await?;
        ensure!(
            qr["code"].as_i64() == Some(0),
            "QR code initialization failed, code={}",
            qr["code"]
        );
        let directory = directory.as_ref().to_path_buf();
        let image_path = directory.join("qr.png");
        let qr_url = required(&qr, "qr")?;
        ensure!(
            is_trusted_xiaomi_url(qr_url),
            "QR image URL is not a trusted HTTPS Xiaomi origin"
        );
        let polling_url = required(&qr, "lp")?;
        ensure!(
            is_trusted_xiaomi_url(polling_url),
            "QR polling URL is not a trusted HTTPS Xiaomi origin"
        );
        let qr_resp = client
            .get(qr_url)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(http_error)?
            .error_for_status()
            .map_err(http_error)?;
        let qr_bytes = read_bytes_limited(qr_resp).await?;
        save_private(&image_path, &qr_bytes).await?;
        let raw_timeout = qr["timeout"]
            .as_u64()
            .context("QR code response missing timeout")?;
        let expires_in = Duration::from_secs(raw_timeout.clamp(1, 600));
        Ok(Self {
            image_path,
            qr_bytes,
            login_url: qr["loginUrl"].as_str().unwrap_or_default().to_string(),
            expires_in,
            directory,
            sid: sid.into(),
            region,
            polling_url: polling_url.into(),
            client,
            cookies,
            deadline: tokio::time::Instant::now() + expires_in,
        })
    }

    pub async fn wait(self) -> Result<Credentials> {
        let authorized = loop {
            let remaining = self
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            ensure!(!remaining.is_zero(), "QR code expired");
            match self
                .client
                .get(&self.polling_url)
                .timeout(remaining.min(Duration::from_secs(50)))
                .send()
                .await
            {
                Ok(response) => break json_response(response).await?,
                Err(e) if e.is_timeout() => continue,
                Err(e) => return Err(http_error(e)),
            }
        };
        ensure!(
            authorized["code"].as_i64() == Some(0),
            "QR authorization not completed, code={}",
            authorized["code"]
        );
        let mut credentials = Credentials {
            sid: self.sid.clone(),
            user_id: parse_user_id(&authorized["userId"])?,
            c_user_id: authorized["cUserId"].as_str().unwrap_or_default().into(),
            security: required(&authorized, "ssecurity")?.into(),
            service_token: String::new(),
            region: self.region,
        };
        let location = required(&authorized, "location")?;
        ensure!(
            is_trusted_xiaomi_url(location),
            "authorization callback URL is not a trusted HTTPS Xiaomi origin"
        );
        let mut exchange = reqwest::Url::parse(location)?;
        if self.sid != "miconnect" {
            let nonce = authorized["nonce"]
                .as_i64()
                .or_else(|| authorized["nonce"].as_str().and_then(|v| v.parse().ok()))
                .context("authorization response missing nonce")?;
            let digest = Sha1::digest(format!("nonce={nonce}&{}", credentials.security).as_bytes());
            let signature = STANDARD.encode(digest);
            exchange
                .query_pairs_mut()
                .append_pair("clientSign", &signature)
                .append_pair("_userIdNeedEncrypt", "true");
        }
        let final_url = self
            .client
            .get(exchange.clone())
            .send()
            .await
            .map_err(http_error)?
            .error_for_status()
            .map_err(http_error)?
            .url()
            .clone();
        let mut cookie_headers = Vec::new();
        for url in [
            exchange,
            final_url,
            reqwest::Url::parse(&format!("{}/", self.region.idm_origin()))?,
            reqwest::Url::parse("https://idm.api.io.mi.com/")?,
        ] {
            if let Some(header) = self.cookies.cookies(&url) {
                cookie_headers.push(header.to_str()?.to_owned());
            }
        }
        credentials.service_token = service_token(&self.sid, &cookie_headers).unwrap_or_default();
        ensure!(
            !credentials.service_token.is_empty(),
            "authorization callback did not return serviceToken"
        );
        let encoded_creds =
            super::secret_store::protect(&serde_json::to_vec_pretty(&credentials)?)?;
        save_private(&self.directory.join("credentials.json"), &encoded_creds).await?;
        Ok(credentials)
    }
}

fn parse_user_id(value: &serde_json::Value) -> Result<String> {
    match value {
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            ensure!(
                !trimmed.is_empty(),
                "authorization response has empty userId"
            );
            ensure!(
                !trimmed.eq_ignore_ascii_case("null"),
                "authorization response has invalid userId"
            );
            Ok(trimmed.to_owned())
        }
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                ensure!(i > 0, "authorization response has invalid userId");
                Ok(i.to_string())
            } else if let Some(u) = n.as_u64() {
                ensure!(u > 0, "authorization response has invalid userId");
                Ok(u.to_string())
            } else {
                anyhow::bail!("authorization response userId must be an integer or string");
            }
        }
        _ => anyhow::bail!("authorization response missing valid userId"),
    }
}

fn service_token(sid: &str, headers: &[String]) -> Option<String> {
    let specific_name = format!("{sid}_serviceToken");
    let (mut specific, mut generic) = (None, None);
    for header in headers {
        for cookie in header.split(';') {
            if let Some((name, value)) = cookie.trim().split_once('=') {
                if name == specific_name {
                    specific = Some(value.to_owned());
                } else if name == "serviceToken" {
                    generic = Some(value.to_owned());
                }
            }
        }
    }
    specific.or(generic)
}

#[cfg(test)]
mod tests {
    use super::parse_user_id;
    use serde_json::json;

    #[test]
    fn parse_user_id_accepts_only_valid_strings_or_positive_integers() {
        assert_eq!(parse_user_id(&json!("123456789")).unwrap(), "123456789");
        assert_eq!(parse_user_id(&json!(" 987654 ")).unwrap(), "987654");
        assert_eq!(parse_user_id(&json!(123456789u64)).unwrap(), "123456789");
        for bad in [
            json!(null),
            json!(""),
            json!("   "),
            json!("null"),
            json!("NULL"),
            json!(0),
            json!(-42),
            json!(12.5),
            json!(true),
            json!([]),
            json!({}),
        ] {
            assert!(
                parse_user_id(&bad).is_err(),
                "expected invalid userId to be rejected: {bad}"
            );
        }
    }
}
