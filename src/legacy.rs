use std::{
    env, io,
    sync::Arc,
    time::{Duration, Instant},
};

use adi::proxy::{ADIProvisioningSession, ADIProxy};
use base64::{Engine, engine::general_purpose::STANDARD};
use mac_adi_for_everywhere::{PersistentADI, PortableADI};
use plist::{Dictionary, Value};
use reqwest::{Client, Url, redirect::Policy};
use sha2::{Digest, Sha256};

use super::{CLIENT_INFO, DSID, USER_AGENT, decode};

const LOOKUP: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";

pub struct Server {
    device: Option<Arc<LegacyDevice>>,
    retry_at: Option<Instant>,
}

impl Server {
    pub fn new() -> io::Result<Self> {
        let device = match env::var("ANISETTE_V1_STATE") {
            Ok(raw) => Some(Arc::new(LegacyDevice::import(&raw)?)),
            Err(env::VarError::NotPresent) => None,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Invalid ANISETTE_V1_STATE",
                ));
            }
        };
        Ok(Self {
            device,
            retry_at: None,
        })
    }

    // The caller holds the server mutex until the first successful provisioning completes.
    pub async fn device(&mut self) -> Result<Arc<LegacyDevice>, Option<&'static str>> {
        if let Some(device) = &self.device {
            return Ok(device.clone());
        }
        if self.retry_at.is_some_and(|at| Instant::now() < at) {
            return Err(None);
        }
        self.retry_at = Some(Instant::now() + Duration::from_secs(60));
        let directory = env::var_os("ANISETTE_DATA_DIR").unwrap_or_else(|| ".anisette".into());
        let adi = PersistentADI::open(directory)
            .map_err(|_| Some("cannot open private state directory"))?;
        let id = adi.client_uuid().into_bytes();
        let device = Arc::new(LegacyDevice::new(id, Box::new(adi)));
        if !device
            .adi
            .is_machine_provisioned(DSID)
            .map_err(|_| Some("cannot read provisioning status"))?
        {
            device.provision().await.map_err(Some)?;
        }
        self.device = Some(device.clone());
        Ok(device)
    }
}

pub struct LegacyDevice {
    pub adi: Box<dyn ADIProxy + Send + Sync>,
    pub device_id: String,
    pub local_user: String,
}

impl LegacyDevice {
    fn import(raw: &str) -> io::Result<Self> {
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "ANISETTE_V1_STATE requires a dedicated provisioned identifier and adi_pb",
            )
        };
        let data: serde_json::Value = serde_json::from_str(raw).map_err(|_| invalid())?;
        let id: [u8; 16] = decode(&data, "identifier")
            .ok_or_else(invalid)?
            .try_into()
            .map_err(|_| invalid())?;
        let state = decode(&data, "adi_pb").ok_or_else(invalid)?;
        let adi = PortableADI::from_state(id, &state).map_err(|_| invalid())?;
        if !adi.is_machine_provisioned(DSID).map_err(|_| invalid())? {
            return Err(invalid());
        }
        Ok(Self::new(id, Box::new(adi)))
    }

    fn new(id: [u8; 16], adi: Box<dyn ADIProxy + Send + Sync>) -> Self {
        let hex = format!("{:032X}", u128::from_be_bytes(id));
        Self {
            adi,
            device_id: format!(
                "{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            ),
            local_user: format!("{:x}", Sha256::digest(id)),
        }
    }

    async fn provision(&self) -> Result<(), &'static str> {
        let client = Client::builder()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| "HTTP client initialization failed")?;
        let request = |req: reqwest::RequestBuilder| {
            req.header("X-Mme-Client-Info", CLIENT_INFO)
                .header("X-Mme-Device-Id", &self.device_id)
                .header("X-Apple-I-MD-LU", &self.local_user)
                .header("Accept", "text/x-xml-plist")
                .header("Content-Type", "text/x-xml-plist")
        };

        let urls = dictionary(request(client.get(LOOKUP)), "urls")
            .await
            .map_err(|_| "URL lookup failed")?;
        let start = endpoint(&urls, "midStartProvisioning")?;
        let finish = endpoint(&urls, "midFinishProvisioning")?;
        let response = post(request(client.post(start)), Dictionary::new())
            .await
            .map_err(|_| "start request failed")?;
        let spim = field(&response, "spim")?;
        let (cpim, handle) = self
            .adi
            .start_provisioning(DSID, &spim)
            .map(|(cpim, session)| (cpim, session.into_id()))
            .map_err(|_| "ADI rejected start response")?;

        // Drop the pending session on cancellation or a malformed finish response.
        let mut pending = Pending {
            adi: self.adi.as_ref(),
            handle: Some(handle),
        };
        let mut body = Dictionary::new();
        body.insert("cpim".into(), Value::String(STANDARD.encode(cpim)));
        let response = post(request(client.post(finish)), body)
            .await
            .map_err(|_| "finish request failed")?;
        let ptm = field(&response, "ptm")?;
        let tk = field(&response, "tk")?;
        let session = ADIProvisioningSession::new(pending.handle.take().unwrap());
        self.adi
            .end_provisioning(session, &ptm, &tk)
            .map_err(|_| "ADI could not finish or save provisioning")
    }
}

struct Pending<'a> {
    adi: &'a (dyn ADIProxy + Send + Sync),
    handle: Option<u32>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle {
            let _ = self
                .adi
                .destroy_provisioning_session(ADIProvisioningSession::new(handle));
        }
    }
}

fn endpoint(urls: &Dictionary, key: &str) -> Result<Url, &'static str> {
    urls.get(key)
        .and_then(Value::as_string)
        .and_then(|s| Url::parse(s).ok())
        .filter(|url| {
            url.scheme() == "https" && url.host_str().is_some_and(|h| h.ends_with(".apple.com"))
        })
        .ok_or("invalid provisioning URL")
}

fn field(data: &Dictionary, key: &str) -> Result<Vec<u8>, &'static str> {
    data.get(key)
        .and_then(Value::as_string)
        .and_then(|s| STANDARD.decode(s).ok())
        .filter(|v| !v.is_empty())
        .ok_or("missing provisioning data")
}

async fn post(req: reqwest::RequestBuilder, body: Dictionary) -> Result<Dictionary, ()> {
    let mut envelope = Dictionary::new();
    envelope.insert("Header".into(), Value::Dictionary(Dictionary::new()));
    envelope.insert("Request".into(), Value::Dictionary(body));
    let mut xml = Vec::new();
    Value::Dictionary(envelope)
        .to_writer_xml(&mut xml)
        .map_err(|_| ())?;
    dictionary(req.body(xml), "Response").await
}

async fn dictionary(req: reqwest::RequestBuilder, key: &str) -> Result<Dictionary, ()> {
    let response = req
        .send()
        .await
        .map_err(|_| ())?
        .error_for_status()
        .map_err(|_| ())?;
    let bytes = response.bytes().await.map_err(|_| ())?;
    let mut data: Dictionary = plist::from_bytes(&bytes).map_err(|_| ())?;
    data.remove(key).and_then(Value::into_dictionary).ok_or(())
}
