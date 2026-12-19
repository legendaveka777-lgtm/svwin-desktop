//! REALITY client PoC: shaped-rustls ClientHello with a sealed session id,
//! certificate HMAC verification, and a VLESS request over the result.

mod reality;
mod tls_stream;
mod vless;

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::reality::{
    HelloCapture, RealityAuthKey, RealityCustomizer, RealityOutcome, RealityOutcomeCell,
    RealityParams, RealitySecrets, RealityServerVerifier,
};
use crate::tls_stream::TlsStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Reality,
    Decoy,
    Invalid,
}

#[derive(Debug)]
struct Args {
    server: String,
    public_key: [u8; 32],
    short_id: Vec<u8>,
    sni: String,
    uuid: [u8; 16],
    target_host: String,
    target_port: u16,
    path: String,
    decoy_ca: Option<PathBuf>,
    expect: Option<Expect>,
    timeout: Duration,
    no_mlkem_share: bool,
    client_version: [u8; 3],
    client_time: Option<u32>,
    dump_hello: Option<PathBuf>,
}

/// Longest timeout armed as a tokio timer.
///
/// `--timeout` accepts any `u64` seconds, but `Instant + Duration` panics on
/// overflow ("overflow when adding duration to instant"). A probe timeout
/// beyond a day is "no timeout" in practice, so longer values are capped
/// instead of rejected.
const MAX_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Clamps a CLI timeout to a value a tokio timer can always represent.
fn capped_timeout(timeout: Duration) -> Duration {
    timeout.min(MAX_TIMEOUT)
}

fn usage() -> &'static str {
    "usage: svwin-reality-poc --server HOST:PORT --pubkey BASE64URL --short-id HEX --sni NAME \
     --uuid UUID --target HOST:PORT [--path /] [--decoy-ca PEM] \
     [--expect reality|decoy|invalid] [--timeout SECS] [--no-mlkem-share] \
     [--client-version X.Y.Z] [--client-time UNIX] [--dump-hello FILE]"
}

fn parse_uuid(text: &str) -> Result<[u8; 16], String> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let bytes = hex::decode(&hex).map_err(|err| format!("bad uuid: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| "bad uuid: expected 16 bytes".to_owned())
}

fn parse_public_key(text: &str) -> Result<[u8; 32], String> {
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = engine
        .decode(text.trim_end_matches('='))
        .map_err(|err| format!("bad public key: {err}"))?;
    bytes
        .try_into()
        .map_err(|_| "bad public key: expected 32 bytes".to_owned())
}

fn parse_version(text: &str) -> Result<[u8; 3], String> {
    let mut parts = text.split('.');
    let mut out = [0u8; 3];
    for slot in &mut out {
        *slot = parts
            .next()
            .ok_or_else(|| format!("bad version {text:?}"))?
            .parse()
            .map_err(|_| format!("bad version {text:?}"))?;
    }
    if parts.next().is_some() {
        return Err(format!("bad version {text:?}"));
    }
    Ok(out)
}

fn parse_args() -> Result<Args, String> {
    let mut server = None;
    let mut public_key = None;
    let mut short_id = None;
    let mut sni = None;
    let mut uuid = None;
    let mut target = None;
    let mut path = "/".to_owned();
    let mut decoy_ca = None;
    let mut expect = None;
    let mut timeout = Duration::from_secs(15);
    let mut no_mlkem_share = false;
    let mut client_version = [26u8, 10, 31];
    let mut client_time = None;
    let mut dump_hello = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or_else(|| format!("{arg}: missing value"));
        match arg.as_str() {
            "--server" => server = Some(value()?),
            "--pubkey" => public_key = Some(parse_public_key(&value()?)?),
            "--short-id" => {
                let text = value()?;
                short_id = Some(hex::decode(&text).map_err(|err| format!("bad short id: {err}"))?);
            }
            "--sni" => sni = Some(value()?),
            "--uuid" => uuid = Some(parse_uuid(&value()?)?),
            "--target" => target = Some(value()?),
            "--path" => path = value()?,
            "--decoy-ca" => decoy_ca = Some(PathBuf::from(value()?)),
            "--expect" => {
                expect = Some(match value()?.as_str() {
                    "reality" => Expect::Reality,
                    "decoy" => Expect::Decoy,
                    "invalid" => Expect::Invalid,
                    other => return Err(format!("bad --expect {other:?}")),
                })
            }
            "--timeout" => {
                let secs: u64 = value()?.parse().map_err(|_| "bad --timeout")?;
                timeout = Duration::from_secs(secs);
            }
            "--no-mlkem-share" => no_mlkem_share = true,
            "--client-version" => client_version = parse_version(&value()?)?,
            "--client-time" => {
                client_time = Some(value()?.parse().map_err(|_| "bad --client-time")?)
            }
            "--dump-hello" => dump_hello = Some(PathBuf::from(value()?)),
            "--help" | "-h" => return Err(usage().to_owned()),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let (target_host, target_port) = target
        .as_deref()
        .and_then(|t| t.rsplit_once(':'))
        .ok_or("--target must be HOST:PORT")?;
    Ok(Args {
        server: server.ok_or("--server is required")?,
        public_key: public_key.ok_or("--pubkey is required")?,
        short_id: short_id.ok_or("--short-id is required")?,
        sni: sni.ok_or("--sni is required")?,
        uuid: uuid.ok_or("--uuid is required")?,
        target_host: target_host.to_owned(),
        target_port: target_port.parse().map_err(|_| "bad --target port")?,
        path,
        decoy_ca,
        expect,
        timeout,
        no_mlkem_share,
        client_version,
        client_time,
        dump_hello,
    })
}

fn load_pem_certificates(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>, String> {
    let text = std::fs::read_to_string(path).map_err(|err| format!("{path:?}: {err}"))?;
    let engine = base64::engine::general_purpose::STANDARD;
    let mut out = Vec::new();
    for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let Some((body, _)) = block.split_once("-----END CERTIFICATE-----") else {
            return Err(format!("{path:?}: unterminated PEM certificate"));
        };
        let der = engine
            .decode(body.split_whitespace().collect::<String>())
            .map_err(|err| format!("{path:?}: bad PEM: {err}"))?;
        out.push(CertificateDer::from(der));
    }
    if out.is_empty() {
        return Err(format!("{path:?}: no certificates"));
    }
    Ok(out)
}

fn client_config(
    args: &Args,
    auth_key: RealityAuthKey,
    outcome: RealityOutcomeCell,
    capture: Option<HelloCapture>,
) -> Result<ClientConfig, String> {
    let provider: Arc<CryptoProvider> = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = &args.decoy_ca {
        for cert in load_pem_certificates(ca)? {
            roots.add(cert).map_err(|err| format!("decoy CA: {err}"))?;
        }
    }
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|err| format!("webpki verifier: {err}"))?;
    let verifier = RealityServerVerifier::new(auth_key.clone(), outcome, webpki, provider.clone());

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("TLS versions: {err}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();

    let params = RealityParams {
        server_name: args.sni.clone(),
        server_public_key: args.public_key,
        short_id: args.short_id.clone(),
        client_version: args.client_version,
        unix_time: args.client_time.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0)
        }),
    };
    let secrets = RealitySecrets::generate().map_err(|err| err.to_string())?;
    let customizer =
        RealityCustomizer::new(params, secrets, auth_key, capture, !args.no_mlkem_share);
    config.client_hello_customizer = Some(Arc::new(customizer));
    Ok(config)
}

async fn run(args: Args) -> Result<(), String> {
    let auth_key = RealityAuthKey::new();
    let outcome = RealityOutcomeCell::new();
    let capture = args.dump_hello.as_ref().map(|_| HelloCapture::default());
    let config = client_config(&args, auth_key, outcome.clone(), capture.clone())?;

    let server_name =
        ServerName::try_from(args.sni.clone()).map_err(|err| format!("bad SNI: {err}"))?;
    let tcp = TcpStream::connect(&args.server)
        .await
        .map_err(|err| format!("connect {}: {err}", args.server))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|err| format!("TLS setup: {err}"))?;
    let mut stream = TlsStream::new(tcp, conn);

    let handshake = tokio::time::timeout(capped_timeout(args.timeout), stream.handshake()).await;
    if let Some(capture) = capture
        && let Some(bytes) = capture.get()
        && let Some(path) = &args.dump_hello
    {
        std::fs::write(path, hex::encode(&bytes)).map_err(|err| format!("{path:?}: {err}"))?;
    }
    match handshake {
        Err(_) => return Err("handshake timed out".to_owned()),
        Ok(Err(err)) => {
            println!("OUTCOME: invalid ({err})");
            return match args.expect {
                Some(Expect::Invalid) => Ok(()),
                _ => Err(format!("handshake failed: {err}")),
            };
        }
        Ok(Ok(())) => {}
    }

    let outcome = outcome.get();
    println!(
        "OUTCOME: {}",
        match outcome {
            RealityOutcome::Reality => "reality",
            RealityOutcome::Decoy => "decoy",
            RealityOutcome::Unknown => "unknown",
        }
    );
    let expected = match args.expect {
        Some(expect) => matches!(
            (expect, outcome),
            (Expect::Reality, RealityOutcome::Reality) | (Expect::Decoy, RealityOutcome::Decoy)
        ),
        None => true,
    };
    if !expected {
        return Err(format!("unexpected outcome {outcome:?}"));
    }
    if outcome != RealityOutcome::Reality {
        // Never send proxy data to a decoy connection.
        return Ok(());
    }

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        args.path, args.target_host, args.target_port
    );
    let vless = vless::encode_request(
        &args.uuid,
        &args.target_host,
        args.target_port,
        request.as_bytes(),
    )
    .map_err(|err| format!("VLESS request: {err}"))?;
    stream
        .write_all(&vless)
        .await
        .map_err(|err| format!("VLESS write: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("flush: {err}"))?;

    let mut response = Vec::new();
    let read = tokio::time::timeout(
        capped_timeout(args.timeout),
        stream.read_to_end(&mut response),
    )
    .await;
    match read {
        Err(_) => return Err("VLESS read timed out".to_owned()),
        Ok(Err(err)) if err.kind() == ErrorKind::UnexpectedEof => {}
        Ok(Err(err)) => return Err(format!("VLESS read: {err}")),
        Ok(Ok(_)) => {}
    }
    let body = vless::decode_response(&response).map_err(|err| format!("VLESS response: {err}"))?;
    println!("VLESS-ECHO: {}", String::from_utf8_lossy(body).trim_end());
    Ok(())
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(64);
        }
    };
    match run(args).await {
        Ok(()) => {}
        Err(message) => {
            eprintln!("error: {message}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Duration::MAX` used to panic when the timeout armed its timer; the
    /// cap must make the deadline representable.
    #[test]
    fn huge_timeout_is_capped_before_arming_a_timer() {
        let capped = capped_timeout(Duration::MAX);
        assert_eq!(capped, MAX_TIMEOUT);
        let _deadline = tokio::time::Instant::now() + capped;
    }

    #[test]
    fn timeouts_within_the_cap_are_kept() {
        let ten = Duration::from_secs(10);
        assert_eq!(capped_timeout(ten), ten);
        assert_eq!(capped_timeout(MAX_TIMEOUT), MAX_TIMEOUT);
    }
}
