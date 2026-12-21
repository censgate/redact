//! Multiplex bounded JetStream publications over one configured broker connection.

use std::{collections::HashMap, io, path::Path, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use futures_util::{stream, StreamExt};
use nkeys::{KeyPair, KeyPairType};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::{mpsc, oneshot},
    time::{interval, timeout},
};
use tokio_rustls::{
    rustls::{
        crypto::aws_lc_rs,
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    wire::{self, Frame},
    AuditError, LedgerAddress, TIMEOUT,
};
use crate::config::LedgerSettings;

const WINDOW: usize = 512;

pub(super) struct Publisher(mpsc::Sender<Publication>);

struct Publication {
    subject: String,
    id: String,
    payload: Vec<u8>,
    reply: oneshot::Sender<bool>,
}

struct Broker {
    address: LedgerAddress,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    key: Option<KeyPair>,
}

impl Publisher {
    pub(super) fn new(
        settings: &LedgerSettings,
        address: LedgerAddress,
    ) -> Result<Self, AuditError> {
        let key = settings.nkey_file.as_deref().map(user_key).transpose()?;
        let tls = if address.tls {
            let name = ServerName::try_from(address.host.clone())
                .map_err(|_| AuditError::Config("invalid ledger TLS hostname".into()))?;
            Some((connector(settings.ca_file.as_deref())?, name))
        } else {
            None
        };
        let broker = Broker { address, tls, key };
        let (sender, receiver) = mpsc::channel(WINDOW);
        tokio::spawn(broker.run(receiver));
        Ok(Self(sender))
    }

    pub(super) async fn publish(
        &self,
        subject: String,
        id: String,
        payload: Vec<u8>,
    ) -> Result<(), AuditError> {
        let (reply, result) = oneshot::channel();
        self.0
            .send(Publication {
                subject,
                id,
                payload,
                reply,
            })
            .await
            .map_err(|_| AuditError::ShutDown)?;
        match result.await {
            Ok(true) => Ok(()),
            Ok(false) => Err(AuditError::Sink("ledger publish not acknowledged".into())),
            Err(_) => Err(AuditError::Sink("ledger connection failed".into())),
        }
    }
}

fn user_key(path: &Path) -> Result<KeyPair, AuditError> {
    let seed = Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|_| AuditError::Config("cannot read ledger workload seed".into()))?,
    );
    KeyPair::from_seed(seed.trim())
        .ok()
        .filter(|key| key.key_pair_type() == KeyPairType::User)
        .ok_or_else(|| AuditError::Config("invalid ledger workload user seed".into()))
}

fn connector(ca: Option<&Path>) -> Result<TlsConnector, AuditError> {
    let invalid = || AuditError::Config("invalid ledger CA roots".into());
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca {
        for cert in CertificateDer::pem_file_iter(path).map_err(|_| invalid())? {
            roots
                .add(cert.map_err(|_| invalid())?)
                .map_err(|_| invalid())?;
        }
    } else {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    }
    if roots.is_empty() {
        return Err(invalid());
    }
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| invalid())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}

impl Broker {
    async fn run(self, mut queue: mpsc::Receiver<Publication>) {
        while let Some(first) = queue.recv().await {
            if first.reply.is_closed() {
                continue;
            }
            let prefix = format!("_INBOX.producer.redact.{}", Uuid::new_v4().simple());
            if let Ok(Ok(socket)) = timeout(TIMEOUT, self.connect(&prefix)).await {
                let _ = session(socket, &prefix, first, &mut queue).await;
            }
        }
    }

    async fn connect(&self, prefix: &str) -> io::Result<BufReader<Box<dyn Socket>>> {
        let socket = TcpStream::connect((self.address.host.as_str(), self.address.port)).await?;
        socket.set_nodelay(true)?;
        let mut reader = BufReader::new(socket);
        let info = wire::read_info(&mut reader).await?;
        if !info.headers || (info.tls_required && self.tls.is_none()) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let socket: Box<dyn Socket> = match &self.tls {
            Some((connector, name)) => Box::new(connector.connect(name.clone(), reader).await?),
            None => Box::new(reader),
        };
        let mut socket = BufReader::new(socket);
        let mut connect = serde_json::json!({
            "verbose": false, "pedantic": false, "protocol": 1,
            "headers": true, "no_responders": true, "tls_required": self.tls.is_some(),
            "lang": "rust", "version": env!("CARGO_PKG_VERSION"),
        });
        if let Some(key) = &self.key {
            let nonce = info
                .nonce
                .filter(|value| !value.is_empty())
                .ok_or(io::ErrorKind::InvalidData)?;
            let signature = key
                .sign(nonce.as_bytes())
                .map_err(|_| io::ErrorKind::InvalidData)?;
            connect["nkey"] = key.public_key().into();
            connect["sig"] = URL_SAFE_NO_PAD.encode(signature).into();
        }
        let hello = format!("CONNECT {connect}\r\nSUB {prefix}.* 1\r\nPING\r\n");
        socket.write_all(hello.as_bytes()).await?;
        socket.flush().await?;
        loop {
            match wire::read_frame(&mut socket).await? {
                Frame::Pong => return Ok(socket),
                Frame::Ping => {
                    socket.write_all(b"PONG\r\n").await?;
                    socket.flush().await?;
                }
                Frame::Other => (),
                Frame::Ack { .. } => return Err(io::ErrorKind::InvalidData.into()),
            }
        }
    }
}

async fn session(
    socket: BufReader<Box<dyn Socket>>,
    prefix: &str,
    first: Publication,
    queue: &mut mpsc::Receiver<Publication>,
) -> io::Result<()> {
    let (reader, mut writer) = tokio::io::split(socket);
    let frames = stream::try_unfold(BufReader::new(reader), |mut reader| async move {
        let frame = wire::read_frame(&mut reader).await?;
        Ok::<_, io::Error>(Some((frame, reader)))
    });
    tokio::pin!(frames);
    let mut pending = HashMap::<String, oneshot::Sender<bool>>::new();
    let mut heartbeat = interval(TIMEOUT);
    heartbeat.tick().await;
    let mut ping_sent = false;
    let mut publications = stream::iter([first]).chain(stream::poll_fn(|cx| queue.poll_recv(cx)));
    loop {
        let bytes = tokio::select! {
            Some(frame) = frames.next() => match frame? {
                Frame::Ping => b"PONG\r\n".to_vec(),
                Frame::Pong => { ping_sent = false; continue; }
                Frame::Other => continue,
                Frame::Ack { subject, accepted } => {
                    if let Some(reply) = pending.remove(&subject) {
                        let _ = reply.send(accepted);
                    }
                    continue;
                }
            },
            _ = heartbeat.tick() => {
                if ping_sent {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                ping_sent = true;
                pending.retain(|_, reply| !reply.is_closed());
                b"PING\r\n".to_vec()
            }
            message = publications.next(), if pending.len() < WINDOW => {
                let Some(publication) = message else { return Ok(()); };
                if publication.reply.is_closed() {
                    continue;
                }
                let inbox = format!("{prefix}.{}", Uuid::new_v4().simple());
                let bytes = wire::hpub(&publication.subject, &inbox, &publication.id, &publication.payload)?;
                pending.insert(inbox, publication.reply);
                bytes
            }
        };
        timeout(TIMEOUT, async {
            writer.write_all(&bytes).await?;
            writer.flush().await
        })
        .await??;
    }
}
