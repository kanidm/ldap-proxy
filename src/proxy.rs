use crate::{
    AppState, DnConfig, LdapFilterWrapper, LDAP_CLIENT_CONN_TIMEOUT, LDAP_CLIENT_IO_TIMEOUT,
};
use futures_util::sink::SinkExt;
use futures_util::stream::StreamExt;
use ldap3_proto::control::LdapControl;
use ldap3_proto::proto::*;
use ldap3_proto::LdapCodec;
use rustls::pki_types::ServerName;
use std::hash::Hash;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{client::TlsStream, TlsConnector};
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, error, info, instrument, trace, warn};

type CR = ReadHalf<TlsStream<TcpStream>>;
type CW = WriteHalf<TlsStream<TcpStream>>;

#[derive(Debug, Clone, Hash, PartialOrd, Ord, Eq, PartialEq)]
pub struct SearchCacheKey {
    bind_dn: String,
    search: LdapSearchRequest,
    ctrl: Vec<LdapControl>,
}

#[derive(Debug, Clone)]
pub struct CachedValue {
    pub valid_until: Instant,
    pub entries: Vec<(LdapSearchResultEntry, Vec<LdapControl>)>,
    pub result: LdapResult,
    pub ctrl: Vec<LdapControl>,
}

impl CachedValue {
    pub fn size(&self) -> usize {
        std::mem::size_of::<Self>() + self.entries.iter().map(|(e, _)| e.size()).sum::<usize>()
    }
}

// We allow the large enum to exist as we always do a mem swap from unbound to authenticated, so
// the memory layout penalty doesn't apply.
#[allow(clippy::large_enum_variant)]
enum ClientState {
    Unbound,
    Authenticated {
        dn: String,
        display_dn: String,
        config: DnConfig,
        client: BasicLdapClient,
    },
}

fn bind_operror(msgid: i32, msg: &str) -> LdapMsg {
    LdapMsg {
        msgid,
        op: LdapOp::BindResponse(LdapBindResponse {
            res: LdapResult {
                code: LdapResultCode::OperationsError,
                matcheddn: "".to_string(),
                message: msg.to_string(),
                referral: vec![],
            },
            saslcreds: None,
        }),
        ctrl: vec![],
    }
}

#[instrument(level = "info", skip_all)]
async fn bind<W: AsyncWrite + Unpin>(
    w: &mut FramedWrite<W, LdapCodec>,
    app_state: &AppState,
    mut lbr: LdapBindRequest,
    msgid: i32,
    ctrl: Vec<LdapControl>,
) -> Result<Option<ClientState>, LdapError> {
    trace!(?lbr);
    // Is the requested bind dn valid per our map?
    let config = match app_state.binddn_map.get(&lbr.dn) {
        Some(dnconfig) => {
            // They have a config! They can proceed.
            dnconfig.clone()
        }
        None => {
            if app_state.allow_all_bind_dns {
                // All bind dns are allow, return a default config.
                DnConfig::default()
            } else {
                // Bind dns are filtered, sad trombone time.
                let resp_msg = bind_operror(msgid, "unable to bind");
                w.send(resp_msg).await.map_err(|err| {
                    error!(?err, "Unable to send response");
                    LdapError::Transport
                })?;
                return Ok(None);
            }
        }
    };

    // Okay, we have a dnconfig, so they are allowed to proceed. Lets
    // now setup the client for their session, and anything else we
    // need to configure.

    let dn = lbr.dn.clone();
    if let Some(map_to_dn) = config.map_to_dn.clone() {
        // The dn from the client is internally remapped by the proxy. This
        // means we need to modify the bind request to update the dn and
        // the credential used.

        lbr.dn = map_to_dn.clone();

        if let Some(map_to_secret) = config.map_to_secret.clone() {
            lbr.cred = LdapBindCred::Simple(map_to_secret);
        }
    };

    let display_dn = if dn.is_empty() {
        "anonymous"
    } else {
        dn.as_str()
    };

    let display_dn = if let Some(map_to_dn) = config.map_to_dn.as_ref() {
        format!("{} (mapped to {})", display_dn, map_to_dn)
    } else {
        display_dn.to_string()
    };

    // We need the client to connect *and* bind to proceed here!
    let mut client = match BasicLdapClient::build(
        &app_state.addrs,
        &app_state.tls_hostname,
        &app_state.tls_connector,
        app_state.max_proxy_ber_size,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(?e, "A client build error has occurred.");
            let resp_msg = bind_operror(msgid, "unable to bind");
            w.send(resp_msg).await.map_err(|err| {
                error!(?err, "Unable to send response");
                LdapError::Transport
            })?;
            // Always bail.
            return Ok(None);
        }
    };

    let valid = match client.bind(lbr, ctrl).await {
        Ok((bind_resp, ctrl)) => {
            // Almost there, lets check the bind result.
            let valid = bind_resp.res.code == LdapResultCode::Success;

            let resp_msg = LdapMsg {
                msgid,
                op: LdapOp::BindResponse(bind_resp),
                ctrl,
            };
            w.send(resp_msg).await.map_err(|err| {
                error!(?err, "Unable to send response");
                LdapError::Transport
            })?;
            valid
        }
        Err(e) => {
            error!(?e, "A client bind error has occurred");
            let resp_msg = bind_operror(msgid, "unable to bind");
            w.send(resp_msg).await.map_err(|err| {
                error!(?err, "Unable to send response");
                LdapError::Transport
            })?;
            // Always bail.
            return Ok(None);
        }
    };

    if valid {
        info!("Successful bind for {}", display_dn);
        Ok(Some(ClientState::Authenticated {
            dn,
            display_dn,
            config,
            client,
        }))
    } else {
        Ok(None)
    }
}

#[instrument(level = "info", skip_all)]
async fn unbind() {}

struct SearchRequest<'a> {
    sr: LdapSearchRequest,
    msgid: i32,
    ctrl: Vec<LdapControl>,

    dn: &'a str,
    display_dn: &'a str,
    config: &'a DnConfig,
    client: &'a mut BasicLdapClient,
}

#[instrument(level = "info", skip_all)]
async fn search<W: AsyncWrite + Unpin>(
    w: &mut FramedWrite<W, LdapCodec>,
    app_state: &AppState,
    search_request: SearchRequest<'_>,
) -> Result<(), LdapError> {
    let SearchRequest {
        sr,
        msgid,
        ctrl,
        dn,
        display_dn,
        config,
        client,
    } = search_request;

    // Pre check if the search is allowed for this dn / scope / filter
    if config.allowed_queries.is_empty() {
        // All queries are allowed.
        debug!("All queries are allowed");
    } else {
        // Let's check the query details.
        let allow_key = (
            sr.base.clone(),
            sr.scope.clone(),
            LdapFilterWrapper {
                inner: sr.filter.clone(),
            },
        );

        if config.allowed_queries.contains(&allow_key) {
            // Good to proceed.
            debug!("Query is granted");
        } else {
            warn!(
                ?allow_key,
                "Requested query is not allowed for {}", display_dn
            );
            // If not, send an empty result.
            w.send(LdapMsg {
                msgid,
                op: LdapOp::SearchResultDone(LdapResult {
                    code: LdapResultCode::Success,
                    matcheddn: "".to_string(),
                    message: "".to_string(),
                    referral: vec![],
                }),
                ctrl,
            })
            .await
            .map_err(|err| {
                error!(?err, "Unable to send response");
                LdapError::Transport
            })?;

            return Ok(());
        }
    };

    // This is done like this to facilitate a cache mechanism in future.
    //
    // Cache will need to key on:
    //    bind_dn
    //    base
    //    scope
    //    deref aliases
    //    types only
    //    filter
    //    attrs
    //   search controls
    //
    // Which is a lot, but it's everything that controls to results to
    // ensure we don't introduce corruption.

    let now = Instant::now();

    // get the read txn.
    let mut cache_read_txn = app_state.cache.read();

    let cache_key = SearchCacheKey {
        bind_dn: dn.to_string(),
        search: sr.clone(),
        ctrl: ctrl.clone(),
    };
    debug!(?cache_key);

    let maybe_results = cache_read_txn.get(&cache_key).and_then(|cache_value| {
        if cache_value.valid_until > now {
            Some(cache_value.clone())
        } else {
            debug!("Cache item expired");
            None
        }
    });

    let was_cache_miss = maybe_results.is_none();

    debug!("cache hit {}", !was_cache_miss);

    let (entries, result, ctrl) = match maybe_results {
        Some(CachedValue {
            valid_until: _,
            entries,
            result,
            ctrl,
        }) => (entries, result, ctrl),
        None => {
            match client.search(sr, ctrl).await {
                Ok(data) => data,
                Err(e) => {
                    error!(?e, "A client search error has occurred");
                    let resp_msg = bind_operror(msgid, "unable to search");
                    w.send(resp_msg).await.map_err(|err| {
                        error!(?err, "Unable to send response");
                        LdapError::Transport
                    })?;

                    // Error sent, return with no state change.
                    return Ok(());
                }
            }
        }
    };

    // Update cache if needed.
    if was_cache_miss {
        let cache_value = CachedValue {
            valid_until: now + app_state.cache_entry_timeout,
            entries: entries.clone(),
            result: result.clone(),
            ctrl: ctrl.clone(),
        };
        if let Some(cache_value_size) = NonZeroUsize::new(cache_value.size()) {
            debug!("Adding entry of size {} to cache", cache_value_size);
            cache_read_txn.insert_sized(cache_key, cache_value, cache_value_size);
        } else {
            error!("Invalid entry size, unable to add to cache");
        }
    }

    for (entry, ctrl) in entries {
        w.send(LdapMsg {
            msgid,
            op: LdapOp::SearchResultEntry(entry),
            ctrl,
        })
        .await
        .map_err(|err| {
            error!(?err, "Unable to send response");
            LdapError::Transport
        })?;
    }

    w.send(LdapMsg {
        msgid,
        op: LdapOp::SearchResultDone(result),
        ctrl,
    })
    .await
    .map_err(|err| {
        error!(?err, "Unable to send response");
        LdapError::Transport
    })?;

    // Try and quiesce now.
    app_state.cache.try_quiesce();

    // No state change
    Ok(())
}

#[instrument(level = "info", skip_all)]
async fn extop<W: AsyncWrite + Unpin>(
    w: &mut FramedWrite<W, LdapCodec>,

    ler: LdapExtendedRequest,
    msgid: i32,

    display_dn: &str,
) -> Result<Option<ClientState>, LdapError> {
    let op = match ler.name.as_str() {
        "1.3.6.1.4.1.4203.1.11.3" => LdapOp::ExtendedResponse(LdapExtendedResponse {
            res: LdapResult {
                code: LdapResultCode::Success,
                matcheddn: "".to_string(),
                message: "".to_string(),
                referral: vec![],
            },
            name: None,
            value: Some(Vec::from(display_dn)),
        }),
        _ => LdapOp::ExtendedResponse(LdapExtendedResponse {
            res: LdapResult {
                code: LdapResultCode::OperationsError,
                matcheddn: "".to_string(),
                message: "".to_string(),
                referral: vec![],
            },
            name: None,
            value: None,
        }),
    };

    w.send(LdapMsg {
        msgid,
        op,
        ctrl: vec![],
    })
    .await
    .map_err(|err| {
        error!(?err, "Unable to send response");
        LdapError::Transport
    })?;

    Ok(None)
}

pub async fn client_process<W: AsyncWrite + Unpin, R: AsyncRead + Unpin>(
    mut r: FramedRead<R, LdapCodec>,
    mut w: FramedWrite<W, LdapCodec>,
    client_address: SocketAddr,
    reported_client_address: Option<SocketAddr>,
    app_state: Arc<AppState>,
) {
    if let Some(reported_client_address) = reported_client_address {
        info!(?reported_client_address, via = ?client_address, "new client");
    } else {
        info!(?client_address, "new client");
    };

    // We always start unbound.
    let mut state = ClientState::Unbound;

    // Start to wait for incoming packets
    while let Ok(Some(Ok(protomsg))) = timeout(LDAP_CLIENT_IO_TIMEOUT, r.next()).await {
        let next_state = match (&mut state, protomsg) {
            // Doesn't matter what state we are in, any bind will trigger this process.
            (
                _,
                LdapMsg {
                    msgid,
                    op: LdapOp::BindRequest(lbr),
                    ctrl,
                },
            ) => match bind(&mut w, &app_state, lbr, msgid, ctrl).await {
                Ok(ns) => ns,
                Err(_) => break,
            },
            // Unbinds are always actioned.
            (
                _,
                LdapMsg {
                    msgid: _,
                    op: LdapOp::UnbindRequest,
                    ctrl: _,
                },
            ) => {
                unbind().await;
                break;
            }

            // Unbound handler
            (
                ClientState::Unbound,
                LdapMsg {
                    msgid,
                    op: LdapOp::SearchRequest(sr),
                    ctrl,
                },
            ) => {
                // We have to trigger a bind first in case we have a mapping.
                let lbr = LdapBindRequest {
                    version: 3,
                    dn: "".to_string(),
                    cred: LdapBindCred::Simple("".to_string()),
                };

                let mut next_state = match bind(&mut w, &app_state, lbr, 0, Vec::default()).await {
                    Ok(ns) => ns,
                    Err(_) => break,
                };

                match &mut next_state {
                    Some(ClientState::Unbound) | None => {
                        error!("Invalid state, bind did not return an authenticated state!");
                        break;
                    }
                    Some(ClientState::Authenticated {
                        dn,
                        display_dn,
                        config,
                        ref mut client,
                    }) => {
                        let search_req = SearchRequest {
                            sr,
                            msgid,
                            ctrl,
                            dn,
                            display_dn,
                            config,
                            client,
                        };
                        match search(&mut w, &app_state, search_req).await {
                            Ok(()) => {}
                            Err(_) => break,
                        }
                    }
                }

                next_state
            }

            // Authenticated message handler.
            //  - Search
            (
                ClientState::Authenticated {
                    dn,
                    display_dn,
                    config,
                    ref mut client,
                },
                LdapMsg {
                    msgid,
                    op: LdapOp::SearchRequest(sr),
                    ctrl,
                },
            ) => {
                let search_req = SearchRequest {
                    sr,
                    msgid,
                    ctrl,
                    dn,
                    display_dn,
                    config,
                    client,
                };

                match search(&mut w, &app_state, search_req).await {
                    Ok(()) => None,
                    Err(_) => break,
                }
            }
            // Extended Requests - Generally whoami.
            (
                ClientState::Authenticated {
                    dn: _,
                    display_dn,
                    config: _,
                    client: _,
                },
                LdapMsg {
                    msgid,
                    op: LdapOp::ExtendedRequest(ler),
                    ctrl: _,
                },
            ) => match extop(&mut w, ler, msgid, display_dn).await {
                Ok(ns) => ns,
                Err(_) => break,
            },
            // Unknown message handler.
            (_, msg) => {
                debug!(?msg, "Invalid message state, triggering disconnection");
                // Return a disconnect.
                break;
            }
        };

        if let Some(next_state) = next_state {
            // Update the client state, dropping any former state.
            state = next_state;
        }
    }
    info!("Disconnect for {}", client_address);
}

#[derive(Debug, Clone)]
pub enum LdapError {
    TlsError,
    ConnectError,
    Transport,
    InvalidProtocolState,
}

pub struct BasicLdapClient {
    r: FramedRead<CR, LdapCodec>,
    w: FramedWrite<CW, LdapCodec>,
    msg_counter: i32,
}

impl BasicLdapClient {
    fn next_msgid(&mut self) -> i32 {
        self.msg_counter += 1;
        self.msg_counter
    }

    pub async fn build(
        addrs: &[SocketAddr],
        hostname: &ServerName<'static>,
        tls_connector: &TlsConnector,
        max_ber_size: Option<usize>,
    ) -> Result<Self, LdapError> {
        let mut aiter = addrs.iter();

        let tcpstream = loop {
            if let Some(addr) = aiter.next() {
                match timeout(LDAP_CLIENT_CONN_TIMEOUT, TcpStream::connect(addr)).await {
                    Ok(Ok(t)) => {
                        trace!(?addr, "connection established");
                        break t;
                    }
                    Ok(Err(err)) => {
                        trace!(?addr, ?err, "error");
                        continue;
                    }
                    Err(_) => {
                        warn!(?addr, "timeout");
                        continue;
                    }
                }
            } else {
                return Err(LdapError::ConnectError);
            }
        };

        let tlsstream = match timeout(
            LDAP_CLIENT_CONN_TIMEOUT,
            tls_connector.connect(hostname.clone(), tcpstream),
        )
        .await
        {
            Ok(Ok(ts)) => ts,
            Ok(err) => {
                error!(?err, "Unable to establish TLS");
                return Err(LdapError::TlsError);
            }
            Err(_) => {
                error!("Timeout establishish TLS");
                return Err(LdapError::TlsError);
            }
        };

        let (r, w) = tokio::io::split(tlsstream);

        let w = FramedWrite::new(w, LdapCodec::new(max_ber_size, None));
        let r = FramedRead::new(r, LdapCodec::new(max_ber_size, None));

        info!("Connected to remote ldap server");
        Ok(BasicLdapClient {
            r,
            w,
            msg_counter: 0,
        })
    }

    pub async fn bind(
        &mut self,
        lbr: LdapBindRequest,
        ctrl: Vec<LdapControl>,
    ) -> Result<(LdapBindResponse, Vec<LdapControl>), LdapError> {
        let ck_msgid = self.next_msgid();

        let msg = LdapMsg {
            msgid: ck_msgid,
            op: LdapOp::BindRequest(lbr),
            ctrl,
        };

        match timeout(LDAP_CLIENT_IO_TIMEOUT, self.w.send(msg)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                error!(?err, "unable to transmit to ldap server");
                return Err(LdapError::Transport);
            }
            Err(_) => {
                error!("timeout during transmit to ldap server");
                return Err(LdapError::Transport);
            }
        };

        match timeout(LDAP_CLIENT_IO_TIMEOUT, self.r.next()).await {
            Ok(Some(Ok(LdapMsg {
                msgid,
                op: LdapOp::BindResponse(bind_resp),
                ctrl,
            }))) => {
                if msgid == ck_msgid {
                    Ok((bind_resp, ctrl))
                } else {
                    error!("invalid msgid, sequence error.");
                    Err(LdapError::InvalidProtocolState)
                }
            }
            Ok(Some(Ok(msg))) => {
                trace!(?msg);
                Err(LdapError::InvalidProtocolState)
            }
            Ok(Some(Err(e))) => {
                error!(?e, "unable to receive from ldap server");
                Err(LdapError::Transport)
            }
            Ok(None) => {
                error!("connection closed");
                Err(LdapError::Transport)
            }
            Err(_) => {
                error!("connection timeout");
                Err(LdapError::Transport)
            }
        }
    }

    pub async fn search(
        &mut self,
        sr: LdapSearchRequest,
        ctrl: Vec<LdapControl>,
    ) -> Result<
        (
            Vec<(LdapSearchResultEntry, Vec<LdapControl>)>,
            LdapResult,
            Vec<LdapControl>,
        ),
        LdapError,
    > {
        let ck_msgid = self.next_msgid();

        let msg = LdapMsg {
            msgid: ck_msgid,
            op: LdapOp::SearchRequest(sr),
            ctrl,
        };

        match timeout(LDAP_CLIENT_IO_TIMEOUT, self.w.send(msg)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                error!(?err, "unable to transmit to ldap server");
                return Err(LdapError::Transport);
            }
            Err(_) => {
                error!("timeout during transmit to ldap server");
                return Err(LdapError::Transport);
            }
        };

        let mut entries = Vec::new();
        loop {
            match timeout(LDAP_CLIENT_IO_TIMEOUT, self.r.next()).await {
                // This terminates the iteration of entries.
                Ok(Some(Ok(LdapMsg {
                    msgid,
                    op: LdapOp::SearchResultDone(search_res),
                    ctrl,
                }))) => {
                    if msgid == ck_msgid {
                        break Ok((entries, search_res, ctrl));
                    } else {
                        error!("invalid msgid, sequence error.");
                        break Err(LdapError::InvalidProtocolState);
                    }
                }
                Ok(Some(Ok(LdapMsg {
                    msgid,
                    op: LdapOp::SearchResultEntry(search_entry),
                    ctrl,
                }))) => {
                    if msgid == ck_msgid {
                        entries.push((search_entry, ctrl))
                    } else {
                        error!("invalid msgid, sequence error.");
                        break Err(LdapError::InvalidProtocolState);
                    }
                }
                Ok(Some(Ok(msg))) => {
                    trace!(?msg);
                    break Err(LdapError::InvalidProtocolState);
                }
                Ok(Some(Err(e))) => {
                    error!(?e, "unable to receive from ldap server");
                    break Err(LdapError::Transport);
                }
                Ok(None) => {
                    error!("connection closed");
                    break Err(LdapError::Transport);
                }
                Err(_) => {
                    error!("connection timeout");
                    break Err(LdapError::Transport);
                }
            }
        }
    }
}
