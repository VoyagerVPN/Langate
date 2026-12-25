use std::net::{Ipv4Addr, SocketAddr};

use bytecodec::fixnum::{U32beDecoder, U32beEncoder};
use bytecodec::{ByteCount, Decode, DecodeExt, Encode, EncodeExt, Eos, SizedEncode, TryTaggedDecode};
use stun_codec::macros::track;
use stun_codec::net::{SocketAddrDecoder, SocketAddrEncoder, socket_addr_xor};
use stun_codec::rfc5389::attributes::{MappedAddress, Software, XorMappedAddress, XorMappedAddress2};
use stun_codec::rfc5389::methods::BINDING;
use stun_codec::rfc5780::attributes::{OtherAddress, ResponseOrigin};
use stun_codec::{
    AttributeType, Message, MessageClass, MessageDecoder, MessageEncoder, TransactionId,
    define_attribute_enums,
};
use tokio::net::UdpSocket;
use tokio::sync::watch;

pub const EASYTIER_TID_PREFIX: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

macro_rules! impl_decode {
    ($decoder:ty, $item:ident, $and_then:expr) => {
        impl Decode for $decoder {
            type Item = $item;

            fn decode(&mut self, buf: &[u8], eos: Eos) -> bytecodec::Result<usize> {
                track!(self.0.decode(buf, eos))
            }

            fn finish_decoding(&mut self) -> bytecodec::Result<Self::Item> {
                track!(self.0.finish_decoding()).and_then($and_then)
            }

            fn requiring_bytes(&self) -> ByteCount {
                self.0.requiring_bytes()
            }

            fn is_idle(&self) -> bool {
                self.0.is_idle()
            }
        }
        impl TryTaggedDecode for $decoder {
            type Tag = AttributeType;

            fn try_start_decoding(&mut self, attr_type: Self::Tag) -> bytecodec::Result<bool> {
                Ok(attr_type.as_u16() == $item::CODEPOINT)
            }
        }
    };
}

macro_rules! impl_encode {
    ($encoder:ty, $item:ty, $map_from:expr) => {
        impl Encode for $encoder {
            type Item = $item;

            fn encode(&mut self, buf: &mut [u8], eos: Eos) -> bytecodec::Result<usize> {
                track!(self.0.encode(buf, eos))
            }

            fn start_encoding(&mut self, item: Self::Item) -> bytecodec::Result<()> {
                track!(self.0.start_encoding($map_from(item)))
            }

            fn requiring_bytes(&self) -> ByteCount {
                self.0.requiring_bytes()
            }

            fn is_idle(&self) -> bool {
                self.0.is_idle()
            }
        }
        impl SizedEncode for $encoder {
            fn exact_requiring_bytes(&self) -> u64 {
                self.0.exact_requiring_bytes()
            }
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChangedAddress(SocketAddr);
impl ChangedAddress {
    pub const CODEPOINT: u16 = 0x0005;
}
impl stun_codec::Attribute for ChangedAddress {
    type Decoder = ChangedAddressDecoder;
    type Encoder = ChangedAddressEncoder;
    fn get_type(&self) -> AttributeType {
        AttributeType::new(Self::CODEPOINT)
    }
    fn before_encode<A: stun_codec::Attribute>(&mut self, msg: &Message<A>) -> bytecodec::Result<()> {
        self.0 = socket_addr_xor(self.0, msg.transaction_id());
        Ok(())
    }
    fn after_decode<A: stun_codec::Attribute>(&mut self, msg: &Message<A>) -> bytecodec::Result<()> {
        self.0 = socket_addr_xor(self.0, msg.transaction_id());
        Ok(())
    }
}
#[derive(Debug, Default)]
pub struct ChangedAddressDecoder(SocketAddrDecoder);
impl_decode!(ChangedAddressDecoder, ChangedAddress, |item| Ok(
    ChangedAddress(item)
));
#[derive(Debug, Default)]
pub struct ChangedAddressEncoder(SocketAddrEncoder);
impl_encode!(ChangedAddressEncoder, ChangedAddress, |item: ChangedAddress| item.0);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SourceAddress(SocketAddr);
impl SourceAddress {
    pub const CODEPOINT: u16 = 0x0004;
}
impl stun_codec::Attribute for SourceAddress {
    type Decoder = SourceAddressDecoder;
    type Encoder = SourceAddressEncoder;
    fn get_type(&self) -> AttributeType {
        AttributeType::new(Self::CODEPOINT)
    }
    fn before_encode<A: stun_codec::Attribute>(&mut self, msg: &Message<A>) -> bytecodec::Result<()> {
        self.0 = socket_addr_xor(self.0, msg.transaction_id());
        Ok(())
    }
    fn after_decode<A: stun_codec::Attribute>(&mut self, msg: &Message<A>) -> bytecodec::Result<()> {
        self.0 = socket_addr_xor(self.0, msg.transaction_id());
        Ok(())
    }
}
#[derive(Debug, Default)]
pub struct SourceAddressDecoder(SocketAddrDecoder);
impl_decode!(SourceAddressDecoder, SourceAddress, |item| Ok(
    SourceAddress(item)
));
#[derive(Debug, Default)]
pub struct SourceAddressEncoder(SocketAddrEncoder);
impl_encode!(SourceAddressEncoder, SourceAddress, |item: SourceAddress| item.0);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ChangeRequest(bool, bool);
impl ChangeRequest {
    pub const CODEPOINT: u16 = 0x0003;
    pub fn new(ip: bool, port: bool) -> Self {
        Self(ip, port)
    }
    pub fn ip(&self) -> bool {
        self.0
    }
    pub fn port(&self) -> bool {
        self.1
    }
}
impl stun_codec::Attribute for ChangeRequest {
    type Decoder = ChangeRequestDecoder;
    type Encoder = ChangeRequestEncoder;
    fn get_type(&self) -> AttributeType {
        AttributeType::new(Self::CODEPOINT)
    }
}
#[derive(Debug, Default)]
pub struct ChangeRequestDecoder(U32beDecoder);
impl_decode!(ChangeRequestDecoder, ChangeRequest, |item| {
    Ok(ChangeRequest((item & 0x4) != 0, (item & 0x2) != 0))
});
#[derive(Debug, Default)]
pub struct ChangeRequestEncoder(U32beEncoder);
impl_encode!(ChangeRequestEncoder, ChangeRequest, |item: ChangeRequest| {
    let ip = u8::from(item.0);
    let port = u8::from(item.1);
    u32::from((ip << 1 | port) << 1)
});

define_attribute_enums!(
    Attribute,
    AttributeDecoder,
    AttributeEncoder,
    [
        Software,
        MappedAddress,
        XorMappedAddress,
        XorMappedAddress2,
        OtherAddress,
        ChangeRequest,
        ChangedAddress,
        SourceAddress,
        ResponseOrigin
    ]
);

pub fn tid_to_u32(tid: &TransactionId) -> u32 {
    let mut buf = [0u8; 4];
    buf.copy_from_slice(&tid.as_bytes()[8..12]);
    u32::from_le_bytes(buf)
}

pub fn u32_to_tid(tid: u32) -> TransactionId {
    let mut arr = [0u8; 12];
    arr[..4].copy_from_slice(&EASYTIER_TID_PREFIX);
    arr[8..12].copy_from_slice(&tid.to_le_bytes());
    TransactionId::new(arr)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StunSendSource {
    SameSocket,
    NewSocket,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunReply {
    pub bytes: Vec<u8>,
    pub source: StunSendSource,
}

/// Build an EasyTier-compatible STUN Binding SuccessResponse.
///
/// Strictly requires `MessageClass::Request`, `BINDING` method, and EasyTier's
/// `0xdeadbeef` transaction ID prefix so `0x0101` SuccessResponse packets can
/// NEVER trigger a reflection / ping-pong loop.
pub fn build_stun_reply(remote: SocketAddr, packet: &[u8]) -> Option<StunReply> {
    if packet.len() < 20 {
        return None;
    }
    let mut decoder = MessageDecoder::<Attribute>::new();
    let req_msg = decoder.decode_from_bytes(packet).ok()?.ok()?;
    if req_msg.class() != MessageClass::Request || req_msg.method() != BINDING {
        return None;
    }
    let tid = req_msg.transaction_id();
    if tid.as_bytes()[0..4] != EASYTIER_TID_PREFIX {
        return None;
    }
    let mut resp_msg = Message::<Attribute>::new(
        MessageClass::SuccessResponse,
        BINDING,
        u32_to_tid(tid_to_u32(&tid)),
    );
    resp_msg.add_attribute(Attribute::XorMappedAddress(XorMappedAddress::new(remote)));
    let mut encoder = MessageEncoder::new();
    let bytes = encoder.encode_into_bytes(resp_msg).ok()?;
    let change_req = req_msg
        .get_attribute::<ChangeRequest>()
        .is_some_and(|r| r.ip() || r.port());
    Some(StunReply {
        bytes,
        source: if change_req {
            StunSendSource::NewSocket
        } else {
            StunSendSource::SameSocket
        },
    })
}

/// Serve stateless UDP STUN on `bind_addr` until `shutdown` fires.
pub async fn serve_udp_stun(
    bind_addr: SocketAddr,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let socket = UdpSocket::bind(bind_addr).await?;
    tracing::info!(addr = %socket.local_addr()?, "secondary UDP STUN responder listening");
    serve_udp_stun_on(socket, &mut shutdown).await
}

pub async fn serve_udp_stun_on(
    socket: UdpSocket,
    shutdown: &mut watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut buf = [0u8; 1500];
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            recv = socket.recv_from(&mut buf) => {
                let Ok((n, remote)) = recv else {
                    continue;
                };
                let Some(reply) = build_stun_reply(remote, &buf[..n]) else {
                    continue;
                };
                match reply.source {
                    StunSendSource::SameSocket => {
                        let _ = socket.send_to(&reply.bytes, remote).await;
                    }
                    StunSendSource::NewSocket => {
                        let ephemeral_bind: SocketAddr = if remote.is_ipv4() {
                            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
                        } else {
                            "[::]:0".parse().unwrap()
                        };
                        if let Ok(ephemeral) = UdpSocket::bind(ephemeral_bind).await {
                            let _ = ephemeral.send_to(&reply.bytes, remote).await;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_msg(class: MessageClass, tid: TransactionId, change_port: bool) -> Vec<u8> {
        let mut msg = Message::<Attribute>::new(class, BINDING, tid);
        if change_port {
            msg.add_attribute(Attribute::ChangeRequest(ChangeRequest::new(false, true)));
        }
        MessageEncoder::new().encode_into_bytes(msg).unwrap()
    }

    #[test]
    fn stun_responder_ignores_0x0101_success_response_and_non_easytier_tid() {
        let remote: SocketAddr = "198.51.100.7:54321".parse().unwrap();

        let valid_req = encode_msg(MessageClass::Request, u32_to_tid(42), false);
        let reply = build_stun_reply(remote, &valid_req).expect("must answer valid request");
        assert_eq!(reply.source, StunSendSource::SameSocket);

        // Feeding our own 0x0101 SuccessResponse back MUST be ignored (0x0101 ping-pong immunity).
        assert!(
            build_stun_reply(remote, &reply.bytes).is_none(),
            "0x0101 SuccessResponse must never receive a reply"
        );

        // Non-EasyTier TID (missing 0xdeadbeef prefix) MUST be ignored.
        let foreign_req = encode_msg(MessageClass::Request, TransactionId::new([0; 12]), false);
        assert!(build_stun_reply(remote, &foreign_req).is_none());

        // CHANGE-REQUEST selects NewSocket.
        let change_req = encode_msg(MessageClass::Request, u32_to_tid(99), true);
        let change_reply = build_stun_reply(remote, &change_req).unwrap();
        assert_eq!(change_reply.source, StunSendSource::NewSocket);
    }

    #[tokio::test]
    async fn udp_stun_server_answers_over_loopback() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let (tx, mut rx) = watch::channel(false);
        let task = tokio::spawn(async move { serve_udp_stun_on(server_sock, &mut rx).await });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let req = encode_msg(MessageClass::Request, u32_to_tid(12345), false);
        client.send_to(&req, server_addr).await.unwrap();

        let mut resp_buf = [0u8; 512];
        let (n, from) =
            tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_from(&mut resp_buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(from, server_addr);

        let decoded = MessageDecoder::<Attribute>::new()
            .decode_from_bytes(&resp_buf[..n])
            .unwrap()
            .unwrap();
        assert_eq!(decoded.class(), MessageClass::SuccessResponse);
        assert_eq!(tid_to_u32(&decoded.transaction_id()), 12345);
        assert_eq!(
            decoded
                .get_attribute::<XorMappedAddress>()
                .unwrap()
                .address(),
            client_addr
        );

        // Verify CHANGE-REQUEST replies from a different source port.
        let change_req = encode_msg(MessageClass::Request, u32_to_tid(54321), true);
        client.send_to(&change_req, server_addr).await.unwrap();
        let (n2, from2) =
            tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_from(&mut resp_buf))
                .await
                .unwrap()
                .unwrap();
        assert_ne!(from2.port(), server_addr.port());
        let decoded2 = MessageDecoder::<Attribute>::new()
            .decode_from_bytes(&resp_buf[..n2])
            .unwrap()
            .unwrap();
        assert_eq!(tid_to_u32(&decoded2.transaction_id()), 54321);

        let _ = tx.send(true);
        task.await.unwrap().unwrap();
    }
}
