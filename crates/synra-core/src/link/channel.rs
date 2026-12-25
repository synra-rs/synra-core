//! One Noise transport per connection. The handshake ends at a frame boundary,
//! then all bytes including transfer metadata travel inside authenticated records.
use super::{Inbound, LinkStream, PeerLink};
use snow::{Builder, HandshakeState, TransportState};
use std::{fmt, io};
use synra_protocol::pairing::PairCode;

const MAX: usize = u16::MAX as usize;
const TAG: usize = 16;

pub(super) struct Records {
    transport: TransportState,
    pending: Vec<u8>,
    clear: Vec<u8>,
    offset: usize,
    ciphertext: Vec<u8>,
}

impl fmt::Debug for Records {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Noise channel")
    }
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl Records {
    pub(super) fn send(&mut self, stream: &mut dyn LinkStream, frame: &[u8]) -> io::Result<()> {
        for part in frame.chunks(MAX - TAG) {
            let n = self
                .transport
                .write_message(part, &mut self.ciphertext)
                .map_err(|_| invalid())?;
            let len = u16::try_from(n).map_err(|_| invalid())?;
            stream.write_all(&len.to_be_bytes())?;
            stream.write_all(self.ciphertext.get(..n).ok_or_else(invalid)?)?;
        }
        Ok(())
    }

    // Poll timeouts are resumable, even in the middle of the length prefix.
    pub(super) fn read(
        &mut self,
        stream: &mut dyn LinkStream,
        out: &mut [u8],
    ) -> io::Result<usize> {
        if let Some(rest) = self.clear.get(self.offset..).filter(|s| !s.is_empty()) {
            let n = rest.len().min(out.len());
            out.get_mut(..n)
                .ok_or_else(invalid)?
                .copy_from_slice(rest.get(..n).ok_or_else(invalid)?);
            self.offset += n;
            return Ok(n);
        }
        let end = match self.pending.as_slice() {
            [0, 0, ..] => return Err(invalid()),
            [a, b, ..] => 2 + usize::from(u16::from_be_bytes([*a, *b])),
            _ => 2,
        };
        if end > 2 && end <= 2 + TAG {
            return Err(invalid());
        }
        let start = self.pending.len();
        self.pending.resize(end, 0);
        let result = stream.read(self.pending.get_mut(start..).ok_or_else(invalid)?);
        self.pending
            .truncate(start + result.as_ref().copied().unwrap_or_default());
        if result? == 0 {
            return Ok(0);
        }
        if self.pending.len() == end && end > 2 {
            self.clear.resize(end, 0);
            let n = self
                .transport
                .read_message(self.pending.get(2..).ok_or_else(invalid)?, &mut self.clear)
                .map_err(|_| invalid())?;
            self.pending.clear();
            self.clear.truncate(n);
            self.offset = 0;
        }
        // Yield to the frame deadline before each additional socket read.
        Err(io::ErrorKind::Interrupted.into())
    }
}

impl PeerLink {
    pub(crate) fn enroll(&mut self, caller: bool, context: &[u8]) -> Option<(PairCode, [u8; 64])> {
        let builder = Builder::new("Noise_XX_25519_ChaChaPoly_SHA256".parse().ok()?);
        let pair = builder.generate_keypair().ok()?;
        let noise = self.exchange(
            builder.local_private_key(&pair.private).ok()?,
            caller,
            context,
        )?;
        let hash = noise.get_handshake_hash();
        let prefix = u32::from_be_bytes(hash.get(..4)?.try_into().ok()?);
        let code = PairCode::new(prefix % 1_000_000).ok()?;
        let mut keys = [0; 64];
        let (local, peer) = keys.split_at_mut(32);
        local.copy_from_slice(&pair.private);
        peer.copy_from_slice(noise.get_remote_static()?);
        self.protect(noise)?;
        Some((code, keys))
    }

    pub(crate) fn authenticate(&mut self, caller: bool, keys: &[u8; 64]) -> Option<()> {
        self.authenticate_file(caller, keys, b"synra.file.pull")
    }

    pub(crate) fn authenticate_push(&mut self, caller: bool, keys: &[u8; 64]) -> Option<()> {
        self.authenticate_file(caller, keys, b"synra.file.push")
    }

    fn authenticate_file(&mut self, caller: bool, keys: &[u8; 64], purpose: &[u8]) -> Option<()> {
        let (private, public) = keys.split_at(32);
        let builder = Builder::new("Noise_KK_25519_ChaChaPoly_SHA256".parse().ok()?)
            .local_private_key(private)
            .ok()?
            .remote_public_key(public)
            .ok()?;
        let noise = self.exchange(builder, caller, purpose)?;
        self.protect(noise)
    }

    fn exchange(
        &mut self,
        builder: Builder<'_>,
        caller: bool,
        context: &[u8],
    ) -> Option<HandshakeState> {
        if self.channel.is_some() {
            return None;
        }
        let (from, to) = if caller {
            (self.local, self.peer)
        } else {
            (self.peer, self.local)
        };
        let mut prologue = format!("synra/1/{from}/{to}/").into_bytes();
        prologue.extend_from_slice(context);
        let builder = builder.prologue(&prologue).ok()?;
        let mut noise = if caller {
            builder.build_initiator()
        } else {
            builder.build_responder()
        }
        .ok()?;
        let mut buf = [0u8; 128];
        let mut step = 0;
        while !noise.is_handshake_finished() {
            if noise.is_my_turn() {
                let n = noise.write_message(&[], &mut buf).ok()?;
                self.send_chunk(step, buf.get(..n)?).ok()?;
            } else {
                let Inbound::Block { chunk_id, data } = self.receive_inbound().ok()? else {
                    return None;
                };
                if chunk_id != step
                    || data.len() > buf.len()
                    || noise.read_message(&data, &mut buf).ok()? != 0
                {
                    return None;
                }
            }
            step += 1;
        }
        Some(noise)
    }

    fn protect(&mut self, noise: HandshakeState) -> Option<()> {
        if self.decoder.buffered() != 0 {
            return None;
        }
        self.channel = Some(Box::new(Records {
            transport: noise.into_transport_mode().ok()?,
            pending: Vec::new(),
            clear: Vec::new(),
            offset: 0,
            ciphertext: vec![0; MAX],
        }));
        Some(())
    }
}
