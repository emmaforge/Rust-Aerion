#[cfg(test)]
use aes_gcm::aead::Aead;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const AEAD_TAG_LEN: usize = 16;
// Peers (sing-vmess) read chunks into a 16384-byte buffer and write
// at most 15000 bytes of plaintext per chunk; a full 16384-byte
// plaintext chunk plus AEAD tag and global padding overflows that
// read buffer and aborts large transfers.
const MAX_CHUNK_PLAIN_LEN: usize = 15_000;
const HMAC_BLOCK_SIZE: usize = 64;
const CHACHA_KEY_LEN: usize = 32;
const AUTHENTICATED_LENGTH_SALT: &str = "auth_len";
const VMESS_AEAD_KDF_SALT: &[u8] = b"VMess AEAD KDF";
const MAX_PADDING_LEN: usize = 64;
const SECURITY_TYPE_AES128_GCM: u8 = 0x03;
const SECURITY_TYPE_CHACHA20_POLY1305: u8 = 0x04;
const SECURITY_TYPE_NONE: u8 = 0x05;
const SECURITY_TYPE_ZERO: u8 = 0x06;
const REQUEST_OPTION_CHUNK_STREAM: u8 = 0x01;
const REQUEST_OPTION_CONNECTION_REUSE: u8 = 0x02;
const REQUEST_OPTION_CHUNK_MASKING: u8 = 0x04;
const REQUEST_OPTION_GLOBAL_PADDING: u8 = 0x08;
const REQUEST_OPTION_AUTHENTICATED_LENGTH: u8 = 0x10;
const SUPPORTED_OPTION_BITS: u8 = REQUEST_OPTION_CHUNK_STREAM
    | REQUEST_OPTION_CONNECTION_REUSE
    | REQUEST_OPTION_CHUNK_MASKING
    | REQUEST_OPTION_GLOBAL_PADDING
    | REQUEST_OPTION_AUTHENTICATED_LENGTH;
const KECCAKF_ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];
const KECCAKF_ROTATION: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAKF_PERMUTATION: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityType {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
    Zero,
}

impl SecurityType {
    pub fn from_raw(raw: u8) -> Result<Self> {
        match raw {
            SECURITY_TYPE_AES128_GCM => Ok(Self::Aes128Gcm),
            SECURITY_TYPE_CHACHA20_POLY1305 => Ok(Self::ChaCha20Poly1305),
            SECURITY_TYPE_NONE => Ok(Self::None),
            SECURITY_TYPE_ZERO => Ok(Self::Zero),
            0x01 => bail!("VMess legacy security is not supported"),
            0x02 => bail!("VMess auto security must not appear on the wire"),
            other => bail!("unsupported VMess security type: {other:#x}"),
        }
    }

    pub fn from_name(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            "auto" => Ok(Self::auto_for_platform()),
            "aes-128-gcm" | "aes128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Ok(Self::ChaCha20Poly1305),
            other => bail!("unsupported VMess security setting: {other}"),
        }
    }

    pub fn auto_for_platform() -> Self {
        match std::env::consts::ARCH {
            "x86_64" | "aarch64" | "s390x" => Self::Aes128Gcm,
            _ => Self::ChaCha20Poly1305,
        }
    }

    pub fn normalized(self) -> Self {
        match self {
            Self::Zero => Self::None,
            other => other,
        }
    }

    pub fn raw_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => SECURITY_TYPE_AES128_GCM,
            Self::ChaCha20Poly1305 => SECURITY_TYPE_CHACHA20_POLY1305,
            Self::None => SECURITY_TYPE_NONE,
            Self::Zero => SECURITY_TYPE_ZERO,
        }
    }

    fn payload_overhead(self) -> usize {
        match self.normalized() {
            Self::None => 0,
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => AEAD_TAG_LEN,
            Self::Zero => 0,
        }
    }
}

impl fmt::Display for SecurityType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aes128Gcm => write!(f, "aes-128-gcm"),
            Self::ChaCha20Poly1305 => write!(f, "chacha20-poly1305"),
            Self::None => write!(f, "none"),
            Self::Zero => write!(f, "zero"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RequestOptions(u8);

impl RequestOptions {
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn supported_mask() -> u8 {
        SUPPORTED_OPTION_BITS
    }

    pub const fn chunk_stream(self) -> bool {
        self.0 & REQUEST_OPTION_CHUNK_STREAM != 0
    }

    const fn chunk_masking(self) -> bool {
        self.0 & REQUEST_OPTION_CHUNK_MASKING != 0
    }

    const fn global_padding(self) -> bool {
        self.0 & REQUEST_OPTION_GLOBAL_PADDING != 0
    }

    const fn authenticated_length(self) -> bool {
        self.0 & REQUEST_OPTION_AUTHENTICATED_LENGTH != 0
    }

    pub const fn has_unknown_bits(self) -> bool {
        self.0 & !SUPPORTED_OPTION_BITS != 0
    }

    pub fn enable_chunk_stream(&mut self) {
        self.0 |= REQUEST_OPTION_CHUNK_STREAM;
    }

    pub fn clear_chunk_stream(&mut self) {
        self.0 &= !REQUEST_OPTION_CHUNK_STREAM;
    }

    pub fn clear_chunk_masking(&mut self) {
        self.0 &= !REQUEST_OPTION_CHUNK_MASKING;
    }

    pub fn clear_authenticated_length(&mut self) {
        self.0 &= !REQUEST_OPTION_AUTHENTICATED_LENGTH;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BodyConfig {
    security: SecurityType,
    options: RequestOptions,
    payload_key: [u8; 16],
    payload_iv: [u8; 16],
    length_key: [u8; 16],
    length_iv: [u8; 16],
}

impl fmt::Debug for BodyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyConfig")
            .field("security", &self.security)
            .field("options", &self.options)
            .field("payload_key", &"<redacted>")
            .field("payload_iv", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl BodyConfig {
    pub fn new_request(
        security: SecurityType,
        options: RequestOptions,
        key: [u8; 16],
        iv: [u8; 16],
    ) -> Result<Self> {
        Self::new(security, options, key, iv, key, iv)
    }

    pub fn new_response(
        security: SecurityType,
        options: RequestOptions,
        request_key: [u8; 16],
        request_iv: [u8; 16],
    ) -> Result<Self> {
        Self::new(
            security,
            options,
            response_body_key(&request_key),
            response_body_iv(&request_iv),
            request_key,
            request_iv,
        )
    }

    fn new(
        security: SecurityType,
        mut options: RequestOptions,
        payload_key: [u8; 16],
        payload_iv: [u8; 16],
        length_key: [u8; 16],
        length_iv: [u8; 16],
    ) -> Result<Self> {
        let security = security.normalized();
        if security == SecurityType::None {
            options.clear_authenticated_length();
        }
        ensure!(
            !options.has_unknown_bits(),
            "unsupported VMess request option bits: 0x{:02x}",
            options.bits() & !RequestOptions::supported_mask()
        );
        if !options.chunk_stream() {
            ensure!(
                !options.chunk_masking()
                    && !options.global_padding()
                    && !options.authenticated_length(),
                "VMess non-chunked body cannot enable chunk masking, global padding, or authenticated length"
            );
            ensure!(
                security == SecurityType::None,
                "encrypted VMess security {security} requires chunk stream"
            );
        }
        if options.global_padding() {
            ensure!(
                options.chunk_masking(),
                "VMess global padding requires chunk masking"
            );
        }
        if options.chunk_masking() {
            ensure!(
                options.chunk_stream(),
                "VMess chunk masking requires chunk stream"
            );
        }
        if options.authenticated_length() {
            ensure!(
                options.chunk_stream(),
                "VMess authenticated length requires chunk stream"
            );
        }
        Ok(Self {
            security,
            options,
            payload_key,
            payload_iv,
            length_key,
            length_iv,
        })
    }

    fn raw_mode(self) -> bool {
        self.security == SecurityType::None && !self.options.chunk_stream()
    }
}

pub struct BodyReader<R> {
    inner: R,
    state: ChunkState,
    pending: Vec<u8>,
    pending_pos: usize,
    finished: bool,
}

impl<R: AsyncRead + Unpin> BodyReader<R> {
    pub fn new(inner: R, config: BodyConfig) -> Self {
        Self {
            inner,
            state: ChunkState::new(config),
            pending: Vec::new(),
            pending_pos: 0,
            finished: false,
        }
    }

    pub async fn read_plain(&mut self, buffer: &mut [u8]) -> Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.state.raw_mode() {
            return self.inner.read(buffer).await.context("read raw VMess body");
        }
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
            if self.finished {
                return Ok(0);
            }
            self.read_next_chunk().await?;
            if self.pending.is_empty() {
                return Ok(0);
            }
        }
        let to_copy = buffer.len().min(self.pending.len() - self.pending_pos);
        buffer[..to_copy]
            .copy_from_slice(&self.pending[self.pending_pos..self.pending_pos + to_copy]);
        self.pending_pos += to_copy;
        if self.pending_pos >= self.pending.len() {
            self.pending.clear();
            self.pending_pos = 0;
        }
        Ok(to_copy)
    }

    pub async fn read_packet(&mut self) -> Result<Option<Vec<u8>>> {
        ensure!(
            !self.state.raw_mode(),
            "VMess packet transfer requires chunk stream"
        );
        ensure!(
            self.pending_pos >= self.pending.len(),
            "VMess packet transfer cannot continue after partial stream reads"
        );
        if self.finished {
            return Ok(None);
        }
        self.pending.clear();
        self.pending_pos = 0;
        self.read_next_chunk().await?;
        if self.finished {
            return Ok(None);
        }
        Ok(Some(std::mem::take(&mut self.pending)))
    }

    async fn read_next_chunk(&mut self) -> Result<()> {
        let mut size_bytes = [0u8; 2 + AEAD_TAG_LEN];
        let size_bytes = &mut size_bytes[..self.state.size_field_len()];
        self.inner
            .read_exact(size_bytes)
            .await
            .context("read VMess chunk size")?;
        let padding_len = if self.state.padding_before_size_decode() {
            self.state.next_padding_len()
        } else {
            0
        };
        let encoded_size = self.state.decode_size(size_bytes)? as usize;
        let padding_len = if self.state.padding_before_size_decode() {
            padding_len
        } else {
            self.state.next_padding_len()
        };
        ensure!(
            encoded_size >= padding_len,
            "invalid VMess chunk size {encoded_size} smaller than padding {padding_len}"
        );
        let payload_len = encoded_size - padding_len;
        ensure!(
            payload_len >= self.state.payload_overhead(),
            "invalid VMess chunk payload size {payload_len} below overhead {}",
            self.state.payload_overhead()
        );
        // Keep unverified/partially read bytes out of the public pending buffer.
        // Successful chunks return this allocation for reuse; errors drop it.
        let mut payload = std::mem::take(&mut self.pending);
        payload.resize(payload_len, 0);
        if payload_len > 0 {
            self.inner
                .read_exact(&mut payload)
                .await
                .context("read VMess chunk payload")?;
        }
        if padding_len > 0 {
            let mut padding = [0u8; MAX_PADDING_LEN];
            self.inner
                .read_exact(&mut padding[..padding_len])
                .await
                .context("read VMess chunk padding")?;
        }
        self.state.decrypt_payload(&mut payload)?;
        self.pending = payload;
        if payload_len == self.state.payload_overhead() && self.pending.is_empty() {
            self.finished = true;
            self.pending.clear();
            self.pending_pos = 0;
            return Ok(());
        }
        self.pending_pos = 0;
        Ok(())
    }
}

pub struct BodyWriter<W> {
    inner: W,
    state: ChunkState,
    frame: Vec<u8>,
    finished: bool,
}

impl<W: AsyncWrite + Unpin> BodyWriter<W> {
    pub fn new(inner: W, config: BodyConfig) -> Self {
        Self {
            inner,
            state: ChunkState::new(config),
            frame: Vec::new(),
            finished: false,
        }
    }

    pub async fn write_all_plain(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        ensure!(!self.finished, "VMess body writer already finished");
        if self.state.raw_mode() {
            return self
                .inner
                .write_all(data)
                .await
                .context("write raw VMess body");
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + MAX_CHUNK_PLAIN_LEN).min(data.len());
            self.write_chunk(&data[offset..end]).await?;
            offset = end;
        }
        Ok(())
    }

    /// Like `write_all_plain`, but also reports how many
    /// plaintext bytes were fully handed to the inner writer
    /// before any failure, so billing can refund exactly the
    /// undelivered remainder. A chunk whose frame write fails
    /// part-way counts as undelivered (the peer cannot decrypt
    /// a partial frame); completed chunks count in full. In raw
    /// mode the count is exact bytes written.
    pub async fn write_all_plain_counted(&mut self, data: &[u8]) -> (usize, Result<()>) {
        if data.is_empty() {
            return (0, Ok(()));
        }
        if self.finished {
            return (
                0,
                Err(anyhow::anyhow!("VMess body writer already finished")),
            );
        }
        if self.state.raw_mode() {
            let mut written = 0usize;
            while written < data.len() {
                match self.inner.write(&data[written..]).await {
                    Ok(0) => {
                        return (
                            written,
                            Err(anyhow::anyhow!("write raw VMess body returned zero")),
                        );
                    }
                    Ok(n) => written += n,
                    Err(error) => {
                        return (written, Err(error).context("write raw VMess body"));
                    }
                }
            }
            return (written, Ok(()));
        }
        let mut offset = 0usize;
        while offset < data.len() {
            let end = (offset + MAX_CHUNK_PLAIN_LEN).min(data.len());
            if let Err(error) = self.write_chunk(&data[offset..end]).await {
                return (offset, Err(error));
            }
            offset = end;
        }
        (offset, Ok(()))
    }

    #[cfg(test)]
    pub async fn write_packet_plain(&mut self, data: &[u8]) -> Result<()> {
        self.write_packet_plain_counted(data).await.1
    }

    /// Like `write_packet_plain`, but reports plaintext bytes
    /// that reached the inner writer before any failure, so UDP
    /// billing refunds exactly the undelivered remainder instead
    /// of the whole packet on a partial write.
    pub async fn write_packet_plain_counted(&mut self, data: &[u8]) -> (usize, Result<()>) {
        if self.finished {
            return (
                0,
                Err(anyhow::anyhow!("VMess body writer already finished")),
            );
        }
        if self.state.raw_mode() {
            return (
                0,
                Err(anyhow::anyhow!(
                    "VMess packet transfer requires chunk stream"
                )),
            );
        }
        self.write_chunk_counted(data).await
    }

    pub async fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        // Even if the terminal chunk cannot be written (e.g. the
        // AEAD counter limit below), still shut the inner writer
        // down so the peer sees EOF instead of a hung connection.
        let terminal = if self.state.raw_mode() {
            Ok(())
        } else {
            self.write_chunk(&[]).await
        };
        let shutdown = self.inner.shutdown().await.context("shutdown VMess body");
        terminal?;
        shutdown
    }

    async fn write_chunk(&mut self, plaintext: &[u8]) -> Result<()> {
        self.write_chunk_counted(plaintext).await.1
    }

    async fn write_chunk_counted(&mut self, plaintext: &[u8]) -> (usize, Result<()>) {
        let padding_len = self.state.next_padding_len();
        let total_len = plaintext.len() + self.state.payload_overhead() + padding_len;
        if total_len > u16::MAX as usize {
            return (
                0,
                Err(anyhow::anyhow!("VMess chunk too large: {total_len}")),
            );
        }
        if self.state.config.security == SecurityType::None {
            // Raw chunked bodies can borrow the payload rather than copy it
            // into the encrypted-frame buffer. TCP supports a single writev;
            // other writers still handle partial/unvectored writes correctly.
            let mut size = [0; 2];
            self.state.payload_counter = self.state.payload_counter.wrapping_add(1);
            if let Err(error) = self.state.encode_size(total_len as u16, &mut size) {
                return (0, Err(error));
            }
            let mut padding = [0; MAX_PADDING_LEN];
            if padding_len > 0
                && let Err(error) = getrandom::fill(&mut padding[..padding_len])
            {
                return (0, Err(error).context("generate VMess chunk padding"));
            }
            let mut buffers = [
                std::io::IoSlice::new(&size),
                std::io::IoSlice::new(plaintext),
                std::io::IoSlice::new(&padding[..padding_len]),
            ];
            let mut slices = buffers.as_mut_slice();
            let mut written = 0usize;
            while !slices.is_empty() {
                std::io::IoSlice::advance_slices(&mut slices, 0);
                if slices.is_empty() {
                    break;
                }
                match self.inner.write_vectored(slices).await {
                    Ok(0) => {
                        return (
                            written.saturating_sub(2).min(plaintext.len()),
                            Err(anyhow::anyhow!("write VMess chunk returned zero")),
                        );
                    }
                    Ok(n) => {
                        let remaining: usize = slices.iter().map(|slice| slice.len()).sum();
                        let n = n.min(remaining);
                        written += n;
                        std::io::IoSlice::advance_slices(&mut slices, n);
                    }
                    Err(error) => {
                        return (
                            written.saturating_sub(2).min(plaintext.len()),
                            Err(error).context("write VMess chunk"),
                        );
                    }
                }
            }
            return (plaintext.len(), Ok(()));
        }
        let size_len = self.state.size_field_len();
        self.frame.clear();
        self.frame.reserve(size_len + total_len);
        self.frame.resize(size_len, 0);
        self.frame.extend_from_slice(plaintext);
        match self.state.encrypt_payload(&mut self.frame[size_len..]) {
            Ok(Some(tag)) => self.frame.extend_from_slice(&tag),
            Ok(None) => {}
            Err(error) => return (0, Err(error)),
        }
        if let Err(error) = self
            .state
            .encode_size(total_len as u16, &mut self.frame[..size_len])
        {
            return (0, Err(error));
        }
        if padding_len > 0 {
            let start = self.frame.len();
            self.frame.resize(start + padding_len, 0);
            if let Err(error) = getrandom::fill(&mut self.frame[start..]) {
                return (0, Err(error).context("generate VMess chunk padding"));
            }
        }
        let mut written = 0usize;
        while written < self.frame.len() {
            match self.inner.write(&self.frame[written..]).await {
                Ok(0) => {
                    return (
                        written.saturating_sub(size_len).min(plaintext.len()),
                        Err(anyhow::anyhow!("write VMess chunk returned zero")),
                    );
                }
                Ok(n) => written += n.min(self.frame.len() - written),
                Err(error) => {
                    return (
                        written.saturating_sub(size_len).min(plaintext.len()),
                        Err(error).context("write VMess chunk"),
                    );
                }
            }
        }
        (plaintext.len(), Ok(()))
    }
}

#[derive(Clone)]
struct ChunkState {
    config: BodyConfig,
    size_shake: Option<Shake128>,
    padding_shake: Option<Shake128>,
    padding_from_size_shake: bool,
    size_counter: u16,
    payload_counter: u16,
    /// Total AEAD chunks sealed/opened under this body key. The
    /// wire nonce is a u16 counter, so chunk 65537 would reuse
    /// nonce 0; refuse instead of wrapping (protocol-inherent
    /// ~64k-chunk / ~1GiB-per-direction connection cap).
    payload_chunks: u32,
    size_chunks: u32,
    payload_cipher: BodyCipher,
    length_cipher: Option<BodyCipher>,
}

impl ChunkState {
    fn new(config: BodyConfig) -> Self {
        let mut size_shake = None;
        let mut padding_shake = None;
        let mut padding_from_size_shake = false;
        if config.options.chunk_stream() {
            if config.options.authenticated_length() {
                if config.options.global_padding() {
                    let mut shake = Shake128::default();
                    shake.absorb(&config.payload_iv);
                    shake.finalize();
                    padding_shake = Some(shake);
                }
            } else if config.options.chunk_masking() {
                let mut shake = Shake128::default();
                shake.absorb(&config.payload_iv);
                shake.finalize();
                if config.options.global_padding() {
                    padding_from_size_shake = true;
                }
                size_shake = Some(shake);
            }
        }
        let payload_cipher = BodyCipher::new(config.security, &config.payload_key);
        let length_cipher = config.options.authenticated_length().then(|| {
            BodyCipher::new(
                config.security,
                &kdf16(&config.length_key, AUTHENTICATED_LENGTH_SALT, &[]),
            )
        });
        Self {
            config,
            size_shake,
            padding_shake,
            padding_from_size_shake,
            size_counter: 0,
            payload_counter: 0,
            payload_chunks: 0,
            size_chunks: 0,
            payload_cipher,
            length_cipher,
        }
    }

    fn raw_mode(&self) -> bool {
        self.config.raw_mode()
    }

    fn size_field_len(&self) -> usize {
        if self.config.options.authenticated_length() {
            2 + AEAD_TAG_LEN
        } else {
            2
        }
    }

    fn payload_overhead(&self) -> usize {
        self.config.security.payload_overhead()
    }

    fn padding_before_size_decode(&self) -> bool {
        self.padding_from_size_shake
    }

    fn next_padding_len(&mut self) -> usize {
        if self.padding_from_size_shake {
            self.size_shake
                .as_mut()
                .map(Shake128::next_padding_len)
                .unwrap_or(0)
        } else {
            self.padding_shake
                .as_mut()
                .map(Shake128::next_padding_len)
                .unwrap_or(0)
        }
    }

    fn decode_size(&mut self, encoded: &[u8]) -> Result<u16> {
        ensure!(
            encoded.len() == self.size_field_len(),
            "invalid VMess encoded chunk size length: {}",
            encoded.len()
        );
        if self.config.options.authenticated_length() {
            self.claim_size_chunk()?;
            let mut plain = [encoded[0], encoded[1]];
            let nonce = generate_chunk_nonce(&self.config.length_iv, self.size_counter);
            self.size_counter = self.size_counter.wrapping_add(1);
            self.length_cipher
                .as_ref()
                .context("VMess length cipher is disabled")?
                .decrypt_detached(&nonce, &mut plain, &encoded[2..])?;
            return Ok(u16::from_be_bytes([plain[0], plain[1]]).wrapping_add(AEAD_TAG_LEN as u16));
        }
        if let Some(shake) = self.size_shake.as_mut() {
            return Ok(shake.next_u16() ^ u16::from_be_bytes([encoded[0], encoded[1]]));
        }
        Ok(u16::from_be_bytes([encoded[0], encoded[1]]))
    }

    fn encode_size(&mut self, size: u16, encoded: &mut [u8]) -> Result<()> {
        if self.config.options.authenticated_length() {
            self.claim_size_chunk()?;
            encoded[..2].copy_from_slice(&size.wrapping_sub(AEAD_TAG_LEN as u16).to_be_bytes());
            let nonce = generate_chunk_nonce(&self.config.length_iv, self.size_counter);
            self.size_counter = self.size_counter.wrapping_add(1);
            let tag = self
                .length_cipher
                .as_ref()
                .context("VMess length cipher is disabled")?
                .encrypt_detached(&nonce, &mut encoded[..2])?
                .context("VMess authenticated length requires AEAD")?;
            encoded[2..].copy_from_slice(&tag);
            return Ok(());
        }
        let size = self
            .size_shake
            .as_mut()
            .map_or(size, |shake| shake.next_u16() ^ size);
        encoded.copy_from_slice(&size.to_be_bytes());
        Ok(())
    }

    fn claim_payload_chunk(&mut self) -> Result<()> {
        if self.config.security != SecurityType::None {
            ensure!(
                self.payload_chunks < u32::from(u16::MAX) + 1,
                "VMess body AEAD counter exhausted; connection must be reopened"
            );
            self.payload_chunks += 1;
        }
        Ok(())
    }

    fn claim_size_chunk(&mut self) -> Result<()> {
        ensure!(
            self.size_chunks < u32::from(u16::MAX) + 1,
            "VMess authenticated-length counter exhausted; connection must be reopened"
        );
        self.size_chunks += 1;
        Ok(())
    }

    fn decrypt_payload(&mut self, payload: &mut Vec<u8>) -> Result<()> {
        self.claim_payload_chunk()?;
        let nonce = generate_chunk_nonce(&self.config.payload_iv, self.payload_counter);
        self.payload_counter = self.payload_counter.wrapping_add(1);
        self.payload_cipher.decrypt_in_place(&nonce, payload)
    }

    fn encrypt_payload(&mut self, plaintext: &mut [u8]) -> Result<Option<[u8; AEAD_TAG_LEN]>> {
        self.claim_payload_chunk()?;
        let nonce = generate_chunk_nonce(&self.config.payload_iv, self.payload_counter);
        self.payload_counter = self.payload_counter.wrapping_add(1);
        self.payload_cipher.encrypt_detached(&nonce, plaintext)
    }
}

#[derive(Clone)]
enum BodyCipher {
    None,
    Aes(Box<Aes128Gcm>),
    ChaCha(ChaCha20Poly1305),
}

impl BodyCipher {
    fn new(security: SecurityType, key: &[u8; 16]) -> Self {
        match security {
            SecurityType::None => Self::None,
            SecurityType::Aes128Gcm => Self::Aes(Box::new(Aes128Gcm::new(key.into()))),
            SecurityType::ChaCha20Poly1305 => Self::ChaCha(ChaCha20Poly1305::new(
                (&generate_chacha20_poly1305_key(key)).into(),
            )),
            SecurityType::Zero => unreachable!("normalized security never keeps zero"),
        }
    }

    #[cfg(test)]
    fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::None => return Ok(plaintext.to_vec()),
            Self::Aes(cipher) => cipher.encrypt(AesNonce::from_slice(nonce), plaintext),
            Self::ChaCha(cipher) => cipher.encrypt(ChaChaNonce::from_slice(nonce), plaintext),
        }
        .map_err(|_| anyhow::anyhow!("encrypt VMess body"))
    }

    fn encrypt_detached(
        &self,
        nonce: &[u8; 12],
        plaintext: &mut [u8],
    ) -> Result<Option<[u8; AEAD_TAG_LEN]>> {
        match self {
            Self::None => return Ok(None),
            Self::Aes(cipher) => {
                cipher.encrypt_in_place_detached(AesNonce::from_slice(nonce), &[], plaintext)
            }
            Self::ChaCha(cipher) => {
                cipher.encrypt_in_place_detached(ChaChaNonce::from_slice(nonce), &[], plaintext)
            }
        }
        .map(|tag| Some(tag.into()))
        .map_err(|_| anyhow::anyhow!("encrypt VMess body"))
    }

    fn decrypt_detached(&self, nonce: &[u8; 12], ciphertext: &mut [u8], tag: &[u8]) -> Result<()> {
        match self {
            Self::None => return Ok(()),
            Self::Aes(cipher) => cipher.decrypt_in_place_detached(
                AesNonce::from_slice(nonce),
                &[],
                ciphertext,
                tag.into(),
            ),
            Self::ChaCha(cipher) => cipher.decrypt_in_place_detached(
                ChaChaNonce::from_slice(nonce),
                &[],
                ciphertext,
                tag.into(),
            ),
        }
        .map_err(|_| anyhow::anyhow!("decrypt VMess body"))
    }

    fn decrypt_in_place(&self, nonce: &[u8; 12], ciphertext: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::None => return Ok(()),
            Self::Aes(cipher) => {
                cipher.decrypt_in_place(AesNonce::from_slice(nonce), &[], ciphertext)
            }
            Self::ChaCha(cipher) => {
                cipher.decrypt_in_place(ChaChaNonce::from_slice(nonce), &[], ciphertext)
            }
        }
        .map_err(|_| anyhow::anyhow!("decrypt VMess body"))
    }
}

#[derive(Debug, Clone, Default)]
struct Shake128 {
    state: [u64; 25],
    absorb_pos: usize,
    squeeze_pos: usize,
    finalized: bool,
}

impl Shake128 {
    const RATE: usize = 168;

    fn absorb(&mut self, data: &[u8]) {
        // Internal invariant (only the constructor absorbs);
        // never panic a connection task over it.
        if self.finalized {
            return;
        }
        for &byte in data {
            self.xor_byte(self.absorb_pos, byte);
            self.absorb_pos += 1;
            if self.absorb_pos == Self::RATE {
                keccakf(&mut self.state);
                self.absorb_pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        if self.finalized {
            return;
        }
        self.xor_byte(self.absorb_pos, 0x1f);
        self.xor_byte(Self::RATE - 1, 0x80);
        keccakf(&mut self.state);
        self.squeeze_pos = 0;
        self.finalized = true;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        if !self.finalized {
            self.finalize();
        }
        for byte in out {
            if self.squeeze_pos == Self::RATE {
                keccakf(&mut self.state);
                self.squeeze_pos = 0;
            }
            *byte = self.byte_at(self.squeeze_pos);
            self.squeeze_pos += 1;
        }
    }

    fn next_u16(&mut self) -> u16 {
        let mut buf = [0u8; 2];
        self.squeeze(&mut buf);
        u16::from_be_bytes(buf)
    }

    fn next_padding_len(&mut self) -> usize {
        (self.next_u16() as usize) % MAX_PADDING_LEN
    }

    fn xor_byte(&mut self, pos: usize, byte: u8) {
        let lane = pos / 8;
        let shift = (pos % 8) * 8;
        self.state[lane] ^= (byte as u64) << shift;
    }

    fn byte_at(&self, pos: usize) -> u8 {
        let lane = pos / 8;
        let shift = (pos % 8) * 8;
        ((self.state[lane] >> shift) & 0xff) as u8
    }
}

fn keccakf(state: &mut [u64; 25]) {
    for round_constant in KECCAKF_ROUND_CONSTANTS {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= d[x];
            }
        }

        let mut current = state[1];
        for index in 0..24 {
            let target = KECCAKF_PERMUTATION[index];
            let tmp = state[target];
            state[target] = current.rotate_left(KECCAKF_ROTATION[index]);
            current = tmp;
        }

        for y in 0..5 {
            let row = [
                state[5 * y],
                state[5 * y + 1],
                state[5 * y + 2],
                state[5 * y + 3],
                state[5 * y + 4],
            ];
            for x in 0..5 {
                state[5 * y + x] = row[x] ^ ((!row[(x + 1) % 5]) & row[(x + 2) % 5]);
            }
        }

        state[0] ^= round_constant;
    }
}

fn response_body_key(request_body_key: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::digest(request_body_key);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn response_body_iv(request_body_iv: &[u8; 16]) -> [u8; 16] {
    let digest = Sha256::digest(request_body_iv);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn generate_chunk_nonce(base: &[u8], counter: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&base[..12]);
    nonce[..2].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn generate_chacha20_poly1305_key(value: &[u8]) -> [u8; CHACHA_KEY_LEN] {
    let first = Md5::digest(value);
    let second = Md5::digest(first);
    let mut out = [0u8; CHACHA_KEY_LEN];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn kdf16(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 16] {
    let full = kdf(key, salt, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn kdf(key: &[u8], salt: &str, path: &[&[u8]]) -> [u8; 32] {
    let mut levels = Vec::with_capacity(2 + path.len());
    levels.push(VMESS_AEAD_KDF_SALT);
    levels.push(salt.as_bytes());
    levels.extend_from_slice(path);
    nested_hmac_hash(&levels, key)
}

fn nested_hmac_hash(levels: &[&[u8]], data: &[u8]) -> [u8; 32] {
    if let Some((last, rest)) = levels.split_last() {
        hmac_with_custom_hash(last, data, |input| {
            if rest.is_empty() {
                sha256_hash(input)
            } else {
                nested_hmac_hash(rest, input)
            }
        })
    } else {
        sha256_hash(data)
    }
}

fn hmac_with_custom_hash<F>(key: &[u8], data: &[u8], hash_fn: F) -> [u8; 32]
where
    F: Fn(&[u8]) -> [u8; 32],
{
    let mut key_block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        key_block[..32].copy_from_slice(&hash_fn(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut opad = [0x5cu8; HMAC_BLOCK_SIZE];
    for index in 0..HMAC_BLOCK_SIZE {
        ipad[index] ^= key_block[index];
        opad[index] ^= key_block[index];
    }
    let mut inner = Vec::with_capacity(HMAC_BLOCK_SIZE + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = hash_fn(&inner);
    let mut outer = Vec::with_capacity(HMAC_BLOCK_SIZE + inner_hash.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    hash_fn(&outer)
}

fn sha256_hash(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests;
