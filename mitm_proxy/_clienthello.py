"""TLS ClientHello capture and parsing for the browser-agnostic proxy.

The MITM sends ``200 Connection Established`` to the browser and then pauses
reading, so the browser's TLS ClientHello stays in the kernel receive buffer.
This module peeks those bytes without consuming them, parses the standard
TLS fields needed by the sidecar (PSK/early-data state, SNI, ALPN, cipher and
extension lists), and reconstructs a single TLS record suitable for uTLS'
``Fingerprinter.RawClientHello``.

Nothing here is browser-specific: Chrome, Firefox, and anything else that
speaks TLS are handled by the captured bytes.
"""

from __future__ import annotations

import asyncio
import logging
import select
import socket
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from ._io import ManagedConnection

logger = logging.getLogger(__name__)

TLS_RECORD_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01

EXT_SERVER_NAME = 0x0000
EXT_ALPN = 0x0010
EXT_SESSION_TICKET = 0x0023
EXT_PRE_SHARED_KEY = 0x0029
EXT_EARLY_DATA = 0x002A
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D

TLS13_VERSION = 0x0304


def _is_grease(value: int) -> bool:
    """RFC 8701 GREASE values: 0x0a0a, 0x1a1a, ..., 0xfafa."""
    return (value & 0x0F0F) == 0x0A0A and (value >> 8) == (value & 0xFF)


def _u8(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 1 > len(data):
        raise ValueError("truncated u8")
    return data[offset], offset + 1


def _u16(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 2 > len(data):
        raise ValueError("truncated u16")
    return int.from_bytes(data[offset:offset + 2], "big"), offset + 2


def _u24(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 3 > len(data):
        raise ValueError("truncated u24")
    return int.from_bytes(data[offset:offset + 3], "big"), offset + 3


@dataclass(slots=True)
class ClientHelloInfo:
    """Parsed, browser-independent view of a TLS ClientHello."""

    raw: bytes
    legacy_version: int
    supported_version: Optional[int]
    session_id_len: int
    cipher_suites: tuple[int, ...]
    extensions: tuple[int, ...]
    sni: Optional[str]
    alpn: tuple[str, ...]
    has_psk: bool
    has_early_data: bool
    has_psk_modes: bool
    has_session_ticket: bool

    @property
    def resumed(self) -> bool:
        """Whether this hello is attempting TLS session resumption.

        For TLS 1.3 this is the ``pre_shared_key`` extension.  For TLS 1.2,
        a non-empty session ID or session ticket extension indicates the
        client is offering a resumable session.  TLS 1.3 also sends a legacy
        session ID on fresh connections, so it is not used there.
        """
        if self.supported_version is not None and self.supported_version >= TLS13_VERSION:
            return self.has_psk
        return self.session_id_len > 0 or self.has_session_ticket

    @property
    def wants_early_data(self) -> bool:
        return self.has_early_data


def _parse_sni(data: bytes) -> Optional[str]:
    try:
        # ServerNameList length
        list_len, off = _u16(data, 0)
        end = min(off + list_len, len(data))
        while off + 3 <= end:
            name_type, off = _u8(data, off)
            name_len, off = _u16(data, off)
            name = data[off:off + name_len]
            off += name_len
            if name_type == 0:
                # SNI is an ASCII hostname.  The idna codec does not accept
                # errors="replace", so decode as ASCII and leave any invalid
                # bytes visible rather than dropping the whole value.
                return name.decode("ascii", errors="replace")
    except (ValueError, UnicodeError):
        return None
    return None


def _parse_alpn(data: bytes) -> tuple[str, ...]:
    result: list[str] = []
    try:
        list_len, off = _u16(data, 0)
        end = min(off + list_len, len(data))
        while off + 1 <= end:
            item_len, off = _u8(data, off)
            item = data[off:off + item_len]
            off += item_len
            if item:
                result.append(item.decode("ascii", errors="replace"))
    except ValueError:
        pass
    return tuple(result)


def _parse_supported_versions(data: bytes) -> Optional[int]:
    try:
        list_len, off = _u8(data, 0)
        end = min(off + list_len, len(data))
        best = None
        while off + 2 <= end:
            version, off = _u16(data, off)
            if _is_grease(version):
                continue
            if best is None or version > best:
                best = version
        return best
    except ValueError:
        return None


def parse_client_hello(raw: bytes) -> ClientHelloInfo:
    """Parse a single reconstructed TLS record containing a ClientHello."""
    if len(raw) < 5:
        raise ValueError("ClientHello record is too short")
    if raw[0] != TLS_RECORD_HANDSHAKE:
        raise ValueError(f"not a handshake record: 0x{raw[0]:02x}")

    record_len = int.from_bytes(raw[3:5], "big")
    record = raw[5:5 + record_len]
    if len(record) < record_len:
        raise ValueError("truncated TLS record")

    if not record or record[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        raise ValueError("not a ClientHello handshake")

    handshake_len, offset = _u24(record, 1)
    body = record[4:4 + handshake_len]
    if len(body) < handshake_len:
        raise ValueError("truncated ClientHello body")

    legacy_version, offset = _u16(body, 0)
    offset += 32  # random

    session_id_len, offset = _u8(body, offset)
    offset += session_id_len

    cipher_len, offset = _u16(body, offset)
    cipher_bytes = body[offset:offset + cipher_len]
    if len(cipher_bytes) < cipher_len:
        raise ValueError("truncated cipher suite list")
    offset += cipher_len
    cipher_suites = tuple(
        int.from_bytes(cipher_bytes[i:i + 2], "big")
        for i in range(0, cipher_len, 2)
    )

    comp_len, offset = _u8(body, offset)
    offset += comp_len

    extensions: list[int] = []
    sni: Optional[str] = None
    alpn: tuple[str, ...] = ()
    supported_version: Optional[int] = None
    has_psk = False
    has_early_data = False
    has_psk_modes = False
    has_session_ticket = False

    if offset < len(body):
        ext_total, offset = _u16(body, offset)
        ext_end = min(offset + ext_total, len(body))
        while offset + 4 <= ext_end:
            ext_type, offset = _u16(body, offset)
            ext_len, offset = _u16(body, offset)
            ext_data = body[offset:offset + ext_len]
            offset += ext_len
            if len(ext_data) < ext_len:
                raise ValueError("truncated extension")
            extensions.append(ext_type)

            if ext_type == EXT_SERVER_NAME:
                sni = _parse_sni(ext_data)
            elif ext_type == EXT_ALPN:
                alpn = _parse_alpn(ext_data)
            elif ext_type == EXT_SUPPORTED_VERSIONS:
                supported_version = _parse_supported_versions(ext_data)
            elif ext_type == EXT_PRE_SHARED_KEY:
                has_psk = True
            elif ext_type == EXT_EARLY_DATA:
                has_early_data = True
            elif ext_type == EXT_PSK_KEY_EXCHANGE_MODES:
                has_psk_modes = True
            elif ext_type == EXT_SESSION_TICKET:
                has_session_ticket = True

    return ClientHelloInfo(
        raw=raw,
        legacy_version=legacy_version,
        supported_version=supported_version,
        session_id_len=session_id_len,
        cipher_suites=cipher_suites,
        extensions=tuple(extensions),
        sni=sni,
        alpn=alpn,
        has_psk=has_psk,
        has_early_data=has_early_data,
        has_psk_modes=has_psk_modes,
        has_session_ticket=has_session_ticket,
    )


async def _peek_at_least(
    sock: socket.socket,
    loop: asyncio.AbstractEventLoop,
    deadline: float,
    size: int,
) -> bytes:
    """Peek at least *size* bytes without consuming them."""
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError("timed out waiting for TLS ClientHello")

        def _peek() -> Optional[bytes]:
            try:
                readable, _, _ = select.select([sock], [], [], remaining)
            except (OSError, ValueError):
                return None
            if not readable:
                return None
            try:
                return sock.recv(max(size, 65535), socket.MSG_PEEK)
            except (BlockingIOError, InterruptedError):
                return b""

        data = await loop.run_in_executor(None, _peek)
        if data is None:
            raise asyncio.TimeoutError("timed out waiting for TLS ClientHello")
        if len(data) >= size:
            return data
        # The socket is readable but has not delivered the full record yet.
        await asyncio.sleep(0.001)


async def peek_client_hello(
    client_io: ManagedConnection,
    timeout: float = 5.0,
) -> Optional[ClientHelloInfo]:
    """Peek the browser's TLS ClientHello from a paused proxy connection.

    ``client_io`` is the proxy's ``ManagedConnection``.  The bytes are left
    in the kernel buffer for the subsequent browser-side TLS handshake.

    Returns ``None`` when the socket cannot be peeked or no ClientHello
    arrives; the caller can fall back to the sidecar's configured default.
    """
    transport = getattr(getattr(client_io, "writer", None), "transport", None)
    if transport is None:
        return None
    sock = transport.get_extra_info("socket")
    if sock is None:
        return None

    # asyncio exposes a TransportSocket wrapper, not a raw socket.  It has
    # fileno()/dup() but no recv(), so duplicate the descriptor for the
    # non-consuming MSG_PEEK.  A dup() shares the same socket receive queue:
    # peeking through it does not consume bytes from the transport.
    peek_sock = sock
    duplicated = False
    if not hasattr(peek_sock, "recv"):
        dup = getattr(peek_sock, "dup", None)
        if dup is None:
            logger.debug("transport socket has no recv()/dup(); cannot capture ClientHello")
            return None
        try:
            peek_sock = dup()
            peek_sock.setblocking(False)
            duplicated = True
        except OSError as e:
            logger.debug("could not duplicate transport socket: %s", e)
            return None

    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout

    try:
        data = await _peek_at_least(peek_sock, loop, deadline, 5)
        if data[0] != TLS_RECORD_HANDSHAKE:
            logger.debug("first TLS record is not a handshake: 0x%02x", data[0])
            return None

        handshake = bytearray()
        offset = 0
        record_version = data[1:3]
        while True:
            need = offset + 5
            if len(data) < need:
                data = await _peek_at_least(peek_sock, loop, deadline, need)
            if data[offset] != TLS_RECORD_HANDSHAKE:
                logger.debug("TLS record %d is not a handshake", offset)
                return None
            record_len = int.from_bytes(data[offset + 3:offset + 5], "big")
            record_end = offset + 5 + record_len
            if len(data) < record_end:
                data = await _peek_at_least(peek_sock, loop, deadline, record_end)

            handshake.extend(data[offset + 5:record_end])
            offset = record_end

            if len(handshake) >= 4:
                handshake_len = int.from_bytes(handshake[1:4], "big")
                if len(handshake) >= 4 + handshake_len:
                    del handshake[4 + handshake_len:]
                    break

        # A ClientHello can be split across several TLS records.  uTLS'
        # Fingerprinter expects one record containing the complete handshake,
        # so collapse the handshake bytes into a single record header.  The
        # original record version is preserved; the handshake header/body are
        # unchanged, which is what the fingerprint is derived from.
        reconstructed = (
            bytes([TLS_RECORD_HANDSHAKE])
            + record_version
            + len(handshake).to_bytes(2, "big")
            + bytes(handshake)
        )
        return parse_client_hello(reconstructed)
    except asyncio.TimeoutError:
        logger.debug("no TLS ClientHello within %.1fs", timeout)
        return None
    except Exception as e:
        logger.warning("could not capture TLS ClientHello: %s: %s", type(e).__name__, e)
        return None
    finally:
        if duplicated:
            try:
                peek_sock.close()
            except OSError:
                pass
