#!/usr/bin/env python3
"""relay-dash-fanout: one FTC Dashboard connection to the Control Hub, shared by every viewer.

Without it each dashboard tab opens its own websocket to the hub (through the
bridge's SSH forward), and the hub sends every telemetry packet once per tab
over its own Wi-Fi - the same radio the Driver Station's gamepads use. A slow
viewer (a laptop on a poor internet link) also makes the hub queue data for it.

This runs on the bridge. Viewers connect here; it holds ONE websocket to the
hub while at least one viewer is connected, reads it as fast as the hub sends,
and copies each message to every viewer. The hub's Wi-Fi carries one copy
however many tabs are open, and a slow viewer only delays itself.

Standard library only, so the bridge needs nothing installed.

  - hub -> viewers: every message is copied to all. The newest config, config
    baseline, OpMode list, hardware config list and robot status are kept and
    replayed to a viewer that joins later (the hub sends them once, on connect).
  - viewers -> hub: forwarded as they are, except
      GET_ROBOT_STATUS (each tab polls once a second, and each poll makes the
        hub read every hub's voltage): at most one per STATUS_EVERY_S reaches
        the hub; the others are answered from the newest status.
      START/STOP_LOGCAT_CAPTURE: the hub tracks captures per connection, so the
        one shared connection captures while any viewer wants it.
  - hub connection lost: every viewer is closed, and each reconnects by itself
    (the dashboard retries once a second), as it would talking to the hub.
  - GET /relay-health answers "relay-dash ok" without touching the hub, for the
    installer's check that connections really arrive here.
"""

import argparse
import asyncio
import base64
import hashlib
import os
import re
import socket
import struct
import sys
import time

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA
MAX_MESSAGE = 64 * 1024 * 1024
STATUS_EVERY_S = 0.9
# A viewer this far behind stops getting telemetry and camera frames until it catches up.
SLOW_VIEWER_BYTES = 4 * 1024 * 1024
DROPPABLE = ("RECEIVE_TELEMETRY", "RECEIVE_IMAGE")
REPLAYED = ("RECEIVE_CONFIG", "RECEIVE_CONFIG_BASELINE", "RECEIVE_OP_MODE_LIST",
            "RECEIVE_HARDWARE_CONFIG_LIST", "RECEIVE_ROBOT_STATUS")
TYPE_AT_END = re.compile(rb'"type"\s*:\s*"([A-Z_]+)"\s*}\s*$')
TYPE_AT_START = re.compile(rb'^\s*{\s*"type"\s*:\s*"([A-Z_]+)"')
TYPE_ANYWHERE = re.compile(rb'"type"\s*:\s*"((?:GET|RECEIVE|SAVE|INIT|START|STOP|SET|WRITE|DELETE)_[A-Z_]+)"')


def log(text):
    print(time.strftime("[%Y-%m-%d %H:%M:%S]"), "[dash-fanout]", text, flush=True)


def message_type(payload):
    """The dashboard message's type, read without parsing megabytes of telemetry."""
    tail = payload[-96:]
    found = TYPE_AT_END.search(tail) or TYPE_AT_START.search(payload[:96])
    if found:
        return found.group(1).decode()
    found = None
    for found in TYPE_ANYWHERE.finditer(payload):
        pass
    return found.group(1).decode() if found else ""


def frame(opcode, payload, mask=False):
    head = bytearray([0x80 | opcode])
    size = len(payload)
    bit = 0x80 if mask else 0
    if size < 126:
        head.append(bit | size)
    elif size < 65536:
        head.append(bit | 126)
        head += struct.pack("!H", size)
    else:
        head.append(bit | 127)
        head += struct.pack("!Q", size)
    if not mask:
        return bytes(head) + payload
    key = os.urandom(4)
    return bytes(head) + key + xor(payload, key)


def xor(payload, key):
    if not payload:
        return payload
    size = len(payload)
    repeated = (key * (size // 4 + 1))[:size]
    return (int.from_bytes(payload, "big") ^ int.from_bytes(repeated, "big")).to_bytes(size, "big")


async def read_message(reader):
    """(opcode, payload) of the next whole message or control frame; None at end of stream."""
    parts, first = [], None
    total = 0
    while True:
        try:
            head = await reader.readexactly(2)
            opcode, size = head[0] & 0x0F, head[1] & 0x7F
            final, masked = bool(head[0] & 0x80), bool(head[1] & 0x80)
            if size == 126:
                size = struct.unpack("!H", await reader.readexactly(2))[0]
            elif size == 127:
                size = struct.unpack("!Q", await reader.readexactly(8))[0]
            total += size
            if total > MAX_MESSAGE:
                return None
            key = await reader.readexactly(4) if masked else None
            payload = await reader.readexactly(size) if size else b""
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            return None
        if key:
            payload = xor(payload, key)
        if opcode >= 0x8:
            return opcode, payload
        if first is None:
            first = opcode
        parts.append(payload)
        if final:
            return first, parts[0] if len(parts) == 1 else b"".join(parts)


async def read_http_head(reader):
    try:
        raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 10)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError, OSError):
        return None, {}
    lines = raw.decode("latin-1").split("\r\n")
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return lines[0], headers


def is_local(address):
    """Whether a peer address is one of this host's own, which is all the SSH forwards ever arrive from."""
    if address.startswith("127.") or address == "::1":
        return True
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.bind((address, 0))
        return True
    except OSError:
        return False
    finally:
        probe.close()


class Viewer:
    def __init__(self, writer, name):
        self.writer = writer
        self.name = name
        self.capturing = False
        self.dropped = 0

    def behind(self):
        return self.writer.transport.get_write_buffer_size()

    def send(self, data):
        if not self.writer.is_closing():
            self.writer.write(data)

    def close(self):
        if not self.writer.is_closing():
            try:
                self.writer.write(frame(OP_CLOSE, b""))
            except (ConnectionError, OSError):
                pass
            self.writer.close()


class Fanout:
    def __init__(self, hub_host, hub_port):
        self.hub_host, self.hub_port = hub_host, hub_port
        self.viewers = set()
        self.hub_writer = None
        self.hub_task = None
        self.opening = None
        self.replay = {}
        self.last_status_sent = 0.0
        self.capturing = False
        self.asked_config = False
        self.frames = 0
        self.bytes = 0

    # --- the hub's side -----------------------------------------------------------------

    async def ensure_hub(self):
        if self.hub_writer is not None:
            return True
        if self.opening is None:
            self.opening = asyncio.ensure_future(self.open_hub())
        try:
            return await self.opening
        finally:
            self.opening = None

    async def open_hub(self):
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(self.hub_host, self.hub_port), 5)
        except (asyncio.TimeoutError, OSError) as e:
            log(f"hub not reachable: {e or type(e).__name__}")
            return False
        key = base64.b64encode(os.urandom(16))
        writer.write(b"GET / HTTP/1.1\r\nHost: " + f"{self.hub_host}:{self.hub_port}".encode()
                     + b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key
                     + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        status, headers = await read_http_head(reader)
        accept = base64.b64encode(hashlib.sha1(key + GUID).digest()).decode()
        if status is None or " 101" not in status or headers.get("sec-websocket-accept") != accept:
            log(f"hub refused the websocket: {status!r}")
            writer.close()
            return False
        sock = writer.get_extra_info("socket")
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.hub_writer = writer
        self.replay.clear()
        self.asked_config = False
        self.capturing = False
        self.last_status_sent = 0.0
        self.hub_task = asyncio.ensure_future(self.pump_hub(reader, writer))
        log(f"hub connected for {len(self.viewers)} viewer(s)")
        return True

    async def pump_hub(self, reader, writer):
        try:
            while True:
                message = await read_message(reader)
                if message is None:
                    break
                opcode, payload = message
                if opcode == OP_CLOSE:
                    break
                if opcode == OP_PING:
                    writer.write(frame(OP_PONG, payload, mask=True))
                    continue
                if opcode not in (OP_TEXT, OP_BIN):
                    continue
                kind = message_type(payload) if opcode == OP_TEXT else ""
                data = frame(opcode, payload)
                if kind in REPLAYED:
                    self.replay[kind] = data
                self.frames += 1
                self.bytes += len(payload)
                droppable = kind in DROPPABLE
                for viewer in list(self.viewers):
                    if droppable and viewer.behind() > SLOW_VIEWER_BYTES:
                        viewer.dropped += 1
                        continue
                    viewer.send(data)
        finally:
            if self.hub_writer is writer:
                self.drop_hub("hub connection closed")

    def drop_hub(self, why):
        writer, self.hub_writer = self.hub_writer, None
        if writer is not None:
            log(f"{why}; closing {len(self.viewers)} viewer(s) after {self.frames} messages, {self.bytes} bytes")
            writer.close()
        self.frames = self.bytes = 0
        self.replay.clear()
        self.capturing = False
        for viewer in list(self.viewers):
            viewer.close()

    def to_hub(self, payload, opcode=OP_TEXT):
        if self.hub_writer is not None and not self.hub_writer.is_closing():
            self.hub_writer.write(frame(opcode, payload, mask=True))

    def sync_capture(self):
        wanted = any(v.capturing for v in self.viewers)
        if wanted != self.capturing:
            self.capturing = wanted
            self.to_hub(b'{"type":"START_LOGCAT_CAPTURE"}' if wanted else b'{"type":"STOP_LOGCAT_CAPTURE"}')

    # --- a viewer's side ----------------------------------------------------------------

    async def serve(self, reader, writer):
        peer = writer.get_extra_info("peername") or ("?", 0)
        name = f"{peer[0]}:{peer[1]}"
        viewer = None
        try:
            if not is_local(str(peer[0])):
                writer.close()
                return
            request, headers = await read_http_head(reader)
            if request is None:
                return
            if "upgrade" not in headers.get("connection", "").lower() or "sec-websocket-key" not in headers:
                ok = request.split(" ")[1:2] == ["/relay-health"]
                body = b"relay-dash ok\n" if ok else b"relay-dash: a websocket endpoint\n"
                writer.write((b"HTTP/1.1 200 OK" if ok else b"HTTP/1.1 426 Upgrade Required")
                             + b"\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\n\r\n" + body)
                await writer.drain()
                return
            if not await self.ensure_hub():
                writer.write(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                return
            accept = base64.b64encode(hashlib.sha1(headers["sec-websocket-key"].encode() + GUID).digest())
            writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            viewer = Viewer(writer, name)
            for kind in REPLAYED:
                if kind in self.replay:
                    viewer.send(self.replay[kind])
            self.viewers.add(viewer)
            log(f"viewer {name} joined ({len(self.viewers)} now)")
            # The hub sends these only when a connection opens, so a later viewer has to ask.
            if len(self.viewers) > 1 and not self.asked_config:
                if "RECEIVE_CONFIG" not in self.replay:
                    self.asked_config = True
                    self.to_hub(b'{"type":"GET_CONFIG"}')
                if "RECEIVE_CONFIG_BASELINE" not in self.replay:
                    self.asked_config = True
                    self.to_hub(b'{"type":"GET_CONFIG_BASELINE"}')
            while True:
                message = await read_message(reader)
                if message is None:
                    break
                opcode, payload = message
                if opcode == OP_CLOSE:
                    break
                if opcode == OP_PING:
                    viewer.send(frame(OP_PONG, payload))
                    continue
                if opcode not in (OP_TEXT, OP_BIN):
                    continue
                kind = message_type(payload) if opcode == OP_TEXT else ""
                if kind == "GET_ROBOT_STATUS":
                    now = time.monotonic()
                    cached = self.replay.get("RECEIVE_ROBOT_STATUS")
                    if now - self.last_status_sent >= STATUS_EVERY_S:
                        self.last_status_sent = now
                        self.to_hub(payload)
                    elif cached is not None:
                        viewer.send(cached)
                    # else: the answer to the poll already on its way goes to every viewer.
                elif kind == "START_LOGCAT_CAPTURE":
                    viewer.capturing = True
                    self.sync_capture()
                elif kind == "STOP_LOGCAT_CAPTURE":
                    viewer.capturing = False
                    self.sync_capture()
                else:
                    self.to_hub(payload, opcode)
        except (ConnectionError, OSError):
            pass
        finally:
            if viewer is not None:
                self.viewers.discard(viewer)
                self.sync_capture()
                log(f"viewer {name} left ({len(self.viewers)} now"
                    + (f", {viewer.dropped} messages skipped while it was behind)" if viewer.dropped else ")"))
                if not self.viewers and self.hub_writer is not None:
                    writer_, self.hub_writer = self.hub_writer, None
                    log(f"no viewers; hub connection closed after {self.frames} messages, {self.bytes} bytes")
                    self.frames = self.bytes = 0
                    self.replay.clear()
                    self.capturing = False
                    try:
                        writer_.write(frame(OP_CLOSE, b"", mask=True))
                    except (ConnectionError, OSError):
                        pass
                    writer_.close()
            if not writer.is_closing():
                writer.close()


async def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--listen", default="0.0.0.0", help="address to listen on (peers must still be this host)")
    parser.add_argument("--port", type=int, default=18000)
    parser.add_argument("--hub", required=True, help="the Control Hub's address")
    parser.add_argument("--hub-port", type=int, default=8000)
    args = parser.parse_args()
    fanout = Fanout(args.hub, args.hub_port)
    server = await asyncio.start_server(fanout.serve, args.listen, args.port, limit=1 << 20)
    log(f"listening on {args.listen}:{args.port}, hub {args.hub}:{args.hub_port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
