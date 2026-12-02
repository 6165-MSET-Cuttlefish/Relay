#!/usr/bin/env python3
"""Runs relay-dash-fanout.py against a stand-in hub: python3 tests/dash-fanout-test.py"""
import asyncio
import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import sys

path = pathlib.Path(__file__).resolve().parent.parent / "bridge" / "relay-dash-fanout.py"
spec = importlib.util.spec_from_file_location("fanout", path)
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
f.log = lambda text: None


class Hub:
    """Counts connections and what each receives; sends config and an OpMode list on connect, like the dashboard."""

    def __init__(self):
        self.connections = 0
        self.open = []
        self.received = []

    async def serve(self, reader, writer):
        _, headers = await f.read_http_head(reader)
        accept = base64.b64encode(hashlib.sha1(headers["sec-websocket-key"].encode() + f.GUID).digest())
        writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        self.connections += 1
        self.open.append(writer)
        self.send(writer, {"configRoot": {"big": "x" * 70000}, "type": "RECEIVE_CONFIG"})
        self.send(writer, {"opModeInfoList": ["Tele"], "type": "RECEIVE_OP_MODE_LIST"})
        while True:
            message = await f.read_message(reader)
            if message is None or message[0] == f.OP_CLOSE:
                break
            kind = json.loads(message[1])["type"]
            self.received.append(kind)
            if kind == "GET_ROBOT_STATUS":
                self.send(writer, {"status": {"n": len(self.received)}, "type": "RECEIVE_ROBOT_STATUS"})
        self.open.remove(writer)
        writer.close()

    @staticmethod
    def send(writer, obj):
        writer.write(f.frame(f.OP_TEXT, json.dumps(obj).encode()))

    def broadcast(self, obj):
        for writer in self.open:
            self.send(writer, obj)


class Tab:
    async def connect(self, port):
        self.reader, self.writer = await asyncio.open_connection("127.0.0.1", port)
        key = base64.b64encode(os.urandom(16))
        self.writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n"
                          b"Sec-WebSocket-Key: " + key + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        status, _ = await f.read_http_head(self.reader)
        assert " 101" in status, status
        self.got = []
        self.task = asyncio.ensure_future(self.pump())
        return self

    async def pump(self):
        while True:
            message = await f.read_message(self.reader)
            if message is None or message[0] == f.OP_CLOSE:
                self.got.append({"type": "CLOSED"})
                return
            self.got.append(json.loads(message[1]))

    def send(self, obj):
        self.writer.write(f.frame(f.OP_TEXT, json.dumps(obj).encode(), mask=True))

    def kinds(self):
        return [m["type"] for m in self.got]


async def settle():
    await asyncio.sleep(0.15)


async def main():
    hub = Hub()
    hub_server = await asyncio.start_server(hub.serve, "127.0.0.1", 0)
    hub_port = hub_server.sockets[0].getsockname()[1]
    fan = f.Fanout("127.0.0.1", hub_port)
    server = await asyncio.start_server(fan.serve, "127.0.0.1", 0, limit=1 << 20)
    port = server.sockets[0].getsockname()[1]

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET /relay-health HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"relay-dash ok" in await reader.read(), "health"
    assert hub.connections == 0, "the health check must not reach the hub"

    a = await Tab().connect(port)
    await settle()
    assert hub.connections == 1
    assert a.kinds() == ["RECEIVE_CONFIG", "RECEIVE_OP_MODE_LIST"], a.kinds()
    assert len(a.got[0]["configRoot"]["big"]) == 70000, "a message over 64 KiB arrives whole"

    b = await Tab().connect(port)
    c = await Tab().connect(port)
    await settle()
    assert hub.connections == 1, "three tabs, one hub connection"
    assert b.kinds() == ["RECEIVE_CONFIG", "RECEIVE_OP_MODE_LIST"], "a late tab gets the config and OpMode list"

    hub.broadcast({"telemetry": [{"data": {"k": "v"}}], "type": "RECEIVE_TELEMETRY"})
    await settle()
    assert all(t.kinds()[-1] == "RECEIVE_TELEMETRY" for t in (a, b, c)), "telemetry reaches every tab"

    for tab in (a, b, c):
        tab.send({"type": "GET_ROBOT_STATUS"})
    await settle()
    assert hub.received.count("GET_ROBOT_STATUS") == 1, "three polls, one reaches the hub"
    assert all("RECEIVE_ROBOT_STATUS" in t.kinds() for t in (a, b, c)), "every tab gets a status"

    b.send({"type": "INIT_OP_MODE", "opModeName": "Tele"})
    b.send({"configDiff": {"type": "custom"}, "type": "SAVE_CONFIG"})
    await settle()
    assert hub.received[-2:] == ["INIT_OP_MODE", "SAVE_CONFIG"], hub.received

    a.send({"type": "START_LOGCAT_CAPTURE"})
    b.send({"type": "START_LOGCAT_CAPTURE"})
    await settle()
    a.send({"type": "STOP_LOGCAT_CAPTURE"})
    await settle()
    assert hub.received.count("START_LOGCAT_CAPTURE") == 1 and "STOP_LOGCAT_CAPTURE" not in hub.received
    b.writer.close()
    await settle()
    assert hub.received[-1] == "STOP_LOGCAT_CAPTURE", "the capture stops when its last viewer leaves"

    a.writer.close()
    c.writer.close()
    await settle()
    assert not hub.open, "no viewers, no hub connection"

    d = await Tab().connect(port)
    await settle()
    assert hub.connections == 2
    hub.open[0].close()
    await settle()
    assert d.kinds()[-1] == "CLOSED", "a lost hub closes the viewers"

    hub_server.close()
    await hub_server.wait_closed()
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                 b"Sec-WebSocket-Key: " + base64.b64encode(os.urandom(16)) + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
    assert b" 503 " in await reader.read(), "hub off: refused, so the tab retries"

    for payload, kind in ((b'{"a":{"type":"fill"},"type":"RECEIVE_TELEMETRY"}', "RECEIVE_TELEMETRY"),
                          (b'{"type":"GET_ROBOT_STATUS"}', "GET_ROBOT_STATUS"),
                          (b'{"type":"SAVE_CONFIG","configDiff":{"type":"custom"}}', "SAVE_CONFIG")):
        assert f.message_type(payload) == kind, (payload, f.message_type(payload))
    for size in (0, 1, 125, 126, 65535, 65536, 200001):
        data = os.urandom(size)
        assert f.xor(f.xor(data, b"\x01\x02\x03\x04"), b"\x01\x02\x03\x04") == data
    print("ok")


asyncio.run(asyncio.wait_for(main(), 30))
