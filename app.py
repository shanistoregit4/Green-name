#!/usr/bin/env python3
"""
Craftland (mode 53) UDP bot - join a Craftland match and play it through.
Built from the user's own 2026-11-30 capture (2 matches, map
#FREEFIREEA81C181CADCFB0F36EB3009B8ACD226J168, room "shani").
Replaces the Nov 16-17 craftland_bot.py / craftland_join.py.

v5 (2026-11-30): TEST version that replays the CURRENT session blob
from the NEW capture (session 2, account B 19294583829): the f11
ticket (737B) in the 0x0e search, the 0x28 pre-search (6728B), and
the 486B session-blob frame (op 0x03, right after AUTH). The 448
device hash / login ticks are updated to the new capture's values.
This tests whether the blob gates the UDP join. A captured blob may
be rejected as stale; if the join still fails, the blob is either
not the gate or not reusable.

v6 (2026-11-30): same packets as v5 (S2 f11 ticket, 486B blob, S2
0x28, new 448 hash/ticks - NOT reverted). Two diagnostics only:
  1. Console log file: every log() line is ALSO appended to
     craftland_udp_console.log (same folder as this script), flushed
     after each write so it survives Ctrl+C. Send BOTH log files
     after a run (console + craftland_udp_packets.log).
  2. Match detection: EVERY 0x0e frame received while waiting for
     the match is now logged (f4, length, parse result, head bytes),
     so a match reply that arrives but is not detected is visible
     instead of silently dropped. The wait loop already reads BOTH
     lobby channels (39699 and 39801) while waiting.

v9 (2026-11-30): THE root-cause fix, proven byte-for-byte vs the fresh
proxy capture. Short UDP packets dropped the WRONG header field: the
bot dropped plen and kept order, but the real game drops order and
keeps plen, so every short packet (hello-ack, PING, ACK, 2001, 2000
echo) had its two 2-byte values swapped and the server could not parse
the hello-ack (read it as cmd=16) - that is why it kept re-sending
HELLO in all 8 failed runs. Also in v9: ACK body is the real 5B form
(0000 + highest order + 01), the 448 template byte at offset 237 is
0x00 (was 0x09), f11 is back to the captured S2 ticket (search ~1491B
again), and the bot-only 0x0e heartbeat is removed.

Flow (one account):
  1. Ask for UID + password + map code (interactive, after it runs).
  2. Token grant (V2) -> MajorLogin (loginbp) -> GetLoginData (clientbp).
  3. Lobby TCP (39699 + 39801): AUTH, 486B session blob, 0x1d client-info,
     0x28 pre-search (best-effort, see note), 0x0e match-start (map code)
     -> match reply.
  4. UDP join: HELLO, 3043 x2, 448 info. No 447 in Craftland.
  5. In-match loop: 2001 player-state, ping, ACK, 2000 echo.
     Post-info (1364/1079/1026/...) is SESSION-KEY encrypted and is
     SKIPPED - the bot cannot build it without the session key, and the
     BR UDP bot proved a match can be played without it.
  6. Match end: 103 is session-key encrypted and invisible to the bot,
     so the match ends on the ping-only/idle rule (no non-ping match
     traffic for 30s after 60s in-match), then clean close.

What is NOT included: EXP/glory credit (the server awards it only for
a fully valid match - the goal here is to join and play, like the
earlier BR UDP bot), post-info session-key packets, the session key.

Run: python3 craftland_udp.py
It asks for everything after it starts. No command-line arguments.
Needs: requests, pycryptodome (or cryptography, or openssl binary).
"""

import base64
import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------- constants
# Static values, hardcoded per the user's instruction (they do not rotate).
# The client secret and static AES key/IV are injected at build time from
# jwt.py - they are never printed by this script.
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
APP_ID = 100067
URL_TOKEN_GRANT = "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant"
URL_MAJOR_LOGIN = "https://loginbp.ppmainecoonghj.com/MajorLogin"
URL_GET_LOGIN_DATA = "https://clientbp.ppmainecoonghj.com/GetLoginData"
RELEASE_VER = "OB55"
CLIENT_VERSION = "1.132.21"        # from the 2026-11-30 capture (JWT + 0x1d)
CLIENT_VERSION_CODE = "2019121229"  # from the 2026-11-30 capture (JWT)

AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])   # static AES-128 key for HTTP request bodies
AES_IV = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])     # static AES-128 IV for HTTP request bodies

# Pre-search 0x28 on/off. The 2026-11-30 capture proves a fresh 0x28 is
# not needed per match (match 2's search worked with only the one sent
# ~70s earlier), so if the new 6728B template still fails, set this to
# False to skip the 0x28 entirely and see whether the search works
# without it. True = send it once per session before the first search.
SEND_PRESEARCH_28 = True

HEADERS_MSDK = {
    "User-Agent": "GarenaMSDK/4.0.44(SM-G570F;Android 8.0.0;en;GB;app 1.132.21 2019121229;)",
    "Content-Type": "application/json; charset=utf-8",
    "Connection": "keep-alive",
}
HEADERS_GAME = {
    "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-GA": "v1 1",
    "ReleaseVersion": RELEASE_VER,
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": "2018.4.12f1",
}

# MajorLogin capture template (1116B plain, 60 fields). The builder updates
# only fields 3 (fresh local time), 19 (fresh Google|uuid), 22 (open_id),
# 29 (access_token). Field 7 (client version) is patched to 1.132.21 at
# build time. Field 94 (112-char extra_info) is kept as-is.
MAJOR_TEMPLATE_B64 = "GhMyMDI2LTEwLTI3IDE4OjAxOjU4IglmcmVlIGZpcmUoAToIMS4xMzIuMTNCOUFuZHJvaWQgT1MgMTUgLyBBUEktMzUgKEFQM0EuMjQwOTA1LjAxNS5BMi9BMTU1RlhYUzdDWUc0KUoISGFuZGhlbGRSBFpvbmdaBFdJRklg2Qxo7gVyAzQ1MHodQVJNNjQgRlAgQVNJTUQgQUVTIHwgMjIwMCB8IDiAAeg7igEMTWFsaS1HNTcgTUMykgE+T3BlbkdMIEVTIDMuMiB2MS5yMzJwMS0wMWVhYzAuM2QwZjg5MmU3OTBlNDMxOWEyMzU5MTBjZTE1NTlhOGGaAStHb29nbGV8Njk5YTdmNjktZGI5NC00ZDFkLWI3NmUtYWEzZGY2YjFhYjg3ogEOMTUuMjM1LjIyMC4xNDaqAQJlbrIBC19fT1BFTl9JRF9fugEBNMIBCEhhbmRoZWxkygEQc2Ftc3VuZyBTTS1BMTU1RtIBAlBL6gEQX19BQ0NFU1NfVE9LRU5fX/ABAcoCBFpvbmfSAgRXSUZJygMgNzQyOGIyNTNkZWZjMTY0MDE4YzYwNGExZWJiZmViZGbgA6KGDugDyaoB8AOnKoAEyasBiASihg6QBMmrAZgEooYOyAQC0gRaL2RhdGEvYXBwL35+VURRc1dDU1BpNlJ1TEhFaUs5d0VpQT09L2NvbS5kdHMuZnJlZWZpcmV0aC10VVo1bExRd0xRbFRhNEcwUE9UVnVBPT0vbGliL2FybTY04AQB6gR6YjhlMGNkNWUyOTVlZWU0MmY1ODYwZDNjODZlNDgzZGR8L2RhdGEvYXBwL35+VURRc1dDU1BpNlJ1TEhFaUs5d0VpQT09L2NvbS5kdHMuZnJlZWZpcmV0aC10VVo1bExRd0xRbFRhNEcwUE9UVnVBPT0vYmFzZS5hcGvwBAP4BAKKBQI2NJoFCjIwMTkxMjEyMjmoBQOyBQlPcGVuR0xFUzK4Bf8fwAUE4AWbTuoFB2FuZHJvaWTyBXBLcXNIVDJQTjFnd0NOZlVqSGFocU1kTjcyalNHdVU1Q0g3V0t0d3FVL2didERLR3U4SEszMG12dDl5RThWNndTRTM0SW12ZWVxdWJ2VXozWGx3K0daZU1YZzBZNjJGbCtjcE5UeUxIVUpoaFdOTzNt+AXn5AaCBiZ7ImN1cl9yYXRlIjpudWxsLCJzdXBwb3J0X2V0YzIiOmZhbHNlfYgGAZoGATSiBgE0sgYJEAdNFVJUCgFjwAaHxAHIBgHSBooBaHR0cHM6Ly9kbC5icy5mcmVlZmlyZW1vYmlsZS5jb20vbGl2ZS9BQkhvdFVwZGF0ZXMvfGh0dHBzOi8vY29yZS1icy5mcmVlZmlyZW1vYmlsZS5jb20vbGl2ZS9BQkhvdFVwZGF0ZXMvfDlhOWE0OTNkNjQzNDYyNTcwZGM1MDMyMGIyODUzM2Qw2gYSMS4zNmI3NzZlMjU3MGFjZjgy"

# ---------------------------------------------------------------- logging
# Console log file (v6): every log() line is ALSO appended to
# craftland_udp_console.log in the SAME folder as this script, so the
# user can send the whole run after it finishes (or after Ctrl+C).
# The file is opened once (append mode, never overwritten) and flushed
# after every write, so the content survives a kill. If the file
# cannot be opened, a warning is printed once and logging continues
# console-only (never a crash). A lock makes log() safe from the
# 0x1d thread and the main thread at the same time.
CONSOLE_LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "craftland_udp_console.log")
# v11 MULTI-ACCOUNT: each account thread logs to its own files
# (craftland_udp_console_<uid>.log / craftland_udp_packets_<uid>.log).
# The current account UID is held in a thread-local (set at the start
# of run_account); threads spawned by setup_lobby (lobby_ping,
# client_info_loop) set it themselves from info["uid"], because a
# spawned thread does not inherit the parent's thread-local.
# Lines logged with no UID set (main-thread prompts/startup/shutdown)
# go to the plain v10 files with no UID prefix, as before.
_TL = threading.local()
_CONSOLE_LOGS = {}          # log path -> open file object (append, line-buffered)
_CONSOLE_LOG_WARNED = set() # paths already warned about
_LOG_LOCK = threading.Lock()

def _current_uid():
    return getattr(_TL, "uid", None)

def _set_uid(uid):
    _TL.uid = str(uid) if uid else None

def _clear_uid():
    _TL.uid = None

def _script_dir():
    return os.path.dirname(os.path.abspath(__file__))

def _console_log_path_for(uid):
    if uid:
        return os.path.join(_script_dir(), f"craftland_udp_console_{uid}.log")
    return CONSOLE_LOG_PATH

def _packet_log_path_for(uid):
    if uid:
        return os.path.join(_script_dir(), f"craftland_udp_packets_{uid}.log")
    return PACKET_LOG_PATH

def _console_log_open():
    """v12: no files are saved, so this always returns None and log()
    prints to the console only. The dashboard shows the stats and the
    accounts instead of log files."""
    return None

def log(*a):
    uid = _current_uid()
    line = f"[{time.strftime('%H:%M:%S')}]"
    if uid:
        line += f" [{uid}]"
    line += " " + " ".join(str(x) for x in a)
    with _LOG_LOCK:
        print(line, flush=True)
        f = _console_log_open()
        if f is not None:
            try:
                f.write(line + "\n")
                f.flush()
            except Exception:
                pass  # console-log failure must never break the bot

# UDP packet log: every UDP packet sent/received during play_match is
# appended here (direction, length, full hex, timestamp) so the next
# live run can be diagnosed offline even if the console scrolls away.
# Same folder as this script. One header line per run separates runs.
PACKET_LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "craftland_udp_packets.log")

def udp_log(direction, data, note=""):
    """v12: no files are saved, so packet logging is a no-op. The
    dashboard shows the match stats instead of packet log files."""
    return

def udp_log_header(text):
    """v12: no files are saved, so this is a no-op."""
    return

def prompt(text, default=""):
    try:
        v = input(f"{text} [{default}]: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(1)
    return v if v else str(default)

def now_string():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def local_ip():
    """This machine's local IP (the client IP the 448 packet carries)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "10.0.0.2"

# ---------------------------------------------------------------- protobuf (generic, minimal)
def read_varint(buf, i):
    result = 0
    shift = 0
    while True:
        byte = buf[i]
        i += 1
        result |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            break
    return result, i

def encode_varint(n):
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)

def encode_tag(field, wire):
    return encode_varint((field << 3) | wire)

def parse_fields(buf):
    fields = []
    i = 0
    while i < len(buf):
        tag, i = read_varint(buf, i)
        field, wire = tag >> 3, tag & 7
        if wire == 0:
            value, i = read_varint(buf, i)
        elif wire == 2:
            length, i = read_varint(buf, i)
            value = buf[i:i + length]
            i += length
        elif wire == 5:
            value = buf[i:i + 4]
            i += 4
        elif wire == 1:
            value = buf[i:i + 8]
            i += 8
        else:
            break
        fields.append((field, wire, value))
    return fields

def encode_fields(fields):
    out = bytearray()
    for field, wire, value in fields:
        out += encode_tag(field, wire)
        if wire == 0:
            out += encode_varint(value)
        elif wire == 2:
            out += encode_varint(len(value)) + value
        else:
            out += value
    return bytes(out)

def field_map(fields):
    result = {}
    for field, _wire, value in fields:
        result.setdefault(field, []).append(value)
    return result

def set_string_field(fields, number, new_value):
    new_bytes = new_value.encode() if isinstance(new_value, str) else new_value
    for idx, (field, wire, _value) in enumerate(fields):
        if field == number and wire == 2:
            fields[idx] = (field, wire, new_bytes)
            return fields
    for idx, (field, _wire, _value) in enumerate(fields):
        if field > number:
            fields.insert(idx, (number, 2, new_bytes))
            return fields
    fields.append((number, 2, new_bytes))
    return fields

def get_sub(fields, number):
    """Return the parsed field list of a nested (wire-2) field, or None."""
    for field, wire, value in fields:
        if field == number and wire == 2:
            return parse_fields(value)
    return None

def set_sub(fields, number, sub_fields):
    """Replace (or insert) a nested message field with the given field list."""
    raw = encode_fields(sub_fields)
    return set_string_field(fields, number, raw)

# ---------------------------------------------------------------- AES (HTTP bodies + TCP lobby)
def aes_cbc_encrypt(data, key, iv):
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes([pad_len]) * pad_len
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return encryptor.update(padded) + encryptor.finalize()
    except ImportError:
        pass
    try:
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_CBC, iv).encrypt(padded)
    except ImportError:
        pass
    result = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex(), "-nopad"],
        input=padded, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError("No AES backend available: install pycryptodome/cryptography or openssl")
    return result.stdout

def aes_cbc_decrypt(data, key, iv):
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plain = decryptor.update(data) + decryptor.finalize()
    except ImportError:
        try:
            from Crypto.Cipher import AES
            plain = AES.new(key, AES.MODE_CBC, iv).decrypt(data)
        except ImportError:
            result = subprocess.run(
                ["openssl", "enc", "-d", "-aes-128-cbc", "-K", key.hex(),
                 "-iv", iv.hex(), "-nopad"],
                input=data, capture_output=True)
            if result.returncode != 0:
                raise RuntimeError("No AES backend available")
            plain = result.stdout
    # strip PKCS#7 padding; if invalid, return raw (caller decides)
    if plain:
        pad_len = plain[-1]
        if 1 <= pad_len <= 16 and plain[-pad_len:] == bytes([pad_len]) * pad_len:
            return plain[:-pad_len]
    return plain

def game_headers(authorization=None):
    headers = dict(HEADERS_GAME)
    headers["X-GA-SV"] = str(int(time.time()))
    headers["Authorization"] = authorization if authorization else "Bearer "
    return headers

# ---------------------------------------------------------------- login: token grant -> MajorLogin -> GetLoginData
def token_grant(uid, password):
    dev_id = f"02-{uuid.uuid4()}"
    body = {
        "client_id": APP_ID,
        "client_secret": CLIENT_SECRET,
        "client_type": 2,
        "device_id": dev_id,
        "password": password,
        "response_type": "token",
        "uid": int(uid),
    }
    r = requests.post(URL_TOKEN_GRANT, headers=HEADERS_MSDK, json=body,
                      verify=False, timeout=15)
    if r.status_code != 200:
        log(f"Token grant failed HTTP {r.status_code}: {r.text[:200]}")
        return None, None
    gd = r.json().get("data", {})
    access_token = gd.get("access_token")
    open_id = gd.get("open_id")
    if not access_token or not open_id:
        log("Token grant response missing access_token/open_id")
        return None, None
    log(f"Token grant OK (access_token {len(access_token)} chars, open_id {len(str(open_id))} chars)")
    return access_token, open_id

def build_major_login_payload(access_token, open_id, google_uuid):
    template = base64.b64decode(MAJOR_TEMPLATE_B64)
    fields = parse_fields(template)
    fields = set_string_field(fields, 3, now_string())
    fields = set_string_field(fields, 7, CLIENT_VERSION)
    fields = set_string_field(fields, 19, google_uuid)
    fields = set_string_field(fields, 22, str(open_id))
    fields = set_string_field(fields, 29, str(access_token))
    plain = encode_fields(fields)
    return aes_cbc_encrypt(plain, AES_KEY, AES_IV)

def major_login(enc_bytes):
    headers = game_headers()
    r = requests.post(URL_MAJOR_LOGIN, headers=headers, data=enc_bytes,
                      verify=False, timeout=15)
    if r.status_code != 200:
        log(f"MajorLogin failed HTTP {r.status_code}: {r.text[:200]}")
        return None
    return r.content

def parse_major_login_response(raw):
    # 64-byte strip + plain protobuf; scan offsets for fields 1 and 8.
    for offset in [0, 64] + list(range(128)):
        try:
            cand = field_map(parse_fields(raw[offset:]))
        except Exception:
            continue
        if cand.get(1) and cand.get(8):
            def _text(n):
                v = cand.get(n, [b""])[0]
                return v.decode(errors="ignore") if isinstance(v, bytes) else v
            return {
                "account_id": cand.get(1, [0])[0],
                "region": _text(2),
                "token": _text(8),
                "url": _text(10),
                "server_time": cand.get(21, [0])[0],
                "tcp_key": cand.get(22, [b""])[0],
                "tcp_iv": cand.get(23, [b""])[0],
            }
    return None

def get_login_data(enc_login, token):
    try:
        plain = aes_cbc_decrypt(enc_login, AES_KEY, AES_IV)
        fields = parse_fields(plain)
        fields = set_string_field(fields, 3, now_string())
        fields = set_string_field(fields, 99, "0")
        fields = set_string_field(fields, 103, b"")
        fixed = [(103, 0, 1) if f == 103 else (f, w, v) for f, w, v in fields]
        body = aes_cbc_encrypt(encode_fields(fixed), AES_KEY, AES_IV)
    except Exception as e:
        log(f"Could not build GetLoginData payload: {e}")
        return None
    headers = game_headers(authorization=f"Bearer {token}")
    r = requests.post(URL_GET_LOGIN_DATA, headers=headers, data=body,
                      verify=False, timeout=15)
    if r.status_code != 200:
        log(f"GetLoginData failed HTTP {r.status_code}: {r.text[:200]}")
        return None
    return r.content

def parse_login_data_response(raw):
    fields = field_map(parse_fields(raw))
    def _text(n):
        v = fields.get(n, [b""])[0]
        return v.decode(errors="ignore") if isinstance(v, bytes) else v
    return {
        "uid": fields.get(1, [0])[0],
        "ep39699": _text(14),
        "ep39801": _text(32),
    }

def login_account(uid, password):
    """Token grant -> MajorLogin -> GetLoginData. Returns dict or None.
    Never raises: any error returns None so the caller can count it as a
    login failure and retry, instead of the account thread dying silently
    (which left the account "active" on the dashboard but dead, never
    online, never sending a search packet)."""
    try:
        return _login_account_inner(uid, password)
    except Exception as e:
        log(f"Login error for {uid}: {e}")
        return None


def _login_account_inner(uid, password):
    access_token, open_id = token_grant(uid, password)
    if not access_token:
        return None
    enc_login = build_major_login_payload(access_token, open_id, f"Google|{uuid.uuid4()}")
    login_bytes = major_login(enc_login)
    if not login_bytes:
        return None
    proto = parse_major_login_response(login_bytes)
    if not proto or not proto["token"] or not proto["tcp_key"] or not proto["tcp_iv"]:
        log("MajorLogin parse failed (no JWT / TCP key / IV)")
        return None
    log(f"MajorLogin OK account={proto['account_id']} region={proto['region']} "
        f"JWT {len(proto['token'])} chars")
    gld_bytes = get_login_data(enc_login, proto["token"])
    if not gld_bytes:
        return None
    gld = parse_login_data_response(gld_bytes)
    ep1, ep2 = gld["ep39699"], gld["ep39801"]
    if not ep1 or ":" not in ep1:
        log(f"GetLoginData gave no lobby endpoint (got {ep1!r})")
        return None
    log(f"GetLoginData OK lobby 39699={ep1} 39801={ep2}")
    return {
        "uid": uid,
        "account_id": proto["account_id"],
        "token": proto["token"],
        "access_token": access_token,
        "server_time": proto["server_time"],
        "tcp_key": bytes(proto["tcp_key"]),
        "tcp_iv": bytes(proto["tcp_iv"]),
        "ep39699": ep1,
        "ep39801": ep2,
    }

# ============================================================
# TCP LOBBY
# ============================================================
# S->C: opcode(2B) + len(3B BE) + plain protobuf, envelope
#   {f1=uid, f2=opcode, f4=subtype, f5=payload}.
# C->S: opcode(2B: opcode + 0x07) + len(4B BE) + AES-128-CBC ciphertext
#   (TCP key/IV from MajorLogin). NOTE: second byte is 0x07, NOT the
#   old 0x14 from the Nov 16 capture.

def build_auth_packet(uid, server_time, jwt, tcp_key, tcp_iv, port):
    """AUTH, first C->S frame (custom header). Verified byte-for-byte
    against the 2026-11-30 capture (game_log lines 13/28).
    :39699: [0x76][0x07][uid 8B BE][kts 4B][00000000][len 4B][AES 816B]
    :39801: [0x86][0x07][uid 8B BE][kts 4B][len 4B][AES 816B] (no 00000000)
    kts = MajorLogin server time (f21). The 816B AES blob is the
    MajorLogin JWT encrypted with the TCP key/IV (810B + 6B pad)."""
    ct = aes_cbc_encrypt(jwt.encode(), tcp_key, tcp_iv)
    assert len(ct) == 816, f"AUTH ciphertext {len(ct)}B, expected 816B"
    hdr = bytes([0x76 if port == 39699 else 0x86, 0x07])
    hdr += int(uid).to_bytes(8, "big")
    hdr += int(server_time).to_bytes(4, "big")
    if port == 39699:
        hdr += b"\x00\x00\x00\x00"
    hdr += len(ct).to_bytes(4, "big")
    return hdr + ct

# Per-socket leftover bytes from a TCP frame that arrived split across
# two reads. read_tcp_messages keeps a partial frame here so the next read
# completes it instead of throwing it away (the old code used a local
# buffer, so a split match reply was lost and the search timed out).
_TCP_LEFTOVER = {}


def read_tcp_messages(sock, timeout=1.0):
    """Read S->C stream: 2-byte opcode + 3-byte BE length + payload.
    Returns list of (opcode, payload). opcode is the full 2-byte value
    (e.g. 0x0e00, 0x1200). A frame that arrives split is kept in
    _TCP_LEFTOVER and completed on the next call for the same socket."""
    sock.settimeout(timeout)
    buf = _TCP_LEFTOVER.pop(sock, b"")
    msgs = []
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
            while len(buf) >= 5:
                opcode = int.from_bytes(buf[0:2], "big")
                length = int.from_bytes(buf[2:5], "big")
                if len(buf) < 5 + length:
                    break
                msgs.append((opcode, buf[5:5 + length]))
                buf = buf[5 + length:]
    except socket.timeout:
        pass
    finally:
        try:
            sock.settimeout(None)
        except Exception:
            pass
    # Keep a partial frame for the next read (do not throw it away).
    # Safety cap: a leftover over 1MB is garbage, discard it.
    if buf:
        if len(buf) > 1000000:
            buf = b""
        else:
            _TCP_LEFTOVER[sock] = buf
    return msgs

def send_lobby_packet(sock, opcode, plaintext, tcp_key, tcp_iv):
    """C->S lobby packet: [opcode][0x07][00 00][len 2B BE][AES ciphertext]."""
    cipher = aes_cbc_encrypt(plaintext, tcp_key, tcp_iv)
    pkt = bytes([opcode, 0x07, 0x00, 0x00]) + len(cipher).to_bytes(2, "big") + cipher
    sock.sendall(pkt)
    return len(pkt)

def parse_match_reply(payload):
    """Parse an S->C 0e00 envelope. Returns the match dict if this is a
    match reply (f4=16), else None. Fields come from f5 (inner):
    f1 match ID, f2 server IP:port, f3 match key (32 hex), f7 mode (53),
    f19/f52 room code, f20 room name, f42 mask."""
    try:
        outer = field_map(parse_fields(payload))
    except Exception:
        return None
    if outer.get(4, [0])[0] != 16:
        return None
    inner_raw = outer.get(5, [b""])[0]
    if not inner_raw:
        return None
    inner = field_map(parse_fields(inner_raw))
    def txt(f):
        v = inner.get(f, [b""])[0]
        return v.decode(errors="ignore") if isinstance(v, bytes) else str(v)
    ip_port = txt(2)
    key = txt(3)
    if len(key) != 32 or ":" not in ip_port:
        return None
    return {
        "match_id": inner.get(1, [0])[0],
        "ip_port": ip_port,
        "match_key": key,
        "mode": inner.get(7, [0])[0],
        "mask": txt(42),
        "room_code": txt(19),
        "room_name": txt(20),
    }

# ------------------------------------------------------------ 0x1d client-info
# The 0x1d is a periodic client-info / device-attestation report, sent
# every ~5s in the lobby. Two serializations alternate on ONE shared
# counter (+1 per send): the 342B form (326B plaintext, with a vcs/blob
# block) and the 310B form (302B plaintext, model string only).
# Templates below are the 2026-11-30 capture's own plaintexts
# (M1 342B at game_log line 373; 310B at line 733). The bot substitutes
# only same-length values, so no length field ever changes:
#   - UID: 12-byte ASCII field (11 digits + null pad).
#   - inc_id/obf_id: 2-digit counter. Starts at 13 (the capture's first
#     0x1d in the session). ASSUMPTION: the counter is a per-session
#     send counter; the server is assumed to accept a fresh 13-based
#     sequence. If it ever reaches 100 the digits are left as-is and a
#     warning is logged (a normal run sends <30 of them).
#   - 342B form only: the three unix timestamps inside the vcs blob are
#     refreshed (now-11, now-1, now); the vcs hashes are replayed verbatim
#     from the capture (their derivation is unknown - see README).
#   - 342B form only: the 4-byte BE unix time in the tail is refreshed.
ONEDIR_342_HEX = "080112c1020abb0200000001013b01122388000000000000000100000000000000000f75d10001145e00000000000000000001b207000071490000007663733a64663465326264342f65333534346565382c6f623a34612f64632f64632f302f622f313739363030383731302f313739363030383732302f313739363030383732312f312f302f313b6d6f64656c3a534d2d41313535463b7665723a31353b696e635f69643a31333b6f62665f69643a313300000000030000000c31393236373632323538310000000001000000003173746174653a30306130313133372c723a31322f322f352f31392f322f302f302c703a32393830312f33303338362c310000000007000000000000000000000000000000000000000000000063000000000000000100000000000000000707320001840100000000006b0ceb11c3cf1820010210bb02"
ONEDIR_310_HEX = "080112a9020aa30200000001012301122389000000000016000100000000000000000f75d10001145e00000000000000000001b207000071490000002a6d6f64656c3a534d2d41313535463b7665723a31353b696e635f69643a35353b6f62665f69643a353500000000040000000c313932363736323235383100000000010000000021626663323134303033666334656133646262336163616562376565313937363000000000404f553d416e64726f69642c204f3d476f6f676c6520496e632e2c204c3d4d6f756e7461696e20566965772c2053543d43616c69666f726e69612c20433d55530000000007000000000000000000000000000000000000000000000063000000000000000100000000000000000707320001840100000000000000000125eafce0010110a302"

def _splice_1d(template_hex, uid, counter, refresh_times):
    pt = bytearray(bytes.fromhex(template_hex))
    # UID field: marker <03|04> 00 00 00 0c, then 12 bytes ASCII + null
    # pad. (342B form uses 03, 310B form uses 04 - same field, different
    # serialization variant.)
    m = re.search(rb"[\x03\x04]\x00\x00\x00\x0c", bytes(pt))
    assert m, "0x1d UID marker not found in template"
    at = m.start()
    uid_b = str(uid).encode()
    assert len(uid_b) <= 12, f"UID {uid} too long for 0x1d field"
    pt[at + 5:at + 17] = uid_b + b"\x00" * (12 - len(uid_b))
    # inc_id / obf_id digits (same length only).
    if counter < 100:
        for key in (b"inc_id:", b"obf_id:"):
            k = pt.find(key)
            assert k >= 0, f"0x1d {key} not found in template"
            pt[k + len(key):k + len(key) + 2] = f"{counter:02d}".encode()
    else:
        log("WARNING: 0x1d counter >= 100, leaving digits as-is")
    if refresh_times:
        # vcs blob timestamps: three 10-digit ASCII unix times.
        now = int(time.time())
        # find the three timestamps inside the vcs blob (they are the only
        # 10-digit numbers starting with "1796" in the 342B template)
        text = bytes(pt)
        hits = [m.start() for m in re.finditer(rb"1796\d{6}", text)]
        for pos, val in zip(hits[:3], (now - 11, now - 1, now)):
            pt[pos:pos + 10] = str(val).encode()
        # tail timestamp: 4-byte BE unix time at offset len-12.
        pt[len(pt) - 12:len(pt) - 8] = now.to_bytes(4, "big")
    return bytes(pt)

def build_1d_342(uid, counter):
    """The 342B client-info form (326B plaintext)."""
    return _splice_1d(ONEDIR_342_HEX, uid, counter, refresh_times=True)

def build_1d_310(uid, counter):
    """The 310B client-info form (302B plaintext, model string only)."""
    return _splice_1d(ONEDIR_310_HEX, uid, counter, refresh_times=False)

# ------------------------------------------------------------ 0x28 pre-search
# v5 TEST: template is now the NEW capture's session-2 0x28 plaintext
# (6728B), extracted by decrypting the game-log 0x28 frame (6742B,
# 2026-11-30 10:24:07) with S2's TCP key/IV. It REPLACES the first
# capture's 6041B template (v3/v4) - the stale blob is a suspect for
# the live runs where the server never accepted the hello-ack/3043.
# Structure: f1=5, f2 = ONE opaque nested blob (6723B). The blob is
# session-random and CANNOT be built fresh: it holds no readable
# strings, no UID, no version and no timestamp, and it is not a whole
# AES-CBC/TEA-QQ ciphertext. It carries the session blob (6db490eb at
# f2 offset 27, d5762b2a1595 at offset 37). No per-session field could
# be identified with certainty, so the template is replayed VERBATIM.
# The capture proves a fresh 0x28 is not needed per match: match 2's
# search worked with only this 0x28 from ~70s earlier. The bot sends
# this template ONCE per session before the first search, logs whether
# the server answers, and continues regardless.
# Set SEND_PRESEARCH_28 = False (near the top of this file) to skip
# the 0x28 entirely if this new template still fails.
PRESEARCH_28_HEX = "080512c3340ac03482ba5601a80bd6039e02d782b8315e5706f70f00281a00006db490eb231870a2dc1ad5762b2a1595f15cba6212cb51aafe828074184c76d605cf98c61514b2e38bac89e35127c1287fda0c2c281f0c1a93710eb7ce63cf9c83a03d3cfc9135fa6fc716d7b364f68cdc885afa5f9c7566cca66985ae1aa87c4f19e0bc94c3ac8001ce5d3352d0a179991e4593ba87e6a90dac0b5deda0b072a876529c2662cf54e2fde4a450d2204afe34d88dc9cfd2cf624b2ef309207f48f2435215e727758f484a680c89e23ffcee35d2a0bca498c5f551088b58855397e159d539a2b1d9e2e741075f8af85fbd6acb403501c54d7630d15e2dad9ac5ed130ca5f097780ed7e2c72ea4e116a2846137a999400fdec3c6bb139fe0729d813a117003cc1fa1360d84f9b7f17472b7aa58c90af67557d39556055fbc4df9875aa574a8b784bca2469715a023206b5d31475bfedbf419d54b9b6bb7643b3fef0a1af5800015544c41ecf50e34a3c0e4cd50addd0cd156c173e7560b94e6407e06bdbbd90f7ce72ee21de6d010d8a97454c08b59e3111322e70f16d6e8fbbb96df733e62cc9a145e8fbb0c1ec47e8902cb539b476d2833036b0b64d6eb91601609140e02bba39cc521a3c835adab47a90eacd32675065cbe28e575d84c6d0da61fab096fb486a72e73d60d5996f0fb28e1e8b215533152aa891c98146c68e1b79bbaf8a5a4374288121d0a2288f94267cad9ef1c043a0f144781d72170f831a9e6548562da63fc3886ec1862d5716792ee19d37ca43f208ecd0a725dba4dfc8353a26ebca7d8abe419cd7ba049270d4f612647fa92a74c8a36d958a5012921ec180cbecf131160222c839a6032ec9cb5d24fbcc304d160d479d6400781ae4e7e06eae1e51c1be962f008fff944f5b74f06e3db68b73c4c37e7156790d8b98f88d4713f6ac78a554485f83743f763a457c47d805a60342d427a193dcdbfb61620550d2259ecf7d69d64fd917defec52be45a7e348186932b6609729877d241ca503ba494ab890cf3470ec793591f4f62a86edb711522758a28506b24b5a2cc7d88295f5a5ae2b5db81702520184ef2a7dc9e39c71043807164685bd2b78e27ffdff4ebb20e07dc27891f247528b573a8106ef5276e9cd4da1894af475e252adc56a70983bf8a7d1752415c21ee7dda50a2d872003b40275b3d0e787af47c4f9d77bf7a703ab3b0520aeb91c91028361e04b3d0c1264151ad832d105180389ddfff3a3f96246138cf18c2ff0ed5eca9ee4651c0ed3d150308e25e5a356da9cebd26627be53b2888160a05b540bb03ecb4e1d147d597911b567bfe5fd5297ef022a65bdad716f9d22480fdd8c175666ed685d81dc30edaede02b3483fd837cbcd8a97ffc673aeb0c2d0151519126ede0a8cba54a8edd2a8e0a0ba4781aa0fda1f5b8d66a9800e2a457c49365a139b0d8eb235da549da76d9bba10226a15180f13c57174cc34d0dcc8f75c21d43c9e507788412e1912900a60c64158da0dd47bd80c01f4bf0bd54ec0fbe7d39038ce7ee2ce4d2e61afda1e25e3a8808e8c3311b74552e8d1dc67d7140883ab1ab9fbb2299b875936345a5043ea52f862ed00ccc67e22e19d5529b4a32eeaa1d5cc3b2f8a5efbd65686acb3675f7975dfd6e14481f50076e46d38fab759861d0c62c10d971e41497f0ded16c859d575e8989e8736a6f213ee331df66bf57367b1223485bbb374468d0ee616f2c67a9743233620c953a3e5d97d9a7ed4a22f280522eba12c9b9a1ab268a11efcd8f54b96f7e05959f0dbe28db6b8be0ac12ca3772954c7a3a41bcb1f99b06d97979ce5297229cb5669fedfe5729c8ffcad7487d3a5aea953d9ab35ce44ad2e0481c7304406e318acec07fb31edfb93f3f313ea17ce22246a4925541ecacefd1ecb519425b97c6a29ac434de2d65e4378073ce69d0c37a6cce1870fffc11387339330ab460cd1f2032e47a9f8e05b7eb62ca11ae6ad1bb7b50913cec80da5532369af5542c8a5b3f28ccc29783991c00151cae77103b92cb8009528c5042133305f3c4279beac8b484e474b7d02bba594c82ea0cf31b7a753a35ff6b627061461e0618621870e3603b91ffa1e09f3d2c3217cc16f5095e8ed7aadb8a719483d08ec8b0da307097a8cb5d5c8a6f2e8620d820a1d055ccfa3282ccedad80c0c3c1a021cc3913b72f474fcff1de964b113953cc19c453488483cc91f6c7547c928789d1e0c916bd464de670bf3bf0ad37291a3b382c063da53b18e177931e3827077b6e7ec8de3330eb10d05b282aa36e5475ed9eb4ecdbe825edfcc4735363d21458159e520b369bfaf7e28e79f5e28c0ca23e5a0d4cc7603d508b58b0dc2e0dd22041d73b1dfe5378ef7097ded033d8fb75f891b0a6c8b21c84813167c5da426d01e8119e890f0f631abfc10ef32198602f37b62b62136f2bfbf3319d555b324a58129c80b676d038c4afbb98529c650cce57b44064aecd3239f9911dc61e80d82c18908d7f58e2f30f5d1e78fbcb6ca63c421a37e251bc5e7ff578b48dbcb48d5d1ceb56b672bc95019f5db917485fd8eaa0d9a92f1f8b654b27203e2594874ea020f3903fc84e66b191f9c261a0038027d52444ce1dbe67a51130caa815ab6c6154176107029e43fc8585a7ec815d8f6eb7a5aa5b3a98fd5d92b0cca0f90808181b101cbdd670d5caeccba6329e4cd0fb316a26a616c5b530caa24fdaa322de90fe9655c21f16d03e40bc3470545bc1eb870f4fa17cbaa28256e93ed883f2c14937bee0df8a6468dd500550547ca73d4f480a96bf425fe35bd22610944702d6c04d47cbc1577f416cabd3917bf00590560808ac4801ef6cce0c9a0340123554f4d3de82e8296dbf874d24d60d197e2c733d3f2c1d1e1e90a855cf2c3d303bf0589dd86a9e23d93d71bbf73770144f64776fc803709ecbed9e555b60c25f5861bfdc774f754b634acdc3873c668e4f581246a28c079aad8a70c2387233ab51d74bbddec89e600d0a6867190f143ec38461cf3e842983c8f6bf20f225349025810837ace595009e3df90bdcbf82a1e4f8fbdd07db6aa14dcc48328740b818050309a2787a557d99ca19c3e7cf105e1d5df77b91b032ab1579b1d051d700d7378b12cbee3fb4a95ae5f4c2aecef2c78d971534db1d44c552db63d08c4bb3984aeff00fa482ccd509499c8c5bb8428a9f3e38e4913044b39961ebae924f9c08ea8e7b5f80387ea0cd41178bb75bc8b302b454c56337c029f10a2ae33ca0ec5b067ded6151869725641429b2677937cbe8f85a66531d42dc15b37dc106b7e4cd40427cb0a5cd03fd310c52508a3a35f8850e8e7dbc882119b67c4db412f72ba891e32ede1ea86ea677ef90f06b5d2af37884059dfea48cdbbbc5e8ac64466332850478857e226e46acfe77c72e69f0078adcd22e3a2dc90767bdb42b6db0ecbe3ae3901107de2dfef4e80bd0b77b8066cffac5a851509308b57c60211407f5efb05cb1b8217e89ba78679a6a112ed3a15eb05fe7d63e1716582f7b26e1bdd09e349a1852fca5834673ddb4ef1ee8171d822cbec7443044aebab6bca9210da3dec6086c78f0ad0a68f1164a7dfe3dabca3b866cd7fa77a2e10fbb3ad59de48d2d0648a87dae7283229bd4b5bf6898f28d8dfdfee52ccc8bde1850dbbae09ce0cf93905d3950a560fa749fd8e07a232b5a588beb61ed747a73b2567427c0310a1c0a819870a8c30a4382170b84a42e88417533a4560e89f0637f19ce59c11eb8c54c43c9262bd0755c5f8103446b9b8bb4a73b135bb13b9b816b1f81f5791d80eba52487ab6400e99f9bde7819a287e3a85cb0910d4b36a49a330e3028574c71e3773724e6a2723b0b4cb174554417e1eb9a08acd2fa3d335abb74ffc5be4bd2f54067df064863795564b0beb50fa1f4de2cdd3212a86795790eaff32e9e7e340087c1df8d954fa101d6890b7dc9eaffff9761c8350531248ddaf3435c08f9b4d036f55464d84cc2966e67ca8e11fe830b7379635cf8346238b336c9fa90bce0af7235bd28f5f1c59b11df18704ac32bda0cbedae44d340a22039371e2b001ea09cfc129f5f8b63a53d283fb34c51ebcf425a6d442cee9b0760f3c5e59f13f3815ec06b907eed0600c4f514225ba5bfbd1c20e265b45abeea1cb2b71b4a8cd152b2501a2eb015089cb2a7e09698272a3eca9e091c85b26e1ab57ef8028c74c11c316068547a457cbcbec71644475d6c44d1fc86c635fd8970ebbf1ee25bfabc391a1833b46c9423877c770fbb0ff54658ff9893227ad52418c0a9a07eb0b0e00d097049e1800db1401c19fccf888fc3baae2f5b8214304f1299f13e21898c811e183c18104a89d22178f934a8f15abf21e926d164a4c50279cb3225d254a0113df79519fec925fd1afd7ef8cb7e74992ba4a4973c7e3eae2ef6d3b70f2f806c32ec5c3fb39eefc1e24a84eb8e7198e45cfa2a2e12fce25dcb238c37a50b6a03180b4c17d036cd051658fbdcdea6caab7c134e8ca2cf26b4ac409bdd99221c4fc5d845348d52c4a31ed8daee97747ea202a2d69822bb561662b51f940a6a67793a042dea3ae68f9e749ef41030669f9b714884074614c8b11a5b20ae6d0eaded5785cde57d9a572df25a89d29480e9f769a0bbc7c83f3d5f0848e31698e338fafd97cd8bc2bb7fad9329f3476da76cafa410261171173d190ece00e0eb6c884adbbd769dc70d5f2e1559514e8829219260bc8b81a9322d8078c81335da126f7248db446cdc4c598068d415d96702eeae578446deb5b285dd768a7ee2d30e7022f9971228efafb69de9217fa9080db39da83f955346c0b63e98e2e052d9db5674727753518f40f43da02c8beb7931ee8c572bb4cc2ee7a6d7c47760cc48e3c86f97a7d97a49056fe482a15fcaa25627b31827feae499e0a4820cf50dc460a07614ced168f4e9810e19ef29a25fdb542b06f0ffc16b4213cf4666dd5aba72a49b015f501b18f23d718363127f33ae2b09625c6209ee471470149e9a125c8971bd87af16fd587e45e94e785572ae38c80d7e9eba86fc036b2266e7bcc9ce9568956c9947bbbddc3a4606f33ab0f5d98b8ee668b9f9ab214c7f1a7a08240bcab46dc56922e0b9283550245a814bae507e774beb7c7e8a2509749f87844165d27541fa6caff1cce5ad837b97c7432ea1c13f9db503246505fed9f0a44b2d4f2c35790d0068733803ea5121187ba103e49b1adfd2566e15ca157d1ad5adbc577468a8c03b0544e7bdf2b6483bdd58ce48a297c3998c80918dfe6631fa97fb056814ea974217d0230425a7ff4bade114d5d2d126cacaef8a04bb7c53cabe450af5de3bb2e1a0633be649447eb7e361d9548a50607f38d95352e826f50879fae72b6b2bf4f037d47918105ab495c3be3fbc5d7b4b9bf3d7c8845540544c1a37774e0d0c80c0c3c1a0204d98d6b0ef47dfdaf0ebb23f512d17ad897542f972a6b8d54133313db527e85075bc502845080710ae0bb05825493a0bb81c1649f24be8c4d2963eb8b0071fef3bbdea76261e3584ae09cf961c85f0e96ab519cf9a70d8d9e0662726d4e15dc0eb362ad3c90f73e76bada057ce39472f1d08a9937368f4fe1ca46ddb4f370424929e4c8b016d5a6533daf577eadf405d6445e27920791125c0a1e26b021965a8808f58ba4ce73fab54dfc310fe418e5293dcf7270daabb1391ad758b455a18323cf16753630e907adc7962ac53cd8bf01145418b0b12f9b8e00830bbc39d1999001d6e99d0151a88ea0d6a6b4b866c42abc6d7049e997a70b9a40dbd12a918a99e3133b3db3441cf7da997084858ba6049081e4ed8506ed1f44bc590022b90c177a409697f86f191f88340e1073552644525ebe96d9744b4514b2fc3bef97124b7d64237dad72eb474f2597578892dd445be5dbfdcf958b6154943da690c6d9f2438cb2350942a68fec386fb79a4de260e67d65365e185cd067a0db6f6ee90fec035b239b3b4c804e93563840ed41d933be8055cfbd797875d7be8f2d6362ca39a943bba17cab874a3a5405942483a0d6f976cc79bc64ec7425092a366d054e8273b1542ab754809b4b7eee79196b21cbfdc29064a697b3ddec304c7f5a120e2cb47ace8b8eee228f13388fd6f5806096e4d988bdbe59c50da59c8145ff4f8897d3a4bb608c9a41b834334f00a5097fa2cc3d55bff9c7e00be34c7ca9c74ab69066ad46ab79f4da7b3c833fb8acd9752e369233b59afd516cc47b3ff61d35f081b2cfbc58ddfbdb73cca704b92d0510acbd2089358b7df65b0303114e0f07d02583020e37a083c9a099967b441d87fe873ce4ff05cd98d72a254d8287137fc776c6f5108dc1b4db7626bd40ba859369f4545238b1028e0c544f24002c22e40dffb5ae5c95f01c1b72bbaa7775811e5e13fe8d1f5d26e76148caef60dffbfd47a1403bd114ccc6908cf3eb75a5a0f2d81905680d66ce15bae577ba9ec1eda4e8d85e94e75a9f4108fc3ff7d8627a0c2d55365b23914cf3e47e9a56c9b36794a84e1978700a515888687ee63deeda9aa4337f933a98414b9e497f7c4ed54a1ae44449c13ac71eca6001bebd73a77690d5caf7b06da557b7891c7a39ea800201b3e7ecffe2387ac70805b4f3e86bd10f5e81e348babc845cdec33733303e59338559ef51b519cbac7e50e0985d2cb0bc26e5a2d4b47678d20ecefe7bc597df51711f06b4d3914789820b75ed014afeba5a86680b6f8c54be4c13147b2eac5dd71dfa1ae298f8f636e1a210bb334ff356f77b63b7533389bbba486ca258b654a1f123bd7e601d738e3ff9b18626b52184b473120f1fe9f12590901bad6ae77d8fc6827bd7fe8a5846f0d0e5c0bdbeef31c92bf27f634ce4e2fb5c8841ddce488581c2e438397eb00049fedb9074888cdef8049993fbabc307b4ab59cf5da0265dd1952f0053bb40ff8422a46ce2ebc6a3b002855aa12627624f2d5518ebc1b01987519637eb6e376da04944ecd53250314d60bacc0c32f19ab4815dbb87509577c42abc0059d1e4036e0afffbd61c36a43ab75ca1ad43eeff590bcf9e15bd524f7aba440e99b7b1e0899f287c3c9fcf0b19d1fa714df73bb37fd671d7123a656d54264b7ba5bbc5041e151a1d59f4f186c626a1c937aab203fb47f6ed67416662fa3c8621950d7001bd0bf7455ba1d19f3952ca191e95819e4db597cd55357065ac8d079d54781983bac898f9a7e42a5b944908550388e76d7cc3c8c7035f75727412e0b57e2eac1ffbb160eb09cc21f931a3ca4b30946a6b8efe449f48aa654ac5c60e5f0cdc1ebb9158b767aaa4c5efae4d9708b37165333374165cb7c3ec0bd54b8f77e618753ce95b45eacd50096412759ac65820aac8fc934b9cc115eb7ccf3eb3004ed1a1524004ece6e85b7eb42ca103c5ea48e0f15f4686db07bf535069ed3a57c5eeefa99a922c602bc6ae6d6086b53b0da17efa10db7d964350322c4e244865b0e388453e01153c12b4b686d035f88e63cffc41a849eebc3b08456cdd1cc568df002e50e548ab565d9f9f8c223d896f3aeee6e33ea9bdf14b2c7343ecd654eb07432ad1e4b19ee4e8f07e03c5110b552582e5612c9c8e9f1f0f3d04114283db356aa0338eef4da920a769812ad68f026ccb78448809ac1b23eb995dab8574a979962fa78924339f2cbf80d4633468cb71f8cbf65c76d87711e45363b8c2edd9b65187a2d83dcca012be38174cb8fa53d83b8b66e1773d1316195b458061cf545158e2d58ce19ba8734f309dff8c62b8bb5295d3dc372e5aa9830a63952998d4128cc1ffe8633cb910f0c5836be75c7d38e206dc4618096f062421ea14e3b7f90cccaf5e577f8cbf6e6aa134405eb8d0521626fe786b8de275d7bcbb06e30b21e506dac4909be1962afbefbfce131b52336bd617f1b129d1dc85f7bda0bd6cd2a053de5112f075ac873414497c526112529d4fb58168884adaf339dbd5191f76291e412b9f2627c630ebdbd9ad32719d6d824c62856c3c3516db52779a140a9a64d417d07f12b1e55e9474cbf6ef93cb64cf31f7db4f214ebad65563b8febcd0be2d2af34a10e7c1ff6bc3181887ac17d8a7e0188480117548700c518f4fe73da0298bd42577a1c2033fbade38baf2919568369059fc970fddb6f2791e4234f3c9b105dda65427ae577ea7ae0ddb445e279f4ddc0847512c02d0038b08801de19df18337a7eb01aa79448e55b42863a5293681bbb83019d05bb75ca48126cd086f6e748c52e2ffc772a6649ba433550d4cf0b177c7d7479937b239dcd78819c4e99d0974a88fbadacafbe777ca29a6762b1eb2e6f9588a56c98e6d918c94ea142a72ab5c0f8e8e9404d78b9ab214dad7a9bd8236eff60fdc02f0704ac5d01a5608e535a8de07b76ca6d297afe512d463e47364265d31475ef08ba74f803c9a6bb7643b35fa0d0fe1ce5d51254d30ec840f38a8c8e8810caed417d36cd069fb5c4dd1e4037b02ede6c71e21e874a157afad0da5ed4209d99943e60e0c69b9460f98b1b9e18e9a287b258a9a5c4baeb8205bfa22ba108d30d7042133353f771f04f3fa8a4e5d5f536c1cacf6d69570fd896afef642ef51e6b82f061460ef37cc7ef64c70298d48e20609fddc822f7ec12a0fe3a8ae7bfbe6b10f487957baa50ab4715a35dba5ddcaa1f3ff7d1ade565b174acfe9616fd4c8e64052694e024a83ce3b21b834b9e240b61df03e8132ce9f4f39823e3dcf1d6e6a5c901b04c8535cea3d8a4fca6900eeae5e8055cee4e3f79d358431bd8b1e722cf9d67d20f6bfb7ebba6e2ba50308b49fb87ddc021e87b52b93e6a74ad1da452b24710920dc059b70f63c97bb7031aff2442eb1cb2382b1dfa86575d00cbb8e43c3e4ac20025a77e5deb24e80a50032ec4e3bf8b85e811d02668959a25e04796f5faf56d5769810858bf4803ea8f716eb3951f705f67463fb2b308bbaef6d1e8710b518a2822bcd0a66697382499ca8984cd721c8e6792b154780b1279c961ad524ec7c85c18047d7f2865a35f4d3e687b7d2a879ac38a17d281ed9f3f1309a43d8ca39d1dcc3fa6b6e2ebd5451ffdf9971828881ac0291ffeae3aa40b77a13fa27182bd00204391ca2c4bb370b598f330f117a552f484b4d91dbe83f141351f8ad39f98713567151333bf23fd8444372965187fafd615be2eff1cc859a7a02c459a892d0f7f2448085301d66ead4a26337fc9d5bf847fa63740056065cb12dfdab333caa5baa131a76b66a44a955c3096a0dbc4ad92fa1b643fea67e7a6981eddc723d56cc27a960b9b1769d994e550b54d276d2fddea839e922f864ba25640d5a742d6809d72af21672f143cfeb3a4fa314451a2bddcacc8155849bb5c7e8200a2d18541b33ae52d9cb8ef5378a1f34ce9ff98c7287fcca85bab247e914bc868b59ef40c9c990bbb27f81bb58bf263b4926ad1772ec8f780be5bfd9b626e2d6bfebc0823592d218b8a23c48b04b3554b7e992260f"

def build_presearch_28():
    return bytes.fromhex(PRESEARCH_28_HEX)

# ------------------------------------------------------------ match-start 0x0e
# Template: the 2026-11-30 capture's match 2 (Search variant) plaintext,
# 1483B, with the f15.f11 token blob zeroed (same length - it is replaced
# at runtime). The bot substitutes:
#   f2.f2  = map code WITHOUT the #FREEFIRE prefix (36 chars)
#   f15.f11 = the CAPTURED S2 ticket (F11_S2_HEX, 737B) - see below
#   f17    = rebuilt fresh: f1="Craftland_Search",
#             f2="#FREEFIRE<code>/1"
# WHAT f11 REALLY IS (proven 2026-11-30 from the capture itself):
#   The capture's f11 is 0x03 + base64(528B in match 1, 544B in match 2)
#   - it is NOT the grant access token. The session's own grant
#   access_token was recovered by decrypting the MajorLogin request
#   body (static AES key/IV): 64 chars, and f11 does not contain it.
#   It is NOT the MajorLogin JWT either (810 chars; its JSON payload
#   holds no matching field). f11 appears nowhere else in any of the
#   3 capture logs, is fresh per match, and resists AES-CBC/CTR/CFB/
#   OFB with the TCP key/IV and the static key/IV, and TEA-QQ with the
#   TCP key. It is an opaque per-match encrypted ticket generated by
#   the real client from material not present in this capture, and the
#   bot CANNOT reproduce it.
#   v5 TEST: the bot now sends the CAPTURED S2 ticket verbatim (737B,
#   from the NEW capture's session 2). The earlier approach (0x03 +
#   the 64-char grant access token) still returned MATCH FOUND, so
#   f11's exact value does NOT gate matchmaking - but it may gate
#   the UDP join (the match server may validate the ticket at the
#   3043). This test proves whether a captured ticket is accepted
#   and whether it is reusable. If the join still fails, f11 is
#   either not the gate or not reusable as a replay.
# Everything else (f1=51, f5, f6=6, f7=1, f8="en", f14=1, f15.f1/f2/f3/
# f4/f6/f7/f8/f9/f10) is copied verbatim from the capture. Lengths are
# recomputed by the protobuf encoder, so a different token length is OK.
MATCHSTART_M2_HEX = "083312c60b0801122445413831433138314341444346423046333645423330303942384143443232364a3136382a0a0107090a0b1219202729300638014202656e70017abf0a0a8001303830323830303737433730333641343032303130303030303030303030303330303034303030313030303030303030413435353734363930463030303030303436373632353134303030303030303030303030303030303030303030303030303030303030303030303030303066663030303030303030636163666131366410671ab9037f585d5d1603024a04015409550800530300060e0f060c06050a565600025102575b0701595407071506074e7c5c414c4c1a021a061f1108034d08537c7005586e43637e7b6a4c447060597f760f77096d7e007b7b0a1503457b5c6a5474517b4d79667e76575971744b5d79575d5b5b505966450f1551595c4d1e627018754246054a6a5477796f5f63446e5e665e51500159535a055f78030371050771081103054b5c734d6064485171485a6d535e097a654c1e04677d436c4077766805160a4e4200661d526263176f0b76456d5c41524378534c197c1d584e41780c120a49767354735c4a41537a541a0b407760057f4e40497f5f555501627b0f1a084d0f5f674750444f667b427b7e526a0447467a616f437c60795378630a1503014d79427f78416107530a015903704f54745b43626b60425769675e020b14054e711a005c66610372411d005f05596e0053471d58057512771a6f050f11024b504b7e5046726c7303676e03406868770d66465119444c057e7474051600024a4671041250584a7b557e445c63664b434409024a7c05425f7d4e700c1b004e5d40445f7a5f5f5a794750475b1c62755141527264451d0f636c4504220479595c5c300c3a0a1560626b68746374161d4208312e3133322e3231480350025ad9050000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008a01430a1043726166746c616e645f536561726368122f23465245454649524545413831433138314341444346423046333645423330303942384143443232364a3136382f31"

# ------------------------------------------------------------ S2 session blob (v5 TEST)
# S2 f11 ticket (737B) and the 486B session-blob frame (479B plaintext),
# both extracted verbatim from the NEW capture, session 2 (account B
# 19294583829, 2026-11-30 10:23-10:24 PKT). The f11 ticket is the opaque
# per-match encrypted ticket the real client sends in the 0x0e search;
# the 486B frame (op 0x03) is the session-blob packet the real client
# sends right after AUTH. Both start with the shared session-blob
# header 6db490eb ... 02d5762b2a1595. This is a TEST: replaying a captured
# blob may be rejected as stale. If the join still fails, the blob is
# either not the gate or not reusable.
F11_S2_HEX = "03626253513637497068677263417456324b796f566c544d316c6c7975654167476e5a66377a3156673069684f316547645434562f6c7864386c787332734e38694d4d4c664f6b55623136485436447147765036504f5534656a4879694747366753704a6650486a583858796b484b61614f4d5837392f3546357559663738622b5a66657738502b6332305a4d3936774c61775748324f3561664a6d6b54755773647a344f6465687a6d71376d776a7257764c514c484a456135532f6138364e614f51736f6f68495877624c75526f755332774c4a684134784e5479396835366f654c47414a6d4642344a304a5069716d5a4a7a4b4872797678304c7a3449344f3832334c5562346b634673687a366e74304575795339313032417a626574516e784e372b45745733626f412f42716b65526b4c592b71594d525168726e5a4f6c356a566a4256354c5a376a4e7943574e4149306743342f64684a37676a477371794c544e7a5438484a524c726b4263534d6a556c786375726b706e5058684f70416e502f456d4a50594a4971676f782f367a79725870586237785648424b6b705a367855416f7067504e557071526f75434d446f5a467964573569522b6d43747a4432494a4b556c475944476177664a34714b4b79707a78304433596b6146793745454d4e535752564d462b564f343457746e466462412f4f465349533762677069326757696f753663454b787152714b33764759754473437a6730474861593541703254414e4573534e564b394d6d68785a48764c57713942674c6f312b6c537367316e5932382b3634784252736e387458566f307541737763487266756a44496d45355a6746794a386950775862327a61714652772b6943734f784352366c6b4f57587653443838714f61457855596e694b564d613469546268314b626e504f5158586855313259356c487937304a7a424f756e317a434d786150464e7568364542396178705846467076466a2b52554f5a6b4747583755635372595232"
BLOB_486_HEX = "080712da031202656e1ad1036db490eb404b8fe50501d5762b2a15956e432c1326d4c58c63fc341233c5e079820f6490b1b3fb30ecc6aa08bd234ee451d085b24b9390c9a55198e572c34c23457a6cf84fd67ca2c90b043db4e4fbdc26947c10b14526a828ce79b7645d0e46d25f120087e11d38cd18008998866188b0d7d99b9ecf314384c331def4ac1f586abbc83e769979304d0ef63e56fcd789db6fc300c04a40baf7559eb3d3a9355119fe7a0dc2ce2048ee91df9bc03aad9bdbb470452e152c7bf72590f89f2743579717b49d2899d62cb34be68343603e4a09b8c3fbc97810713c548a540dd25973ca681d25df373b2987d7a0e01c6e4a86cb211803b8b1a81df830e383f6df8a0d9298815510c1215b4a6094c47ccd0b710978d446c9725dd19f8c4b2494aace32dabfb59dd48f55a2485cce2b32b9c4f72a45176e00245961eb7922390692c32ec69677607728c8f8a1f26c5d40cdd5de0254638bcf191db6a7995f891c6b908bf1cc00ff90842e03c02b1820b3aedd480df13ec521dcc0196211f2fc3033971accbf3534b83b327e58c08d3feeb80470857f359b1a88df7d8b146a29153b81c75fca1430ce4e35cfc67bdf5584baeb2833059e37e059574059fa4234b182d153f9e15c72b30f6b8fcdfffca6096539964d2801"

def build_match_start(map_code_36, access_token):
    """Build the 0x0e match-start plaintext (Search variant).
    v9: f11 is the CAPTURED S2 ticket (F11_S2_HEX, 737B), as in v5-v7
    - the real game's search plaintext is ~1467B with a ~713B ticket,
    while v8's access-token f11 made it only ~818B. The access_token
    argument is kept in the signature so callers do not change; it is
    no longer used for f11. (The ticket was RULED OUT as the join
    blocker, but the big-ticket form is what the real client sends.)
    The 486B blob and S2 0x28 are KEPT (the search still works with
    them)."""
    template = bytearray(bytes.fromhex(MATCHSTART_M2_HEX))
    fields = parse_fields(bytes(template))
    f2 = get_sub(fields, 2)
    assert f2 is not None, "match-start template has no f2"
    f2 = set_string_field(f2, 2, map_code_36)
    f15 = get_sub(f2, 15)
    assert f15 is not None, "match-start template has no f15"
    f15 = set_string_field(f15, 11, bytes.fromhex(F11_S2_HEX))
    f2 = set_sub(f2, 15, f15)
    f17 = [(1, 2, b"Craftland_Search"),
           (2, 2, f"#FREEFIRE{map_code_36}/1".encode())]
    f2 = set_sub(f2, 17, f17)
    fields = set_sub(fields, 2, f2)
    plain = encode_fields(fields)
    return plain

# ------------------------------------------------------------ lobby flow
def _close_lobby(sock, sock2, stop):
    """Stop the lobby threads and close both TCP sockets (best-effort).
    Safe to call with (None, None, None)."""
    if stop is not None:
        stop.set()
    for s in (sock, sock2):
        if s is None:
            continue
        _TCP_LEFTOVER.pop(s, None)
        try:
            s.close()
        except Exception:
            pass


def setup_lobby(info):
    """One-time lobby setup for the whole session (v10): connect the
    TCP sockets, AUTH both channels, send the 486B blob (op 0x03),
    start the lobby_ping thread (02 07 every 8s), send the 0x0e
    preload, send the 0x28 once, send the first 0x1d and start the
    client_info_loop thread (0x1d every 5s, counter shared across
    matches, starting at 13, alternating 342B/310B forms).
    Returns (sock, sock2, stop), or (None, None, None) on failure.
    The caller closes the sockets and sets stop when done."""
    tcp_key, tcp_iv = info["tcp_key"], info["tcp_iv"]
    account_id = info["account_id"]
    token = info["token"]
    server_time = info["server_time"] or int(time.time())
    # v11: the two threads below do not inherit the parent thread's
    # thread-local UID, so they set it themselves for per-account logs.
    uid = str(info.get("uid") or "")

    def connect(ep):
        h, p = ep.rsplit(":", 1)
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10.0)
        s.connect((h, int(p)))
        return s

    try:
        sock = connect(info["ep39699"])
    except Exception as e:
        log(f"Lobby 39699 connect failed: {e}")
        return None, None, None
    log(f"Lobby 39699 connected ({info['ep39699']})")
    sock2 = None
    try:
        sock2 = connect(info["ep39801"])
        log(f"Lobby 39801 connected ({info['ep39801']})")
    except Exception as e:
        log(f"Second lobby 39801 failed (non-fatal): {e}")

    # AUTH on both channels.
    for s, port in ((sock, 39699), (sock2, 39801)):
        if s is None:
            continue
        pkt = build_auth_packet(account_id, server_time, token, tcp_key, tcp_iv, port)
        s.sendall(pkt)
        log(f"AUTH sent on {port} ({len(pkt)}B)")
    time.sleep(0.5)
    for s, port in ((sock, 39699), (sock2, 39801)):
        if s is None:
            continue
        try:
            msgs = read_tcp_messages(s, timeout=2.0)
            for op, pay in msgs:
                log(f"AUTH reply {port}: op={hex(op)} len={len(pay)} "
                    f"body={pay[:64].hex()}"
                    f"{'...' if len(pay) > 64 else ''}")
            # The capture's AUTH reply is S->C 0xa200 with body "zat"
            # (3B: a2 00 00 00 03 7a 61 74). The 2026-11-30 live run got
            # 0xbd00 (4B) instead on both channels and the search still
            # worked (MATCH FOUND came), so a different AUTH reply is
            # a WARNING, not a fatal error - do not abort.
            if not any(op == 0xA200 and pay == b"zat" for op, pay in msgs):
                log(f"WARNING: AUTH reply on {port} is NOT 0xa200/'zat' "
                    f"(got {[(hex(op), pay.hex()) for op, pay in msgs]}). "
                    f"Continuing anyway - the live run showed the search "
                    f"still works with a different AUTH reply.")
        except Exception as e:
            log(f"AUTH reply {port} read error: {e}")
    log("AUTH OK")

    # v5 TEST: 486B session-blob frame (op 0x03, 479B plaintext), sent
    # right after AUTH, exactly as the real client does (new capture S2:
    # AUTH 10:23:50, 486B frame 10:23:52, before the 0x28 and the search).
    # It carries the 465B session blob (header 6db490eb ... 01d5762b2a1595).
    # Best-effort: a send failure is logged and the login continues.
    try:
        send_lobby_packet(sock, 0x03, bytes.fromhex(BLOB_486_HEX), tcp_key, tcp_iv)
        log("486B session blob sent (op 0x03, 479B plain, S2 capture)")
    except Exception as e:
        log(f"486B session blob send failed (continuing anyway): {e}")

    stop = threading.Event()

    def lobby_ping():
        _set_uid(uid)  # v11: spawned threads set their own per-account UID
        while not stop.is_set():
            try:
                sock.sendall(bytes([0x02, 0x07]))
                if sock2:
                    sock2.sendall(bytes([0x02, 0x07]))
            except Exception:
                pass
            stop.wait(8.0)
    threading.Thread(target=lobby_ping, daemon=True).start()

    # 0x0e preload (2B plaintext f1=32), sent once after AUTH in the capture.
    try:
        send_lobby_packet(sock, 0x0e, b"\x08\x20", tcp_key, tcp_iv)
    except Exception as e:
        log(f"0x0e preload failed (non-fatal): {e}")

    # 0x28 pre-search, best-effort, once per session.
    # Set SEND_PRESEARCH_28 = False near the top of this file to skip it.
    if SEND_PRESEARCH_28:
        try:
            send_lobby_packet(sock, 0x28, build_presearch_28(), tcp_key, tcp_iv)
            log("Pre-search 0x28 sent (best-effort, NEW capture S2 template, 6728B)")
            try:
                msgs = read_tcp_messages(sock, timeout=3.0)
                log(f"After 0x28: {[(hex(op), len(p)) for op, p in msgs]}")
            except Exception as e:
                log(f"After 0x28 read: {e}")
        except Exception as e:
            log(f"0x28 send failed (continuing anyway): {e}")
    else:
        log("Pre-search 0x28 skipped (SEND_PRESEARCH_28=False)")

    # 0x1d client-info, then the match-start search.
    counter = [13]  # shared counter across both 0x1d forms

    def send_1d():
        # Alternate: 342B form, then 310B form, sharing one counter.
        if counter[0] % 2 == 1:
            plain = build_1d_342(account_id, counter[0])
        else:
            plain = build_1d_310(account_id, counter[0])
        send_lobby_packet(sock, 0x1d, plain, tcp_key, tcp_iv)
        log(f"0x1d sent ({len(plain)}B plain, counter {counter[0]})")
        counter[0] += 1

    send_1d()
    # Keep 0x1d going for the whole session, not just while waiting for
    # the match reply. The real client sends it every ~5s, including
    # during the UDP match; the bot used to stop after the search, so
    # the server saw the session go dead and the account went offline.
    def client_info_loop():
        _set_uid(uid)  # v11: spawned threads set their own per-account UID
        while not stop.is_set():
            if stop.wait(5.0):
                break
            try:
                send_1d()
            except Exception:
                if stop.is_set():
                    break
    threading.Thread(target=client_info_loop, daemon=True).start()
    time.sleep(1.0)
    return sock, sock2, stop


def search_match(sock, sock2, info, map_code_36, shutdown=None):
    """Per-match search (v11): send the 0x0e search (build_match_start,
    1491B) and wait up to 15s for the match reply (0x0e f4=16).
    Returns the match dict, or None on timeout. Does NOT close the
    sockets or set stop - the caller decides. Does NOT re-send the
    blob, the 0x28 or the preload (those are session-level, sent once
    in setup_lobby). shutdown is a shared threading.Event: if it is
    set, the wait ends at once (Ctrl+C stops a waiting search)."""
    tcp_key, tcp_iv = info["tcp_key"], info["tcp_iv"]
    search_plain = build_match_start(map_code_36, info["access_token"])
    send_lobby_packet(sock, 0x0e, search_plain, tcp_key, tcp_iv)
    log(f"Craftland search sent (map {map_code_36}, plaintext {len(search_plain)}B)")
    if abs(len(search_plain) - 1491) > 100:
        log(f"NOTE: search plaintext is {len(search_plain)}B, expected "
            f"~1491B (v5: captured S2 f11 ticket, 737B). If it is far "
            f"off, the f11 splice or the map code is wrong - check "
            f"build_match_start before trusting the search.")

    # Wait for the match reply (S->C 0e00 f4=16), up to 15s.
    # (v11: was 120s; the live average reply is ~6.6s, so 15s gives
    # ~2x headroom and a stalled search retries quickly instead of
    # sitting idle for two minutes.)
    # NOTE (v9): the bot-only 0x0e heartbeat (plaintext 080f, every 1s)
    # is REMOVED - the real game never sends it. The 0x1d is sent by
    # the client_info_loop thread (every 5s, whole session).
    match = None
    waited = 0
    while waited < 15 and not match:
        if shutdown is not None and shutdown.is_set():
            break
        for s, sname in ((sock, "39699"), (sock2, "39801")):
            if s is None:
                continue
            try:
                msgs = read_tcp_messages(s, timeout=0.5)
            except Exception:
                continue
            for op, pay in msgs:
                if op == 0x0E00:
                    # v6: log EVERY 0x0e frame while waiting, so a match
                    # reply that arrives but is not detected is visible
                    # in the console log instead of silently dropped.
                    # (The v5 run found the match but the console never
                    # showed MATCH FOUND - this logging settles whether
                    # the reply arrived and why it was missed.)
                    try:
                        outer = field_map(parse_fields(pay))
                        f4 = outer.get(4, [None])[0]
                    except Exception as e:
                        log(f"0x0e frame ({sname}): len={len(pay)} "
                            f"UNPARSEABLE ({e}), head={pay[:32].hex()}")
                        continue
                    mm = parse_match_reply(pay)
                    if mm:
                        match = mm
                        log(f"MATCH FOUND ({sname}): {mm['ip_port']} "
                            f"mask={mm['mask']} match_id={mm['match_id']} "
                            f"mode={mm['mode']} room={mm['room_name']!r}")
                        break
                    if f4 == 16:
                        # f4=16 but parse_match_reply returned None:
                        # the reply ARRIVED but its shape is unexpected
                        # (key length / ip_port / missing inner fields).
                        # Log the inner fields so the next run shows why.
                        inner_raw = outer.get(5, [b""])[0]
                        try:
                            inner = (field_map(parse_fields(inner_raw))
                                     if inner_raw else {})
                        except Exception:
                            inner = {}

                        def _t(f):
                            v = inner.get(f, [b""])[0]
                            return (v.decode(errors="ignore")
                                    if isinstance(v, bytes) else str(v))
                        log(f"0x0e frame ({sname}): len={len(pay)} f4=16 "
                            f"NOT parsed as match reply! inner fields="
                            f"{sorted(inner.keys())} ip_port={_t(2)!r} "
                            f"key_len={len(_t(3))} head={pay[:32].hex()}")
                    elif f4 == 2:
                        # Room info (f4=2) arrives just before the reply.
                        log(f"0x0e frame ({sname}): len={len(pay)} f4=2 "
                            f"(room info) - match reply next, "
                            f"head={pay[:32].hex()}")
                    else:
                        log(f"0x0e frame ({sname}): len={len(pay)} f4={f4} "
                            f"NOT a match reply, head={pay[:32].hex()}")
            if match:
                break
        if match:
            break
        if shutdown is not None and shutdown.is_set():
            break
        waited += 1
        if waited % 10 == 0:
            log(f"Waiting for match... {waited}s")
    if not match:
        log("No match in 15s")
        return None
    return match

# ============================================================
# UDP (match)
# ============================================================
# TEA-QQ (16 rounds, delta 0x9E3779B9, LE, QQ-CBC, no IV) + CRC-7.
# Header: byte0, byte1 = CRC-7 (poly 0x09, init 0, MSB-first, over
# everything after byte1), then the mask's fields in order, each byte
# XOR key[0]. Field sizes: 0=1B send_opt, 1=2B cmd, 2=2B order,
# 3=1B flags, 4=2B plen. Two header sizes exist:
#   - long (10B): all 5 fields, plen = body length as sent.
#   - short (8B): the ORDER field is OMITTED (mask minus '2'); the
#     two 2-byte values are (cmd, plen), plen = body length.
# Which applies is proven per packet by the plen field matching the
# body length (parse) or chosen by the builder (send).
#
# CORRECTED (v9, 2026-11-30, proven byte-for-byte vs the fresh proxy
# capture): v1-v8 dropped the PLEN field for short packets and kept
# order - WRONG. The real game drops ORDER and keeps plen. The two
# 2-byte values in a short packet are (cmd, plen) in mask order of
# fields 1 and 4. The fixed (cmd, plen) pairs are:
#   ping C->S (3, 8) | ping reply S->C (3, 5) | hello-ack (6, 16)
#   ACK (2, 16) | movement 2001 (2001, body length) | 2000 echo
#   (2000, body length). The old (cmd, order) reading only looked
#   right because the old 'order' values numerically equalled the
#   body length for those packets in the old captures.
#
# Short packets carry no order field, so builders pass cmd directly
# and plen is computed from the body length. Long packets
# (HELLO/3043/448/burst) carry all 5 fields, so their (cmd, order)
# are unambiguous.
#
# byte0: the capture's byte0 varies per packet (0x5c-0x6d, looks
# random). The old bot's fixed values (0x5a HELLO/3043/ping,
# 0x5e 448, 0x65 2001) were proven live in BR and Nov 17 Craftland,
# and sit in the same range, so they are used here.

MASK32 = 0xFFFFFFFF


def tea_encrypt_block(v0, v1, k):
    delta = 0x9E3779B9
    s = 0
    for _ in range(16):
        s = (s + delta) & MASK32
        v0 = (v0 + ((((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1])))) & MASK32
        v1 = (v1 + ((((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3])))) & MASK32
    return v0, v1


def tea_decrypt_block(v0, v1, k):
    delta = 0x9E3779B9
    s = (delta * 16) & MASK32
    for _ in range(16):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & MASK32
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & MASK32
        s = (s - delta) & MASK32
    return v0, v1


def qq_encrypt(data, key_bytes):
    """TEA-CBC QQ-style encrypt with OICQ padding. Returns ciphertext."""
    k = list(struct.unpack("<4I", key_bytes))
    pad = (8 - len(data) % 8) % 8
    total = 1 + pad + len(data) + 7
    assert total % 8 == 0
    buf = bytes([pad & 7]) + bytes(pad) + data + bytes(7)
    pre_plain = bytes(8)
    pre_crypt = bytes(8)
    out = []
    for i in range(0, len(buf), 8):
        blk = buf[i:i + 8]
        tmp = bytes(a ^ b for a, b in zip(blk, pre_crypt))
        t0, t1 = struct.unpack("<2I", tmp)
        v0, v1 = tea_encrypt_block(t0, t1, k)
        m = struct.pack("<2I", v0, v1)
        cipher = bytes(a ^ b for a, b in zip(m, pre_plain))
        out.append(cipher)
        pre_plain = tmp
        pre_crypt = cipher
    return b"".join(out)


def qq_decrypt(data, key_bytes):
    k = list(struct.unpack("<4I", key_bytes))
    pre_plain = bytes(8)
    pre_crypt = bytes(8)
    out = []
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        tmp = bytes(a ^ b for a, b in zip(blk, pre_plain))
        t0, t1 = struct.unpack("<2I", tmp)
        v0, v1 = tea_decrypt_block(t0, t1, k)
        m = struct.pack("<2I", v0, v1)
        plain = bytes(a ^ b for a, b in zip(m, pre_crypt))
        out.append(plain)
        pre_plain = m
        pre_crypt = blk
    return b"".join(out)


def oicq_unpad(dec):
    if len(dec) < 8 or dec[-7:] != bytes(7):
        return None
    pad = dec[0] & 7
    return dec[1 + pad:-7]


def crc7(data, poly=0x09, init=0x00):
    """CRC-7, poly 0x09, init 0x00, bit-by-bit MSB-first."""
    crc = init
    for b in data:
        for i in range(7, -1, -1):
            bit = (b >> i) & 1
            top = (crc >> 6) & 1
            fb = bit ^ top
            crc = ((crc << 1) & 0x7F)
            if fb:
                crc ^= poly
    return crc


UDP_FSIZE = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}


def build_packet(key, mask, cmd, order, flags, send_opt, plain_body,
                 byte0=0x5A, short=False):
    """Build one UDP packet. plain_body is the PLAINTEXT body.
    short=True omits the ORDER field (8B header) and keeps plen
    (= body length, computed automatically). The order argument is
    ignored for short packets."""
    k0 = key[0]
    body = qq_encrypt(plain_body, key) if (flags & 1) else plain_body
    use_mask = mask.replace("2", "") if short else mask
    vals = {0: send_opt, 1: cmd, 2: order, 3: flags, 4: len(body)}
    hdr = bytearray()
    for ch in use_mask:
        f = int(ch)
        n = UDP_FSIZE[f]
        v = vals[f]
        if n == 1:
            hdr.append(v ^ k0)
        else:
            hdr += bytes(b ^ k0 for b in v.to_bytes(n, "little"))
    extra = b"\x00\x00\x00" if (flags & 4) else b""
    pkt_wo_crc = bytes([byte0]) + b"\x00" + bytes(hdr) + extra + body
    c = crc7(pkt_wo_crc[2:])
    return bytes([byte0, c]) + bytes(hdr) + extra + body


def _parse_with_mask(pkt, key, mask):
    if len(pkt) < 8:
        return None
    k0 = key[0]
    off = 2
    vals = {}
    for ch in mask:
        f = int(ch)
        n = UDP_FSIZE[f]
        if off + n > len(pkt):
            return None
        chunk = bytes(b ^ k0 for b in pkt[off:off + n])
        off += n
        vals[f] = chunk[0] if n == 1 else int.from_bytes(chunk, "little")
    flags = vals.get(3, 0)
    body_off = off
    if flags & 4:
        body_off += 3
    if body_off > len(pkt):
        return None
    return dict(flags=flags, plen=vals.get(4, 0), send_opt=vals.get(0, 0),
                order=vals.get(2, 0), cmd=vals.get(1, 0),
                body=pkt[body_off:], hdrlen=body_off)


def parse_header(pkt, key, mask):
    """Parse a received UDP packet header. Tries the long (10B) header
    first; if its plen does not match the body length, falls back to
    the short (8B) header (mask minus order). Returns dict with a
    'short' flag, or None."""
    h = _parse_with_mask(pkt, key, mask)
    if h is not None and h["plen"] == len(h["body"]):
        h["short"] = False
        return h
    h8 = _parse_with_mask(pkt, key, mask.replace("2", ""))
    if h8 is not None:
        h8["short"] = True
        h8["plen"] = len(h8["body"])
        return h8
    if h is not None:
        h["short"] = False
        return h
    return None


def decrypt_body(h, key):
    """Return the plaintext body of a parsed packet, or None if it
    cannot be decrypted with the match key (session-key packets)."""
    if h["flags"] & 1:
        try:
            return oicq_unpad(qq_decrypt(h["body"], key))
        except Exception:
            return None
    return h["body"]


def wire_pair(h, mask):
    """For a parsed SHORT packet, return the canonical (cmd, plen)
    pair. A short packet carries no order field - its two 2-byte
    values are cmd and plen (body length) - so the pair is
    mask-independent. (v1-v8 read this as (cmd, order), which only
    looked right because the old 'order' values numerically equalled
    the body length.) The mask argument is kept so call sites do not
    change; it is not used."""
    return h["cmd"], h["plen"]


def uvarint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_uvarint(buf, i):
    r = 0
    s = 0
    while True:
        b = buf[i]
        i += 1
        r |= (b & 0x7F) << s
        s += 7
        if not (b & 0x80):
            return r, i


# ------------------------------------------------------------ packet builders
# All plaintexts are from the 2026-11-30 capture (match 1 unless noted).

def build_hello(uid, suffix, key, mask):
    """HELLO C->S, 50B. Plain 31B: 0000 + 10000000 + '<uid>_<suffix>'
    + 01 + 8 zero bytes. flags=1, order=0, send_opt=1."""
    plain = (b"\x00\x00\x10\x00\x00\x00" + f"{uid}_{suffix}".encode()
             + b"\x01" + bytes(8))
    assert len(plain) == 31, len(plain)
    return build_packet(key, mask, 1, 0, 1, 1, plain, byte0=0x5A)


def build_3043(uid, match_id, step, key, mask):
    """3043 C->S, 42B. Plain 17B: 0000 + step(01/02) + player varint
    + match varint. flags=1, order=step-1, send_opt=2."""
    plain = b"\x00\x00" + bytes([step]) + uvarint(uid) + uvarint(match_id)
    assert len(plain) == 17, len(plain)
    return build_packet(key, mask, 3043, step - 1, 1, 2, plain, byte0=0x5A)


# The 448 info plaintext (341B) from the 2026-11-30 capture, match 1.
# Field layout (offsets in the 341B plaintext):
#   0000 | player varint (5B) | match varint (9B) | 01 35 | match varint
#   (9B) | A-block 24B (first byte 0x19, 'PK' inside) | 0x10 '1.132.21'
#   | 0x14 '2019121229' | varint 202 + server list (101 chars) | 7 zero
#   bytes | 0x48 + room code (36 chars) | 0x0a + room name ('shani')
#   | 9 zero bytes | 15B block | 8B login ticks | 11 02 00 | 0x1c +
#   local IP | 80 01 + 64-hex device hash | 00.
# String lengths are 2x the char count (UTF-16 byte length).
# The bot splices only same-length values (player/match varints, room
# code) and rebuilds the tail for the local IP and room name (their
# lengths may differ). Everything else is replayed verbatim from the
# capture - the device hash and login ticks are the same in both
# matches, i.e. stable per account/device, not per match.
# NOTE (S2 variant): match 2's 448 has an extra 16B block after the
# server list (player varint + 0x12 + 'Dril1w6(1' + 00), purpose
# unknown, possibly a room password/invite code. The S1 form is built
# by default; if the live run shows the server rejecting the 448, the
# S2 extra block is the first thing to try adding.
PT448_TEMPLATE_HEX = "0000b5adc2e3478090ab81d5cedec21d01358090ab81d5cedec21d1900e90700000000010203010104504b000103000100000410312e3133322e32311432303139313231323239ca0163736f7665727365612e7374726f6e67686f6c642e66726565666972656d6f62696c652e636f6d3b302e302e302e303b33342e3132362e37362e34353b33342e38372e3137372e31343b33342e38372e3137302e3233303b33352e3138352e3138332e3537000000000000004845413831433138314341444346423046333645423330303942384143443232364a3136380a7368616e69000000000000000000000100000000000100000000000c0090b79094b9a8a7df1102001c31302e3131302e3135302e31323880013339616261356239373032363832646631353932393834346632626137363235336139333961666538363039303332353035303765663464393963396461366200"


def build_448(uid, match_id, room_code, room_name, client_ip, key, mask):
    """448 C->S, ~362B. flags=1, order=2, send_opt=2."""
    pt = bytearray(bytes.fromhex(PT448_TEMPLATE_HEX))
    assert len(pt) == 341, len(pt)
    # Splice from the END backwards so earlier offsets stay valid.
    # Local IP tail: length byte @259, IP @260-273, then 80 01 + hash + 00.
    ip_b = str(client_ip).encode()
    pt = pt[:259] + bytes([2 * len(ip_b)]) + ip_b + pt[274:]
    # Room name: length byte @218, name @219-223.
    name_b = str(room_name).encode()
    pt = pt[:218] + bytes([2 * len(name_b)]) + name_b + pt[224:]
    # Room code: length byte @181 (0x48 = 2x36), code @182-217.
    code_b = str(room_code).encode()
    assert len(code_b) == 36, f"room code {len(code_b)} chars, expected 36"
    pt[181] = 2 * len(code_b)
    pt[182:218] = code_b
    # Match varints @18-26 and @7-15 (9B each for a 19-digit match ID).
    mv = uvarint(match_id)
    assert len(mv) == 9, f"match varint {len(mv)}B, expected 9B"
    pt[18:27] = mv
    pt[7:16] = mv
    # Player varint @2-6 (5B for an 11-digit UID).
    pv = uvarint(uid)
    assert len(pv) == 5, f"player varint {len(pv)}B, expected 5B"
    pt[2:7] = pv
    return build_packet(key, mask, 448, 2, 1, 2, bytes(pt), byte0=0x5E)


# 2001 player-state body (42B) from the 2026-11-30 capture, match 1,
# first 2001 (line 578): 24 ULEB varints, pos 2403/561/21765, aim
# float32 bits 1048075069/0/3212335940. Only the last varint (f23,
# a counter ~+1/ms) is changed per packet. Subtype 42 (the first
# 2001's order). Sent as a SHORT packet: 8B header, flags=0,
# wire pair (2001, plen).
PT2001_TEMPLATE_HEX = ("81808008e312b10485aa010000c801000000c706000000"
                       "bdb6e1f30300c4b6e1fb0b000024000000f22f")


def build_2001(f23, key, mask, subtype=42):
    """2001 C->S, ~50B. flags=0, short header, wire pair
    (2001, plen) - plen is the body length, computed automatically.
    The subtype argument is kept for signature compatibility but is
    NOT sent: short packets carry no order field."""
    body = bytearray(bytes.fromhex(PT2001_TEMPLATE_HEX))
    vals = []
    i = 0
    while i < len(body):
        v, i = read_uvarint(bytes(body), i)
        vals.append(v)
    assert len(vals) == 24, f"2001 template has {len(vals)} varints"
    assert vals[0] == 16777217 and vals[1] == 2403 and vals[3] == 21765
    vals[23] = f23
    plain = b"".join(uvarint(v) for v in vals)
    return build_packet(key, mask, 2001, 0, 0, 0, plain,
                        byte0=0x65, short=True)


def build_ping(token4, key, mask):
    """PING C->S, 16B. Plain 8B: 4-byte token + 01 00 00 00.
    flags=0, short header, wire pair (3, 8) = (cmd, plen)."""
    assert len(token4) == 4
    plain = token4 + b"\x01\x00\x00\x00"
    return build_packet(key, mask, 3, 0, 0, 0, plain,
                        byte0=random.randint(0x64, 0x6D), short=True)


def build_ack(server_order, key, mask):
    """ACK C->S, 24B. Plain 5B: 00 00 + LE16(highest server order)
    + 01 (the real game's form, fresh capture 2026-11-30).
    flags=1, short header, wire pair (2, 16) = (cmd, plen)."""
    plain = b"\x00\x00" + server_order.to_bytes(2, "little") + b"\x01"
    return build_packet(key, mask, 2, 0, 1, 0, plain,
                        byte0=random.randint(0x64, 0x6D), short=True)


def build_hello_ack(key, mask):
    """Hello-ack C->S, 24B. Plain 4B: 00 00 01 00 (server HELLO order
    0 + 1). flags=1, short header, wire pair (6, 16) = (cmd, plen)."""
    return build_packet(key, mask, 6, 0, 1, 0, b"\x00\x00\x01\x00",
                        byte0=random.randint(0x64, 0x6D), short=True)


def build_2000_echo(value, key, mask):
    """2000 time echo C->S, 9-10B. Plain: just the time varint.
    flags=0, short header, wire pair (2000, plen) - plen is the
    varint length, computed automatically. Short packets carry no
    order field, so the server's order is not echoed (v1-v8 sent
    server_n - 1 in that slot - wrong)."""
    return build_packet(key, mask, 2000, 0, 0, 0, uvarint(value),
                        byte0=random.randint(0x64, 0x6D), short=True)


class PingClock:
    """Ping token: seed + elapsed_ms x 4, with a +0x9000 (36864) jump
    every 8th ping. The 4th byte is always 0xc9 in the capture.
    ASSUMPTION: the seed is UNPROVEN. A random 24-bit seed per run is
    used (top byte fixed 0xc9) - the BR bot used the same approach and
    stayed connected. Do NOT invent a seed derivation."""
    def __init__(self):
        self.seed = 0xC9000000 | random.getrandbits(24)
        self.t0 = None
        self.count = 0

    def token(self):
        now_ms = int(time.time() * 1000)
        if self.t0 is None:
            self.t0 = now_ms
        elapsed = now_ms - self.t0
        val = (self.seed + elapsed * 4 + 0x9000 * (self.count // 8)) & 0xFFFFFFFF
        self.count += 1
        return struct.pack("<I", val)


# ------------------------------------------------------------ UDP join + match
def play_match(info, match, map_code_36):
    """UDP join (HELLO, 3043 x2, 448) then the in-match loop
    (2001, ping, ACK, 2000 echo). Returns a short end-reason string.
    The TCP lobby sockets stay open (the lobby ping thread keeps
    running) until this returns; the caller closes them."""
    uid = info["account_id"]
    key = bytes.fromhex(match["match_key"])
    mask = match["mask"]
    match_id = match["match_id"]
    host, port = match["ip_port"].rsplit(":", 1)
    port = int(port)
    room_code = match.get("room_code") or map_code_36
    if len(room_code) != 36:
        room_code = map_code_36
    room_name = match.get("room_name") or "shani"
    my_ip = local_ip()
    log(f"UDP target {host}:{port} mask={mask} match_id={match_id} "
        f"room={room_name!r} my_ip={my_ip}")

    usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    usock.settimeout(0.5)
    usock.connect((host, port))
    udp_log_header(f"run target={host}:{port} mask={mask} "
                   f"match_id={match_id} room={room_name!r} uid={uid}")

    def udp_send(data, note=""):
        """Send one UDP packet, logging it (direction/len/full hex)."""
        udp_log("C->S", data, note)
        usock.send(data)

    def udp_recv():
        """Receive one UDP packet, logging it (direction/len/full hex).
        The note is a best-effort parsed cmd/order for readability."""
        raw = usock.recv(65536)
        note = ""
        try:
            h = parse_header(raw, key, mask)
            if h is not None:
                if h["short"]:
                    note = f"wire={wire_pair(h, mask)}"
                else:
                    note = f"cmd={h['cmd']} order={h['order']}"
            else:
                note = "unparsed"
        except Exception:
            note = "unparsed"
        udp_log("S->C", raw, note)
        return raw

    state = {
        "server_hello": False,
        "joined": False,
        "highest_order": -1,
        "last_ack_sent": 0.0,
        "last_traffic": time.time(),   # any non-ping S->C packet
        "last_2000": None,             # last 2000 tick time
        "last_ping_reply": None,
        "t_start": time.time(),
        "t_2001_start": None,
        # Handshake retry bookkeeping (see send_handshake / handle):
        # hello_count = server HELLOs seen (1st = the real one, 2+ =
        # retransmissions, i.e. the server has not accepted the
        # handshake); hello_retries = hello-ack+3043 re-sends done
        # (capped at 3); handshake_sent = the first hello-ack+3043s
        # have gone out; handshake_done = the server confirmed the
        # handshake (3045/3044 reply or a PING reply).
        "hello_count": 0,
        "hello_retries": 0,
        "handshake_sent": False,
        "handshake_done": False,
    }

    def send_handshake(tag=""):
        """Send hello-ack + both 3043s (same order/delays as the
        initial send). Used once for the initial handshake and again
        by handle() when the server retransmits HELLO. tag is '' for
        the initial send, ' (retry N/3)' for re-sends."""
        udp_send(build_hello_ack(key, mask), "hello-ack")
        log(f"Hello-ack sent (cmd 6){tag}")
        time.sleep(0.05)
        for step in (1, 2):
            pkt3043 = build_3043(uid, match_id, step, key, mask)
            assert len(pkt3043) == 42, f"3043 {len(pkt3043)}B, expected 42B"
            udp_send(pkt3043, f"3043 step {step}")
            log(f"3043 SENT (step {step}, 42B){tag}")
            time.sleep(0.01)
        state["handshake_sent"] = True

    def send_ack_if_needed():
        # Cumulative ACK of the highest server order seen, at most
        # one per 50ms.
        if state["highest_order"] < 0:
            return
        now = time.time()
        if now - state["last_ack_sent"] < 0.05:
            return
        try:
            udp_send(build_ack(state["highest_order"], key, mask), "ACK")
            state["last_ack_sent"] = now
        except Exception:
            pass

    def handle(raw):
        """Handle one received S->C packet. Returns 'end103' if the
        match-end header (cmd 103) was seen, else None."""
        h = parse_header(raw, key, mask)
        if h is None:
            return None
        # Long-header packets: cmd is unambiguous.
        if not h["short"]:
            cmd = h["cmd"]
            if cmd == 1:
                pt = decrypt_body(h, key)
                if pt and pt.startswith(b"\x00\x00\x10\x00\x00\x00"):
                    state["hello_count"] += 1
                    state["server_hello"] = True
                    state["last_traffic"] = time.time()
                    if state["hello_count"] == 1:
                        log("UDP HELLO ok (server HELLO received)")
                    else:
                        # Server HELLO retransmission: the server has
                        # not accepted our hello-ack/3043s (it keeps
                        # re-sending HELLO on a backoff timer until the
                        # handshake completes). Re-send hello-ack +
                        # both 3043s, at most 3 times, so this cannot
                        # loop forever. Only while the handshake is
                        # still unconfirmed (no 3045/3044 or PING
                        # reply yet) and the first handshake went out.
                        log(f"UDP HELLO retransmission #{state['hello_count'] - 1} "
                            f"(server HELLO received again)")
                        if (state["handshake_sent"]
                                and not state["handshake_done"]
                                and state["hello_retries"] < 3):
                            state["hello_retries"] += 1
                            log(f"Handshake unconfirmed - re-sending "
                                f"hello-ack + 3043s "
                                f"(retry {state['hello_retries']}/3)")
                            try:
                                send_handshake(
                                    f" (retry {state['hello_retries']}/3)")
                            except Exception as e:
                                log(f"Handshake retry failed: {e}")
                return None
            if cmd == 103:
                # Match end. The BODY is session-key encrypted and
                # undecryptable, but the HEADER (cmd=103, order=99)
                # is only XORed with key[0], so it is visible. This
                # is a fast-path end signal; the idle rules below
                # are the fallback if it is ever missed.
                log("Match-end header seen (cmd 103)")
                return "end103"
            if cmd in (3044, 3045):
                # Server accepted a 3043: the handshake is confirmed,
                # so no more hello-ack/3043 retries are needed.
                state["handshake_done"] = True
                state["highest_order"] = max(state["highest_order"], h["order"])
                state["last_traffic"] = time.time()
                send_ack_if_needed()
                return None
            if cmd in (99, 176, 849, 726, 101, 118, 130, 135, 144, 1900,
                       1901, 2049, 216, 258, 581, 720, 728, 753, 770, 816,
                       943, 1019, 1343, 1446, 1700):
                state["highest_order"] = max(state["highest_order"], h["order"])
                state["last_traffic"] = time.time()
                send_ack_if_needed()
                return None
            state["last_traffic"] = time.time()
            return None
        # Short-header packets: identify by the (cmd, plen) pair.
        # A short packet carries no order field, so wire_pair() returns
        # (cmd, plen) - the PING reply is (3, 5), the hello ack is
        # (6, 2), the server ACK is (2, 16).
        wp = wire_pair(h, mask)
        if wp == (3, 5):
            # Server answered our PING: the handshake is confirmed.
            state["handshake_done"] = True
            state["last_ping_reply"] = time.time()
            return None
        if wp == (6, 2):
            return None  # 10B hello ack, nothing to do
        if wp == (2, 16):
            return None  # server ACK of our packets, nothing to do
        if wp[0] == 2000:
            pt = h["body"]
            if pt:
                try:
                    value, _ = read_uvarint(pt, 0)
                except Exception:
                    value = None
                if value is not None:
                    state["last_2000"] = time.time()
                    state["last_traffic"] = time.time()
                    try:
                        udp_send(build_2000_echo(value, key, mask),
                                 "2000 echo")
                    except Exception:
                        pass
            return None
        state["last_traffic"] = time.time()
        return None

    # ---- join: HELLO -> server HELLO -> hello-ack -> 3043 x2 ----
    suffix = random.randint(1000, 9999)
    hello_pkt = build_hello(uid, suffix, key, mask)
    assert len(hello_pkt) == 50, f"HELLO {len(hello_pkt)}B, expected 50B"
    joined = False
    for attempt in range(3):
        udp_send(hello_pkt, "HELLO")
        log(f"UDP HELLO sent (50B, suffix {suffix}, attempt {attempt + 1})")
        t_end = time.time() + 5.0
        while time.time() < t_end:
            try:
                raw = udp_recv()
            except socket.timeout:
                continue
            except Exception:
                break
            if handle(raw) is not None:
                pass
            if state["server_hello"]:
                joined = True
                break
        if joined:
            break
    if not joined:
        usock.close()
        return "NO SERVER HELLO (3 attempts)"

    send_handshake()
    # Let the 3045/3044 replies arrive (they get ACKed by handle()).
    t_end = time.time() + 2.0
    while time.time() < t_end:
        try:
            raw = udp_recv()
        except socket.timeout:
            continue
        except Exception:
            break
        handle(raw)

    # ---- PING (proves the channel is alive) -> 448 ----
    ping_clock = PingClock()
    udp_send(build_ping(ping_clock.token(), key, mask), "PING")
    log("PING sent (16B)")
    t_end = time.time() + 2.0
    while time.time() < t_end:
        try:
            raw = udp_recv()
        except socket.timeout:
            continue
        except Exception:
            break
        handle(raw)
        if state["last_ping_reply"]:
            log("PING reply received")
            break

    pkt448 = build_448(uid, match_id, room_code, room_name, my_ip, key, mask)
    udp_send(pkt448, "448")
    log(f"448 SENT ({len(pkt448)}B)")
    state["t_2001_start"] = time.time()
    state["last_traffic"] = time.time()
    log("IN MATCH")

    # ---- in-match loop: 2001 ~1.4/s, ping ~1/s, ACK, 2000 echo ----
    last_2001 = 0.0
    last_ping = 0.0
    end_reason = None
    while True:
        now = time.time()
        in_match_for = now - state["t_start"]
        # End rules (in order):
        #  1. cmd 103 header (handled inside handle(), returns 'end103')
        #  2. 2000 silence: no server time tick for 12s (ticks come
        #     every ~2s) - fires ~12s after the server stops ticking.
        #  3. Idle: no non-ping, non-2000 match traffic for 30s after
        #     60s in-match (v6's rule).
        #  4. Hard cap 180s (safety; the capture's matches run ~30s
        #     of server ticks, so this should never fire).
        if state["last_2000"] is not None and now - state["last_2000"] > 12.0:
            end_reason = "MATCH END (2000 silence)"
            break
        if in_match_for > 60.0 and now - state["last_traffic"] > 30.0:
            end_reason = "MATCH END (idle 30s)"
            break
        if in_match_for > 180.0:
            end_reason = "MATCH END (180s cap)"
            break
        try:
            raw = udp_recv()
            if handle(raw) == "end103":
                end_reason = "MATCH END (103 seen)"
                break
        except socket.timeout:
            pass
        except Exception:
            break
        now = time.time()
        if now - last_2001 >= 0.7:
            f23 = 6130 + int((now - state["t_2001_start"]) * 1000)
            try:
                udp_send(build_2001(f23, key, mask), "2001")
            except Exception:
                pass
            last_2001 = now
        if now - last_ping >= 1.0:
            try:
                udp_send(build_ping(ping_clock.token(), key, mask), "PING")
            except Exception:
                pass
            last_ping = now
    usock.close()
    return end_reason or "MATCH END (unknown)"


# ------------------------------------------------------------ main
# ======================================================================
# ACCOUNT CREATION - from the emote bot's fast_gen.py (lines 9-717),
# logic unchanged. Only 4 names renamed to avoid clashing with this
# file: RELEASE_VER->GEN_RELEASE_VER, encode_varint->gen_encode_varint,
# major_login->gen_major_login, log->gen_log. The Flask import and
# logging.basicConfig were dropped. Creation flow: guest register ->
# token grant (OLD endpoint) -> MajorRegister -> MajorLogin ->
# ChooseRegion (PK). Call generate_single_account("PK", "shani", "pak").
# ======================================================================
import os, sys, time, threading, json, random, requests, re, codecs, base64, hmac, hashlib, string, logging
import queue
from datetime import datetime, timezone
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
import urllib3
import concurrent.futures
import uuid
import ipaddress

urllib3.disable_warnings()

# ========== LOG ==========
gen_log = logging.getLogger("ffgen")

# ========== DEBUG SYSTEM ==========
_thread_local = threading.local()

def _safe(v):
    if v is None or isinstance(v, (str, int, float, bool)): return v
    if isinstance(v, (bytes, bytearray)):
        try: return v.decode("utf-8")
        except Exception: return bytes(v).hex()
    if isinstance(v, dict): return {str(k): _safe(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)): return [_safe(x) for x in v]
    return str(v)

def _is_debug(): return bool(getattr(_thread_local, "debug_enabled", False))

def dbg(tag, **fields):
    if not _is_debug(): return
    payload = {"ts": datetime.now().isoformat()}
    payload.update({k: _safe(v) for k, v in fields.items()})
    try: line = json.dumps(payload, ensure_ascii=False)
    except Exception: line = str(payload)
    print(f"[DEBUG] {tag} :: {line}", flush=True)

def _dbg_resp_raw(tag, resp):
    if resp is None:
        dbg(f"{tag}.resp_raw", len=0, raw=None, utf8=None, hex=None); return
    try: content = resp.content
    except Exception: content = b""
    try: text = resp.text
    except Exception:
        try: text = content.decode("utf-8", errors="replace")
        except Exception: text = ""
    dbg(f"{tag}.resp_raw", len=len(content), raw=repr(content), utf8=text, hex=content.hex() if content else "")

# ========== CONFIG ==========
REGION_LANG = {"ME":"ar","IND":"hi","ID":"id","VN":"vi","TH":"th","BD":"bn","PK":"ur","TW":"zh","CIS":"ru","SAC":"es","BR":"pt"}
HEX_KEY = bytes.fromhex("32656534343831396539623435393838343531343130363762323831363231383734643064356437616639643866376530306331653534373135623764316533")
HEX_KEY_STR = HEX_KEY.decode()

# Timeout pendek, NO RETRY
OPT = {'timeout': (3, 5), 'retries': 0}
RARITY_SCORE_THRESHOLD = 8

# HARDCODED — 150 worker, target 100 acc/s
FIXED_WORKERS      = 150
TARGET_ACC_PER_SEC = 100.0
GEN_RELEASE_VER        = "OB55"
GAME_VERSION       = "2.132.4"

# ========== IP SPOOFING ==========
def _build_ip_pool():
    pool = set()
    ranges = [
        ("1.",400),("5.",400),("14.",400),("27.",400),("31.",400),("36.",400),("37.",400),("39.",400),
        ("41.",400),("42.",400),("43.",400),("45.",400),("46.",400),("47.",400),("49.",400),("58.",400),
        ("59.",400),("60.",400),("61.",400),("62.",400),("77.",400),("78.",400),("79.",400),("80.",400),
        ("81.",400),("82.",400),("83.",400),("84.",400),("85.",400),("86.",400),("87.",400),("88.",400),
        ("89.",400),("90.",400),("91.",400),("92.",400),("93.",400),("94.",400),("95.",400),("101.",400),
        ("102.",400),("103.",400),("104.",400),("105.",400),("106.",400),("107.",400),("108.",400),("109.",400),
        ("110.",400),("111.",400),("112.",400),("113.",400),("114.",400),("115.",400),("116.",400),("117.",400),
        ("118.",400),("119.",400),("120.",400),("121.",400),("122.",400),("123.",400),("124.",400),("125.",400),
        ("126.",400),("128.",400),("129.",400),("130.",400),("131.",400),("132.",400),("133.",400),("134.",400),
        ("135.",400),("136.",400),("137.",400),("138.",400),("139.",400),("140.",400),("141.",400),("142.",400),
        ("143.",400),("144.",400),("145.",400),("146.",400),("147.",400),("148.",400),("149.",400),("150.",400),
        ("151.",400),("152.",400),("153.",400),("154.",400),("155.",400),("156.",400),("157.",400),("158.",400),
        ("159.",400),("160.",400),("161.",400),("162.",400),("163.",400),("164.",400),("165.",400),("166.",400),
        ("167.",400),("168.",400),("169.",400),("170.",400),("171.",400),("172.",400),("173.",400),("174.",400),
        ("175.",400),("176.",400),("177.",400),("178.",400),("179.",400),("180.",400),("181.",400),("182.",400),
        ("183.",400),("184.",400),("185.",400),("186.",400),("187.",400),("188.",400),("189.",400),("190.",400),
        ("191.",400),("192.",400),("193.",400),("194.",400),("195.",400),("196.",400),("197.",400),("198.",400),
        ("199.",400),("200.",400),("201.",400),("202.",400),("203.",400),("204.",400),("205.",400),("206.",400),
        ("207.",400),("208.",400),("209.",400),("210.",400),("211.",400),("212.",400),("213.",400),("214.",400),
        ("215.",400),("216.",400),("217.",400),("218.",400),("219.",400),("220.",400),("221.",400),("222.",400),
        ("223.",400),
    ]
    private_ranges = [
        ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("169.254.0.0/16"), ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("240.0.0.0/4"),
    ]
    for pfx, cnt in ranges:
        for _ in range(cnt):
            ip_str = f"{pfx}{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if any(ip_obj in net for net in private_ranges): continue
                pool.add(ip_str)
            except Exception: continue
    pl = list(pool); random.shuffle(pl); return pl

print("[*] Building IP pool...")
IP_POOL = _build_ip_pool()
print(f"[+] IP pool ready: {len(IP_POOL)} IPs")

def pick_ip():
    if not IP_POOL:
        return f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
    return IP_POOL[random.randint(0, len(IP_POOL) - 1)]

def ip_headers():
    real = pick_ip()
    chain = [real]
    for _ in range(random.randint(1, 3)): chain.append(pick_ip())
    return {
        "X-Forwarded-For": ", ".join(chain),
        "X-Real-IP": real, "X-Client-IP": real, "X-Originating-IP": real,
        "X-Remote-IP": real, "X-Remote-Addr": real,
        "Forwarded": f"for={real};proto=https", "CF-Connecting-IP": real,
    }

# ========== DEVICE POOL ==========
class DevicePool:
    _devices, _index, _lock = [], 0, threading.Lock()
    DEVICE_MODELS = [
        ("Asus ASUS_I005DA", "ARMv7 VFPv3 NEON VMH | 2400 | 2", "Adreno (TM) 640"),
        ("SM-A525F", "ARMv8 VFPv4 NEON VMH | 2200 | 8", "Adreno (TM) 618"),
        ("SM-A325M", "ARMv8 VFPv4 NEON VMH | 2000 | 8", "Mali-G52"),
        ("SM-S918B", "ARMv8 VFPv4 NEON VMH | 3200 | 8", "Adreno (TM) 740"),
        ("Redmi Note 10","ARMv8 VFPv4 NEON VMH | 2200 | 8","Adreno (TM) 619"),
        ("Redmi Note 11","ARMv8 VFPv4 NEON VMH | 2400 | 8","Adreno (TM) 610"),
        ("Poco X3","ARMv8 VFPv4 NEON VMH | 2300 | 8","Adreno (TM) 618"),
        ("Poco M4 Pro","ARMv8 VFPv4 NEON VMH | 2200 | 8","Mali-G57"),
        ("Pixel 6","ARMv8 VFPv4 NEON VMH | 2800 | 8","Mali-G78"),
        ("Pixel 7 Pro","ARMv8 VFPv4 NEON VMH | 2800 | 8","Mali-G710"),
        ("OnePlus 9","ARMv8 VFPv4 NEON VMH | 2800 | 8","Adreno (TM) 660"),
        ("OnePlus 11","ARMv8 VFPv4 NEON VMH | 3200 | 8","Adreno (TM) 740"),
        ("Xiaomi 13 Pro","ARMv8 VFPv4 NEON VMH | 3200 | 8","Adreno (TM) 740"),
        ("Infinix X6819","ARMv8 VFPv4 NEON VMH | 2400 | 8","Mali-G57"),
        ("vivo 1906","ARMv8 VFPv4 NEON VMH | 2000 | 8","Adreno (TM) 610"),
        ("OPPO CPH2211","ARMv8 VFPv4 NEON VMH | 2200 | 8","Adreno (TM) 619"),
        ("realme RMX3363","ARMv8 VFPv4 NEON VMH | 2400 | 8","Adreno (TM) 642"),
        ("TECNO KI5","ARMv8 VFPv4 NEON VMH | 2000 | 8","Mali-G52"),
    ]
    ANDROID_VERSIONS = [
        ("Android OS 9 / API-28 (PI/rel.cjw.20220518.114133)","9","28"),
        ("Android OS 10 / API-29 (QKQ1.200114.002)","10","29"),
        ("Android OS 11 / API-30 (RP1A.201005.001)","11","30"),
        ("Android OS 12 / API-31 (SP1A.210812.016)","12","31"),
        ("Android OS 12L / API-32 (SP2A.220505.002)","12","32"),
        ("Android OS 13 / API-33 (TQ3A.230805.001)","13","33"),
        ("Android OS 14 / API-34 (UP1A.231005.007)","14","34"),
    ]
    NETWORKS  = ["WIFI","4G","5G"]
    OPERATORS = ["ATM Mobils","Telkomsel","Indosat","XL Axiata","Airtel","Jio","Vodafone","Globe","Smart","Viettel","Mobifone","Claro","Vivo"]
    SDK_VER   = ["4.0.38","4.0.39","4.0.40","4.0.41","4.0.42"]

    @classmethod
    def _rh(cls, n): return ''.join(random.choices("0123456789abcdef", k=n))
    @classmethod
    def _uuid(cls): return f"{cls._rh(8)}-{cls._rh(4)}-{cls._rh(4)}-{cls._rh(4)}-{cls._rh(12)}"
    @classmethod
    def _mac(cls):  return "02:" + ":".join(cls._rh(2) for _ in range(5))

    @classmethod
    def init_pool(cls, count=2500):
        if cls._devices: return
        for _ in range(count):
            model, cpu, gpu = random.choice(cls.DEVICE_MODELS)
            android_full, android_ver, api = random.choice(cls.ANDROID_VERSIONS)
            dev = {
                "model": model, "brand": model.split()[0], "cpu": cpu, "gpu": gpu,
                "android_full": android_full, "android_version": android_ver, "api_level": api,
                "operator": random.choice(cls.OPERATORS), "network": random.choice(cls.NETWORKS),
                "sdk": random.choice(cls.SDK_VER), "mac": cls._mac(),
                "device_id": cls._rh(32), "android_id": cls._rh(16), "uuid": cls._uuid(),
                "imei": cls._rh(15), "fingerprint": cls._rh(40), "gl_renderer": "OpenGL ES 3.2",
                "lang_code": random.choice(["en","in","ar","hi","vi","th","pt","ru","es","bn","ur","zh"]),
            }
            dev["_hdr"] = {
                "X-Device-Id": dev["device_id"], "X-Android-Id": dev["android_id"],
                "X-Device-Model": dev["model"],  "X-Device-Brand": dev["brand"],
                "X-OS-Version": dev["android_version"], "X-API-Level": dev["api_level"],
                "X-SDK-Version": dev["sdk"], "X-Network-Type": dev["network"],
                "X-Operator": dev["operator"], "X-IMEI": dev["imei"],
                "X-Mac": dev["mac"], "X-Client-Uuid": dev["uuid"],
            }
            dev["_gpu_full"] = f"{gpu}|OpenGL ES 3.2"
            cls._devices.append(dev)

    @classmethod
    def get(cls):
        with cls._lock:
            dev = cls._devices[cls._index % len(cls._devices)]
            cls._index += 1
            return dev

    @classmethod
    def headers(cls, device=None):
        d = device or cls.get()
        return d.get("_hdr") or {}

DevicePool.init_pool(2500)
print(f"[+] Device pool ready: {len(DevicePool._devices)} devices")

# ---- Thread-local ----
def get_thread_device():
    if not hasattr(_thread_local, "device"):
        _thread_local.device = DevicePool.get()
        _thread_local.dev_headers = _thread_local.device["_hdr"]
    return _thread_local.device

def get_thread_dev_headers():
    if not hasattr(_thread_local, "dev_headers"):
        _thread_local.device = DevicePool.get()
        _thread_local.dev_headers = _thread_local.device["_hdr"]
    return _thread_local.dev_headers

def reset_thread_session():
    """ HANYA clear cookie, TIDAK rotate device."""
    s = getattr(_thread_local, "session", None)
    if s is not None: s.cookies.clear()

def get_thread_session():
    s = getattr(_thread_local, "session", None)
    if s is None:
        s = requests.Session()
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=8, pool_maxsize=8,     
            max_retries=0, pool_block=False
        )
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.verify = False
        s.headers.update({
            "Accept": "application/json",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
        })
        _thread_local.session = s
    return s

def encode_f14(s):
    ks = [0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,
          0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,
          0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,
          0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30]
    return bytes(ord(c) ^ ks[i % len(ks)] for i, c in enumerate(s))

FIELD_22 = bytes.fromhex(
    "4747524501010100620200001052aa0d669c6a368f08338060d2ee0690053af84a41edcd3558556ec10f24f4"
    "6c93ac64ca41a16732c46a2cb071246a79b8929032f9e1b6f4ef331bd53cabf29b09b97349a46e9863c0314e"
    "1a0d80819fef8aabf03876b3d037db354a7ccb5c1bce96411fb3753f6f50e44c69c4ed617fa30efb8ffc0517"
    "ff2f636739be1f304d999cfd6fd48bf69454199794c3dc88f55a4bdbd66534d5a061359cdfd1fb680cd37918"
    "df9fdb3cf7d80067b0a3506c90063cf62b2ccec11e23913a2fd7c4ef091331967bb518a5ad1e551146b90821"
    "be800883abadde39d6c80a5d798611466c748f075481806c5842ce45e6bd4e3368ec08fe2ec41ceb880cd862"
    "49eb71693f79f0bccf9e590c3fae12519fe08c7a1905d0927690109e0df28574bb14847225db1a59230e6662"
    "ed7730e15ff9a6c815cb41b420edeada735a4b03e181037c37c2c850257311df2f07b0a56e759372cbd0268e"
    "3f13a292ee4373e38ab5096e0342a5e0d7fec6da2bbc265d74baadd2b24ee4f74862f82c21d6694bac53f8ce"
    "80312a30068a6276a641c19b11d0305c6fe2f531ac7de578b29f543697f5c73663e6f23aa15277b6122dcd4d"
    "4171e38f9ac0b173f39c58416a16c5c1f4a35acd065ce78f449cf538a249339e763272d458e4ed86c976591a"
    "9c066b3a37111e44091eb6b5a795249f3e5145db022a6055f2cc675936391312f688f89627845df222a91156"
    "555225be36f9714a0ba50246d0f003bda3c9c1292ab73b4f79635ddd023218eda93a302d79e023404c143965"
    "44a930b98ed54771aca7fec10d095587685b473e81a9619764fad9256529dcd6e911f4f4629612287d4ee3ec"
    "5389f6ec4ec020b0e2aac017232a9197be9e46239ce690fe5d4872b2e98e651510c971667f3aca8b59f3e9d5"
    "0e43"
)

# ========== UA POOL BESAR ==========
USER_AGENTS_POOL = [
    "GarenaMSDK/4.0.39(SM-A325M;Android 13;en;HK;)",
    "GarenaMSDK/4.0.38(Redmi Note 10;Android 12;en;ID;)",
    "GarenaMSDK/4.0.40(Poco X3;Android 11;en;SG;)",
    "GarenaMSDK/4.0.41(SM-S918B;Android 14;en;IN;)",
    "GarenaMSDK/4.0.42(OnePlus 11;Android 13;en;US;)",
    "GarenaMSDK/4.0.39(Xiaomi 13 Pro;Android 13;pt;BR;)",
    "GarenaMSDK/4.0.40(Pixel 7 Pro;Android 14;en;US;)",
    "GarenaMSDK/4.0.38(ASUS ROG Phone 7;Android 13;id;ID;)",
    "GarenaMSDK/4.0.41(Infinix Note 12;Android 12;th;TH;)",
    "GarenaMSDK/4.0.43(SM-G998B;Android 13;ar;EG;)",
    "GarenaMSDK/4.0.37(Redmi Note 11;Android 11;es;MX;)",
    "GarenaMSDK/4.0.40(Poco F5;Android 13;en;VN;)",
    "GarenaMSDK/4.0.42(Realme GT 3;Android 13;hi;IN;)",
    "GarenaMSDK/4.0.39(Vivo V27;Android 13;en;PH;)",
    "GarenaMSDK/4.0.41(OPPO Reno 10;Android 13;id;ID;)",
    "GarenaMSDK/4.0.38(Tecno Camon 20;Android 13;fr;FR;)",
    "GarenaMSDK/4.0.40(Huawei P50;Android 11;ar;SA;)",
    "GarenaMSDK/4.0.42(Lenovo Legion Y70;Android 12;zh;TW;)",
    "GarenaMSDK/4.0.39(Zuck Z5 Pro;Android 11;en;US;)",
    "GarenaMSDK/4.0.44(SM-S928B;Android 14;en;SG;)",
    "GarenaMSDK/4.0.42(Xiaomi 14;Android 14;id;ID;)",
    "GarenaMSDK/4.0.40(Poco X5 Pro;Android 12;en;MY;)",
    "GarenaMSDK/4.0.41(Oppo Find X5;Android 13;th;TH;)",
    "GarenaMSDK/4.0.39(Vivo X80;Android 12;vi;VN;)",
    "GarenaMSDK/4.0.43(Realme 11 Pro;Android 13;hi;IN;)",
    "GarenaMSDK/4.0.38(Infinix Zero 30;Android 13;ar;SA;)",
    "GarenaMSDK/4.0.40(Tecno Phantom V;Android 13;pt;BR;)",
    "GarenaMSDK/4.0.42(Samsung A54;Android 13;es;MX;)",
    "GarenaMSDK/4.0.39(Samsung A34;Android 13;en;PH;)",
]

_SAMSUNG_MODELS = [
    ("SM-A325M","13"),("SM-A525F","13"),("SM-A725F","13"),("SM-A127F","12"),
    ("SM-A037F","11"),("SM-A546E","14"),("SM-A346E","14"),("SM-A146P","13"),
    ("SM-M236B","13"),("SM-M536B","14"),("SM-S901E","13"),("SM-S908E","13"),
    ("SM-S918B","14"),("SM-G998B","13"),("SM-G991B","13"),("SM-A135F","13"),
    ("SM-A226B","13"),("SM-A536B","14"),("SM-M135F","13"),("SM-A045F","13"),
]
_SAMSUNG_REGS = ["HK","ID","SG","MY","PH","TH","VN"]
for _model, _osv in _SAMSUNG_MODELS:
    for _reg in _SAMSUNG_REGS:
        USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.39({_model};Android {_osv};en;{_reg};)")

_XIAOMI_MODELS = ["Poco X3","Poco X3 Pro","Poco F3","Poco F4","Poco F5","Poco M4 Pro","Poco M5",
                  "Xiaomi 12","Xiaomi 12 Pro","Xiaomi 13 Pro","Xiaomi 14","Xiaomi 14 Pro",
                  "Xiaomi 11T","Xiaomi 11T Pro","Redmi Note 10","Redmi Note 11","Redmi Note 12",
                  "Redmi Note 13","Redmi 9","Redmi 10","Redmi 12"]
for _model in _XIAOMI_MODELS:
    for _osv in ["11","12","13","14"]:
        for _reg in _SAMSUNG_REGS:
            USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.40({_model};Android {_osv};en;{_reg};)")

_OPPO_MODELS = ["CPH2025","CPH2219","CPH2345","CPH2449","CPH2557","CPH2509","CPH2601"]
for _model in _OPPO_MODELS:
    for _osv in ["12","13","14"]:
        for _reg in _SAMSUNG_REGS:
            USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.39({_model};Android {_osv};en;{_reg};)")

_VIVO_MODELS = ["V2024","V2048","V2120","V2146","V2229","V2307"]
for _model in _VIVO_MODELS:
    for _osv in ["12","13","14"]:
        for _reg in _SAMSUNG_REGS:
            USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.39({_model};Android {_osv};en;{_reg};)")

_REALME_MODELS = ["RMX2020","RMX3360","RMX3363","RMX3630","RMX3700","RMX3686","RMX3636","RMX3624"]
for _model in _REALME_MODELS:
    for _osv in ["11","12","13","14"]:
        for _reg in _SAMSUNG_REGS:
            USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.39({_model};Android {_osv};en;{_reg};)")

_ONEPLUS_MODELS = ["CPH2411","CPH2451","CPH2477","CPH2487","CPH2493"]
for _model in _ONEPLUS_MODELS:
    for _osv in ["13","14"]:
        for _reg in _SAMSUNG_REGS:
            USER_AGENTS_POOL.append(f"GarenaMSDK/4.0.39({_model};Android {_osv};en;{_reg};)")

USER_AGENTS_POOL = list(dict.fromkeys(USER_AGENTS_POOL))
print(f"[+] UA pool ready: {len(USER_AGENTS_POOL)} UAs")

def random_ua(): return random.choice(USER_AGENTS_POOL)

# ========== HTTP — NO RETRY ==========
_IP_HEADER_KEYS = ("X-Forwarded-For","X-Real-IP","X-Client-IP","CF-Connecting-IP","X-Originating-IP")

def _merge_headers(headers, device=None, rotate_ip=False):
    if headers is None: headers = {}
    merged = dict(headers)
    dev_h = DevicePool.headers(device) if device is not None else get_thread_dev_headers()
    for k, v in dev_h.items():
        merged.setdefault(k, v)
    if rotate_ip or "X-Forwarded-For" not in merged:
        iph = ip_headers()
        merged.update(iph)
    return merged

def request_retry(method, url, tag="HTTP", **kwargs):
    """ NO retry, fail-fast."""
    sess = get_thread_session()
    try:
        kwargs.setdefault('timeout', OPT['timeout'])
        kwargs['headers'] = _merge_headers(kwargs.get('headers'), rotate_ip=False)
        kwargs['verify'] = False
        if _is_debug():
            dbg(f"{tag}.request", method=method, url=url,
                device=get_thread_device().get("model"))
        resp = sess.request(method, url, **kwargs)
        if _is_debug():
            dbg(f"{tag}.status", value=str(resp.status_code))
            _dbg_resp_raw(tag, resp)
        return resp
    except Exception as e:
        if _is_debug(): dbg(f"{tag}.error", raw=str(e))
        return None

# ========== ENCRYPTION ==========
def gen_encode_varint(n):
    if n < 0: return b''
    result = []
    while True:
        byte = n & 0x7F; n >>= 7
        if n: byte |= 0x80
        result.append(byte)
        if not n: break
    return bytes(result)

def create_proto_field(field_num, value):
    if isinstance(value, dict):
        nested = create_proto_field(field_num, value)
        return gen_encode_varint((field_num << 3) | 2) + gen_encode_varint(len(nested)) + nested
    elif isinstance(value, int):
        return gen_encode_varint((field_num << 3) | 0) + gen_encode_varint(value)
    elif isinstance(value, (str, bytes)):
        ev = value.encode() if isinstance(value, str) else value
        return gen_encode_varint((field_num << 3) | 2) + gen_encode_varint(len(ev)) + ev
    return b''

def build_proto(fields):
    return b''.join(create_proto_field(k, v) for k, v in fields.items())

_AES_KEY = bytes([89,103,38,116,99,37,68,69,117,104,54,37,90,99,94,56])
_AES_IV  = bytes([54,111,121,90,68,114,50,50,69,51,121,99,104,106,77,37])

def aes_encrypt(hex_data):
    data = bytes.fromhex(hex_data)
    return AES.new(_AES_KEY, AES.MODE_CBC, _AES_IV).encrypt(pad(data, AES.block_size))

def encrypt_api(plain_hex):
    plain = bytes.fromhex(plain_hex)
    return AES.new(_AES_KEY, AES.MODE_CBC, _AES_IV).encrypt(pad(plain, AES.block_size)).hex()

# ========== CREATE ACCOUNT ==========
def create_account(region, account_name, password_prefix):
    try:
        reset_thread_session()   # ⚡ cuma clear cookie
        rand_part = "".join(random.choices("0123456789ABCDEF", k=16))
        password = f"{password_prefix}_{rand_part}"
        url = "https://100067.connect.garena.com/api/v2/oauth/guest:register"
        payload = {"app_id": 100067, "client_type": 2, "password": password, "source": 2}
        body_json = json.dumps(payload, separators=(",", ":"))
        signature = hmac.new(HEX_KEY, body_json.encode("utf-8"), hashlib.sha256).hexdigest()

        dev = get_thread_device()
        headers = _merge_headers({
            "User-Agent": random_ua(),
            "Connection": "Keep-Alive",
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
            "Authorization": f"Signature {signature}",
            "Content-Type": "application/json; charset=utf-8",
            "Host": "100067.connect.garena.com",
        }, device=dev)

        resp = request_retry('POST', url, tag="Register", headers=headers, data=body_json)
        if resp and resp.status_code == 200:
            res = resp.json()
            if "data" in res and "uid" in res["data"]:
                uid = str(res["data"]["uid"])
                return get_token(uid, password, region, account_name, password_prefix)
        return None
    except Exception:
        return None

def get_token(uid, password, region, account_name, password_prefix):
    try:
        url = "https://100067.connect.garena.com/oauth/guest/token/grant"
        dev = get_thread_device()
        headers = _merge_headers({
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": random_ua(),
        }, device=dev)
        body = {"uid": uid, "password": password, "response_type": "token",
                "client_type": "2", "client_secret": HEX_KEY_STR, "client_id": "100067"}

        resp = request_retry('POST', url, tag="Token", headers=headers, data=body)
        if resp and resp.status_code == 200 and 'open_id' in resp.json():
            j = resp.json()
            open_id = j['open_id']
            access_token = j["access_token"]

            keystream = [0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30,0x31,0x37,0x30,0x30,0x30,0x30,0x30,0x32,0x30]
            encoded = "".join(chr(ord(open_id[i]) ^ keystream[i % len(keystream)]) for i in range(len(open_id)))
            field = codecs.decode(
                ''.join(c if 32 <= ord(c) <= 126 else f'\\u{ord(c):04x}' for c in encoded),
                'unicode_escape'
            ).encode('latin1')
            return major_register(access_token, open_id, field, uid, password, region, account_name, password_prefix)
        return None
    except Exception:
        return None

def major_register(access_token, open_id, field, uid, password, region, account_name, password_prefix):
    try:
        url = ("https://loginbp.mainecoonnodex.com/MajorRegister"
               if region.upper() not in ["ME","TH"]
               else "https://loginbp.common.ggbluefox.com/MajorRegister")
        name = generate_random_name(account_name)
        dev = get_thread_device()
        headers = _merge_headers({
            'Host': 'loginbp.mainecoonnodex.com',
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip',
            'Authorization': 'Bearer', 'X-GA': 'v1 1',
            'ReleaseVersion': GEN_RELEASE_VER,
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Unity-Version': '2018.4.12f1',
        }, device=dev)
        lang = REGION_LANG.get(region.upper(), "en")
        reg_msg = {1: name, 2: access_token, 3: open_id, 5: 102000007, 6: 4, 7: 1, 13: 1,
                    14: encode_f14(open_id), 15: lang, 16: 2, 20: GAME_VERSION, 21: 1, 22: FIELD_22}
        encrypted = aes_encrypt(build_proto(reg_msg).hex())

        request_retry('POST', url, tag="MajorRegister", headers=headers, data=encrypted)
        login_result = gen_major_login(uid, password, access_token, open_id, region)
        account_id = login_result.get("account_id", "N/A")
        jwt_token  = login_result.get("jwt_token", "")
        if account_id != "N/A":
            if jwt_token and region.upper() != "BR":
                try: force_region_bind(region, jwt_token)
                except: pass
            return {
                "uid": uid, "password": password, "name": name, "region": region,
                "account_id": account_id, "jwt_token": jwt_token,
                "device_model": dev["model"], "device_id": dev["device_id"],
                "created_at": datetime.now().isoformat()
            }
        return None
    except Exception:
        return None

def gen_major_login(uid, password, access_token, open_id, region):
    try:
        lang = REGION_LANG.get(region.upper(), "en")
        dev  = get_thread_device()
        gpu_full, gpu, model = dev["_gpu_full"], dev["gpu"], dev["model"]
        os_str, operator, network = dev["android_full"], dev["operator"], dev["network"]
        device_uuid, cpu = dev["uuid"], dev["cpu"]
        ip_addr = pick_ip()

        open_id_b = open_id.encode() if isinstance(open_id, str) else open_id
        access_token_b = access_token.encode() if isinstance(access_token, str) else access_token

        payload_dict = {
            3:  datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S'),
            4:  b'free fire', 5: 1, 7: GAME_VERSION, 8: os_str, 9: b'Handheld',
            10: operator, 11: network, 12: 1280, 13: 720, 14: b'240', 15: cpu,
            16: random.choice([5951, 6000, 6100, 5500]), 17: gpu, 18: gpu_full,
            19: f'Google|{device_uuid}', 20: ip_addr, 21: lang, 22: open_id_b,
            23: b'4', 24: b'Handheld', 25: model, 26: lang, 29: access_token_b,
            30: 1, 41: operator, 42: network,
            57: b'1ac4b80ecf0478a44203bf8fac6120f5',
            60: 30000, 61: 30000, 62: 2519, 63: 243,
            64: 32357, 65: 34308, 66: 32357, 67: 34308, 73: 1,
            74: b'/data/app/~~iw-K-GR3srU7dLE-UxJ4bg==/com.dts.freefiremax-kbPhw3SUYautW0I_oayB_A==/lib/arm',
            76: 2,
            77: b'428775ab8c8845bd341b5357ec61d15e|/data/app/~~iw-K-GR3srU7dLE-UxJ4bg==/com.dts.freefiremax-kbPhw3SUYautW0I_oayB_A==/base.apk',
            78: 2, 79: 1, 81: b'32', 83: b'2019118525', 85: 3,
            86: b'OpenGLES3', 87: 4095, 88: 4,
            92: random.choice([19788, 20000, 21000]),
            93: b'android_max',
            94: b'KqsHT2gyPt7vUCc9SCjv2ioi3WEZSEL86ErvXB38suVVK/Z4IVt78ESl/r2S15C1pqu/j6ZmgFL7HbwoFiiVconX08ooKiisQffvEAPCo/C+Lahr',
            96: b'{"cur_rate":null,"support_etc2":true}',
            97: 1, 98: 1, 99: b'4', 100: b'4', 102: b'', 104: 77149, 105: 1,
            106: b'https://dl.cdn.freefiremobile.com/live/ABHotUpdates/|https://dl-core.cdn.freefiremobile.com/live/ABHotUpdates/|6b2078db9d22dd98f8e9386a39af8462',
            107: b'c8e41b7a93f02d56e1a94c7b8203f5d1',
        }
        data = build_proto(payload_dict)

        url = ("https://loginbp.mainecoonnodex.com/MajorLogin"
               if region.upper() not in ["ME", "TH"]
               else "https://loginbp.common.ggbluefox.com/MajorLogin")

        headers = _merge_headers({
            'Host': 'loginbp.mainecoonnodex.com',
            'User-Agent': 'UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)',
            'Accept': '*/*', 'Accept-Encoding': 'deflate, gzip',
            'Authorization': 'Bearer', 'X-GA': 'v1 1',
            'X-Ga-Sv': '1789534056',
            'ReleaseVersion': GEN_RELEASE_VER,
            'Content-Type': 'application/x-www-form-urlencoded',
            'X-Unity-Version': '2018.4.12f1',
        }, device=dev)

        enc_hex = encrypt_api(data.hex())
        resp = request_retry('POST', url, tag="MajorLogin",
                             headers=headers, data=bytes.fromhex(enc_hex))

        if resp and resp.status_code == 200 and len(resp.text) > 10:
            jwt_start = resp.text.find("eyJ")
            if jwt_start != -1:
                jwt_token = resp.text[jwt_start:]
                second_dot = jwt_token.find(".", jwt_token.find(".") + 1)
                if second_dot != -1:
                    jwt_token = jwt_token[:second_dot + 44]
                    try:
                        parts = jwt_token.split('.')
                        if len(parts) >= 2:
                            pp = parts[1]
                            padding = 4 - len(pp) % 4
                            if padding != 4: pp += '=' * padding
                            claims = json.loads(base64.urlsafe_b64decode(pp))
                            account_id = claims.get('account_id') or claims.get('external_id')
                            if account_id:
                                return {"account_id": str(account_id), "jwt_token": jwt_token}
                    except Exception:
                        pass
        return {"account_id": "N/A", "jwt_token": ""}
    except Exception:
        return {"account_id": "N/A", "jwt_token": ""}

def force_region_bind(region, jwt_token):
    # Replaced whole ChooseRegion from the screenshot:
    # POST loginbp.mainecoonnodex.com/ChooseRegion, 16-byte body = field 1 = region
    # (screenshot body decrypts to field 1 = "PK"), 200 OK in the screenshot.
    # X-GA-SV in the screenshot is the request-time epoch (1793794466 = 2026-11-04
    # 17:14:26 PKT), so it is generated fresh here instead of the old hardcoded value.
    try:
        is_me_th = region.upper() in ["ME", "TH"]
        url = ("https://loginbp.common.ggbluefox.com/ChooseRegion"
               if is_me_th
               else "https://loginbp.mainecoonnodex.com/ChooseRegion")
        host = "loginbp.common.ggbluefox.com" if is_me_th else "loginbp.mainecoonnodex.com"
        region_code = "RU" if region.upper() == "CIS" else region.upper()
        encrypted = encrypt_api(build_proto({1: region_code}).hex())
        dev = get_thread_device()
        headers = _merge_headers({
            "Accept": "*/*",
            "Accept-Encoding": "deflate, gzip",
            "Authorization": f"Bearer {jwt_token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": host,
            "ReleaseVersion": GEN_RELEASE_VER,
            "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "X-GA": "v1 1",
            "X-GA-SV": str(int(time.time())),
            "X-Unity-Version": "2018.4.12f1"
        }, device=dev)
        request_retry('POST', url, tag="ForceRegionBind", data=bytes.fromhex(encrypted), headers=headers)
    except Exception:
        pass

# ========== RANDOM NAME ==========
def generate_random_name(name_prefix):
    return name_prefix + ''.join(random.choices(string.ascii_letters + string.digits, k=6)).upper()

# ========== RARITY ==========
PATTERNS = {
    "R4": [r"(\d)\1{3,}", 5], "R3": [r"(\d)\1\1(\d)\2\2", 4],
    "S5": [r"(12345|23456|34567|45678|56789)", 6],
    "S4": [r"(0123|1234|2345|3456|4567|5678|6789|9876|8765|7654|6543|5432|4321|3210)", 5],
    "P6": [r"^(\d)(\d)(\d)\3\2\1$", 7], "P4": [r"^(\d)(\d)\2\1$", 5],
    "SPH": [r"(69|420|1337|007)", 6],
    "SPM": [r"(100|200|300|400|500|666|777|888|999)", 4],
    "QD": [r"(1111|2222|3333|4444|5555|6666|7777|8888|9999|0000)", 6],
    "MH": [r"^(\d{2,3})\1$", 5], "MM": [r"(\d{2})0\1", 4],
    "GD": [r"1618|0618", 5],
    "ULTRA_R4": [r"(\d)\1{5,}", 10], "ULTRA_PAL": [r"^(\d)(\d)(\d)\2\1$", 8],
    "ULTRA_MIRROR": [r"^(\d{3})(\d{3})\1$", 9],
    "ULTRA_SEQ": [r"(012345|123456|234567|345678|456789|987654|876543|765432|654321)", 8],
    "ULTRA_QUAD": [r"(\d{4})\1", 8], "ULTRA_BINARY": [r"^[01]+$", 7],
    "ULTRA_REPEAT": [r"(\d{2})\1\1", 7],
}
COMPILED_PATTERNS = {k: (re.compile(p), pts) for k, (p, pts) in PATTERNS.items()}

def check_rarity(account_data):
    account_id = account_data.get("account_id", "")
    if not account_id or account_id == "N/A": return False, None, None, 0
    score = 0; patterns_found = []
    for ptype, (pattern, pts) in COMPILED_PATTERNS.items():
        if pattern.search(account_id):
            score += pts; patterns_found.append(ptype)
    digits = [int(d) for d in account_id if d.isdigit()]
    digit_count = len(digits)
    if len(set(digits)) == 1 and digit_count >= 4:
        bonus = min(digit_count * 2, 12); score += bonus
        patterns_found.append(f"UNIFORM(+{bonus})")
    if digit_count >= 4:
        diffs = [digits[i+1] - digits[i] for i in range(len(digits)-1)]
        if len(set(diffs)) == 1:
            bonus = min(abs(diffs[0]) * 2, 10); score += bonus
            patterns_found.append(f"ARITHMETIC(+{bonus})")
    if len(account_id) <= 8 and account_id.isdigit():
        n = int(account_id)
        if n < 1000000: score += 8; patterns_found.append("LOW_ID(<1M)")
        elif n < 10000000: score += 5; patterns_found.append("LOW_ID(<10M)")
        elif n < 100000000: score += 3; patterns_found.append("LOW_ID(<100M)")
    if account_id.isdigit() and len(account_id) > 0:
        score += 2; patterns_found.append("CLEAN_DIGIT")
    if len(account_id) >= 3 and account_id == account_id[::-1]:
        score += 6; patterns_found.append("PALINDROME")
    if "888" in account_id or "999" in account_id:
        score += 5; patterns_found.append("TRIPLE_EIGHT_NINE")
    if "0000" in account_id:
        score += 7; patterns_found.append("QUAD_ZUY")
    if len(account_id) >= 4:
        rising = all(digits[i] < digits[i+1] for i in range(len(digits)-1))
        sinking = all(digits[i] > digits[i+1] for i in range(len(digits)-1))
        if rising or sinking:
            bonus = min(len(digits) * 2, 10); score += bonus
            patterns_found.append(f"RISING_SINKING(+{bonus})")
    if score >= RARITY_SCORE_THRESHOLD:
        rtype = "LEGENDARY" if score >= 20 else "MYTHIC" if score >= 16 else "EPIC" if score >= 12 else "RARE"
        return True, rtype, ",".join(patterns_found[:10]), score
    return False, None, None, score

# ========== GENERATE SINGLE ==========
def generate_single_account(region, name_prefix, password_prefix):
    account_result = create_account(region, name_prefix, password_prefix)
    if not account_result or account_result.get("account_id", "N/A") == "N/A":
        return None
    is_rare, rtype, reason, rscore = check_rarity(account_result)
    account_result["rarity"] = rtype if is_rare else "NORMAL"
    account_result["rarity_score"] = rscore if is_rare else 0
    account_result["patterns"] = reason.split(",") if is_rare else []
    account_result["rarity_reason"] = reason if is_rare else ""
    return account_result


def load_accounts(path):
    """Read a JSON accounts file (the our_gen shani_vip_accounts.json
    format: a list of {"name", "uid", "password", "account_id",
    "region"} dicts). Returns a list of (uid_str, password) pairs.
    Also accepts a JSON dict: uid -> password, or name -> dict with
    uid/password. Entries missing a uid or password are skipped with
    a warning. A missing file, bad JSON, or zero valid accounts
    returns [] and the caller logs the error and stops."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        log(f"Accounts file not found: {path}")
        return []
    except Exception as e:
        log(f"Cannot read accounts file {path}: {e}")
        return []
    entries = []
    if isinstance(data, list):
        entries = data
    elif isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, dict):
                entries.append(v)
            elif isinstance(v, str):
                entries.append({"uid": k, "password": v})
            else:
                entries.append(v)
    else:
        log(f"Accounts file {path}: unexpected JSON type "
            f"{type(data).__name__} (expected a list of accounts)")
        return []
    accounts = []
    for i, e in enumerate(entries):
        if not isinstance(e, dict):
            log(f"Skipping accounts entry #{i}: not an object")
            continue
        uid = e.get("uid")
        pw = e.get("password")
        name = e.get("name") or f"entry #{i}"
        if not uid or not pw:
            log(f"Skipping account {name}: missing uid or password")
            continue
        accounts.append((str(uid), str(pw)))
    log(f"Loaded {len(accounts)} account(s) from {path}")
    return accounts


# ======================================================================
# v12 ADDITIONS - stats, auto-create batch, accounts JSON, slot manager,
# Flask dashboard, and the new run_account + main.
# (Inserted by build_v12_part2.py; not a standalone module.)
# ======================================================================

# ---- shared stats (thread-safe) ----
STATS_LOCK = threading.Lock()
STATS = {
    "running": False,
    "phase": "idle",
    "started_at": None,
    "target": 0,            # success target, 0 = no limit
    "success": 0,           # cmd 103 (natural end) matches
    "total_matches": 0,     # matches ended, any reason
    "end_103": 0,
    "end_2000_silence": 0,
    "end_180s_cap": 0,
    "end_idle": 0,
    "end_other": 0,
    "login_failures": 0,    # total failed login attempts
    "search_timeouts": 0,   # total search timeouts (15s, no match)
    "created": 0,           # accounts created
    "deleted": 0,           # accounts deleted (replaced)
    "replaced": 0,          # replacements done
    "accounts": [],         # every account used: dicts (see _clean_account)
    "account_limit": 0,
    "map_code": "",
}
DASH_PORT = int(os.environ.get("PORT", 5000))  # Railway sets $PORT; local default 5000


def _classify_reason(reason):
    """Map a play_match end reason to a stats bucket."""
    if "103 seen" in reason:
        return "end_103"
    if "2000 silence" in reason:
        return "end_2000_silence"
    if "180s cap" in reason:
        return "end_180s_cap"
    if "idle" in reason:
        return "end_idle"
    return "end_other"


def _clean_account(acc):
    """Keep the our_gen-compatible fields plus run status. The MajorLogin
    JWT is NOT saved (session secret, expires, not needed to re-run)."""
    return {
        "uid": str(acc.get("uid")),
        "password": acc.get("password"),
        "name": acc.get("name"),
        "account_id": acc.get("account_id"),
        "region": acc.get("region", "PK"),
        "status": "active",
        "created_at": acc.get("created_at"),
        "deleted_reason": "",
        "matches": 0,
        "successes": 0,
        "login_fails": 0,
        "search_fails": 0,
        "end_reasons": {},
    }


def _add_account(acc):
    """Clean a freshly created account, register it in STATS, return it."""
    clean = _clean_account(acc)
    with STATS_LOCK:
        STATS["accounts"].append(clean)
        STATS["created"] += 1
    return clean


def create_accounts_batch(count, name_prefix="shani", password_prefix="pak"):
    """Create `count` PK accounts the emote-bot way: generate_single_account
    in a ThreadPoolExecutor (150 workers, max_attempts = count*4,
    deadline = max(count/100*3, 60)s). Failures are skipped, never retried
    for the same account. Returns a list of created account dicts."""
    import concurrent.futures
    if count <= 0:
        return []
    created = []
    attempts = [0]
    max_attempts = count * 4
    deadline = time.time() + max(count / 100.0 * 3, 60)
    stop = threading.Event()
    lock = threading.Lock()

    def worker():
        while not stop.is_set():
            with lock:
                if (len(created) >= count or attempts[0] >= max_attempts
                        or time.time() > deadline):
                    stop.set()
                    return
                attempts[0] += 1
            try:
                acc = generate_single_account("PK", name_prefix, password_prefix)
            except Exception as e:
                log(f"Account create error: {e}")
                continue
            if not acc:
                continue
            with lock:
                if len(created) < count:
                    created.append(acc)

    workers = min(150, count)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(worker) for _ in range(workers)]
        for f in futs:
            try:
                f.result(timeout=max(count / 100.0 * 3, 60) + 30)
            except Exception:
                pass
    return created


# ======================================================================
# Flask dashboard (port 5000). If Flask is missing, the bot prints how
# to install it and stops (the dashboard is the interface for v12).
# ======================================================================
try:
    from flask import Flask as _Flask, request as _flask_request, jsonify as _jsonify
    HAVE_FLASK = True
except ImportError:
    HAVE_FLASK = False

DASH_HTML = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Craftland Bot v12</title>
<style>
:root{--bg:#0f1115;--card:#1a1d24;--card2:#22262f;--line:#2c313d;--text:#e8eaf0;--muted:#9aa3b2;--accent:#4f8cff;--green:#34c77b;--red:#f26d6d;--amber:#f5a524}
*{box-sizing:border-box}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;margin:0;background:var(--bg);color:var(--text)}
.wrap{max-width:980px;margin:0 auto;padding:20px 16px 40px}
header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
h1{font-size:22px;margin:0}
.sub{color:var(--muted);font-size:13px;margin-top:4px}
.pill{display:inline-block;padding:6px 12px;border-radius:999px;font-size:13px;font-weight:600;background:var(--card2);border:1px solid var(--line)}
.pill.run{color:var(--green);border-color:var(--green)}
.pill.stop{color:var(--muted)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin-top:16px}
h2{font-size:16px;margin:0 0 12px}
label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}
input{width:100%;padding:10px 12px;border-radius:9px;border:1px solid var(--line);background:#12141a;color:var(--text);font-size:15px}
button{padding:11px 22px;border-radius:10px;border:0;font-size:15px;font-weight:600;cursor:pointer}
.btn-primary{background:var(--accent);color:#fff}
.btn-danger{background:#3a2026;color:var(--red);border:1px solid #5a2b32}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:var(--card2);border:1px solid var(--line);border-radius:12px;padding:14px}
.stat .n{font-size:26px;font-weight:700}
.stat .l{font-size:12px;color:var(--muted);margin-top:2px}
.stat .n.green{color:var(--green)}
.stat .n.red{color:var(--red)}
.stat .n.amber{color:var(--amber)}
.bar{height:10px;background:var(--card2);border-radius:999px;overflow:hidden;margin-top:8px}
.bar > div{height:100%;background:var(--green);width:0%}
.progress-text{font-size:13px;color:var(--muted);margin-top:6px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 8px;text-align:left;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600}
.badge{display:inline-block;padding:3px 9px;border-radius:999px;font-size:12px;font-weight:600}
.badge.active{background:#123324;color:var(--green)}
.badge.deleted{background:#3a2026;color:var(--red)}
a{color:var(--accent)}
</style></head><body>
<div class="wrap">
<header>
<div><h1>Craftland Bot <span style="color:var(--accent)">v12</span></h1>
<div class="sub">Auto-create PK accounts &middot; play Craftland matches &middot; replace bad accounts</div></div>
<span class="pill stop" id="runpill">Stopped</span>
</header>
<div class="card" id="setup">
<h2>Start a run</h2>
<form method="post" action="/start">
<label>Map code (36 chars, without #FREEFIRE)</label>
<input name="map_code" value="EA81C181CADCFB0F36EB3009B8ACD226J168">
<label>How many accounts to create and run</label>
<input name="account_count" value="50" inputmode="numeric">
<label>How many successful matches to do (0 = no limit, run until stopped)</label>
<input name="success_target" value="0" inputmode="numeric">
<label>Name prefix for new accounts</label>
<input name="name_prefix" value="shani">
<label>Password prefix for new accounts</label>
<input name="password_prefix" value="pak">
<br><button class="btn-primary" type="submit">Start</button>
</form>
</div>
<div id="live" style="display:none">
<div class="card">
<h2>Progress <span id="phase" style="color:var(--muted);font-weight:400"></span></h2>
<div style="display:flex;justify-content:space-between;align-items:baseline;flex-wrap:wrap;gap:8px">
<div style="font-size:26px;font-weight:700"><span id="success">0</span> <span style="font-size:15px;color:var(--muted)">/ <span id="target">0</span> successful</span></div>
<div style="font-size:13px;color:var(--muted)">Total matches: <b id="total_matches" style="color:var(--text)">0</b></div>
</div>
<div class="bar"><div id="barfill"></div></div>
<div class="progress-text" id="progresstext"></div>
<div class="grid" style="margin-top:14px">
<div class="stat"><div class="n green" id="end_103">0</div><div class="l">Natural end (103)</div></div>
<div class="stat"><div class="n" id="end_2000_silence">0</div><div class="l">2000 silence</div></div>
<div class="stat"><div class="n amber" id="end_180s_cap">0</div><div class="l">180s cap</div></div>
<div class="stat"><div class="n" id="end_idle">0</div><div class="l">Idle</div></div>
<div class="stat"><div class="n red" id="end_other">0</div><div class="l">Other / failed</div></div>
</div>
<div class="grid" style="margin-top:12px">
<div class="stat"><div class="n" id="created">0</div><div class="l">Accounts created</div></div>
<div class="stat"><div class="n" id="active">0</div><div class="l">Active accounts</div></div>
<div class="stat"><div class="n red" id="deleted">0</div><div class="l">Deleted</div></div>
<div class="stat"><div class="n" id="replaced">0</div><div class="l">Replaced</div></div>
<div class="stat"><div class="n red" id="login_failures">0</div><div class="l">Login failures</div></div>
<div class="stat"><div class="n amber" id="search_timeouts">0</div><div class="l">Search timeouts</div></div>
</div>
<p><a href="/accounts" target="_blank">Accounts JSON (all accounts used)</a></p>
<form method="post" action="/stop"><button class="btn-danger" type="submit">Stop</button></form>
</div>
<div class="card">
<h2>Accounts</h2>
<table><thead><tr><th>Account ID</th><th>Name</th><th>Status</th><th>Matches</th><th>Success</th><th>Login fails</th><th>Search fails</th><th>Deleted reason</th></tr></thead>
<tbody id="acctbody"></tbody></table>
</div>
</div>
</div>
<script>
function refresh(){
  fetch('/stats').then(r=>r.json()).then(s=>{
    const running = !!s.running;
    document.getElementById('live').style.display = (running || s.accounts.length) ? 'block' : 'none';
    document.getElementById('setup').style.display = running ? 'none' : 'block';
    const pill = document.getElementById('runpill');
    pill.textContent = running ? (s.phase === 'creating' ? 'Creating accounts...' : 'Running') : 'Stopped';
    pill.className = 'pill ' + (running ? 'run' : 'stop');
    document.getElementById('phase').textContent = s.phase ? '(' + s.phase + ')' : '';
    for (const k of ['success','target','total_matches','end_103','end_2000_silence','end_180s_cap','end_idle','end_other','login_failures','search_timeouts','created','deleted','replaced']) {
      const el=document.getElementById(k); if(el) el.textContent=s[k];
    }
    document.getElementById('active').textContent=s.accounts.filter(a=>a.status==='active').length;
    const pct = s.target > 0 ? Math.min(100, Math.round(s.success / s.target * 100)) : 0;
    document.getElementById('barfill').style.width = pct + '%';
    if (s.phase === 'creating') {
      const activeNow = s.accounts.filter(a=>a.status==='active').length;
      document.getElementById('progresstext').textContent = 'Creating accounts: ' + activeNow + ' / ' + s.account_limit + ' ready (matches start after all are ready)';
    } else {
      document.getElementById('progresstext').textContent = s.target > 0 ? (pct + '% of target') : 'No success target set (runs until stopped)';
    }
    const tb=document.getElementById('acctbody'); tb.innerHTML='';
    for (const a of s.accounts) {
      if (a.status !== 'active') continue;  // failed/deleted accounts: only the Deleted count shows them
      const tr=document.createElement('tr');
      const badge = a.status === 'active' ? '<span class="badge active">active</span>' : '<span class="badge deleted">deleted</span>';
      tr.innerHTML='<td>'+(a.account_id||'')+'</td><td>'+(a.name||'')+'</td><td>'+badge+'</td><td>'+a.matches+'</td><td>'+a.successes+'</td><td>'+a.login_fails+'</td><td>'+a.search_fails+'</td><td>'+(a.deleted_reason||'')+'</td>';
      tb.appendChild(tr);
    }
  });
}
refresh(); setInterval(refresh, 5000);
</script>
</body></html>
"""

# The manager thread + shutdown event are created by /start.
_RUN = {"thread": None, "shutdown": None}


def create_accounts_until(count, name_prefix, password_prefix, shutdown):
    """Create exactly `count` accounts, trying again and again until all
    `count` are created (or the shutdown event is set). Returns the list
    of created account dicts (already registered in STATS)."""
    created = []
    attempt = 0
    while len(created) < count and not shutdown.is_set():
        attempt += 1
        need = count - len(created)
        log(f"Creating accounts: {len(created)}/{count} done, trying for {need} more (attempt {attempt})...")
        batch = create_accounts_batch(need, name_prefix, password_prefix)
        for acc in batch:
            created.append(_add_account(acc))
        if len(created) < count and not shutdown.is_set():
            log(f"Created {len(created)}/{count} so far - retrying in 5s...")
            shutdown.wait(5.0)
    return created


def _manager_loop(map_code, account_limit, success_target, name_prefix,
                  password_prefix, shutdown):
    """Two phases. Phase 1: reuse old accounts and create only the
    shortfall, trying again and again until all are ready, and only then
    move on. Phase 2: start one match thread per account and keep the limit
    filled: a slot whose account fails login 3x in a row or times out on
    search 5x in a row is deleted, and a new account is created in a
    background thread to fill the limit (the manager never blocks on
    creation, so surviving accounts keep playing). Stops when the success
    target is reached or the shutdown event is set."""
    with STATS_LOCK:
        # A new run starts fresh: clear the previous run's numbers and
        # accounts, so the dashboard shows only this run (otherwise the old
        # run's 100 accounts / matches would still show while the new run
        # is in its 'creating' phase, which looks stuck).
        STATS["running"] = True
        STATS["phase"] = "creating"
        STATS["started_at"] = datetime.now().isoformat()
        STATS["target"] = success_target
        STATS["account_limit"] = account_limit
        STATS["map_code"] = map_code
        STATS["success"] = 0
        STATS["total_matches"] = 0
        STATS["end_103"] = 0
        STATS["end_2000_silence"] = 0
        STATS["end_180s_cap"] = 0
        STATS["end_idle"] = 0
        STATS["end_other"] = 0
        STATS["login_failures"] = 0
        STATS["search_timeouts"] = 0
        STATS["created"] = 0
        STATS["deleted"] = 0
        STATS["replaced"] = 0
        # NOTE: the accounts pool is NOT cleared here. Old accounts are
        # reused on the next run; a new account is created only to fill
        # the shortfall or to replace a deleted one (see Phase 1).
    slots = []
    pending = queue.Queue()   # accounts the background creation finished
    creating = {"thread": None}  # the one background creation thread, if any

    def _fill_async(need):
        """Create `need` accounts in a background thread (retrying until
        they exist) and queue them for the manager to start. Never blocks
        the manager loop."""
        def _run():
            try:
                created = create_accounts_until(need, name_prefix,
                                                 password_prefix, shutdown)
            except Exception as e:
                log(f"Background creation error: {e}")
                created = []
            for acc in created:
                pending.put(acc)
            if created:
                log(f"Background creation finished: {len(created)} account(s) ready")
        t = threading.Thread(target=_run, daemon=True)
        t.start()
        creating["thread"] = t
        return t

    def start_slot(acc):
        slot = {"acc": acc, "thread": None, "dead_reason": ""}

        def _run():
            slot["dead_reason"] = run_account(acc, map_code, 0, shutdown)

        t = threading.Thread(target=_run, daemon=True)
        slot["thread"] = t
        t.start()
        slots.append(slot)
        return slot

    try:
        # ---- Phase 1: reuse old accounts, create only the shortfall ----
        # Old accounts (status active) are tried again. A new account is
        # created only if there are fewer active accounts than the limit
        # (first run, or accounts deleted by the failure rules). A deleted
        # account is never reused.
        with STATS_LOCK:
            old_active = [a for a in STATS["accounts"]
                          if a.get("status") == "active"]
            # Clean slate for this run (keep uid/password/name/status).
            for a in old_active:
                a["matches"] = 0
                a["successes"] = 0
                a["login_fails"] = 0
                a["search_fails"] = 0
                a["end_reasons"] = {}
        need = account_limit - len(old_active)
        if need > 0:
            log(f"Reusing {len(old_active)} old account(s), creating {need} new one(s) to reach {account_limit}...")
            created = create_accounts_until(need, name_prefix,
                                             password_prefix, shutdown)
            if shutdown.is_set():
                return
            log(f"Created {len(created)} new account(s) - starting matches now.")
        else:
            log(f"Reusing {len(old_active)} old account(s) - no new accounts needed, starting matches now.")
        with STATS_LOCK:
            STATS["phase"] = "playing"
            # The accounts to run this time: old active ones (up to the
            # limit) plus any newly created ones.
            to_run = [a for a in STATS["accounts"]
                      if a.get("status") == "active"][:account_limit]
        for acc in to_run:
            start_slot(acc)
        # ---- Phase 2: monitor + replace (creation in the background) ----
        # The manager never waits for account creation here. A dead account
        # is marked deleted, and the shortfall is filled by a background
        # thread; the surviving accounts keep playing matches meanwhile.
        # This fixes the hang where, if all accounts died and creation was
        # failing/slow, the manager sat in create_accounts_until forever
        # and the bot did zero matches.
        while not shutdown.is_set():
            with STATS_LOCK:
                if STATS["target"] > 0 and STATS["success"] >= STATS["target"]:
                    log(f"Success target reached ({STATS['success']}/{STATS['target']}) - stopping all")
                    shutdown.set()
                    break
            # Start any accounts the background creation thread finished.
            while True:
                try:
                    new_acc = pending.get_nowait()
                except queue.Empty:
                    break
                start_slot(new_acc)
            # Remove finished slots; mark the ones that died from the two
            # replace rules as deleted.
            for slot in list(slots):
                if not slot["thread"].is_alive():
                    reason = slot.get("dead_reason", "")
                    acc = slot["acc"]
                    slots.remove(slot)
                    if reason in ("login_failed", "search_failed"):
                        acc["status"] = "deleted"
                        acc["deleted_reason"] = reason
                        with STATS_LOCK:
                            STATS["deleted"] += 1
                            STATS["replaced"] += 1
                        log(f"Account {acc['uid']} deleted ({reason}) - a replacement will be created in the background")
            # Fill the shortfall in the background (non-blocking). Only one
            # creation thread runs at a time.
            alive = len([s for s in slots if s["thread"].is_alive()])
            need = account_limit - alive
            ct = creating.get("thread")
            if need > 0 and not shutdown.is_set() and (ct is None or not ct.is_alive()):
                if alive == 0:
                    log(f"No accounts running - creating {need} replacement account(s) in the background...")
                else:
                    log(f"Creating {need} replacement account(s) in the background...")
                _fill_async(need)
            shutdown.wait(2.0)
    finally:
        for slot in slots:
            try:
                slot["thread"].join(timeout=10.0)
            except Exception:
                pass
        with STATS_LOCK:
            STATS["running"] = False
            STATS["phase"] = "idle"
        log(f"Run finished. Total matches: {STATS['total_matches']}, success: {STATS['success']}")




if HAVE_FLASK:
    dash_app = _Flask("craftland_v12")

    @dash_app.route("/", methods=["GET"])
    def _dash_index():
        return DASH_HTML

    @dash_app.route("/stats", methods=["GET"])
    def _dash_stats():
        with STATS_LOCK:
            out = {k: v for k, v in STATS.items()}
        return _jsonify(out)

    @dash_app.route("/accounts", methods=["GET"])
    def _dash_accounts():
        with STATS_LOCK:
            out = {"accounts": STATS["accounts"],
                   "stats": {k: v for k, v in STATS.items() if k != "accounts"}}
        return _jsonify(out)

    @dash_app.route("/start", methods=["POST"])
    def _dash_start():
        if _RUN["thread"] is not None and _RUN["thread"].is_alive():
            return ("A run is already going. Stop it first.<br><a href='/'>Back</a>", 400)
        try:
            account_limit = int(_flask_request.form.get("account_count", "50"))
        except ValueError:
            account_limit = 50
        try:
            success_target = int(_flask_request.form.get("success_target", "0"))
        except ValueError:
            success_target = 0
        map_code = (_flask_request.form.get("map_code", "") or "").replace("#FREEFIRE", "").strip()
        if len(map_code) != 36:
            map_code = "EA81C181CADCFB0F36EB3009B8ACD226J168"
        name_prefix = _flask_request.form.get("name_prefix", "shani") or "shani"
        password_prefix = _flask_request.form.get("password_prefix", "pak") or "pak"
        if account_limit < 1:
            account_limit = 1
        if success_target < 0:
            success_target = 0
        shutdown = threading.Event()
        _RUN["shutdown"] = shutdown
        t = threading.Thread(
            target=_manager_loop,
            args=(map_code, account_limit, success_target, name_prefix,
                  password_prefix, shutdown),
            daemon=True)
        _RUN["thread"] = t
        t.start()
        return ("Run started. <a href='/'>Back to the dashboard</a>", 200)

    @dash_app.route("/stop", methods=["POST"])
    def _dash_stop():
        if _RUN["shutdown"] is not None:
            _RUN["shutdown"].set()
        return ("Stopping... <a href='/'>Back to the dashboard</a>", 200)
else:
    dash_app = None


# ======================================================================

# NEW run_account (v12) - replaces the v11 one. Same match loop, but:
#  * takes the account dict (acc) so it can update per-account counters
#  * login + lobby setup retry up to 3 times; 3 consecutive failures ->
#    returns "login_failed" (manager deletes + replaces the account)
#  * search timeout counted per account; 5 in a row -> "search_failed"
#    (lobby reconnect still attempted at 3, counter keeps counting)
#  * every match end updates the shared STATS by reason; a 103 increments
#    the success counter and checks the success target (sets shutdown)
#  * returns "done" / "login_failed" / "search_failed" / "stopped"
# ======================================================================
def run_account(acc, map_code, total_wanted, shutdown):
    uid = acc["uid"]
    password = acc["password"]
    _set_uid(str(uid))
    try:
        # ---- login + lobby setup, retry up to 3 times ----
        info = None
        sock = sock2 = stop = None
        while acc["login_fails"] < 3 and not shutdown.is_set():
            try:
                info = login_account(uid, password)
            except Exception as e:
                # login_account should not raise (it returns None), but if
                # it ever does, count it as a login failure instead of
                # letting the account thread die silently.
                log(f"LOGIN ERROR (exception): {e}")
                info = None
            if not info:
                acc["login_fails"] += 1
                with STATS_LOCK:
                    STATS["login_failures"] += 1
                log(f"LOGIN FAILED (consecutive: {acc['login_fails']}/3)")
                if acc["login_fails"] >= 3:
                    log("LOGIN FAILED 3 times in a row - deleting account")
                    return "login_failed"
                shutdown.wait(5.0)
                continue
            log("LOGIN OK")
            try:
                sock, sock2, stop = setup_lobby(info)
            except Exception as e:
                log(f"LOBBY SETUP ERROR (exception): {e}")
                sock = sock2 = stop = None
            if sock is None:
                acc["login_fails"] += 1
                with STATS_LOCK:
                    STATS["login_failures"] += 1
                log(f"LOBBY SETUP FAILED (consecutive: {acc['login_fails']}/3)")
                if acc["login_fails"] >= 3:
                    log("LOBBY SETUP FAILED 3 times in a row - deleting account")
                    return "login_failed"
                shutdown.wait(5.0)
                continue
            acc["login_fails"] = 0
            break
        if sock is None:
            return "login_failed" if acc["login_fails"] >= 3 else "stopped"

        played = 0
        match_number = 0
        try:
            while (total_wanted == 0 or played < total_wanted) \
                    and not shutdown.is_set():
                match_number += 1
                log(f"=== MATCH {match_number} ===")
                try:
                    match = search_match(sock, sock2, info, map_code,
                                         shutdown)
                except Exception as e:
                    log(f"MATCH {match_number} search error: {e}")
                    match = None
                if shutdown.is_set():
                    break
                if not match:
                    acc["search_fails"] += 1
                    with STATS_LOCK:
                        STATS["search_timeouts"] += 1
                    log(f"No match in 15s, searching again in 5s "
                        f"(consecutive failures: {acc['search_fails']})")
                    if acc["search_fails"] >= 10:
                        log("No match 10 times in a row - deleting account")
                        return "search_failed"
                    if acc["search_fails"] == 3:
                        # Lobby may be dead - reconnect it once, keep counting.
                        log("3 searches failed in a row - reconnecting lobby once")
                        _close_lobby(sock, sock2, stop)
                        sock, sock2, stop = setup_lobby(info)
                        if sock is None:
                            log("Lobby reconnect failed, stopping")
                            return "login_failed"
                        log("Lobby reconnected - searching again")
                    else:
                        shutdown.wait(5.0)
                    continue
                acc["search_fails"] = 0
                started = time.time()
                try:
                    reason = play_match(info, match, map_code)
                except Exception as e:
                    reason = f"UDP error: {e}"
                    log(f"MATCH {match_number} UDP error: {e}")
                played += 1
                dur = time.time() - started
                log(f"MATCH {match_number}: {match['ip_port']} "
                    f"mask={match['mask']} match_id={match['match_id']} -> "
                    f"{reason} ({dur:.1f}s)")
                log(f"MATCH {match_number} ended: {reason}")
                # ---- shared stats ----
                bucket = _classify_reason(reason)
                acc["matches"] += 1
                acc["end_reasons"][bucket] = acc["end_reasons"].get(bucket, 0) + 1
                with STATS_LOCK:
                    STATS["total_matches"] += 1
                    STATS[bucket] += 1
                    if bucket == "end_103":
                        STATS["success"] += 1
                        acc["successes"] += 1
                    if STATS["target"] > 0 and STATS["success"] >= STATS["target"]:
                        log(f"Success target reached ({STATS['success']}/{STATS['target']}) - stopping all")
                        shutdown.set()
                if total_wanted and played >= total_wanted:
                    break
                # Instantly start the next match (1s pause at most).
                shutdown.wait(1.0)
        except KeyboardInterrupt:
            log(f"STOPPED by user after {played} matches")
        finally:
            _close_lobby(sock, sock2, stop)
        log(f"Total matches played: {played}")
        return "done"
    finally:
        _clear_uid()



def main():
    log(f"=== {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} run start ===")
    log("Craftland UDP bot v12 - auto-create PK accounts + dashboard.")
    log("Built from the 2026-11-30 capture. No EXP/glory credit expected.")
    log("Post-info session-key packets are skipped (see README).")
    if not HAVE_FLASK:
        log("Flask is not installed, so the dashboard cannot start.")
        log("Install it with: pip install flask")
        log("Then run this file again and open the dashboard in your browser.")
        return
    log(f"Dashboard: http://127.0.0.1:{DASH_PORT}  (open it in your browser)")
    log("On the dashboard, set the map code, how many accounts to create,")
    log("and how many successful matches to do, then press Start.")
    try:
        dash_app.run(host="0.0.0.0", port=DASH_PORT, threaded=True, debug=False)
    except KeyboardInterrupt:
        if _RUN["shutdown"] is not None:
            _RUN["shutdown"].set()
        log("CLOSED")

if __name__ == "__main__":
    main()
