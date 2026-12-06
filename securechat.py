#!/usr/bin/env python3
"""
SecureChat - two-party encrypted chat over TCP (CSE723 project).

Flow (matches the assignment steps):
  i-iii  launch, identity RSA-2048 key pair created on first run, /fp shows fingerprint,
         ask for peer IP and connect over TCP
  iv     plain-text messages (visible in Wireshark)
  v      /sendkey  -> exchange public keys, /trust -> confirm fingerprints out of band
  vi     /keyagree -> AES-256 key sent RSA-OAEP encrypted + RSA-PSS signed, verified step by step
  vii    messages are now AES-256-GCM encrypted (unreadable in Wireshark)

Crypto library: https://cryptography.io  (pip install cryptography)
"""
import argparse
import base64
import hashlib
import json
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_FRAME = 1 << 20          # 1 MiB max frame
CLOCK_SKEW = 120             # seconds allowed between peers' clocks
DIR_I2R, DIR_R2I = 1, 2      # direction tags (initiator->responder, responder->initiator)

b64e = lambda b: base64.b64encode(b).decode()
b64d = lambda s: base64.b64decode(s.encode())


# ---------------------------------------------------------------- crypto helpers
def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def load_or_create_identity(keydir: Path):
    """Generate the long-term RSA-2048 identity key on first launch, reuse it afterwards."""
    keydir.mkdir(parents=True, exist_ok=True)
    priv_path = keydir / "identity_private.pem"
    pub_path = keydir / "identity_public.pem"
    if priv_path.exists():
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        print(f"[*] Loaded identity key from {priv_path}")
    else:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        priv_path.write_bytes(priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
        try:
            os.chmod(priv_path, 0o600)
        except OSError:
            pass
        pub_path.write_bytes(priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo))
        print(f"[*] First launch: generated new RSA-2048 identity key in {keydir}/")
    return priv


def pub_pem(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def fp_bytes(pub) -> bytes:
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).digest()


def fp_str(pub) -> str:
    h = fp_bytes(pub).hex().upper()
    groups = [h[i:i + 4] for i in range(0, 64, 4)]
    return "\n      ".join([" ".join(groups[:8]), " ".join(groups[8:])])


# ---------------------------------------------------------------- framing
def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed the connection")
        buf += chunk
    return buf


def recv_frame(sock):
    (n,) = struct.unpack(">I", recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ConnectionError("frame too large")
    return json.loads(recv_exact(sock, n).decode())


# Output hook: the console app prints; the GUI replaces OUTPUT[0] to show text in its window.
OUTPUT = [lambda t: print(t, flush=True)]


def say(text=""):
    OUTPUT[0](text)


def ok(text):
    say(f"   [ OK ] {text}")


def bad(text):
    say(f"   [FAIL] {text}")


# ---------------------------------------------------------------- chat session
class Chat:
    def __init__(self, sock, priv):
        self.sock = sock
        self.priv = priv
        self.pub = priv.public_key()
        self.lock = threading.Lock()
        self.peer_pub = None
        self.peer_trusted = False
        self.sent_key = False
        self.aes = None
        self.dir_send = self.dir_recv = 0
        self.send_seq = self.recv_seq = 0
        self.pending = None          # initiator's state while waiting for KEYACK
        self.seen_nonces = set()
        self.confirm_fn = None       # GUI hook: confirm_fn(fingerprint_text) -> bool
        self.on_close = None         # GUI hook: called when the connection drops

    # ---- transport
    def send(self, obj):
        data = json.dumps(obj).encode()
        with self.lock:
            self.sock.sendall(struct.pack(">I", len(data)) + data)

    def reset_session(self):
        self.aes = None
        self.pending = None
        self.send_seq = self.recv_seq = 0

    # ---- step v: public key exchange + out-of-band fingerprint check
    def cmd_sendkey(self):
        self.send({"type": "PUBKEY", "pem": pub_pem(self.pub).decode()})
        self.sent_key = True
        say("[*] Sent our public key. Our fingerprint (read it to the other user):")
        say("      " + fp_str(self.pub))

    def handle_pubkey(self, m):
        try:
            key = serialization.load_pem_public_key(m["pem"].encode())
            if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
                raise ValueError("need an RSA key of at least 2048 bits")
        except Exception as e:
            bad(f"Rejected peer public key: {e}")
            return
        self.peer_pub = key
        self.peer_trusted = False
        self.reset_session()
        say("\n[*] Received peer public key. Peer fingerprint (SHA-256):")
        say("      " + fp_str(key))
        say("    Compare it with the fingerprint the peer reads aloud, then confirm with /trust (or the Verify Peer button).")
        if not self.sent_key:
            self.cmd_sendkey()   # reply with ours so both sides hold both keys

    def cmd_trust(self):
        if not self.peer_pub:
            say("[!] No peer key yet. Use /sendkey first.")
            return
        if self.confirm_fn:
            yes = self.confirm_fn(fp_str(self.peer_pub))
        else:
            say("Peer fingerprint:\n      " + fp_str(self.peer_pub))
            ans = input("Does this match what the peer's /fp shows (verified out of band)? [yes/no] ").strip().lower()
            yes = ans in ("y", "yes")
        if yes:
            self.peer_trusted = True
            say("[*] Peer identity marked as VERIFIED.")
        else:
            self.peer_pub = None
            self.peer_trusted = False
            say("[!] Fingerprint rejected. Peer key discarded - do NOT continue; possible MITM.")

    def cmd_reject(self):
        self.peer_pub = None
        self.peer_trusted = False
        self.reset_session()
        say("[*] Peer key discarded.")

    # ---- step vi: key agreement (initiator side)
    def cmd_keyagree(self):
        if not self.peer_pub or not self.peer_trusted:
            say("[!] Exchange keys (/sendkey) and verify the peer (/trust) first.")
            return
        K = os.urandom(32)       # AES-256 session key
        N = os.urandom(16)       # freshness nonce
        ts = int(time.time())
        say("--- Initiating key agreement ---")
        say(f"   Generated AES-256 key (not shown) and nonce {N.hex()[:16]}...")
        ct = self.peer_pub.encrypt(K, oaep())
        ok("Key encrypted with peer's RSA public key (RSA-OAEP-SHA256) -> confidentiality")
        data = b"KEYAGREE|" + ct + N + struct.pack(">Q", ts) + fp_bytes(self.pub) + fp_bytes(self.peer_pub)
        sig = self.priv.sign(data, pss(), hashes.SHA256())
        ok("Signed (ciphertext | nonce | timestamp | both fingerprints) with our identity key (RSA-PSS) -> authenticity + integrity")
        self.pending = {"K": K, "N": N}
        self.send({"type": "KEYAGREE", "ct": b64e(ct), "nonce": b64e(N), "ts": ts, "sig": b64e(sig)})
        say("   Sent. Waiting for the peer's signed acknowledgement...")

    # ---- step vi: responder side
    def handle_keyagree(self, m):
        say("\n--- Key agreement received: verifying ---")
        try:
            if not self.peer_pub or not self.peer_trusted:
                raise ValueError("sender's public key is not verified (run /trust first)")
            ct, N, sig, ts = b64d(m["ct"]), b64d(m["nonce"]), b64d(m["sig"]), int(m["ts"])
            fpA, fpB = fp_bytes(self.peer_pub), fp_bytes(self.pub)
            data = b"KEYAGREE|" + ct + N + struct.pack(">Q", ts) + fpA + fpB
            try:
                self.peer_pub.verify(sig, data, pss(), hashes.SHA256())
            except InvalidSignature:
                raise ValueError("signature INVALID - message forged or modified")
            ok("Signature valid, made by the verified peer identity key -> authenticity + integrity")
            if abs(time.time() - ts) > CLOCK_SKEW:
                raise ValueError("timestamp outside allowed window (possible replay)")
            if N in self.seen_nonces:
                raise ValueError("nonce already seen (replay)")
            self.seen_nonces.add(N)
            ok("Timestamp and nonce are fresh -> replay protection")
            K = self.priv.decrypt(ct, oaep())
            if len(K) != 32:
                raise ValueError("wrong key length")
            ok("AES-256 key decrypted with our private key -> confidentiality")
        except Exception as e:
            bad(str(e))
            self.send({"type": "ERROR", "reason": "key agreement failed"})
            return
        # signed acknowledgement proves we hold K and authenticates us to the initiator
        aes = AESGCM(K)
        an = os.urandom(12)
        act = aes.encrypt(an, N, b"KEYACK")
        asig = self.priv.sign(b"KEYACK|" + N + an + act + fpA + fpB, pss(), hashes.SHA256())
        self.aes, self.dir_send, self.dir_recv = aes, DIR_R2I, DIR_I2R
        self.send_seq = self.recv_seq = 0
        self.send({"type": "KEYACK", "nonce": b64e(an), "ct": b64e(act), "sig": b64e(asig)})
        say("[*] Secure channel ESTABLISHED. Messages are now AES-256-GCM encrypted.")

    # ---- step vi: initiator receives acknowledgement
    def handle_keyack(self, m):
        say("\n--- Key acknowledgement received: verifying ---")
        try:
            if not self.pending or not self.peer_pub:
                raise ValueError("unexpected acknowledgement")
            K, N = self.pending["K"], self.pending["N"]
            an, act, asig = b64d(m["nonce"]), b64d(m["ct"]), b64d(m["sig"])
            fpA, fpB = fp_bytes(self.pub), fp_bytes(self.peer_pub)
            try:
                self.peer_pub.verify(asig, b"KEYACK|" + N + an + act + fpA + fpB, pss(), hashes.SHA256())
            except InvalidSignature:
                raise ValueError("acknowledgement signature INVALID")
            ok("Peer's signature valid -> peer authenticated")
            try:
                got = AESGCM(K).decrypt(an, act, b"KEYACK")
            except InvalidTag:
                raise ValueError("acknowledgement could not be decrypted with our key")
            if got != N:
                raise ValueError("nonce mismatch")
            ok("Peer proved it holds the key (decrypted our nonce) -> key confirmation")
        except Exception as e:
            bad(str(e))
            self.pending = None
            return
        self.aes, self.dir_send, self.dir_recv = AESGCM(K), DIR_I2R, DIR_R2I
        self.send_seq = self.recv_seq = 0
        self.pending = None
        say("[*] Secure channel ESTABLISHED. Messages are now AES-256-GCM encrypted.")

    # ---- messages (step iv plain / step vii encrypted)
    def send_chat(self, text):
        if self.aes is None:
            self.send({"type": "MSG", "text": text})
            say("   (sent in CLEAR TEXT)")
            return
        seq = self.send_seq
        aad = b"MSG" + struct.pack(">Q", seq) + bytes([self.dir_send])
        nonce = os.urandom(12)
        ct = self.aes.encrypt(nonce, text.encode(), aad)
        self.send({"type": "EMSG", "seq": seq, "nonce": b64e(nonce), "ct": b64e(ct)})
        self.send_seq += 1
        say(f"   (sent ENCRYPTED, ciphertext starts {ct.hex()[:24]}...)")

    def handle_emsg(self, m):
        if self.aes is None:
            bad("Encrypted message received but no session key")
            return
        try:
            seq = int(m["seq"])
            if seq != self.recv_seq:
                raise ValueError(f"sequence {seq}, expected {self.recv_seq} (replay/reorder)")
            aad = b"MSG" + struct.pack(">Q", seq) + bytes([self.dir_recv])
            pt = self.aes.decrypt(b64d(m["nonce"]), b64d(m["ct"]), aad)
        except InvalidTag:
            bad("Message failed authentication (tampered or wrong key) - dropped")
            return
        except Exception as e:
            bad(f"Bad encrypted message: {e}")
            return
        self.recv_seq += 1
        say(f"\n[peer, encrypted/verified] {pt.decode(errors='replace')}")

    # ---- receive loop
    def recv_loop(self):
        try:
            while True:
                m = recv_frame(self.sock)
                t = m.get("type")
                try:
                    if t == "MSG":
                        say(f"\n[peer, clear text] {m.get('text', '')}")
                    elif t == "PUBKEY":
                        self.handle_pubkey(m)
                    elif t == "KEYAGREE":
                        self.handle_keyagree(m)
                    elif t == "KEYACK":
                        self.handle_keyack(m)
                    elif t == "EMSG":
                        self.handle_emsg(m)
                    elif t == "ERROR":
                        bad(f"Peer reported error: {m.get('reason')}")
                except Exception as e:
                    bad(f"Error handling {t}: {e}")
        except (ConnectionError, OSError, ValueError):
            say("\n[*] Connection closed.")
            if self.on_close:
                self.on_close()
            else:
                os._exit(0)


HELP = """Commands:
  /fp         show OUR identity key fingerprint
  /peerfp     show the PEER's fingerprint (after key exchange)
  /sendkey    send our public key to the peer
  /trust      confirm the peer's fingerprint (out of band) -> verified
  /reject     discard the peer's key
  /keyagree   start AES-256 key agreement (needs both sides verified)
  /status     show connection / key state
  /help       this text
  /quit       exit
Anything else you type is sent as a chat message
(clear text until the secure channel is established, AES-256-GCM afterwards)."""


def main():
    ap = argparse.ArgumentParser(description="SecureChat")
    ap.add_argument("--host", help="IP of the other client (omit to be asked / to wait for a connection)")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--keydir", default="keys", help="folder for the identity key (use different ones to test on one machine)")
    args = ap.parse_args()

    priv = load_or_create_identity(Path(args.keydir))
    say("Your identity fingerprint (SHA-256):\n      " + fp_str(priv.public_key()))

    host = args.host
    if host is None:
        host = input("Enter the IP address of the other client (leave empty to wait for an incoming connection): ").strip()
    if host:
        say(f"[*] Connecting to {host}:{args.port} ...")
        sock = socket.create_connection((host, args.port), timeout=15)
        sock.settimeout(None)
    else:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", args.port))
        srv.listen(1)
        say(f"[*] Waiting for a connection on port {args.port} ...")
        sock, addr = srv.accept()
        srv.close()
        say(f"[*] Connected from {addr[0]}")
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    chat = Chat(sock, priv)
    threading.Thread(target=chat.recv_loop, daemon=True).start()
    say("\nConnected. Type /help for commands.\n")

    while True:
        try:
            line = input().strip()
        except (EOFError, KeyboardInterrupt):
            break
        if not line:
            continue
        try:
            if line == "/help":
                say(HELP)
            elif line == "/fp":
                say("Our fingerprint:\n      " + fp_str(chat.pub))
            elif line == "/peerfp":
                say("Peer fingerprint:\n      " + fp_str(chat.peer_pub) if chat.peer_pub else "[!] No peer key yet.")
            elif line == "/sendkey":
                chat.cmd_sendkey()
            elif line == "/trust":
                chat.cmd_trust()
            elif line == "/reject":
                chat.cmd_reject()
            elif line == "/keyagree":
                chat.cmd_keyagree()
            elif line == "/status":
                say(f"peer key: {'yes' if chat.peer_pub else 'no'} | verified: {chat.peer_trusted} | "
                    f"secure channel: {'ESTABLISHED' if chat.aes else 'no (clear text)'}")
            elif line == "/quit":
                break
            elif line.startswith("/"):
                say("Unknown command. /help")
            else:
                chat.send_chat(line)
        except OSError as e:
            say(f"[!] Network error: {e}")
            break
    sock.close()


if __name__ == "__main__":
    main()
