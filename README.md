# SecureChat: encrypted two-party chat (CSE723 project)

A Python chat application for two machines. Clients connect over TCP and chat in clear text, then
exchange RSA-2048 public keys and verify their fingerprints out of band. Next, the first client generates an
AES-256 key and sends it with confidentiality, integrity and authenticity. After that, every message is
encrypted with AES-256-GCM. A console interface (`securechat.py`) and a graphical interface
(`securechat_gui.py`) are included and use the same protocol code.

## Tested on

| Machine | OS | Network | Role in test |
|---|---|---|---|
| PC | Windows 11 | Ethernet | Waits for the connection |
| Laptop | Windows 10 | Wi-Fi | Connects to the PC |

Python 3.9 or later is required. The code uses only the standard library plus the
[`cryptography`](https://cryptography.io) package (listed in `requirements.txt`). It should also run on macOS and Linux
(see the notes below), but those systems were not part of the test.

## Files

| File | Purpose |
|---|---|
| `securechat.py` | Protocol and console application |
| `securechat_gui.py` | Tkinter GUI (imports `securechat.py`, so keep both files in the same folder) |
| `requirements.txt` | Dependency list |
| `.gitignore` | Keeps key files (`keys/`, `*.pem`) out of Git |

## 1. Install

### Windows 10 / 11 (PowerShell or VS Code terminal)

1. Install Python 3.9+ from python.org. Tick **Add Python to PATH** in the installer, and keep **tcl/tk and IDLE** ticked (needed for the GUI).
2. In the project folder run:
   ```
   py -m venv venv
   Set-ExecutionPolicy -Scope Process RemoteSigned
   venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   `Set-ExecutionPolicy` only affects the current terminal and is needed if PowerShell blocks the activation script.
   The virtual environment is optional: `py -m pip install cryptography` works too.

### macOS

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```
The GUI needs Tkinter, which is included with the python.org installer.

### Linux (Debian/Ubuntu)

```
sudo apt install python3 python3-venv python3-tk
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 2. Run on two machines

Both machines must be on the same network. Replace `python` with `py` on Windows.

1. Find the IP address of the machine that will **wait**: `ipconfig` (Windows), `ifconfig` or `ip a` (macOS/Linux).
2. Allow incoming TCP connections on port 5000 on that machine:
   - **Windows:** click **Allow** (Private networks) when the firewall popup appears, or run once in an Administrator PowerShell:
     `New-NetFirewallRule -DisplayName "SecureChat" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow`
   - **macOS:** choose **Allow** when asked about incoming connections.
   - **Linux (ufw):** `sudo ufw allow 5000/tcp`
3. Start the program on both machines.

**GUI (recommended)**
```
python securechat_gui.py
```
- Waiting machine: click **Wait for connection**.
- Other machine: type the waiting machine's IP in the box and click **Connect**.

**Console**
```
python securechat.py
```
- Waiting machine: press Enter at the IP prompt.
- Other machine: type the waiting machine's IP.

Options (both versions): `--port 5000` and `--keydir keys` (folder for the identity key).
Console only: `--host IP` skips the IP prompt.

### Testing on one machine

Use two terminals with separate key folders, and start the waiting side first:
```
python securechat_gui.py --keydir keys_a        # click "Wait for connection"
python securechat_gui.py --keydir keys_b        # enter 127.0.0.1, click "Connect"
```

## 3. Demo sequence (matches the assignment steps)

| Step | Action |
|---|---|
| i-iii | Start both clients. Each generates its RSA-2048 identity key on first launch. **My fingerprint** (`/fp`) shows the fingerprint. Connect by IP. |
| iv | Send a message each way. It is sent in **clear text**. Capture in Wireshark. |
| v | One side clicks **Send public key** (`/sendkey`); the other replies automatically. Both users compare fingerprints aloud, then click **Verify peer** (`/trust`) and answer yes. |
| vi | One side clicks **Start key agreement** (`/keyagree`). Both windows list each security check as `[ OK ]` or `[FAIL]`. |
| vii | Send a message each way. It is now **AES-256-GCM encrypted**. Capture in Wireshark. |

Key agreement is refused until **both** sides have verified each other's fingerprint.

Console commands: `/help /fp /peerfp /sendkey /trust /reject /keyagree /status /quit`.
GUI: the status bar shows peer key / verified / channel state; passed checks are green, failures red,
clear-text messages orange and encrypted messages bold green.

## 4. Capturing traffic with Wireshark

Capture on the machine's real network adapter (Wi-Fi or Ethernet; Loopback if both clients run on one machine) with the display filter
`tcp.port == 5000`. Right-click a packet and choose **Follow, TCP Stream**. Before key agreement you see readable
`{"type": "MSG", "text": ...}` frames; afterwards only base64 ciphertext in `EMSG` frames. Wireshark may label
port 5000 as another protocol and show "Malformed Packet"; this is harmless, and Decode As, TCP port 5000, `(none)` removes the label.

## 5. Protocol

* **Identity key:** RSA-2048, generated on first launch and stored locally in the key folder as
  `identity_private.pem` and `identity_public.pem` (default folder `keys`, created in the directory where you start the program).
  Fingerprint = SHA-256 of the DER-encoded public key.
* **Public key exchange and verification:** public keys are sent in PEM form. Each user checks the other's fingerprint out of band.
* **Key agreement** (A initiates, B responds; K = random AES-256 key, N = random 128-bit nonce, ts = timestamp):
  * `A -> B: RSA-OAEP-SHA256(B_pub, K), N, ts, Sign_RSA-PSS(A_priv, ct | N | ts | fpA | fpB)`
  * B checks the signature (authenticity, integrity), timestamp and nonce (freshness), then decrypts K (confidentiality).
  * `B -> A: AES-GCM_K(N), Sign_RSA-PSS(B_priv, N | nonce | ct | fpA | fpB)`; A verifies the signature and that B recovered N (key confirmation).
* **Messages:** AES-256-GCM, random 96-bit nonce per message, associated data = sequence number + direction (blocks replay, reordering and reflection).

## 6. Limitations

* No forward secrecy: K is wrapped with the long-term RSA key. Signed ephemeral ECDH (e.g. X25519 with signatures, as in TLS 1.3 and Signal) would fix this.
* The private key is stored unencrypted on disk, so protect the key folder.
* One session key per connection, no re-keying; verified peers are not remembered between runs.
* Clocks must agree within 2 minutes for the freshness check.

**Never upload `keys/` or any `.pem` file to GitHub.** The included `.gitignore` excludes them.

## 7. Troubleshooting

| Problem | Fix |
|---|---|
| `Connection refused` or `timed out` | Start the waiting side first and click **Wait for connection**; check the IP with `ipconfig`; allow port 5000 in the firewall; make sure both machines share the network (guest Wi-Fi may block device-to-device traffic). |
| `ModuleNotFoundError: cryptography` | Run `pip install -r requirements.txt` in the environment you start the program from. |
| `ModuleNotFoundError: securechat` | Keep `securechat.py` and `securechat_gui.py` in the same folder. |
| PowerShell blocks `Activate.ps1` | `Set-ExecutionPolicy -Scope Process RemoteSigned`, then activate again. |
| `No module named tkinter` | Reinstall Python with tcl/tk (Windows) or `sudo apt install python3-tk` (Linux). |
| VS Code Code Runner fails | Run from the terminal as shown above instead of the Run button. |

## References and credits

* pyca/cryptography: https://cryptography.io
* RFC 8017 (RSA-OAEP, RSA-PSS); NIST SP 800-38D (AES-GCM)
* Existing chat projects studied for design ideas (no code copied): Ama1rs/secure_chat, srinitya1/secure-chat-application,
  vinibleik/p2p_encrypted_chat_python, Emirzonee/Secure-Socket-Chat, Subha12125/Encrypted-Chat-, mayankgureja/encryptedChatRSA
