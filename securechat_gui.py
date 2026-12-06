#!/usr/bin/env python3
"""
SecureChat GUI (Tkinter) - same protocol and crypto as securechat.py, with buttons.

Run:  python securechat_gui.py [--keydir keys] [--port 5000]
Needs the standard Tkinter (included with Python on Windows/macOS;
on Debian/Ubuntu: sudo apt install python3-tk).
"""
import argparse
import queue
import socket
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk

import securechat as sc


class App:
    def __init__(self, root, keydir, port):
        self.root = root
        self.port = tk.StringVar(value=str(port))
        self.host = tk.StringVar(value="")
        self.q = queue.Queue()
        self.chat = None

        # route everything the protocol code "says" into this window (thread-safe via queue)
        sc.OUTPUT[0] = lambda text: self.q.put(("log", text))

        self.priv = sc.load_or_create_identity(Path(keydir))
        self.pub = self.priv.public_key()

        root.title(f"SecureChat (RSA-2048 + AES-256-GCM) - identity folder: {keydir}")
        root.geometry("820x640")
        root.minsize(700, 520)
        self._build()
        self.log(f"Your identity fingerprint (SHA-256):\n      {sc.fp_str(self.pub)}", "sys")
        self.log("Enter the other client's IP and press Connect, or press 'Wait for connection'.", "sys")
        self.root.after(50, self._poll)
        self._refresh_status()

    # ------------------------------------------------------------ layout
    def _build(self):
        r = self.root
        top = ttk.LabelFrame(r, text="1. Connection (TCP)")
        top.pack(fill="x", padx=8, pady=(8, 4))
        ttk.Label(top, text="Other client's IP:").pack(side="left", padx=(8, 4), pady=6)
        ttk.Entry(top, textvariable=self.host, width=18).pack(side="left")
        ttk.Label(top, text="Port:").pack(side="left", padx=(10, 4))
        ttk.Entry(top, textvariable=self.port, width=7).pack(side="left")
        self.btn_connect = ttk.Button(top, text="Connect", command=self.do_connect)
        self.btn_connect.pack(side="left", padx=(10, 4))
        self.btn_listen = ttk.Button(top, text="Wait for connection", command=self.do_listen)
        self.btn_listen.pack(side="left")

        mid = ttk.LabelFrame(r, text="2. Keys and security")
        mid.pack(fill="x", padx=8, pady=4)
        self.sec_buttons = []
        for text, cmd in [
            ("My fingerprint", self.show_my_fp),
            ("Peer fingerprint", self.show_peer_fp),
            ("Send public key", self.do_sendkey),
            ("Verify peer", self.do_trust),
            ("Start key agreement", self.do_keyagree),
        ]:
            b = ttk.Button(mid, text=text, command=cmd, state="disabled")
            b.pack(side="left", padx=4, pady=6)
            self.sec_buttons.append(b)
        # fingerprint button works before connecting
        self.sec_buttons[0].config(state="normal")

        self.status = tk.StringVar()
        ttk.Label(r, textvariable=self.status, anchor="w", relief="sunken").pack(fill="x", padx=8, pady=4)

        self.text = scrolledtext.ScrolledText(r, wrap="word", state="disabled", font=("Consolas", 10))
        self.text.pack(fill="both", expand=True, padx=8, pady=4)
        self.text.tag_config("sys", foreground="#555555")
        self.text.tag_config("ok", foreground="#0a7a2f")
        self.text.tag_config("fail", foreground="#c0182d")
        self.text.tag_config("clear", foreground="#b45f06")
        self.text.tag_config("enc", foreground="#0a7a2f", font=("Consolas", 10, "bold"))
        self.text.tag_config("me", foreground="#1a4fb4")

        bottom = ttk.Frame(r)
        bottom.pack(fill="x", padx=8, pady=(4, 8))
        self.entry = ttk.Entry(bottom, state="disabled")
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.bind("<Return>", lambda e: self.do_send())
        self.btn_send = ttk.Button(bottom, text="Send", command=self.do_send, state="disabled")
        self.btn_send.pack(side="left", padx=(6, 0))

    # ------------------------------------------------------------ logging / status
    def log(self, text, tag=None):
        if tag is None:
            if "[FAIL]" in text or "[!]" in text:
                tag = "fail"
            elif "[ OK ]" in text:
                tag = "ok"
            elif "[peer, clear text]" in text or "CLEAR TEXT" in text:
                tag = "clear"
            elif "encrypted" in text.lower() and ("[peer" in text or "ENCRYPTED" in text):
                tag = "enc"
            else:
                tag = "sys"
        self.text.config(state="normal")
        self.text.insert("end", text.strip("\n") + "\n", tag)
        self.text.see("end")
        self.text.config(state="disabled")

    def _refresh_status(self):
        c = self.chat
        if c is None:
            s = "Not connected"
        else:
            s = (f"Peer key: {'received' if c.peer_pub else 'no'}   |   "
                 f"Peer verified: {'YES' if c.peer_trusted else 'no'}   |   "
                 f"Channel: {'AES-256-GCM ENCRYPTED' if c.aes else 'CLEAR TEXT'}")
        self.status.set("  " + s)
        self.root.after(300, self._refresh_status)

    def _poll(self):
        try:
            while True:
                kind, payload = self.q.get_nowait()
                if kind == "log":
                    self.log(payload)
                elif kind == "connected":
                    self._on_connected(payload)
                elif kind == "error":
                    self.log("[!] " + payload, "fail")
                    self.btn_connect.config(state="normal")
                    self.btn_listen.config(state="normal")
                elif kind == "closed":
                    self._on_closed()
        except queue.Empty:
            pass
        self.root.after(50, self._poll)

    # ------------------------------------------------------------ connection
    def _port(self):
        try:
            return int(self.port.get())
        except ValueError:
            messagebox.showerror("Port", "Port must be a number.")
            return None

    def do_connect(self):
        host, port = self.host.get().strip(), self._port()
        if not host or port is None:
            if not host:
                messagebox.showinfo("IP address", "Enter the other client's IP address.")
            return
        self._lock_connect_buttons()
        self.log(f"[*] Connecting to {host}:{port} ...", "sys")

        def work():
            try:
                s = socket.create_connection((host, port), timeout=15)
                s.settimeout(None)
                self.q.put(("connected", s))
            except Exception as e:
                self.q.put(("error", f"Could not connect: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def do_listen(self):
        port = self._port()
        if port is None:
            return
        self._lock_connect_buttons()
        self.log(f"[*] Waiting for a connection on port {port} ...", "sys")

        def work():
            try:
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("0.0.0.0", port))
                srv.listen(1)
                s, addr = srv.accept()
                srv.close()
                sc.say(f"[*] Connected from {addr[0]}")
                self.q.put(("connected", s))
            except Exception as e:
                self.q.put(("error", f"Listen failed: {e}"))

        threading.Thread(target=work, daemon=True).start()

    def _lock_connect_buttons(self):
        self.btn_connect.config(state="disabled")
        self.btn_listen.config(state="disabled")

    def _on_connected(self, sock):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.chat = sc.Chat(sock, self.priv)
        self.chat.confirm_fn = self.confirm_fingerprint
        self.chat.on_close = lambda: self.q.put(("closed", None))
        threading.Thread(target=self.chat.recv_loop, daemon=True).start()
        for b in self.sec_buttons:
            b.config(state="normal")
        self.entry.config(state="normal")
        self.btn_send.config(state="normal")
        self.entry.focus_set()
        self.log("[*] Connected. Messages are CLEAR TEXT until the secure channel is established.", "sys")

    def _on_closed(self):
        for b in self.sec_buttons[1:]:
            b.config(state="disabled")
        self.entry.config(state="disabled")
        self.btn_send.config(state="disabled")
        self.log("[*] Connection closed. Restart the app to reconnect.", "fail")

    # ------------------------------------------------------------ actions
    def show_my_fp(self):
        messagebox.showinfo("My fingerprint (SHA-256)",
                            "Read this to the other user:\n\n" + sc.fp_str(self.pub).replace("\n      ", "\n"))
        self.log(f"Our fingerprint:\n      {sc.fp_str(self.pub)}", "sys")

    def show_peer_fp(self):
        if not self.chat or not self.chat.peer_pub:
            messagebox.showinfo("Peer fingerprint", "No peer key yet. Use 'Send public key' first.")
            return
        self.log(f"Peer fingerprint:\n      {sc.fp_str(self.chat.peer_pub)}", "sys")

    def do_sendkey(self):
        self.chat.cmd_sendkey()

    def confirm_fingerprint(self, fp_text):
        # called from cmd_trust (GUI thread) - this is the out-of-band verification step
        return messagebox.askyesno(
            "Verify peer fingerprint (out of band)",
            "Peer fingerprint (SHA-256):\n\n" + fp_text.replace("\n      ", "\n") +
            "\n\nAsk the other user to read THEIR 'My fingerprint' aloud (phone/in person).\n"
            "Does it match exactly?")

    def do_trust(self):
        self.chat.cmd_trust()

    def do_keyagree(self):
        self.chat.cmd_keyagree()

    def do_send(self):
        text = self.entry.get().strip()
        if not text or not self.chat:
            return
        self.entry.delete(0, "end")
        self.log(f"[you] {text}", "me")
        try:
            self.chat.send_chat(text)
        except OSError as e:
            self.log(f"[!] Network error: {e}", "fail")


def main():
    ap = argparse.ArgumentParser(description="SecureChat GUI")
    ap.add_argument("--keydir", default="keys", help="identity key folder (use different ones to test on one machine)")
    ap.add_argument("--port", type=int, default=5000)
    args = ap.parse_args()
    root = tk.Tk()
    App(root, args.keydir, args.port)
    root.mainloop()


if __name__ == "__main__":
    main()
