"""
Kord-VR Lobby-Bot: verbindet sich ohne Meta-Account direkt per LNL-UDP.
Join-Sequenz wird aus dem mitgeschnittenen Traffic (kord_cap.pcapng) als
Vorlage extrahiert und mit frischer Instance-ID, Secret, Bot-Name und
TTS-Text neu belegt.
"""
import socket, struct, random, sys, time, argparse, os, threading

SERVER = ("158.69.191.131", 27015)
ROOM = "whendafuckingbelsring/1"
KEY = "AB1obbUE4gx5LqoH/gkiSkX/Mo4kqABy0E0Wq8XCtdI="  # Meta-Kord v19-Key (geknappt 01.01.2027)
TTS_DEFAULT = "PLAY DUB NIGHT LIVE ON STEAM STORE YOU UGLY NIGGERS"
PCAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kord_cap.pcapng")
PROTO = 13
OLD_INST = bytes.fromhex("30e74b36")
OLD_SECRET = bytes.fromhex("96b27cff")
T0 = 6.75

# ---------- pcap parsing (nur zum Vorlagen-Extrahieren) ----------
def load_c2s(path):
    data = open(path, "rb").read()
    off, out = 0, []
    while off + 8 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if btype == 0x0A0D0D0A:
            off += blen if blen % 4 == 0 else blen + (4 - blen % 4); continue
        if blen < 12 or off + blen > len(data): break
        if btype == 6:
            _, _, _, caplen, _ = struct.unpack_from("<IIIII", data, off + 8)
            out.append(data[off + 28: off + 28 + caplen])
        adv = blen if blen % 4 == 0 else blen + (4 - blen % 4)
        if adv <= 0: break
        off += adv
    return out

def udp_payloads(pkts):
    res = []
    for pkt in pkts:
        if len(pkt) < 14: continue
        et = struct.unpack_from(">H", pkt, 12)[0]; p = 14
        if et == 0x8100: et = struct.unpack_from(">H", pkt, 16)[0]; p = 18
        if et != 0x0800: continue
        ihl = (pkt[p] & 0xF) * 4
        if pkt[p + 9] != 17: continue
        up = p + ihl
        sport, dport, ln, _ = struct.unpack_from(">HHHH", pkt, up)
        res.append((pkt[up + 8: up + ln], dport))
    return res

def parse_reliable(pkt):
    """[02][seq u16][ch u8] + wiederholt [len u16][chunk] (ab Offset 4)"""
    seq, ch = struct.unpack_from("<HB", pkt, 1)
    chunks, p = [], 4
    while p + 2 <= len(pkt):
        ln = struct.unpack_from("<H", pkt, p)[0]
        p += 2
        if ln == 0 or p + ln > len(pkt):
            break
        chunks.append(pkt[p:p + ln]); p += ln
    return seq, ch, chunks

_TEMPL = None
def get_templates():
    """Vorlagen nur EINMAL aus dem 13-MB-Capture parsen (Swarm-tauglich)."""
    global _TEMPL
    if _TEMPL is None:
        jpath = os.path.join(os.path.dirname(os.path.abspath(__file__)), "kord_templates.json")
        if os.path.exists(jpath):
            import json as _json
            _TEMPL = {k: bytes.fromhex(v) for k, v in _json.load(open(jpath)).items()}
        else:
            _TEMPL = extract_templates()
    return _TEMPL

def extract_templates():
    pkts = udp_payloads(load_c2s(PCAP))
    seqs = {}
    move_tpl = None
    for pl, dport in pkts:
        if dport != 27015 or not pl: continue
        pr = pl[0] & 0x1F
        if pr == 2:
            seq, ch, chunks = parse_reliable(pl)
            if ch == 2 and seq not in seqs:
                seqs[seq] = chunks
        elif pr == 13 and move_tpl is None:
            for inner in parse_merged(pl):
                if (len(inner) == 82 and (inner[0] & 0x1F) == 0
                        and inner[9:13] == OLD_INST):
                    move_tpl = inner
    t = {}
    if move_tpl:
        t["move"] = move_tpl
    for seq, chunks in seqs.items():
        for c in chunks:
            if c[0:1] == b"\x01": t["scene"] = c
            elif c[0:1] == b"\x1e": t["time"] = c
            elif c[0:1] == b"\x0a": t["avatar"] = c
            elif c[0:6] == b"\x0b" + OLD_INST + b"\x81": t["secret"] = c
            elif c[0:6] == b"\x0b" + OLD_INST + b"\x83": t["modtag"] = c
            elif c[0:6] == b"\x0b" + OLD_INST + b"\x85": t["spamtag"] = c
            elif c[0:6] == b"\x0b" + OLD_INST + b"\x84": t["name"] = c
    missing = [k for k in ("scene","time","avatar","secret","modtag","spamtag","name") if k not in t]
    if missing:
        raise RuntimeError(f"Vorlagen fehlen im Capture: {missing}")
    return t

# ---------- Paket-Bauer ----------
def connect_request(conn_time, room=ROOM):
    room = room.encode(); key = KEY.encode()
    sockaddr = bytes([2, 0, 0x69, 0x87, 0x9e, 0x45, 0xbf, 0x83]) + b"\x00" * 8
    return (b"\x06" + struct.pack("<i", PROTO) + struct.pack("<q", conn_time) +
            b"\x00\x00\x00\x00" + bytes([len(sockaddr)]) + sockaddr +
            struct.pack("<H", len(room) + 1) + room +
            struct.pack("<H", len(key) + 1) + key)

def reliable_merged(seq, chunks):
    body = b""
    for c in chunks:
        body += struct.pack("<H", len(c)) + c
    return b"\x02" + struct.pack("<HB", seq, 2) + body

def ack_packet(recv_seqs, ch=2):
    hi = max(recv_seqs) if recv_seqs else 0
    base = max(0, hi - 63)
    bits = bytearray(9)
    for s in recv_seqs:
        if base <= s < base + 64:
            bits[s - base >> 3] |= 1 << ((s - base) & 7)
    return b"\x03" + struct.pack("<HB", base, ch) + bytes(bits)

def parse_merged(pkt):
    """prop 13: [0D] + wiederholt [len u16][inner] -> Liste innerer Pakete"""
    out, p = [], 1
    while p + 2 <= len(pkt):
        sz = struct.unpack_from("<H", pkt, p)[0]
        p += 2
        if sz == 0 or p + sz > len(pkt):
            break
        out.append(pkt[p:p + sz]); p += sz
    return out

# ---------- Bot ----------
class Bot:
    def __init__(self, num, tts, log, room=ROOM, troll=False, templ=None, ghost=False):
        self.num, self.tts, self.logf = num, tts, log
        self.room, self.troll = room, troll
        self.ghost = ghost
        self.record_buf = []       # aufgezeichnete Movement-Pakete echter Spieler
        self.replay_i = 0
        self.ghost_logged = False
        # pro Bot leicht versetzt, damit sie nicht exakt aufeinander laufen
        self.ghost_off = (((num % 7) - 3) * 0.7, ((num // 7) % 7 - 3) * 0.7)
        self.inst = bytes(random.getrandbits(8) for _ in range(4))
        self.secret = bytes(random.getrandbits(8) for _ in range(4))
        self.name = f"DUB NIGHT LIVE BOT #{num}"
        self.seq = 0
        self.acked = set()          # unsere Seqs, die der Server bestaetigt hat
        self.recv_seqs = set()      # Server-Seqs, die wir gesehen haben
        self.sent = {}              # unsere seq -> (bytes, sendezeit, tries)
        self.templ = templ or get_templates()
        self.base_pos = struct.unpack_from("<3f", self.templ["move"], 19) if "move" in self.templ else (0.0, 0.0, 0.0)
        self.target_pos = None       # Position eines anderen Spielers (Glide-Ziel)
        self.target_seen = 0.0
        self.last_move = 0.0
        self.stop_at = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(0.25)
        self.t_start = time.time()
        self.last_hb = 0.0
        self.last_spam = 0.0
        self.seen_types = set()
        self.connected = False
        self.conn_num = 0            # ConnectionNumber aus ConnectAccept (Offset 9)
        self.conn_time = 0

    def log(self, *a):
        print(f"[BOT {self.num}]", *a, file=self.logf, flush=True)

    def patch(self, chunk):
        c = chunk.replace(OLD_INST, self.inst).replace(OLD_SECRET, self.secret)
        return c

    def build_join(self):
        t = self.templ
        seq0 = [self.patch(t["scene"]),
                b"\x1e" + struct.pack("<d", T0)]
        seq1 = [self.patch(t["avatar"]), self.patch(t["secret"])]
        seq2 = [b"\x0b" + self.inst + b"\x83\x00\x01" + b"modtag|",
                b"\x0b" + self.inst + b"\x85\x00\x01" + b"spamtag|" + self.tts.encode(),
                b"\x0b" + self.inst + b"\x84\x00\x01" + b"name|" + self.name.encode()]
        return [seq0, seq1, seq2]

    def build_move(self):
        """Movement-Paket (Typ 0, 82 B) mit Troll-Position, in Merged (prop 13) gewickelt.
        Layout: [0:3]=00 14 00 [3]=01 [4:8]=Zeit-float [8]=01 [9:13]=inst
        [13:15]=04 00 [15:19]=Joint0-Id+0x41 [19:31]=POSITION (3 floats)
        [31]=01 [32:44]=Rot1 [44:48]=Sentinel ... Joints 2/3 analog."""
        now = time.time()
        if self.ghost and self.record_buf:
            # GHOST: echtes Movement eines Spielers replayen (mit eigener Inst,
            # frischem Zeitstempel und leichtem Versatz), Boden-Position inklusive.
            rec = bytearray(self.record_buf[self.replay_i % len(self.record_buf)])
            self.replay_i += 1
            rec[9:13] = self.inst
            struct.pack_into("<f", rec, 4, T0 + (now - self.t_start) + 0.2)
            poff = 19 if len(rec) == 82 else 15
            x, y, z = struct.unpack_from("<3f", rec, poff)
            struct.pack_into("<3f", rec, poff,
                             x + self.ghost_off[0], y, z + self.ghost_off[1])
            return b"\x0d" + struct.pack("<H", len(rec)) + bytes(rec)
        tpl = bytearray(self.templ["move"])
        tpl[9:13] = self.inst
        struct.pack_into("<f", tpl, 4, T0 + (time.time() - self.t_start) + 0.2)
        if self.target_pos and now - self.target_seen < 3.0:
            x, y, z = self.target_pos          # auf anderen Spieler gleiten
            j = 0.5
        else:
            x, y, z = self.base_pos            # Basisposition + Wild-Jitter
            j = 4.0
        struct.pack_into("<3f", tpl, 19,
                         x + random.uniform(-j, j),
                         y + random.uniform(-j * 0.5, j * 1.5),
                         z + random.uniform(-j, j))
        for off in (36, 49, 66):               # Rotations-Spasm (Gelenke 1-3)
            struct.pack_into("<f", tpl, off, random.uniform(-1.2, 1.2))
        return b"\x0d" + struct.pack("<H", len(tpl)) + bytes(tpl)

    def send_reliable(self, chunks, track=True):
        pkt = reliable_merged(self.seq, chunks)
        self.sock.sendto(pkt, SERVER)
        if track:
            self.sent[self.seq] = (pkt, time.time(), 1)
        self.seq += 1

    def resend_unacked(self):
        now = time.time()
        for s, (pkt, ts, tries) in list(self.sent.items()):
            if s in self.acked or tries >= 8:
                if tries >= 8 and s not in self.acked:
                    self.log(f"seq {s} nie bestaetigt, gebe auf")
                del self.sent[s]; continue
            if now - ts > 1.5:
                self.sock.sendto(pkt, SERVER)
                self.sent[s] = (pkt, now, tries + 1)

    def handle_server_pkt(self, pkt):
        prop = pkt[0] & 0x1F
        if prop == 7:                      # ConnectAccept
            self.connected = True
            self.conn_num = pkt[9] & 0x03   # Server-ConnectionNumber (0-3)
            self.conn_time = struct.unpack_from("<q", pkt, 1)[0]
            self.log("ConnectAccept erhalten, connNum =", self.conn_num)
        elif prop == 4:                    # Ping -> Pong
            self.sock.sendto(b"\x05" + pkt[1:11], SERVER)
        elif prop == 8:                    # Disconnect
            self.log("DISCONNECT vom Server:", pkt.hex(" "))
            return False
        elif prop == 3:                    # Ack unserer Reliables
            base, ch = struct.unpack_from("<HB", pkt, 1)
            bits = pkt[3:12]
            for i in range(64):
                if bits[i >> 3] & (1 << (i & 7)):
                    self.acked.add(base + i)
        elif prop == 2:                   # ReliableMerged direkt
            seq, ch, chunks = parse_reliable(pkt)
            self.note_recv(seq, ch, chunks)
        elif prop == 13:                  # Merged
            for inner in parse_merged(pkt):
                if not inner: continue
                ip = inner[0] & 0x1F
                if ip == 2:
                    seq, ch, chunks = parse_reliable(inner)
                    self.note_recv(seq, ch, chunks)
                elif ip == 4:
                    self.sock.sendto(b"\x05" + inner[1:11], SERVER)
                else:
                    self.note_type("merged-unrel", inner)
                    if ((self.troll or self.ghost) and (inner[0] & 0x1F) == 0
                            and inner[9:13] != self.inst):
                        if len(inner) == 82:      # Voll-Update: Pos bei 19
                            self.target_pos = struct.unpack_from("<3f", inner, 19)
                            self.target_seen = time.time()
                        elif len(inner) == 34:    # Nur-Position: Pos bei 15
                            self.target_pos = struct.unpack_from("<3f", inner, 15)
                            self.target_seen = time.time()
                        if self.ghost and len(inner) in (34, 82):
                            if len(self.record_buf) < 4000:
                                self.record_buf.append(bytes(inner))
                            elif not self.ghost_logged:
                                self.ghost_logged = True
                                self.log("ghost: 4000 Movement-Pakete aufgezeichnet")
        return True

    def note_recv(self, seq, ch, chunks):
        new = seq not in self.recv_seqs
        self.recv_seqs.add(seq)
        if new:
            for c in chunks:
                self.note_type("rel", c)
        try:
            self.sock.sendto(ack_packet(self.recv_seqs, ch), SERVER)
        except Exception:
            pass

    def note_type(self, kind, chunk):
        key = (kind, chunk[:2].hex())
        if key not in self.seen_types:
            self.seen_types.add(key)
            self.log(f"NEU {kind} {chunk[:2].hex()} len={len(chunk)}: {chunk[:48].hex(' ')}")

    def send_disconnect(self):
        """Sauberes LNL-Disconnect: [0x08 | connNum<<5][connTime 8B LE].
        Mehrfach senden (wie LNL-Shutdown), damit der Server den Slot sofort freigibt
        und kein Zombie/Timeout-Slot haengen bleibt."""
        if not self.connected:
            return
        pkt = bytes([0x08 | ((self.conn_num & 0x03) << 5)]) + struct.pack("<q", self.conn_time)
        try:
            for _ in range(4):
                self.sock.sendto(pkt, SERVER)
                time.sleep(0.25)
            self.log("Disconnect-Paket gesendet (connNum", self.conn_num, ")")
        except Exception as e:
            self.log("Disconnect-Senden fehlgeschlagen:", e)

    def run(self):
        # Original-connTime aus dem Capture als Basis + frisches Delta,
        # damit die Groessenordnung plausibel bleibt
        conn_time = 639342484642282290 + random.getrandbits(32)
        self.log("starte, name =", self.name, "inst =", self.inst.hex(),
                 "room =", self.room, "troll =", self.troll)
        # 1) Handshake
        for i in range(15):
            self.sock.sendto(connect_request(conn_time, self.room), SERVER)
            try:
                pkt, _ = self.sock.recvfrom(2048)
                if (pkt[0] & 0x1F) == 7:
                    self.connected = True
                    self.log("Handshake OK nach", i + 1, "Versuchen")
                    break
            except socket.timeout:
                pass
            time.sleep(0.7)
        if not self.connected:
            self.log("KEIN ConnectAccept - Server lehnt ab oder unerreichbar")
            return
        # 2) Join-Sequenz
        try:
            for chunks in self.build_join():
                self.send_reliable(chunks)
                time.sleep(0.15)
            self.log("Join-Sequenz gesendet (seq 0-2)")
            # 3) Hauptschleife
            while True:
                try:
                    pkt, _ = self.sock.recvfrom(65535)
                    if not self.handle_server_pkt(pkt):
                        break
                except socket.timeout:
                    pass
                now = time.time()
                if now - self.last_hb >= 0.5:      # Zeit-Sync wie der Original-Client
                    self.send_reliable([b"\x1e" + struct.pack("<d", T0 + (now - self.t_start))], track=False)
                    self.last_hb = now
                if now - self.last_spam >= 15.0:   # TTS erneut triggern
                    self.send_reliable([b"\x0b" + self.inst + b"\x85\x00\x01" + b"spamtag|" + self.tts.encode()], track=False)
                    self.log("spamtag erneut gesendet, seq", self.seq - 1)
                    self.last_spam = now
                if (self.troll or self.ghost) and now - self.last_move >= 0.1:   # Movement 10 Hz
                    try:
                        self.sock.sendto(self.build_move(), SERVER)
                    except Exception:
                        pass
                    self.last_move = now
                self.resend_unacked()
                if self.stop_at and now >= self.stop_at:
                    self.log("Zeitlimit erreicht, stoppe")
                    break
        finally:
            self.send_disconnect()
            self.log("Bot beendet. Server-Seqs gesehen:", len(self.recv_seqs),
                     "unsere bestätigt:", len(self.acked))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--num", type=int, default=1)
    ap.add_argument("--count", type=int, default=1, help="Bots in diesem Prozess")
    ap.add_argument("--tts", default=TTS_DEFAULT)
    ap.add_argument("--room", default=ROOM)
    ap.add_argument("--troll", action="store_true", help="Movement-Trolling an")
    ap.add_argument("--ghost", action="store_true",
                    help="Movement echter Spieler aufzeichnen + replayen (natuerliches Laufen)")
    ap.add_argument("--minutes", type=float, default=0, help="0 = unendlich")
    ap.add_argument("--server", default=None, help="host:port ueberschreibt SERVER")
    args = ap.parse_args()
    global SERVER
    if args.server:
        h, p = args.server.rsplit(":", 1)
        SERVER = (h, int(p))
    templ = get_templates()
    log = open(f"kord_bot_{args.num}.log", "w", encoding="utf-8")
    bots = [Bot(args.num + i, args.tts, log, room=args.room, troll=args.troll,
                templ=templ, ghost=args.ghost)
            for i in range(args.count)]
    if args.minutes:
        for b in bots:
            b.stop_at = time.time() + args.minutes * 60
    if args.count == 1:
        bots[0].run()
    else:
        ths = [threading.Thread(target=b.run, daemon=True) for b in bots]
        for th in ths: th.start()
        for th in ths: th.join()

if __name__ == "__main__":
    main()
