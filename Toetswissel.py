"""Toetswissel voor Windows. Start met python Toetswissel.py (geen pip nodig).

Klik op twee fysieke toetsen. Een toets kan bij één paar horen. Profielen
bewaren alleen de gekozen paren. Sluiten beëindigt alle wissels.
"""
import ctypes as ct
from ctypes import wintypes as wt
import json
import os
from pathlib import Path
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox

if sys.platform != "win32":
    raise SystemExit("Toetswissel werkt alleen op Windows.")


# Fysieke toetsen. Bit 8 staat voor het E0-voorvoegsel van een scancode.
# De bestandsnamen van de toetsen volgen de vaste US-QWERTY-posities.
PAUSE = 0x245
NAMES = {
    1: "Esc", 14: "Backspace", 15: "Tab", 28: "Enter", 29: "L-Ctrl",
    42: "L-Shift", 54: "R-Shift", 55: "Num *", 56: "L-Alt", 57: "Spatie",
    58: "Caps Lock", 70: "Scroll Lock", 74: "Num -", 78: "Num +",
    83: "Num .", 86: "ISO", 87: "F11", 88: "F12", 0x11C: "Num Enter",
    0x11D: "R-Ctrl", 0x135: "Num /", 0x137: "PrtSc", 0x138: "R-Alt",
    0x145: "Num Lock", PAUSE: "Pause", 0x147: "Home", 0x148: "↑",
    0x149: "PgUp", 0x14B: "←", 0x14D: "→", 0x14F: "End",
    0x150: "↓", 0x151: "PgDn", 0x152: "Ins", 0x153: "Del",
    0x15B: "L-Win", 0x15C: "R-Win", 0x15D: "Menu",
}
for start, chars in [(2, "1234567890-="), (16, "QWERTYUIOP[]"),
                     (30, "ASDFGHJKL;'`"), (43, "\\ZXCVBNM,./")]:
    NAMES.update(enumerate(chars, start))
NAMES.update({58 + i: f"F{i}" for i in range(1, 11)})
for i, code in enumerate([82, 79, 80, 81, 75, 76, 77, 71, 72, 73]):
    NAMES[code] = f"Num {i}"
EXTRA = {
    0x120: "Dempen", 0x12E: "Zachter", 0x130: "Harder",
    0x122: "Afspelen / pauze", 0x124: "Stop", 0x110: "Vorig nummer",
    0x119: "Volgend nummer", 0x16A: "Browser terug", 0x169: "Browser verder",
    0x121: "Rekenmachine", **{100+i: f"F{13+i}" for i in range(11)}, 118: "F24",
}
NAMES.update(EXTRA)
CODES = {name: code for code, name in NAMES.items()}


def new_pair(pairs, a, b):
    """Vervang eerdere paren van a en b. De vrijgekomen toetsen worden normaal."""
    if a == b:
        return pairs
    return [p for p in pairs if a not in p and b not in p] + [(a, b)]


def mapping(pairs):
    return {key: dest for a, b in pairs for key, dest in ((a, b), (b, a))}


def read_profile(path):
    with open(path, "rb") as stream:
        data = stream.read(65537)
    if len(data) > 65536:
        raise ValueError("Dit bestand is te groot voor een toetsenprofiel.")
    doc = json.loads(data.decode("utf-8-sig"))
    if not isinstance(doc, dict) or doc.get("versie") != 1 or not isinstance(doc.get("paren"), list):
        raise ValueError("Kies een JSON-profiel uit Toetswissel.")
    result, used = [], set()
    for pair in doc["paren"]:
        if not (isinstance(pair, list) and len(pair) == 2 and
                all(isinstance(k, str) and k in CODES for k in pair)):
            raise ValueError("Het profiel bevat een onbekende toets of een ongeldig paar.")
        a, b = pair
        if a == b or a in used or b in used:
            raise ValueError("Elke toets mag maar één keer in het profiel staan.")
        used.update(pair)
        result.append((CODES[a], CODES[b]))
    return result


def write_profile(path, pairs):
    doc = {"versie": 1, "paren": [[NAMES[a], NAMES[b]] for a, b in pairs]}
    payload = json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
    # Vervang een bestaand profiel pas nadat het hele bestand is geschreven.
    temp = tempfile.NamedTemporaryFile(dir=Path(path).parent, delete=False)
    try:
        with temp:
            temp.write(payload.encode("utf-8"))
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


# Windows-API. Gebruik pointerbrede typen, ook op 64-bits Windows.
user = ct.WinDLL("user32", use_last_error=True)
kernel = ct.WinDLL("kernel32", use_last_error=True)
HookProc = ct.WINFUNCTYPE(wt.LPARAM, ct.c_int, wt.WPARAM, wt.LPARAM)


class Event(ct.Structure):
    _fields_ = [("vk", wt.DWORD), ("scan", wt.DWORD), ("flags", wt.DWORD),
                ("time", wt.DWORD), ("extra", wt.WPARAM)]


class KeyInput(ct.Structure):
    _fields_ = [("vk", wt.WORD), ("scan", wt.WORD), ("flags", wt.DWORD),
                ("time", wt.DWORD), ("extra", wt.WPARAM)]


class MouseInput(ct.Structure):
    _fields_ = [("x", wt.LONG), ("y", wt.LONG), ("data", wt.DWORD),
                ("flags", wt.DWORD), ("time", wt.DWORD), ("extra", wt.WPARAM)]


class Payload(ct.Union):
    _fields_ = [("key", KeyInput), ("mouse", MouseInput)]


class Input(ct.Structure):
    _fields_ = [("kind", wt.DWORD), ("data", Payload)]


def api(dll, name, result, *args):
    function = getattr(dll, name)
    function.argtypes, function.restype = args, result
    return function


module = api(kernel, "GetModuleHandleW", wt.HMODULE, wt.LPCWSTR)
install = api(user, "SetWindowsHookExW", wt.HANDLE, ct.c_int, HookProc, wt.HMODULE, wt.DWORD)
uninstall = api(user, "UnhookWindowsHookEx", wt.BOOL, wt.HANDLE)
forward = api(user, "CallNextHookEx", wt.LPARAM, wt.HANDLE, ct.c_int, wt.WPARAM, wt.LPARAM)
send_input = api(user, "SendInput", wt.UINT, wt.UINT, ct.POINTER(Input), ct.c_int)
map_key = api(user, "MapVirtualKeyW", wt.UINT, wt.UINT, wt.UINT)


def key_code(event):
    if event.vk == 0x13:  # Pause heeft een eigen E1-reeks.
        return PAUSE
    if event.vk == 0x90:
        return 0x145
    if event.vk == 0x2C:
        return 0x137
    if not 0 < event.scan < 128:
        return None
    return event.scan | ((event.flags & 1) << 8)


def emit(code, up):
    key = KeyInput()
    key.flags = 2 if up else 0  # KEYEVENTF_KEYUP
    if code == PAUSE:
        key.vk = 0x13
    else:
        key.scan = code & 255
        key.flags |= 8  # KEYEVENTF_SCANCODE
        if code & 0x100:
            key.flags |= 1  # KEYEVENTF_EXTENDEDKEY
    packet = Input(1, Payload(key=key))
    return send_input(1, ct.byref(packet), ct.sizeof(Input)) == 1


class Swapper:
    """De Tk-berichtenlus levert de Windows-callbacks op dezelfde thread af."""
    def __init__(self):
        self.handle = None
        self.callback = HookProc(self._hook)
        self.targets = {}
        self.down = {}  # Alleen de momenteel ingedrukte, gewisselde toetsen.
        self.failed = False

    def apply(self, targets):
        if targets and not self.handle:
            self.handle = install(13, self.callback, module(None), 0)  # WH_KEYBOARD_LL
            if not self.handle:
                raise ct.WinError(ct.get_last_error())
        self.targets = targets
        if not targets and self.handle:
            uninstall(self.handle)
            self.handle = None
        for src, dest in list(self.down.items()):
            if targets.get(src) != dest:
                del self.down[src]
                if not emit(dest, True):
                    self.failed = True

    def process(self, event):
        # Door software verzonden toetsen doorlaten, anders zou A ↔ B blijven herhalen.
        if event.flags & 0x10:
            return False
        source = key_code(event)
        up = bool(event.flags & 0x80)
        if up:
            dest = self.down.get(source)
        else:
            dest = self.targets.get(source)
        if dest is None:
            return False
        if not emit(dest, up):
            self.failed = True
            return False
        if up:
            self.down.pop(source, None)
        else:
            self.down[source] = dest
        return True

    def _hook(self, code, message, address):
        if code == 0:
            try:
                if self.process(Event.from_address(address)):
                    return 1
            except Exception:
                self.failed = True
        return forward(None, code, message, address)


# Toetsbreedtes en posities in eenheden van één lettertoets.
def layout():
    def row(y, x, keys):
        for item in keys:
            code, width, height = item if isinstance(item, tuple) else (item, 1, 1)
            yield code, x, y, width, height
            x += width

    yield from row(0, 0, [1])
    yield from row(0, 2, range(59, 63))
    yield from row(0, 6.5, range(63, 67))
    yield from row(0, 11, [67, 68, 87, 88])
    yield from row(1.25, 0, [41, *range(2, 14), (14, 2, 1)])
    yield from row(2.25, 0, [(15, 1.5, 1), *range(16, 28), (43, 1.5, 1)])
    yield from row(3.25, 0, [(58, 1.75, 1), *range(30, 41), (28, 2.25, 1)])
    yield from row(4.25, 0, [(42, 1.25, 1), 86, *range(44, 54), (54, 2.75, 1)])
    yield from row(5.25, 0, [(k, 6.25 if k == 57 else 1.25, 1)
                            for k in (29, 0x15B, 56, 57, 0x138, 0x15C, 0x15D, 0x11D)])
    yield from row(0, 15.4, [0x137, 70, PAUSE])
    yield from row(1.25, 15.4, [0x152, 0x147, 0x149])
    yield from row(2.25, 15.4, [0x153, 0x14F, 0x151])
    yield from row(4.25, 16.4, [0x148])
    yield from row(5.25, 15.4, [0x14B, 0x150, 0x14D])
    yield from row(1.25, 18.8, [0x145, 0x135, 55, 74])
    yield from row(2.25, 18.8, [71, 72, 73, (78, 1, 2)])
    yield from row(3.25, 18.8, [75, 76, 77])
    yield from row(4.25, 18.8, [79, 80, 81, (0x11C, 1, 2)])
    yield from row(5.25, 18.8, [(82, 2, 1), 83])


def local_labels():
    labels = NAMES.copy()
    for code, name in NAMES.items():
        if len(name) == 1 and code < 55:
            char = chr(map_key(map_key(code, 3), 2) & 0xFFFF)
            if char.isprintable() and not char.isspace():
                labels[code] = char
    return labels


BG, PANEL, KEY, HOVER = "#11171d", "#1a222b", "#2a3542", "#3c4c5c"
TEXT, SOFT, MINT, INK = "#f3f6fa", "#b1bfcd", "#78e8c1", "#0c2521"
MAPPED, EDGE, GOLD = "#18483f", "#34404d", "#ffcb81"
FACE = "Segoe UI"


def label(parent, text, size=10, color=TEXT, bold=False):
    return tk.Label(parent, text=text, bg=parent["bg"], fg=color, bd=0,
                    font=(FACE, size, "bold" if bold else "normal"))


def button(parent, text, command, primary=False):
    base, over, fg = (MINT, "#9ff5d7", INK) if primary else (KEY, HOVER, TEXT)
    b = tk.Button(parent, text=text, command=command, bg=base, fg=fg,
                  activebackground=over, activeforeground=fg, bd=0,
                  relief="flat", padx=14, pady=7, cursor="hand2",
                  font=(FACE, 10, "bold"), disabledforeground="#83909f")
    b.bind("<Enter>", lambda e: b.config(bg=over) if b["state"] != "disabled" else None)
    b.bind("<Leave>", lambda e: b.config(bg=base))
    return b


class App:
    def __init__(self, root):
        self.root = root
        self.engine = Swapper()
        self.pairs = []
        self.history = []
        self.first = None
        self.paused = False
        self.labels = local_labels()
        self.profile = ""
        self.caps = {}
        self.hover = None
        root.title("Toetswissel")
        root.configure(bg=BG)
        scale = root.winfo_fpixels("1i") / 96
        w = min(round(1120*scale), root.winfo_screenwidth()-40)
        h = min(round(668*scale), root.winfo_screenheight()-90)
        root.geometry(f"{w}x{h}")
        root.minsize(min(w, round(910*scale)), min(h, round(565*scale)))
        self.pad = round(24*scale)
        header = tk.Frame(root, bg=BG)
        header.pack(fill="x", padx=self.pad, pady=(17, 15))
        label(header, "⇄", 23, MINT, True).pack(side="left", padx=(0, 9))
        label(header, "Toetswissel", 18, TEXT, True).pack(side="left")
        button(header, "Opslaan als…", self.save, True).pack(side="right")
        button(header, "Laden…", self.load).pack(side="right", padx=(8, 8))
        self.pause_btn = button(header, "Pauzeren", self.toggle)
        self.pause_btn.pack(side="right")
        self.status = label(header, "", 10, MINT, True)
        self.status.pack(side="right", padx=16)
        tk.Frame(root, bg=EDGE, height=1).pack(fill="x")

        footer = tk.Frame(root, bg=PANEL)
        footer.pack(side="bottom", fill="x")
        self.file_label = label(footer, "Nieuw profiel", 9, SOFT)
        self.file_label.pack(side="left", padx=self.pad, pady=9)
        label(footer, "Sluit het venster om alle wissels te stoppen.", 9, SOFT).pack(
            side="right", padx=self.pad)
        tools = tk.Frame(root, bg=BG)
        tools.pack(fill="x", padx=self.pad, pady=(14, 8))
        self.hint = label(tools, "", 12, TEXT, True)
        self.hint.pack(side="left")
        self.more = button(tools, "Extra toetsen  ▾", self.open_extra)
        self.more.pack(side="right")

        lower = tk.Frame(root, bg=BG)
        lower.pack(side="bottom", fill="x", padx=self.pad, pady=(12, 21))
        test = tk.Frame(lower, bg=BG)
        test.pack(side="right", fill="y", padx=(self.pad, 0))
        label(test, "Test je toetsen", 11, TEXT, True).pack(anchor="w", pady=(6, 12))
        field = tk.Frame(test, bg=PANEL, highlightthickness=1,
                         highlightbackground=EDGE, highlightcolor=MINT)
        field.pack(fill="x")
        self.entry = tk.Entry(field, width=26, font=(FACE, 13), bg=PANEL, fg=TEXT,
                              insertbackground=MINT, bd=0, relief="flat")
        self.entry.pack(side="left", padx=10, pady=10)
        clear = button(field, "Wissen", lambda: self.entry.delete(0, "end"))
        clear.pack(side="right", padx=5)

        bar = tk.Frame(lower, bg=BG)
        bar.pack(fill="x")
        self.count = label(bar, "", 11, TEXT, True)
        self.count.pack(side="left")
        self.reset = button(bar, "Alles wissen", lambda: self.change([]))
        self.reset.pack(side="right")
        self.undo = button(bar, "Ongedaan maken", self.revert)
        self.undo.pack(side="right", padx=8)
        area = tk.Frame(lower, bg=BG)
        area.pack(fill="x", pady=(8, 0))
        self.listing = tk.Canvas(area, height=round(84*scale), bg=BG,
                                 highlightthickness=0, bd=0)
        self.scroll = tk.Scrollbar(area, command=self.listing.yview)
        self.listing.configure(yscrollcommand=self.scroll.set)
        self.listing.pack(side="left", fill="x", expand=True)
        self.listing.bind("<Configure>", self.draw_pairs)
        self.listing.bind("<MouseWheel>", lambda e: self.listing.yview_scroll(
            -1 if e.delta > 0 else 1, "units"))

        self.board = tk.Canvas(root, bg=BG, bd=0, highlightthickness=0)
        self.board.pack(fill="both", expand=True, padx=self.pad, pady=(6, 0))
        self.board.bind("<Configure>", self.draw_board)
        self.board.bind("<Motion>", self.point)
        self.board.bind("<Leave>", lambda e: self.highlight(None))
        self.board.bind("<Button-1>", self.click)
        root.bind("<Escape>", lambda e: self.select(None))
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()
        root.after(350, self.check)

    def draw_board(self, event=None):
        c = self.board
        c.delete("all")
        self.caps.clear()
        u = min(c.winfo_width()/22.8, c.winfo_height()/6.25)
        if u < 5:
            return
        x0 = (c.winfo_width()-22.8*u)/2
        y0 = (c.winfo_height()-6.25*u)/2
        gap = max(2, round(.065*u))
        short = {58: "Caps", 70: "ScrLk", 0x145: "Num", 0x11C: "Enter",
                 0x137: "PrtSc", 0x138: "Alt Gr"}
        for k, x, y, width, height in layout():
            left, top = x0+x*u+gap, y0+y*u+gap
            right, bottom = x0+(x+width)*u-gap, y0+(y+height)*u-gap
            name = short.get(k, self.labels[k].removeprefix("Num ").removeprefix(
                "L-").removeprefix("R-"))
            size = min(.34 if len(name) == 1 else .275, 1.35*width/len(name))
            tag = f"key{k}"
            box = c.create_rectangle(left, top, right, bottom, width=1, tags=tag)
            txt = c.create_text((left+right)/2, (top+bottom)/2, text=name,
                                font=(FACE, -max(8, round(u*size)), "bold"), tags=tag)
            self.caps[k] = (box, txt)
            self.paint(k)

    def paint(self, k):
        if k not in self.caps:
            return
        box, txt = self.caps[k]
        if k == self.first:
            bg, fg, edge = MINT, INK, MINT
        elif k in self.links:
            bg, fg, edge = (KEY, GOLD, GOLD) if self.paused else (MAPPED, MINT, "#368774")
        else:
            bg, fg, edge = KEY, TEXT, EDGE
        if k == self.hover:
            bg, edge = (HOVER if k != self.first else MINT), MINT
        self.board.itemconfigure(box, fill=bg, outline=edge)
        self.board.itemconfigure(txt, fill=fg)

    def point(self, event):
        tags = self.board.gettags("current")
        self.highlight(int(tags[0][3:]) if tags else None)

    def highlight(self, k):
        if k != self.hover:
            prev, self.hover = self.hover, k
            self.paint(prev)
            self.paint(k)
            self.board.config(cursor="hand2" if k else "")
            self.show_hint()

    def click(self, event):
        self.point(event)
        self.select(self.hover)

    def show_hint(self):
        if self.first:
            text = f"Kies de tweede toets voor {self.labels[self.first]}."
            if self.hover == self.first:
                text = "Klik nogmaals om te annuleren."
        elif self.hover in self.links:
            text = f"{self.labels[self.hover]}  ⇄  {self.labels[self.links[self.hover]]}"
        else:
            text = "Klik op twee toetsen om ze te wisselen."
        self.hint.config(text=text)

    def draw_pairs(self, event=None):
        c = self.listing
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 10:
            return
        if not self.pairs:
            c.create_text(0, h/4, anchor="w", text="Nog geen wissels. Probeer bijvoorbeeld 1 en 2.",
                          font=(FACE, 10), fill=SOFT)
        x = y = 0
        for pair in reversed(self.pairs):
            a, b = pair
            text = f"{self.labels[a]}   ⇄   {self.labels[b]}     ×"
            tag = f"pair{a}"
            t = c.create_text(0, 0, anchor="w", text=text, font=(FACE, 10, "bold"),
                              fill=GOLD if self.paused else MINT, tags=tag)
            width = c.bbox(t)[2] + 24
            if x and x + width > w:
                x, y = 0, y + h/2
            box = c.create_rectangle(x, y+2, x+width, y+h/2-4, fill=PANEL,
                                     outline=EDGE, tags=tag)
            c.coords(t, x+12, y+h/4-1)
            c.tag_raise(t)
            c.tag_bind(tag, "<Enter>", lambda e, i=box: (
                c.itemconfigure(i, fill=HOVER), c.configure(cursor="hand2")))
            c.tag_bind(tag, "<Leave>", lambda e, i=box: (
                c.itemconfigure(i, fill=PANEL), c.configure(cursor="")))
            c.tag_bind(tag, "<Button-1>", lambda e, p=pair:
                       self.change([item for item in self.pairs if item != p]))
            x += width + 7
        c.configure(scrollregion=(0, 0, w, y+h/2), yscrollincrement=max(1, h//2))
        if y >= h:
            self.scroll.pack(side="right", fill="y")
        else:
            self.scroll.pack_forget()

    def open_extra(self):
        menu = tk.Menu(self.root, tearoff=False)
        for k, name in EXTRA.items():
            if k == 100:
                menu.add_separator()
            suffix = f"  ⇄  {self.labels[self.links[k]]}" if k in self.links else ""
            menu.add_command(label=name + suffix, command=lambda key=k: self.select(key))
        try:
            menu.tk_popup(self.more.winfo_rootx(), self.more.winfo_rooty()+self.more.winfo_height())
        finally:
            menu.grab_release()
            menu.destroy()

    def select(self, key):
        if key is None or key == self.first:
            self.first = None
        elif self.first is None:
            self.first = key
        else:
            self.change(new_pair(self.pairs, self.first, key))
            return
        self.show_hint()
        for k in self.caps:
            self.paint(k)

    def refresh(self):
        self.links = mapping(self.pairs)
        self.first = None
        try:
            self.engine.apply({} if self.paused else self.links)
        except OSError as exc:
            self.paused = True
            messagebox.showerror("Wissels gepauzeerd", f"Windows kon de wissels niet starten.\n{exc}")
        n = len(self.pairs)
        self.status.config(text="●  Gepauzeerd" if self.paused else ("●  Actief" if n else ""),
                           fg=GOLD if self.paused else MINT)
        self.pause_btn.config(text="Hervatten" if self.paused else "Pauzeren",
                              state="normal" if n or self.paused else "disabled")
        self.count.config(text="1 wissel" if n == 1 else f"{n} wissels")
        self.undo.config(state="normal" if self.history else "disabled")
        self.reset.config(state="normal" if n else "disabled")
        self.show_hint()
        self.file_label.config(text=self.profile or "Nieuw profiel")
        for k in self.caps:
            self.paint(k)
        self.draw_pairs()
        self.listing.yview_moveto(0)

    def change(self, pairs):
        if self.pairs != pairs:
            self.history = self.history[-49:] + [self.pairs]
            self.pairs = pairs
        self.refresh()

    def revert(self):
        if self.history:
            self.pairs = self.history.pop()
            self.refresh()

    def toggle(self):
        self.paused = not self.paused
        self.refresh()

    def check(self):
        if self.engine.failed:
            self.paused = True
            self.refresh()
            self.engine.failed = False
            messagebox.showwarning("Wissels gepauzeerd",
                "Windows kon een toets niet doorgeven. Controleer of het andere "
                "programma als administrator draait. Klik daarna op Hervatten.")
        self.root.after(350, self.check)

    def load(self):
        self.file_dialog(False)

    def save(self):
        self.file_dialog(True)

    def file_dialog(self, save):
        # Laat de gebruiker de bestandsnaam met het normale toetsenbord typen.
        self.engine.apply({})
        try:
            ask = filedialog.asksaveasfilename if save else filedialog.askopenfilename
            path = ask(parent=self.root, title="Profiel opslaan" if save else "Profiel laden",
                       defaultextension=".json", filetypes=[("Toetswissel", "*.json")])
            if path:
                if save:
                    write_profile(path, self.pairs)
                else:
                    self.change(read_profile(path))
                self.profile = Path(path).name[:45]
        except (OSError, ValueError, RecursionError) as exc:
            messagebox.showerror("Profiel niet opgeslagen" if save else "Profiel niet geladen",
                                 str(exc), parent=self.root)
        finally:
            self.refresh()

    def close(self):
        self.engine.apply({})
        self.root.destroy()


def main():
    user.SetProcessDPIAware()
    root = tk.Tk()
    app = App(root)
    try:
        root.mainloop()
    finally:
        app.engine.apply({})


if __name__ == "__main__":
    main()
