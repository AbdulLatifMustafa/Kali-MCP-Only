"""PS/2 Set 1 scancode tables for isolated VirtualBox keyboard injection."""

from __future__ import annotations

# Standard make codes (break code = make | 0x80). Extended keys prefixed with 0xE0.
SHIFT_MAKE = 0x2A
SHIFT_BREAK = 0xAA

CHAR_TO_SCANCODE: dict[str, tuple[list[int], list[int]]] = {
    # lowercase letters
    "a": ([0x1E], [0x9E]),
    "b": ([0x30], [0xB0]),
    "c": ([0x2E], [0xAE]),
    "d": ([0x20], [0xA0]),
    "e": ([0x12], [0x92]),
    "f": ([0x21], [0xA1]),
    "g": ([0x22], [0xA2]),
    "h": ([0x23], [0xA3]),
    "i": ([0x17], [0x97]),
    "j": ([0x24], [0xA4]),
    "k": ([0x25], [0xA5]),
    "l": ([0x26], [0xA6]),
    "m": ([0x32], [0xB2]),
    "n": ([0x31], [0xB1]),
    "o": ([0x18], [0x98]),
    "p": ([0x19], [0x99]),
    "q": ([0x10], [0x90]),
    "r": ([0x13], [0x93]),
    "s": ([0x1F], [0x9F]),
    "t": ([0x14], [0x94]),
    "u": ([0x16], [0x96]),
    "v": ([0x2F], [0xAF]),
    "w": ([0x11], [0x91]),
    "x": ([0x2D], [0xAD]),
    "y": ([0x15], [0x95]),
    "z": ([0x2C], [0xAC]),
    # digits
    "1": ([0x02], [0x82]),
    "2": ([0x03], [0x83]),
    "3": ([0x04], [0x84]),
    "4": ([0x05], [0x85]),
    "5": ([0x06], [0x86]),
    "6": ([0x07], [0x87]),
    "7": ([0x08], [0x88]),
    "8": ([0x09], [0x89]),
    "9": ([0x0A], [0x8A]),
    "0": ([0x0B], [0x8B]),
    # punctuation & whitespace
    " ": ([0x39], [0xB9]),
    "\n": ([0x1C], [0x9C]),
    "\t": ([0x0F], [0x8F]),
    "-": ([0x0C], [0x8C]),
    "=": ([0x0D], [0x8D]),
    "[": ([0x1A], [0x9A]),
    "]": ([0x1B], [0x9B]),
    "\\": ([0x2B], [0xAB]),
    ";": ([0x27], [0xA7]),
    "'": ([0x28], [0xA8]),
    "`": ([0x29], [0xA9]),
    ",": ([0x33], [0xB3]),
    ".": ([0x34], [0xB4]),
    "/": ([0x35], [0xB5]),
}

SHIFTED_MAP: dict[str, str] = {
    "!": "1",
    "@": "2",
    "#": "3",
    "$": "4",
    "%": "5",
    "^": "6",
    "&": "7",
    "*": "8",
    "(": "9",
    ")": "0",
    "_": "-",
    "+": "=",
    "{": "[",
    "}": "]",
    "|": "\\",
    ":": ";",
    '"': "'",
    "~": "`",
    "<": ",",
    ">": ".",
    "?": "/",
}

NAMED_KEYS: dict[str, tuple[list[int], list[int]]] = {
    "enter": ([0x1C], [0x9C]),
    "return": ([0x1C], [0x9C]),
    "esc": ([0x01], [0x81]),
    "escape": ([0x01], [0x81]),
    "tab": ([0x0F], [0x8F]),
    "backspace": ([0x0E], [0x8E]),
    "space": ([0x39], [0xB9]),
    "capslock": ([0x3A], [0xBA]),
    "ctrl": ([0x1D], [0x9D]),
    "lctrl": ([0x1D], [0x9D]),
    "rctrl": ([0xE0, 0x1D], [0xE0, 0x9D]),
    "control": ([0x1D], [0x9D]),
    "alt": ([0x38], [0xB8]),
    "lalt": ([0x38], [0xB8]),
    "ralt": ([0xE0, 0x38], [0xE0, 0xB8]),
    "altgr": ([0xE0, 0x38], [0xE0, 0xB8]),
    "shift": ([0x2A], [0xAA]),
    "lshift": ([0x2A], [0xAA]),
    "rshift": ([0x36], [0xB6]),
    "super": ([0xE0, 0x5B], [0xE0, 0xDB]),
    "win": ([0xE0, 0x5B], [0xE0, 0xDB]),
    "meta": ([0xE0, 0x5B], [0xE0, 0xDB]),
    "menu": ([0xE0, 0x5D], [0xE0, 0xDD]),
    "up": ([0xE0, 0x48], [0xE0, 0xC8]),
    "down": ([0xE0, 0x50], [0xE0, 0xD0]),
    "left": ([0xE0, 0x4B], [0xE0, 0xCB]),
    "right": ([0xE0, 0x4D], [0xE0, 0xCD]),
    "home": ([0xE0, 0x47], [0xE0, 0xC7]),
    "end": ([0xE0, 0x4F], [0xE0, 0xCF]),
    "pageup": ([0xE0, 0x49], [0xE0, 0xC9]),
    "pgup": ([0xE0, 0x49], [0xE0, 0xC9]),
    "pagedown": ([0xE0, 0x51], [0xE0, 0xD1]),
    "pgdn": ([0xE0, 0x51], [0xE0, 0xD1]),
    "insert": ([0xE0, 0x52], [0xE0, 0xD2]),
    "delete": ([0xE0, 0x53], [0xE0, 0xD3]),
    "del": ([0xE0, 0x53], [0xE0, 0xD3]),
    "printscreen": ([0xE0, 0x2A, 0xE0, 0x37], [0xE0, 0xB7, 0xE0, 0xAA]),
    "f1": ([0x3B], [0xBB]),
    "f2": ([0x3C], [0xBC]),
    "f3": ([0x3D], [0xBD]),
    "f4": ([0x3E], [0xBE]),
    "f5": ([0x3F], [0xBF]),
    "f6": ([0x40], [0xC0]),
    "f7": ([0x41], [0xC1]),
    "f8": ([0x42], [0xC2]),
    "f9": ([0x43], [0xC3]),
    "f10": ([0x44], [0xC4]),
    "f11": ([0x57], [0xD7]),
    "f12": ([0x58], [0xD8]),
}


def has_non_ascii(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def text_to_scancodes(text: str) -> list[int]:
    """Convert ASCII text into a sequence of PS/2 Set 1 make/break scancodes."""
    codes: list[int] = []
    for ch in text:
        if ch == "\r":
            continue
        if ch in CHAR_TO_SCANCODE:
            mk, br = CHAR_TO_SCANCODE[ch]
            codes.extend(mk)
            codes.extend(br)
        elif ch.isupper() and ch.lower() in CHAR_TO_SCANCODE:
            mk, br = CHAR_TO_SCANCODE[ch.lower()]
            codes.append(SHIFT_MAKE)
            codes.extend(mk)
            codes.extend(br)
            codes.append(SHIFT_BREAK)
        elif ch in SHIFTED_MAP:
            mk, br = CHAR_TO_SCANCODE[SHIFTED_MAP[ch]]
            codes.append(SHIFT_MAKE)
            codes.extend(mk)
            codes.extend(br)
            codes.append(SHIFT_BREAK)
        else:
            raise ValueError(
                f"Character {ch!r} (U+{ord(ch):04X}) cannot be encoded as a US PS/2 scancode; "
                "use the guest bridge (xdotool/xclip) for Unicode/Arabic input."
            )
    return codes


def key_to_make_break(key: str) -> tuple[list[int], list[int]]:
    """Resolve a single key name or character to (make_codes, break_codes)."""
    norm = key.strip().lower()
    if norm in NAMED_KEYS:
        return NAMED_KEYS[norm]
    if len(key) == 1:
        if key in CHAR_TO_SCANCODE:
            return CHAR_TO_SCANCODE[key]
        if key.isupper() and key.lower() in CHAR_TO_SCANCODE:
            mk, br = CHAR_TO_SCANCODE[key.lower()]
            return ([SHIFT_MAKE, *mk], [*br, SHIFT_BREAK])
        if key in SHIFTED_MAP:
            mk, br = CHAR_TO_SCANCODE[SHIFTED_MAP[key]]
            return ([SHIFT_MAKE, *mk], [*br, SHIFT_BREAK])
    raise ValueError(f"Unsupported key name: {key!r}")


def combo_to_scancodes(keys: list[str]) -> list[int]:
    """Encode a hotkey chord (e.g. ['ctrl', 'alt', 't']) as press-all then release-reverse."""
    if not keys:
        raise ValueError("Key combination cannot be empty")
    pairs = [key_to_make_break(k) for k in keys]
    codes: list[int] = []
    for mk, _ in pairs:
        codes.extend(mk)
    for _, br in reversed(pairs):
        codes.extend(br)
    return codes
