import argparse
import base64
import binascii
import itertools
import os
import re
import string
import sys
import urllib.parse
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional

# Частоты букв английского языка (доли от 1)
ENGLISH_FREQ = {
    'e': .127, 't': .091, 'a': .082, 'o': .075, 'i': .070, 'n': .067, 's': .063,
    'h': .061, 'r': .060, 'd': .043, 'l': .040, 'c': .028, 'u': .028, 'm': .024,
    'w': .024, 'f': .022, 'g': .020, 'y': .020, 'p': .019, 'b': .015, 'v': .010,
    'k': .008, 'j': .0015, 'x': .0015, 'q': .001, 'z': .0007,
}

MORSE = {
    '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F',
    '--.': 'G', '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L',
    '--': 'M', '-.': 'N', '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R',
    '...': 'S', '-': 'T', '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X',
    '-.--': 'Y', '--..': 'Z',
    '-----': '0', '.----': '1', '..---': '2', '...--': '3', '....-': '4',
    '.....': '5', '-....': '6', '--...': '7', '---..': '8', '----.': '9',
    '.-.-.-': '.', '--..--': ',', '..--..': '?', '.----.': "'", '-.-.--': '!',
    '-..-.': '/', '-.--.': '(', '-.--.-': ')', '.-...': '&', '---...': ':',
    '-.-.-.': ';', '-...-': '=', '.-.-.': '+', '-....-': '-', '..--.-': '_',
    '.-..-.': '"', '...-..-': '$', '.--.-.': '@',
}


@dataclass
class DecodeResult:
    method: str
    result: str
    key: Optional[str] = None
    score: float = 0.0
    flags: List[str] = field(default_factory=list)
    chain: List[str] = field(default_factory=list)

class CTFDecoder:
    def __init__(self):
        self.common_words = {
            'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'was',
            'flag', 'ctf', 'crypto', 'find', 'secret', 'key', 'hidden', 'data',
            'that', 'with', 'have', 'this', 'from', 'they', 'would', 'there',
            'hello', 'world', 'test', 'message', 'password', 'admin', 'user',
            'when', 'your', 'said', 'each', 'which', 'will', 'other', 'about',
            'out', 'many', 'then', 'them', 'these', 'some', 'her', 'make', 'like',
            'into', 'time', 'has', 'look', 'two', 'more', 'write', 'see',
            'number', 'way', 'could', 'people', 'than', 'first', 'water', 'been',
            'call', 'who', 'oil', 'its', 'now', 'long', 'down', 'day', 'did', 'get',
            'come', 'made', 'may', 'part', 'over', 'new', 'sound', 'take', 'only',
            'little', 'work', 'know', 'place', 'year', 'live', 'back', 'give', 'most',
            'very', 'after', 'thing', 'our', 'just', 'name', 'good', 'man', 'think',
            'say', 'is', 'of', 'to', 'in', 'it', 'on', 'be', 'as', 'at', 'so', 'we',
            'he', 'or', 'an', 'if', 'my', 'no', 'up', 'do', 'attack', 'dawn',
            'meet', 'tonight', 'here', 'what', 'where', 'how', 'was', 'one',
        }
        self.popular_xor_keys = [
            b'password', b'secret', b'key', b'admin', b'flag', b'ctf', b'hack',
            b'12345678', b'qwerty', b'letmein', b'welcome', b'master', b'hello',
            b'trustno1',
        ]
        self.vigenere_keys = [
            'KEY', 'SECRET', 'PASSWORD', 'CRYPTO', 'FLAG', 'CTF', 'HACK', 'ABC',
            'TEST', 'WORD', 'CODE', 'CIPHER', 'SECURITY', 'MESSAGE', 'LEMON',
        ]
        self.ctf_mode = False
        self.flag_regex: Optional[re.Pattern] = None

    # ---------------------------- флаги ----------------------------
    def set_flag_format(self, fmt: Optional[str]):
        """fmt = None -> CTF-режим выключен. Иначе 'flag', 'pico', 'HTB{...}' и т.п."""
        if fmt is None:
            self.ctf_mode = False
            self.flag_regex = None
            return
        prefix = fmt.strip().split('{')[0].strip() or 'flag'
        self.flag_regex = re.compile(re.escape(prefix) + r'\{[^}]+\}', re.IGNORECASE)
        self.ctf_mode = True

    def check_for_flag(self, text: str) -> List[str]:
        if not self.ctf_mode or self.flag_regex is None:
            return []
        return list(dict.fromkeys(self.flag_regex.findall(text)))

    # ------------------------ оценка читаемости ------------------------
    @staticmethod
    def _printable_ratio(text: str) -> float:
        if not text:
            return 0.0
        ok = sum(1 for c in text
                 if c in '\n\r\t' or (c.isprintable() and c != '\ufffd'))
        return ok / len(text)

    def _word_ratio(self, text: str) -> float:
        words = re.findall(r'[A-Za-z]{2,}', text)
        if not words:
            return 0.0
        return sum(1 for w in words if w.lower() in self.common_words) / len(words)

    @staticmethod
    def _english_quality(text: str) -> float:
        """0..1: насколько частоты латинских букв похожи на английский (хи-квадрат)."""
        letters = [c.lower() for c in text if c in string.ascii_letters]
        n = len(letters)
        if n < 4:
            return 0.0
        counts = Counter(letters)
        chi = sum((counts.get(ch, 0) / n - f) ** 2 / f for ch, f in ENGLISH_FREQ.items())
        adjusted = max(0.0, chi - 25.0 / n)
        quality = max(0.0, 1.0 - adjusted / 0.8)
        non_space = len(text.replace(' ', '')) or 1
        letter_share = n / non_space
        return quality * min(1.0, letter_share / 0.7)

    def _readability_score(self, text: str) -> float:
        if len(text) < 4:
            return 0.0
        printable = self._printable_ratio(text)
        if printable < 0.9:
            return 0.0
        quality = self._english_quality(text)
        words = min(1.0, self._word_ratio(text) * 1.5)
        return 0.25 * printable + 0.45 * quality + 0.30 * words

    def _passes_bruteforce(self, text: str, score: float) -> bool:
        return score >= 0.5 and self._word_ratio(text) >= 0.3

    def _is_plain_text(self, text: str) -> bool:
        return len(text) >= 1 and self._printable_ratio(text) >= 0.95

    def _bytes_to_text(self, raw: bytes) -> Optional[str]:
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            return None
        return text if self._is_plain_text(text) else None

    def _make(self, method: str, result: str, key: Optional[str] = None) -> DecodeResult:
        return DecodeResult(method=method, result=result, key=key,
                            score=self._readability_score(result),
                            flags=self.check_for_flag(result))

    def _select(self, candidates: List[DecodeResult], force: bool, limit: int = 5):
        out, seen = [], set()
        for r in sorted(candidates, key=lambda r: (bool(r.flags), r.score), reverse=True):
            if r.result in seen:
                continue
            seen.add(r.result)
            if force or r.flags or self._passes_bruteforce(r.result, r.score):
                out.append(r)
            if len(out) >= limit:
                break
        return out

    # ---------------------- структурные декодеры ----------------------
    def analyze_and_suggest(self, text: str) -> List[str]:
        s = []
        clean = re.sub(r'\s+', '', text)
        if not clean:
            return s
        if (len(clean) >= 8 and len(clean) % 4 == 0
                and re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', clean)):
            s.append("base64 (точно)" if clean.endswith('=') else "base64 (возможно)")
        if len(clean) >= 4 and len(clean) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', clean):
            s.append("hex / base16")
        if len(clean) % 8 == 0 and re.fullmatch(r'[01]+', clean):
            s.append("binary")
        if re.search(r'%[0-9A-Fa-f]{2}', text):
            s.append("url encoding")
        if len(clean) >= 8 and re.fullmatch(r'[A-Z2-7]+=*', clean) and len(clean) % 8 == 0:
            s.append("base32")
        if re.fullmatch(r'[.\-/\s]+', text.strip()) and re.search(r'[.\-]', text) and len(clean) > 3:
            s.append("morse code")
        return s

    def decode_base64(self, text: str, **_) -> List[DecodeResult]:
        clean = re.sub(r'\s+', '', text)
        if len(clean) < 4 or not re.fullmatch(r'[A-Za-z0-9+/_-]+={0,2}', clean):
            return []
        clean = clean.rstrip('=').replace('-', '+').replace('_', '/')
        clean += '=' * (-len(clean) % 4)
        try:
            raw = base64.b64decode(clean, validate=True)
        except (binascii.Error, ValueError):
            return []
        decoded = self._bytes_to_text(raw)
        return [self._make('base64', decoded)] if decoded else []

    def decode_base32(self, text: str, **_) -> List[DecodeResult]:
        clean = re.sub(r'\s+', '', text).upper()
        if len(clean) < 8 or not re.fullmatch(r'[A-Z2-7]+=*', clean):
            return []
        clean = clean.rstrip('=')
        clean += '=' * (-len(clean) % 8)
        try:
            raw = base64.b32decode(clean)
        except (binascii.Error, ValueError):
            return []
        decoded = self._bytes_to_text(raw)
        return [self._make('base32', decoded)] if decoded else []

    def decode_base85(self, text: str, **_) -> List[DecodeResult]:
        data = text.strip().encode('ascii', errors='ignore')
        if len(data) < 5 or b' ' in data:
            return []
        results = []
        for name, func in (('base85', base64.b85decode), ('ascii85', base64.a85decode)):
            try:
                decoded = self._bytes_to_text(func(data))
            except (binascii.Error, ValueError):
                continue
            if decoded and self._readability_score(decoded) >= 0.5:
                results.append(self._make(name, decoded))
        return results

    def decode_hex(self, text: str, **_) -> List[DecodeResult]:
        clean = re.sub(r'(?i)0x|\\x|[\s:,-]', '', text)
        if len(clean) < 2 or len(clean) % 2 or not re.fullmatch(r'[0-9a-fA-F]+', clean):
            return []
        decoded = self._bytes_to_text(bytes.fromhex(clean))
        return [self._make('hex', decoded)] if decoded else []

    def decode_base16(self, text: str, **_) -> List[DecodeResult]:
        return [DecodeResult(**{**r.__dict__, 'method': 'base16'}) for r in self.decode_hex(text)]

    def decode_binary(self, text: str, **_) -> List[DecodeResult]:
        clean = re.sub(r'\s+', '', text)
        if len(clean) < 8 or len(clean) % 8 or not re.fullmatch(r'[01]+', clean):
            return []
        raw = bytes(int(clean[i:i + 8], 2) for i in range(0, len(clean), 8))
        decoded = self._bytes_to_text(raw)
        return [self._make('binary', decoded)] if decoded else []

    def decode_url(self, text: str, **_) -> List[DecodeResult]:
        decoded = urllib.parse.unquote(text)
        if decoded != text and self._is_plain_text(decoded):
            return [self._make('url_decode', decoded)]
        return []

    def decode_morse(self, text: str, **_) -> List[DecodeResult]:
        if not re.fullmatch(r'[.\-/\s]+', text.strip()) or not re.search(r'[.\-]', text):
            return []
        words = re.split(r'\s*/\s*|\s{3,}', text.strip())
        out_words, total, unknown = [], 0, 0
        for word in words:
            chars = []
            for token in word.split():
                ch = MORSE.get(token)
                total += 1
                if ch is None:
                    unknown += 1
                    ch = '?'
                chars.append(ch)
            if chars:
                out_words.append(''.join(chars))
        if not out_words or unknown > 0.2 * total:
            return []
        return [self._make('morse_code', ' '.join(out_words))]

    # ------------------------ переборные методы ------------------------
    @staticmethod
    def _shift(text: str, shift: int) -> str:
        out = []
        for c in text:
            if 'A' <= c <= 'Z':
                out.append(chr((ord(c) - 65 + shift) % 26 + 65))
            elif 'a' <= c <= 'z':
                out.append(chr((ord(c) - 97 + shift) % 26 + 97))
            else:
                out.append(c)
        return ''.join(out)

    def decode_caesar(self, text: str, force: bool = False, **_) -> List[DecodeResult]:
        if sum(c in string.ascii_letters for c in text) < 4:
            return []
        cands = [self._make('caesar', self._shift(text, -k), key=f'shift={k}')
                 for k in range(1, 26)]
        return self._select(cands, force, limit=5 if force else 3)

    def decode_atbash(self, text: str, force: bool = False, **_) -> List[DecodeResult]:
        out = []
        for c in text:
            if 'A' <= c <= 'Z':
                out.append(chr(90 - (ord(c) - 65)))
            elif 'a' <= c <= 'z':
                out.append(chr(122 - (ord(c) - 97)))
            else:
                out.append(c)
        return self._select([self._make('atbash', ''.join(out))], force)

    def decode_rot47(self, text: str, force: bool = False, **_) -> List[DecodeResult]:
        out = [chr(33 + (ord(c) - 33 + 47) % 94) if 33 <= ord(c) <= 126 else c for c in text]
        return self._select([self._make('rot47', ''.join(out))], force)

    def decode_reverse(self, text: str, force: bool = False, **_) -> List[DecodeResult]:
        return self._select([self._make('reverse', text[::-1])], force)

    def _xor_input_bytes(self, text: str) -> bytes:
        clean = re.sub(r'(?i)0x|\\x|[\s:,-]', '', text)
        if len(clean) >= 2 and len(clean) % 2 == 0 and re.fullmatch(r'[0-9a-fA-F]+', clean):
            return bytes.fromhex(clean)
        return text.encode('utf-8')

    def decode_xor_bruteforce(self, text: str, force: bool = False,
                              key: Optional[str] = None, **_) -> List[DecodeResult]:
        data = self._xor_input_bytes(text)
        if not data:
            return []
        cands = []
        for k in range(1, 256):
            dec = bytes(b ^ k for b in data).decode('utf-8', errors='replace')
            cands.append(self._make('xor_single_byte', dec, key=f'{k:02x}'))
        keys = list(self.popular_xor_keys)
        if key:
            keys.insert(0, key.encode('utf-8'))
        for kb in keys:
            dec = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data))
            cands.append(self._make('xor_multi_byte',
                                    dec.decode('utf-8', errors='replace'),
                                    key=kb.decode('utf-8', errors='replace')))
        return self._select(cands, force)

    def decode_xor_bruteforce_with_length(self, text: str, key_length: int = 1, force: bool = False, **_) -> List[DecodeResult]:
        data = self._xor_input_bytes(text)
        if not data or key_length < 1:
            return []
        
        if key_length > 3:
            print("\n[WARN] Длина XOR ключа > 3 байт. Перебор может занять очень много времени!")

        cands = []
        # Перебираем все возможные комбинации байтов для ключа заданной длины
        for key_bytes in itertools.product(range(256), repeat=key_length):
            kb = bytes(key_bytes)
            dec = bytes(b ^ kb[i % len(kb)] for i, b in enumerate(data)).decode('utf-8', errors='replace')
            
            # Быстрая фильтрация: если много непечатных символов, сразу отбрасываем
            if self._printable_ratio(dec) < 0.9:
                continue
                
            score = self._readability_score(dec)
            if score > 0.3: # Отсекаем совсем уж мусорные варианты
                cands.append(self._make('xor_bruteforce_len', dec, key=kb.hex()))
                
        return self._select(cands, force)

    @staticmethod
    def _vigenere(text: str, key: str, decrypt: bool = True) -> str:
        sign = -1 if decrypt else 1
        out, i = [], 0
        for c in text:
            if c in string.ascii_letters:
                shift = sign * (ord(key[i % len(key)].upper()) - 65)
                base = 65 if c.isupper() else 97
                out.append(chr((ord(c) - base + shift) % 26 + base))
                i += 1
            else:
                out.append(c)
        return ''.join(out)

    def decode_vigenere(self, text: str, force: bool = False,
                        key: Optional[str] = None, **_) -> List[DecodeResult]:
        if sum(c in string.ascii_letters for c in text) < 10:
            return []
        keys = list(dict.fromkeys(self.vigenere_keys))
        if key and key.isalpha():
            keys.insert(0, key.upper())
        cands = []
        for k in keys:
            dec = self._vigenere(text, k)
            if dec != text:
                cands.append(self._make('vigenere', dec, key=k.upper()))
        return self._select(cands, force)

    def decode_vigenere_bruteforce_with_length(self, text: str, key_length: int = 1, force: bool = False, **_) -> List[DecodeResult]:
        if sum(c in string.ascii_letters for c in text) < 10:
            return []
            
        if key_length > 3:
            print("\n[WARN] Перебор Виженера длиной > 3 может занять очень много времени!")

        letters = string.ascii_uppercase
        cands = []

        for key_tuple in itertools.product(letters, repeat=key_length):
            key = ''.join(key_tuple)
            dec = self._vigenere(text, key)
            
            score = self._readability_score(dec)
            if score > 0.3:
                cands.append(self._make('vigenere_bruteforce_len', dec, key=key))
                
        return self._select(cands, force)

    # --------------------------- управление ---------------------------
    def decode_with_choice(self, text: str, choice: str, key: Optional[str] = None):
        mapping = {
            '1': self.decode_base64, '2': self.decode_hex, '3': self.decode_binary,
            '4': self.decode_caesar, '5': self.decode_atbash, '6': self.decode_url,
            '7': self.decode_morse, '8': self.decode_xor_bruteforce,
            '9': self.decode_reverse, '10': self.decode_base32,
            '11': self.decode_base16, '12': self.decode_vigenere,
            '13': self.decode_base85, '14': self.decode_rot47,
            '15': self.decode_xor_bruteforce_with_length,
            '16': self.decode_vigenere_bruteforce_with_length,
            '0': self.auto_decode,
        }
        func = mapping.get(choice)
        if func is None:
            return []
        if choice == '0':
            return func(text)
            
        if choice in ('15', '16'):
            try:
                key_len = int(key) if key else 1
            except ValueError:
                key_len = 1
            return func(text, key_length=key_len, force=True)
            
        return func(text, force=True, key=key)

    def auto_decode(self, text: str, max_depth: int = 4, max_results: int = 15, **_):
        """Пробует все методы; структурные (base64, hex...) раскручивает цепочкой."""
        direct = self.check_for_flag(text)
        if direct:
            return [DecodeResult('direct_flag', text, score=1.0, flags=direct)]

        structural = [self.decode_base64, self.decode_base32, self.decode_hex,
                      self.decode_binary, self.decode_base85, self.decode_url,
                      self.decode_morse]
        brute = [self.decode_caesar, self.decode_atbash, self.decode_rot47,
                 self.decode_reverse, self.decode_xor_bruteforce, self.decode_vigenere]

        results: List[DecodeResult] = []
        seen = {text}

        def walk(current: str, chain: List[str], depth: int) -> bool:
            for methods, is_structural in ((structural, True), (brute, False)):
                for func in methods:
                    for idx, r in enumerate(func(current)):
                        if r.result in seen:
                            continue
                        seen.add(r.result)
                        r.chain = chain + [r.method]
                        results.append(r)
                        if r.flags:
                            return True
                        if depth + 1 < max_depth and (is_structural or idx == 0):
                            if walk(r.result, r.chain, depth + 1):
                                return True
            return False

        walk(text, [], 0)
        results.sort(key=lambda r: (bool(r.flags), r.score), reverse=True)
        return results[:max_results]

    @staticmethod
    def reverse_file_bytes(src: str, dst: str) -> int:
        with open(src, 'rb') as f:
            data = f.read()
        with open(dst, 'wb') as f:
            f.write(data[::-1])
        return len(data)


# ====================================================================
#                         КОНСОЛЬНЫЙ ИНТЕРФЕЙС
# ====================================================================
class ConsoleUI:
    CIPHERS = {
        '1': 'base64', '2': 'hex', '3': 'binary', '4': 'caesar / rot',
        '5': 'atbash', '6': 'url encoding', '7': 'morse code',
        '8': 'xor (перебор популярных ключей)', '9': 'reverse', '10': 'base32',
        '11': 'base16', '12': 'vigenere (перебор популярных ключей)', 
        '13': 'base85 / ascii85', '14': 'rot47',
        '15': 'xor (полный перебор по длине ключа)', 
        '16': 'vigenere (полный перебор по длине ключа)',
        '0': 'автоопределение + цепочки + поиск флага',
    }
    YES = ('y', 'yes', 'д', 'да')

    def __init__(self, decoder: CTFDecoder):
        self.dec = decoder

    def banner(self):
        print("=" * 68)
        print("            CTF DECODER v2 (популярные шифры и цепочки)")
        print("=" * 68)

    def setup_ctf_mode(self):
        print("\n" + "=" * 60 + "\nНАСТРОЙКА CTF РЕЖИМА\n" + "=" * 60)
        if input("\nВключить CTF режим (поиск флага)? (y/n): ").strip().lower() in self.YES:
            print("Примеры форматов: flag, pico, HTB, CTF")
            fmt = input("Введите формат флага (Enter = flag): ").strip()
            self.dec.set_flag_format(fmt)
            prefix = fmt.split('{')[0] or 'flag'
            print(f"\n[OK] Ищем: {prefix}{{...}}")
        else:
            self.dec.set_flag_format(None)
            print("\n[INFO] CTF режим отключен")

    def show_menu(self):
        print("\n" + "=" * 60 + "\nДОСТУПНЫЕ МЕТОДЫ:\n" + "=" * 60)
        for k in sorted(self.CIPHERS, key=int):
            print(f"  [{k}] {self.CIPHERS[k]}")
        print("=" * 60)

    @staticmethod
    def read_text() -> Optional[str]:
        print("\nВведите текст (для окончания ввода нажмите Enter дважды):")
        lines, empty = [], 0
        while True:
            try:
                line = input()
            except (EOFError, KeyboardInterrupt):
                break
            if line == "":
                empty += 1
                if empty >= 2:
                    break
            else:
                empty = 0
                lines.append(line)
        text = '\n'.join(lines).strip()
        if not text:
            print("[ERROR] Введена пустая строка!")
            return None
        return text

    @staticmethod
    def display(results: List[DecodeResult], title: str = ""):
        print("\n" + "=" * 60)
        if not results:
            print("РЕЗУЛЬТАТЫ: не удалось декодировать или текст не распознан")
            print("=" * 60)
            return
        print(f"РЕЗУЛЬТАТЫ ДЕКОДИРОВАНИЯ {f'({title})' if title else ''}")
        print("=" * 60)
        for i, r in enumerate(results, 1):
            status = "[FLAG FOUND]" if r.flags else "[SUCCESS]"
            print(f"\n--- Вариант #{i}: {r.method} {status} ---")
            if r.chain and len(r.chain) > 1:
                print(f"Цепочка: {' -> '.join(r.chain)}")
            if r.key:
                print(f"Ключ: {r.key}")
            print(f"Оценка читаемости: {r.score:.3f}")
            for flag in r.flags:
                print(f"  [FLAG] {flag}")
            shown = r.result[:300] + ('...' if len(r.result) > 300 else '')
            print(f"Результат: {shown}")
        print("\n" + "=" * 60)

    def file_reverse(self):
        print("\n" + "=" * 60 + "\nРЕЖИМ: РЕВЕРС БАЙТОВ ФАЙЛА\n" + "=" * 60)
        src = input("\nПуть к исходному файлу: ").strip().strip('"').strip("'")
        dst = input("Путь для сохранения результата: ").strip().strip('"').strip("'")
        if not os.path.isfile(src):
            print("[ERROR] Исходный файл не найден!")
            return
        if os.path.abspath(src) == os.path.abspath(dst):
            print("[ERROR] Исходный и выходной файлы совпадают!")
            return
        try:
            size = self.dec.reverse_file_bytes(src, dst)
            print(f"\n[SUCCESS] Сохранено в: {dst} ({size} байт)")
        except OSError as e:
            print(f"[ERROR] Ошибка при обработке файла: {e}")

    def main_loop(self):
        self.banner()
        self.setup_ctf_mode()
        while True:
            print("\n" + "=" * 60 + "\nГЛАВНОЕ МЕНЮ:")
            print("[1] Работа с текстом (ручной выбор шифра)")
            print("[2] Работа с текстом (автоопределение)")
            print("[3] Работа с файлами (реверс байтов)")
            print("[4] Выйти")
            mode = input("\nВаш выбор (1-4): ").strip()

            if mode == '4':
                break
            if mode == '3':
                self.file_reverse()
            elif mode in ('1', '2'):
                text = self.read_text()
                if text is None:
                    continue
                if mode == '1':
                    self.show_menu()
                    choice = input("\nВыберите номер метода (0-16): ").strip()
                    if choice not in self.CIPHERS:
                        print("[ERROR] Неверный выбор метода!")
                        continue
                    
                    key = None
                    if choice in ('8', '12'):
                        key = input("Известный ключ (Enter - перебор популярных): ").strip() or None
                    elif choice in ('15', '16'):
                        msg = "Введите длину ключа (1-2): " if choice == '15' else "Введите длину ключа (1-3): "
                        key = input(msg).strip() or "1"
                        
                    self.display(self.dec.decode_with_choice(text, choice, key),
                                 self.CIPHERS[choice])
                else:
                    hints = self.dec.analyze_and_suggest(text)
                    if hints:
                        print(f"\n[INFO] Похоже на: {', '.join(hints)}")
                    self.display(self.dec.auto_decode(text), "автоопределение")
            else:
                print("[ERROR] Неверный выбор!")
                continue

            if input("\nПродолжить? (y/n): ").strip().lower() not in self.YES:
                break
        print("\nВыход из программы. Удачи в CTF!")



def selftest() -> bool:
    d = CTFDecoder()
    failures = []

    def check(name, cond):
        print(f"[{'OK' if cond else 'FAIL'}] {name}")
        if not cond:
            failures.append(name)

    check("base64", d.decode_base64("SGVsbG8gV29ybGQ=")[0].result == "Hello World")
    check("base64: слово 'test' не декодируется", d.decode_base64("test") == [])
    check("hex", d.decode_hex("48656c6c6f20576f726c64")[0].result == "Hello World")
    check("hex: обычный текст не считается hex", d.decode_hex("hello world") == [])
    check("binary", d.decode_binary("01001000 01100101 01101100 01101100 01101111")[0].result == "Hello")
    check("base32", d.decode_base32(base64.b32encode(b"Hello World").decode())[0].result == "Hello World")
    check("url", d.decode_url("hello%20world%21")[0].result == "hello world!")
    check("morse", d.decode_morse(".... . .-.. .-.. --- / .-- --- .-. .-.. -..")[0].result == "HELLO WORLD")
    check("atbash", d.decode_atbash("svool dliow", force=True)[0].result == "hello world")
    check("rot47", d.decode_rot47("7=28L4E70:D07F?N", force=True)[0].result == "flag{ctf_is_fun}")
    check("reverse", d.decode_reverse("egassem terces eht si siht", force=True)[0].result == "this is the secret message")

    plain = "the secret flag is hidden in the message"
    enc = CTFDecoder._shift(plain, 3)
    best = d.decode_caesar(enc)
    check("caesar (авто)", bool(best) and best[0].result == plain)
    check("caesar (shift=3)", bool(best) and best[0].key == "shift=3")

    vig = CTFDecoder._vigenere("meet me at the secret place tonight", "SECRET", decrypt=False)
    res = d.decode_vigenere(vig)
    check("vigenere", bool(res) and res[0].key == "SECRET")
    
    # Тест полного перебора Виженера
    vig2 = CTFDecoder._vigenere("the secret message is hidden here", "KEY", decrypt=False)
    res2 = d.decode_vigenere_bruteforce_with_length(vig2, key_length=3, force=True)
    check("vigenere (bruteforce len=3)", bool(res2) and any(r.key == "KEY" for r in res2))

    xor_hex = bytes(b ^ 0x2a for b in b"the secret flag is hidden here").hex()
    res = d.decode_xor_bruteforce(xor_hex)
    check("xor single byte", bool(res) and res[0].key == "2a")
    
    # Тест полного перебора XOR
    data = b"the secret flag is hidden here"
    xor_key = b"\x0f\x2a"
    xor_hex2 = bytes(b ^ xor_key[i % 2] for i, b in enumerate(data)).hex()
    res3 = d.decode_xor_bruteforce_with_length(xor_hex2, key_length=2, force=True)
    check("xor (bruteforce len=2)", bool(res3) and any(r.key == "0f2a" for r in res3))

    d.set_flag_format("flag")
    chain = base64.b64encode(b"flag{chain_works}".hex().encode()).decode()
    res = d.auto_decode(chain)
    check("цепочка base64 -> hex", bool(res) and res[0].flags == ["flag{chain_works}"])
    check("цепочка в выводе", bool(res) and res[0].chain == ["base64", "hex"])

    d.set_flag_format("HTB")
    check("флаг без учёта регистра", d.check_for_flag("x htb{abc} y") == ["htb{abc}"])
    d.set_flag_format("a.b(")
    check("спецсимволы в формате не ломают regex",
          d.check_for_flag("a.b({x}") == ["a.b({x}"] and d.check_for_flag("aXb({x}") == [])

    print("\nВсе тесты пройдены." if not failures else f"\nПровалено: {failures}")
    return not failures


def main():
    try:
        sys.stdout.reconfigure(encoding='utf-8')
    except (AttributeError, ValueError):
        pass

    parser = argparse.ArgumentParser(description="CTF Decoder")
    parser.add_argument('--selftest', action='store_true', help='запустить самотест')
    parser.add_argument('-t', '--text', help='декодировать текст без меню (автоопределение)')
    parser.add_argument('-f', '--flag', help='формат флага, например flag или pico')
    args = parser.parse_args()

    if args.selftest:
        sys.exit(0 if selftest() else 1)

    decoder = CTFDecoder()
    ui = ConsoleUI(decoder)
    if args.text:
        decoder.set_flag_format(args.flag)
        ui.display(decoder.auto_decode(args.text), "автоопределение")
        return
    if args.flag:
        decoder.set_flag_format(args.flag)
    ui.main_loop()


if __name__ == "__main__":
    main()
