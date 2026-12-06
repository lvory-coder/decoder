    import re
    import base64
    import string
    import math
    import urllib.parse
    import itertools
    from collections import Counter
    from typing import Dict, List, Optional, Any
    
    
    class AdvancedCTFDecoder:
        def __init__(self):
            # Словарь для оценки читаемости (остался для XOR и Виженера)
            self.common_words = {'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'was',
                                 'flag', 'ctf', 'crypto', 'find', 'secret', 'key', 'hidden', 'data',
                                 'that', 'with', 'have', 'this', 'from', 'they', 'would', 'there',
                                 'hello', 'world', 'test', 'message', 'password', 'admin', 'user',
                                 'when', 'your', 'said', 'each', 'which', 'will', 'other', 'about',
                                 'out', 'many', 'then', 'them', 'these', 'some', 'her', 'make', 'like',
                                 'into', 'time', 'has', 'look', 'two', 'more', 'write', 'go', 'see',
                                 'number', 'way', 'could', 'people', 'than', 'first', 'water', 'been',
                                 'call', 'who', 'oil', 'its', 'now', 'long', 'down', 'day', 'did', 'get',
                                 'come', 'made', 'may', 'part', 'over', 'new', 'sound', 'take', 'only',
                                 'little', 'work', 'know', 'place', 'year', 'live', 'back', 'give', 'most',
                                 'very', 'after', 'thing', 'our', 'just', 'name', 'good', 'man', 'think', 'say'}
    
            # Только популярные и реально используемые в CTF шифры
            self.cipher_types = {
                '1': 'base64',
                '2': 'hex',
                '3': 'binary',
                '4': 'caesar / rot',
                '5': 'atbash',
                '6': 'url encoding',
                '7': 'morse code',
                '8': 'rail fence',
                '9': 'xor (bruteforce)',
                '10': 'reverse',
                '11': 'base32',
                '12': 'base16',
                '13': 'vigenere',
                '14': 'bacon cipher',
                '0': 'автоопределение + поиск флага'
            }
    
            # Оптимизированная база ключей (убраны нишевые ключи)
            self.key_database = {
                'common_words': [
                    'password', 'secret', 'key', 'admin', '123456', 'qwerty', 'letmein',
                    'welcome', 'monkey', 'dragon', 'sunshine', 'master', 'hello', 'freedom',
                    'qazwsx', 'trustno1', 'superman', 'iloveyou', 'starwars'
                ],
                'ctf_keywords': [
                    'flag', 'ctf', 'hack', 'crypto', 'security', 'xor', 'key', 'secret',
                    'password', 'admin', 'root', 'backdoor', 'exploit', 'shell', 'payload'
                ],
                'short_keys': [
                    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
                    'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
                    'aa', 'ab', 'ac', 'ad', 'ae', 'af', 'ag', 'ah', 'ai', 'aj'
                ],
                'vigenere_keys': [
                    'KEY', 'SECRET', 'PASSWORD', 'CRYPTO', 'FLAG', 'CTF', 'HACK',
                    'ABC', 'TEST', 'WORD', 'CODE', 'CIPHER', 'ENCRYPT', 'DECRYPT',
                    'SECURITY', 'PRIVACY', 'MESSAGE', 'TEXT', 'DATA', 'INFO'
                ]
            }
    
            self.ctf_mode = False
            self.flag_prefix = ""
    
            self.possible_flag_formats = [
                r'flag\{[^}]+\}', r'FLAG\{[^}]+\}', r'ctf\{[^}]+\}', r'CTF\{[^}]+\}',
                r'inctf\{[^}]+\}', r'pico\{[^}]+\}', r'PICO\{[^}]+\}', r'hacktm\{[^}]+\}',
                r'corctf\{[^}]+\}', r'sdctf\{[^}]+\}', r'HTB\{[^}]+\}', r'THC\{[^}]+\}'
            ]
    
            self.english_letters = string.ascii_letters
            self.basic_symbols = ' .,!?;:\'"-()[]{}@#$%^&*+=_|<>/~`'
    
        def show_banner(self):
            banner = """
            ╔══════════════════════════════════════════════════════════╗
            ║             ADVANCED CTF DECODER (LITE & FAST)           ║
            ║      (Только популярные шифры, без лишнего шума)         ║
            ╚══════════════════════════════════════════════════════════╝
            """
            print(banner)
    
        def setup_ctf_mode(self):
            print("\n" + "=" * 60)
            print("НАСТРОЙКА CTF РЕЖИМА")
            print("=" * 60)
    
            ctf_choice = input("Включить CTF режим (поиск флага)? (y/n): ").strip().lower()
    
            if ctf_choice in ['y', 'yes', 'д', 'да']:
                self.ctf_mode = True
                print("\nДоступные форматы флагов:")
                for i, fmt in enumerate(self.possible_flag_formats[:6], 1):
                    print(f"  {i:2d}. {self._format_to_example(fmt)}")
    
                fmt_num = input("\nВыберите номер формата (1-6) или Enter для flag{}: ").strip()
                if fmt_num and fmt_num.isdigit():
                    idx = int(fmt_num) - 1
                    if 0 <= idx < len(self.possible_flag_formats):
                        self.flag_prefix = self.possible_flag_formats[idx]
                    else:
                        self.flag_prefix = r'flag\{[^}]+\}'
                else:
                    self.flag_prefix = r'flag\{[^}]+\}'
                print(f"✓ Выбран формат: {self._format_to_example(self.flag_prefix)}")
            else:
                self.ctf_mode = False
                print("CTF режим отключен")
    
        def _format_to_example(self, fmt: str) -> str:
            match = re.match(r'([A-Za-z_]+)\\{[^}]+\\}', fmt)
            if match:
                return f"{match.group(1)}{{example_here}}"
            return fmt
    
        def show_menu(self):
            print("\n" + "=" * 60)
            print("ДОСТУПНЫЕ МЕТОДЫ:")
            print("=" * 60)
            for key, value in sorted(self.cipher_types.items()):
                print(f"  [{key}] {value}")
            print("=" * 60)
    
        def get_user_input(self):
            print("\nВведите текст (для окончания ввода нажмите Enter дважды):")
            lines = []
            empty_count = 0
    
            while True:
                try:
                    line = input()
                    if line == "":
                        empty_count += 1
                        if empty_count >= 2:
                            break
                    else:
                        empty_count = 0
                        lines.append(line)
                except (EOFError, KeyboardInterrupt):
                    break
    
            text = '\n'.join(lines).strip()
            if not text:
                print("Ошибка: введена пустая строка!")
                return None
            return text
    
        def analyze_and_suggest(self, text: str) -> List[str]:
            suggestions = []
            clean_text = re.sub(r'\s+', '', str(text))
    
            if re.match(r'^[A-Za-z0-9+/]*={0,2}$', clean_text):
                suggestions.append("base64")
            if re.match(r'^[0-9a-fA-F]+$', clean_text) and len(clean_text) % 2 == 0:
                suggestions.append("hex / base16")
            if re.match(r'^[01]+$', clean_text.replace(' ', '').replace('\n', '')):
                suggestions.append("binary")
            if '%' in text and re.search(r'%[0-9A-Fa-f]{2}', text):
                suggestions.append("url encoding")
            if re.match(r'^[A-Z2-7]+=*$', clean_text):
                suggestions.append("base32")
    
            letters_only = re.sub(r'[^A-Za-z]', '', text)
            if len(letters_only) > 15:
                suggestions.append("caesar / atbash / vigenere / xor")
    
            return suggestions
    
        def check_for_flag(self, text: str) -> List[str]:
            if not self.ctf_mode or not self.flag_prefix:
                return []
    
            flags = []
            try:
                flags.extend(re.findall(self.flag_prefix, text))
            except:
                pass
    
            if not flags:
                for fmt in self.possible_flag_formats:
                    try:
                        flags.extend(re.findall(fmt, text))
                    except:
                        continue
            return list(set(flags))
    
        def _is_readable(self, text: str, threshold: float = 0.25) -> bool:
            if len(text) < 4:
                return False
            if self.ctf_mode and self.check_for_flag(text):
                return True
    
            words = re.findall(r'[A-Za-z]{3,}', text)
            if not words:
                return False
    
            english_words = sum(1 for w in words if w.lower() in self.common_words)
            ratio = english_words / len(words)
    
            printable = sum(1 for c in text if 32 <= ord(c) <= 126 or c in '\n\r\t')
            printable_ratio = printable / len(text)
    
            return ratio > threshold or printable_ratio > 0.8
    
        def _readability_score(self, text: str) -> float:
            if len(text) < 5:
                return 0.0
            words = re.findall(r'[A-Za-z]{3,}', text)
            if not words:
                return 0.0
    
            score = (sum(1 for w in words if w.lower() in self.common_words) / len(words)) * 0.7
            score += min(text.count(' ') / len(text), 0.2) * 2
            if any(c in text for c in '.!?,;:{}'):
                score += 0.15
            return score
    
        # ================= ПОПУЛЯРНЫЕ МЕТОДЫ ДЕКОДИРОВАНИЯ =================
    
        def decode_caesar(self, text: str) -> List[Dict]:
            results = []
            letters = ''.join(c for c in text if c.isalpha())
            if len(letters) < 4:
                return results
    
            for shift in range(26):
                decrypted = []
                for char in text:
                    if char.isupper():
                        decrypted.append(chr((ord(char) - ord('A') - shift) % 26 + ord('A')))
                    elif char.islower():
                        decrypted.append(chr((ord(char) - ord('a') - shift) % 26 + ord('a')))
                    else:
                        decrypted.append(char)
    
                result_str = ''.join(decrypted)
                if self._is_readable(result_str):
                    results.append({
                        'method': f'caesar_rot{shift}',
                        'result': result_str,
                        'success': True,
                        'key': f'shift={shift}',
                        'score': self._readability_score(result_str)
                    })
    
            results.sort(key=lambda x: x.get('score', 0), reverse=True)
            return results[:5]
    
        def decode_xor_bruteforce(self, text: str) -> List[Dict]:
            results = []
            data = None
    
            hex_chars = re.findall(r'[0-9a-fA-F]+',
                                   text if isinstance(text, str) else text.decode('ascii', errors='ignore'))
            if hex_chars:
                try:
                    data = bytes.fromhex(''.join(hex_chars))
                except:
                    pass
    
            if not data and isinstance(text, str):
                try:
                    data = text.encode('utf-8')
                except:
                    return results
            elif not data:
                data = text
    
            if len(data) == 0:
                return results
    
            # Single byte XOR
            for key in range(256):
                try:
                    decrypted = bytes(b ^ key for b in data).decode('utf-8', errors='ignore')
                    if self._is_readable(decrypted):
                        results.append({
                            'method': f'xor_single_byte_{key:02x}',
                            'result': decrypted,
                            'success': True,
                            'key': f'{key:02x}',
                            'score': self._readability_score(decrypted)
                        })
                except:
                    continue
    
            # Multi-byte XOR (popular keys)
            popular_keys = [b'password', b'secret', b'key', b'admin', b'flag', b'ctf', b'hack', b'12345678']
            for key in popular_keys:
                try:
                    decrypted = bytearray()
                    for i, byte in enumerate(data):
                        decrypted.append(byte ^ key[i % len(key)])
    
                    decoded = decrypted.decode('utf-8', errors='ignore')
                    if self._is_readable(decoded):
                        results.append({
                            'method': f'xor_multi_byte',
                            'result': decoded,
                            'success': True,
                            'key': key.decode('ascii', errors='ignore'),
                            'score': self._readability_score(decoded)
                        })
                except:
                    continue
    
            results.sort(key=lambda x: x.get('score', 0), reverse=True)
            # Убираем дубликаты
            seen = set()
            unique_results = []
            for r in results:
                if r['result'] not in seen:
                    seen.add(r['result'])
                    unique_results.append(r)
    
            return unique_results[:5]
    
        def decode_vigenere(self, text: str) -> List[Dict]:
            results = []
            letters_only = re.sub(r'[^A-Za-z]', '', text)
            if len(letters_only) < 15:
                return results
    
            text_upper = letters_only.upper()
            all_keys = list(set(
                self.key_database['short_keys'] +
                self.key_database['vigenere_keys'] +
                (self.key_database['ctf_keywords'] if self.ctf_mode else [])
            ))[:150]
    
            for key in all_keys:
                decrypted = self._vigenere_decrypt(text, key.upper())
                if self._is_readable(decrypted):
                    results.append({
                        'method': f'vigenere',
                        'result': decrypted,
                        'success': True,
                        'key': key.upper(),
                        'score': self._readability_score(decrypted)
                    })
    
            # Kasiski examination для автоподбора длины
            key_length = self._kasiski_examination(text_upper)
            if key_length > 0 and key_length <= 6:
                auto_keys = self._generate_vigenere_keys(text_upper, key_length)
                for key in auto_keys[:30]:
                    decrypted = self._vigenere_decrypt(text, key)
                    if self._is_readable(decrypted):
                        results.append({
                            'method': f'vigenere_auto',
                            'result': decrypted,
                            'success': True,
                            'key': key,
                            'score': self._readability_score(decrypted)
                        })
    
            results.sort(key=lambda x: x.get('score', 0), reverse=True)
            seen = set()
            return [r for r in results if not (r['result'] in seen or seen.add(r['result']))][:5]
    
        def _kasiski_examination(self, text: str, max_key_length: int = 10) -> int:
            sequences = {}
            for seq_len in range(3, 6):
                for i in range(len(text) - seq_len + 1):
                    sequence = text[i:i + seq_len]
                    if sequence.isalpha():
                        sequences.setdefault(sequence, []).append(i)
    
            distances = []
            for positions in sequences.values():
                if len(positions) >= 2:
                    for i in range(len(positions)):
                        for j in range(i + 1, len(positions)):
                            distances.append(positions[j] - positions[i])
    
            if not distances:
                return 0
    
            possible_lengths = Counter()
            for i in range(len(distances)):
                for j in range(i + 1, len(distances)):
                    gcd = math.gcd(distances[i], distances[j])
                    if 2 <= gcd <= max_key_length:
                        possible_lengths[gcd] += 1
    
            return possible_lengths.most_common(1)[0][0] if possible_lengths else 0
    
        def _generate_vigenere_keys(self, text: str, key_length: int) -> List[str]:
            groups = [''] * key_length
            for i, char in enumerate(text):
                groups[i % key_length] += char
    
            probable_letters = []
            for group in groups:
                if len(group) >= 5:
                    freq = Counter(group)
                    probable_letters.append([letter for letter, _ in freq.most_common(3)])
                else:
                    probable_letters.append(['A', 'B', 'C'])
    
            if len(probable_letters) == key_length:
                return [''.join(combo) for combo in itertools.product(*probable_letters)[:100]]
            return []
    
        def _vigenere_decrypt(self, text: str, key: str) -> str:
            result = []
            key_len = len(key)
            key_index = 0
    
            for char in text:
                if char.isalpha():
                    shift = ord(key[key_index % key_len].upper()) - ord('A')
                    base = ord('A') if char.isupper() else ord('a')
                    result.append(chr((ord(char) - base - shift) % 26 + base))
                    key_index += 1
                else:
                    result.append(char)
            return ''.join(result)
    
        def decode_base64(self, text: str) -> List[Dict]:
            clean_text = re.sub(r'\s+', '', text)
            try:
                if len(clean_text) % 4 != 0:
                    clean_text += '=' * (4 - len(clean_text) % 4)
                decoded = base64.b64decode(clean_text).decode('utf-8', errors='ignore')
                if self._is_readable(decoded):
                    return [{'method': 'base64', 'result': decoded, 'success': True}]
            except:
                pass
            return []
    
        def decode_base32(self, text: str) -> List[Dict]:
            clean_text = re.sub(r'\s+', '', text).upper()
            if re.match(r'^[A-Z2-7]+=*$', clean_text):
                try:
                    if len(clean_text) % 8 != 0:
                        clean_text += '=' * (8 - len(clean_text) % 8)
                    decoded = base64.b32decode(clean_text).decode('utf-8', errors='ignore')
                    if self._is_readable(decoded):
                        return [{'method': 'base32', 'result': decoded, 'success': True}]
                except:
                    pass
            return []
    
        def decode_base16(self, text: str) -> List[Dict]:
            # Base16 это по сути Hex, но для строгости оставим отдельный вызов
            return self.decode_hex(text)
    
        def decode_hex(self, text: str) -> List[Dict]:
            hex_chars = re.findall(r'[0-9a-fA-F]+', text)
            if hex_chars:
                try:
                    decoded = bytes.fromhex(''.join(hex_chars)).decode('utf-8', errors='ignore')
                    if self._is_readable(decoded):
                        return [{'method': 'hex', 'result': decoded, 'success': True}]
                except:
                    pass
            return []
    
        def decode_binary(self, text: str) -> List[Dict]:
            clean_text = re.sub(r'[^01]', '', text)
            if len(clean_text) >= 8 and len(clean_text) % 8 == 0:
                try:
                    decoded_bytes = bytes([int(clean_text[i:i + 8], 2) for i in range(0, len(clean_text), 8)])
                    decoded = decoded_bytes.decode('utf-8', errors='ignore')
                    if self._is_readable(decoded):
                        return [{'method': 'binary', 'result': decoded, 'success': True}]
                except:
                    pass
            return []
    
        def decode_atbash(self, text: str) -> List[Dict]:
            result = []
            for char in text:
                if 'A' <= char <= 'Z':
                    result.append(chr(ord('Z') - (ord(char) - ord('A'))))
                elif 'a' <= char <= 'z':
                    result.append(chr(ord('z') - (ord(char) - ord('a'))))
                else:
                    result.append(char)
    
            result_str = ''.join(result)
            if self._is_readable(result_str):
                return [{'method': 'atbash', 'result': result_str, 'success': True}]
            return []
    
        def decode_url(self, text: str) -> List[Dict]:
            try:
                decoded = urllib.parse.unquote(text)
                if decoded != text and self._is_readable(decoded):
                    return [{'method': 'url_decode', 'result': decoded, 'success': True}]
            except:
                pass
            return []
    
        def decode_morse(self, text: str) -> List[Dict]:
            morse_dict = {
                '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E', '..-.': 'F', '--.': 'G',
                '....': 'H', '..': 'I', '.---': 'J', '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N',
                '---': 'O', '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T', '..-': 'U',
                '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y', '--..': 'Z', '/': ' '
            }
            words = text.split(' / ') if ' / ' in text else text.split('   ')
            decoded_words = []
            for word in words:
                decoded_word = ''.join([morse_dict.get(letter, '?') for letter in word.strip().split()])
                if decoded_word:
                    decoded_words.append(decoded_word)
    
            if decoded_words:
                result_str = ' '.join(decoded_words)
                if self._is_readable(result_str.replace('?', '')):
                    return [{'method': 'morse_code', 'result': result_str, 'success': True}]
            return []
    
        def decode_rail_fence(self, text: str) -> List[Dict]:
            results = []
            clean_text = re.sub(r'\s+', '', text)
            if len(clean_text) < 10:
                return results
    
            for rails in range(2, min(11, len(clean_text) // 2 + 1)):
                try:
                    fence = [[''] * len(clean_text) for _ in range(rails)]
                    row, col, down = 0, 0, False
                    for i in range(len(clean_text)):
                        if row == 0 or row == rails - 1:
                            down = not down
                        fence[row][col] = '*'
                        col += 1
                        row += 1 if down else -1
    
                    index = 0
                    for i in range(rails):
                        for j in range(len(clean_text)):
                            if fence[i][j] == '*' and index < len(clean_text):
                                fence[i][j] = clean_text[index]
                                index += 1
    
                    result = []
                    row, col, down = 0, 0, False
                    for i in range(len(clean_text)):
                        if row == 0 or row == rails - 1:
                            down = not down
                        result.append(fence[row][col])
                        col += 1
                        row += 1 if down else -1
    
                    result_str = ''.join(result)
                    if self._is_readable(result_str):
                        results.append({
                            'method': f'rail_fence_{rails}_rails',
                            'result': result_str,
                            'success': True,
                            'score': self._readability_score(result_str)
                        })
                except:
                    continue
    
            results.sort(key=lambda x: x.get('score', 0), reverse=True)
            return results[:3]
    
        def decode_reverse(self, text: str) -> List[Dict]:
            reversed_text = text[::-1]
            if self._is_readable(reversed_text):
                return [{'method': 'reverse', 'result': reversed_text, 'success': True}]
            return []
    
        def decode_bacon(self, text: str) -> List[Dict]:
            bacon_text = ''.join('A' if c in 'ABab0' else 'B' for c in text if c.isalpha() or c in '01')
            if len(bacon_text) < 5 or len(bacon_text) % 5 != 0:
                return []
    
            bacon_dict = {
                'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D', 'AABAA': 'E', 'AABAB': 'F',
                'AABBA': 'G', 'AABBB': 'H', 'ABAAA': 'I', 'ABAAB': 'J', 'ABABA': 'K', 'ABABB': 'L',
                'ABBAA': 'M', 'ABBAB': 'N', 'ABBBA': 'O', 'ABBBB': 'P', 'BAAAA': 'Q', 'BAAAB': 'R',
                'BAABA': 'S', 'BAABB': 'T', 'BABAA': 'U', 'BABAB': 'V', 'BABBA': 'W', 'BABBB': 'X',
                'BBAAA': 'Y', 'BBAAB': 'Z'
            }
    
            decoded = ''.join(bacon_dict.get(bacon_text[i:i + 5], '?') for i in range(0, len(bacon_text), 5))
            if self._is_readable(decoded):
                return [{'method': 'bacon_cipher', 'result': decoded, 'success': True}]
            return []
    
        # ================= УПРАВЛЕНИЕ И ВЫВОД =================
    
        def auto_decode_with_flags(self, text: str) -> List[Dict]:
            print("\n" + "=" * 60)
            print("АВТОМАТИЧЕСКОЕ ОПРЕДЕЛЕНИЕ + ПОИСК ФЛАГОВ")
            print("=" * 60)
    
            if self.ctf_mode:
                direct_flags = self.check_for_flag(text)
                if direct_flags:
                    print(f"\n🚩 Найден флаг прямо в тексте: {direct_flags[0]}")
                    return [{'method': 'direct_flag', 'result': f"Найден флаг: {direct_flags[0]}", 'success': True,
                             'flags': direct_flags}]
    
            suggestions = self.analyze_and_suggest(text)
            if suggestions:
                print("Предлагаемые методы:", ", ".join(suggestions))
    
            methods_to_try = [
                ('base64', self.decode_base64),
                ('hex', self.decode_hex),
                ('base16', self.decode_base16),
                ('base32', self.decode_base32),
                ('binary', self.decode_binary),
                ('url', self.decode_url),
                ('caesar', self.decode_caesar),
                ('xor', self.decode_xor_bruteforce),
                ('atbash', self.decode_atbash),
                ('reverse', self.decode_reverse),
                ('morse', self.decode_morse),
                ('rail_fence', self.decode_rail_fence),
                ('vigenere', self.decode_vigenere),
                ('bacon', self.decode_bacon),
            ]
    
            all_results = []
            for method_name, method_func in methods_to_try:
                results = method_func(text)
                for result in results:
                    if result.get('success'):
                        if self.ctf_mode:
                            flags = self.check_for_flag(result['result'])
                            if flags:
                                result['flags'] = flags
                                print(f"  🚩 Найден флаг в результате ({method_name})!")
                        all_results.append(result)
                        if self.ctf_mode and 'flags' in result:
                            return all_results  # Сразу возвращаем при находке флага
    
            return all_results
    
        def display_results(self, results: List[Dict], method_name: str = ""):
            if not results:
                print("\n" + "=" * 60)
                print("РЕЗУЛЬТАТЫ: Не удалось декодировать или текст не распознан")
                print("=" * 60)
                return
    
            print("\n" + "=" * 60)
            print(f"РЕЗУЛЬТАТЫ ДЕКОДИРОВАНИЯ {f'({method_name})' if method_name else ''}")
            print("=" * 60)
    
            for i, result in enumerate(results, 1):
                status = "🚩 НАЙДЕН ФЛАГ!" if 'flags' in result else "✓ УСПЕХ"
                print(f"\n--- Вариант #{i}: {result['method']} [{status}] ---")
    
                if 'key' in result:
                    print(f"Ключ: {result['key']}")
                if 'score' in result:
                    print(f"Оценка читаемости: {result['score']:.3f}")
                if 'flags' in result:
                    for flag in result['flags']:
                        print(f"  🏴‍☠️  {flag}")
    
                res_text = result['result']
                print(f"Результат: {res_text[:300]}{'...' if len(res_text) > 300 else ''}")
    
            print("\n" + "=" * 60)
    
        def decode_with_choice(self, text: str, choice: str) -> List[Dict]:
            mapping = {
                '1': self.decode_base64, '2': self.decode_hex, '3': self.decode_binary,
                '4': self.decode_caesar, '5': self.decode_atbash, '6': self.decode_url,
                '7': self.decode_morse, '8': self.decode_rail_fence, '9': self.decode_xor_bruteforce,
                '10': self.decode_reverse, '11': self.decode_base32, '12': self.decode_base16,
                '13': self.decode_vigenere, '14': self.decode_bacon, '0': self.auto_decode_with_flags
            }
    
            if choice in mapping:
                return mapping[choice](text)
            return []
    
        def main_loop(self):
            self.show_banner()
            self.setup_ctf_mode()
    
            while True:
                user_input = self.get_user_input()
                if user_input is None:
                    continue
    
                text = user_input
                suggestions = self.analyze_and_suggest(text)
                if suggestions:
                    print("\n" + "=" * 60)
                    print(f"💡 АНАЛИЗ: Возможные форматы: {', '.join(suggestions)}")
    
                print("\n" + "=" * 60)
                print("ВЫБЕРИТЕ РЕЖИМ:")
                print("[1] Я знаю тип шифра (ручной выбор)")
                print("[2] Автоопределение (рекомендуется)")
                print("[3] Выйти")
    
                mode_choice = input("\nВаш выбор (1-3): ").strip()
    
                if mode_choice == '3':
                    print("\nВыход из программы. Удачи в CTF!")
                    break
                elif mode_choice == '1':
                    self.show_menu()
                    cipher_choice = input("\nВыберите номер метода (0-14): ").strip()
                    if cipher_choice in self.cipher_types:
                        results = self.decode_with_choice(text, cipher_choice)
                        self.display_results(results, self.cipher_types[cipher_choice])
                    else:
                        print("Неверный выбор метода!")
                elif mode_choice == '2':
                    results = self.auto_decode_with_flags(text)
                    self.display_results(results, "автоопределение")
                else:
                    print("Неверный выбор!")
                    continue
    
                if input("\nПродолжить? (y/n): ").strip().lower() not in ['y', 'yes', 'д', 'да']:
                    print("\nВыход из программы. Удачи в CTF!")
                    break
    
    
    if __name__ == "__main__":
        decoder = AdvancedCTFDecoder()
        decoder.main_loop()