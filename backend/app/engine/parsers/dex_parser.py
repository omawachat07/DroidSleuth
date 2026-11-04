import struct
from typing import List, Set
from backend.app.core.logging import logger

class DexParser:
    """
    Pure Python DEX parser that extracts string constants and symbols
    directly from Dalvik Executable (.dex) headers and string_data_item pools.
    """
    def __init__(self, data: bytes):
        self.data = data

    def extract_strings(self) -> List[str]:
        if len(self.data) < 112:
            return []

        # Check DEX magic
        magic = self.data[:8]
        if not (magic.startswith(b"dex\n") and magic.endswith(b"\x00")):
            return []

        try:
            # Header fields at offsets 56 and 60
            string_ids_size, string_ids_off = struct.unpack_from("<II", self.data, 56)
            
            if string_ids_off >= len(self.data):
                return []

            strings: List[str] = []
            
            # Read string_data_item offsets
            for i in range(min(string_ids_size, 100000)):  # safety limit
                off_pos = string_ids_off + (i * 4)
                if off_pos + 4 > len(self.data):
                    break
                
                str_data_off = struct.unpack_from("<I", self.data, off_pos)[0]
                if str_data_off >= len(self.data):
                    continue

                # Read ULEB128 length
                pos = str_data_off
                length = 0
                shift = 0
                while pos < len(self.data):
                    byte = self.data[pos]
                    pos += 1
                    length |= (byte & 0x7F) << shift
                    if not (byte & 0x80):
                        break
                    shift += 7

                # Read string up to null terminator or length
                end_pos = self.data.find(b"\x00", pos)
                if end_pos != -1:
                    raw_str = self.data[pos:end_pos]
                else:
                    raw_str = self.data[pos:pos + length]

                try:
                    decoded = raw_str.decode("utf-8", errors="ignore")
                    if decoded:
                        strings.append(decoded)
                except Exception:
                    continue

            return strings
        except Exception as e:
            logger.warning(f"Error extracting strings from DEX: {e}")
            return []
