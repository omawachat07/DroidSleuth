import struct
import xml.etree.ElementTree as ET
from typing import Dict, Any, List, Optional
from backend.app.core.logging import logger

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103

class ManifestParseException(Exception):
    pass

class BinaryXmlParser:
    """
    Pure Python parser for Android binary XML (AXML / AndroidManifest.xml).
    Decodes string pools and element attributes without requiring AAPT or Android SDK.
    """
    def __init__(self, data: bytes):
        self.data = data
        self.offset = 0
        self.strings: List[str] = []

    def parse(self) -> Dict[str, Any]:
        if len(self.data) < 8:
            raise ManifestParseException("Manifest binary data too short")

        chunk_type, header_size, file_size = struct.unpack_from("<HHI", self.data, 0)
        
        # If not binary XML, check if it's plaintext XML
        if chunk_type != RES_XML_TYPE:
            try:
                text = self.data.decode("utf-8", errors="ignore")
                if "<manifest" in text:
                    return self._parse_plaintext_xml(text)
            except Exception:
                pass
            raise ManifestParseException(f"Unknown XML chunk type: 0x{chunk_type:04x}")

        self.offset = header_size

        elements_stack: List[Dict[str, Any]] = []
        root_element: Optional[Dict[str, Any]] = None

        while self.offset < len(self.data):
            if self.offset + 8 > len(self.data):
                break
            
            c_type, c_header_size, c_size = struct.unpack_from("<HHI", self.data, self.offset)
            if c_size <= 0:
                break
            
            chunk_start = self.offset

            if c_type == RES_STRING_POOL_TYPE:
                self._parse_string_pool(chunk_start)
            elif c_type == RES_XML_START_ELEMENT_TYPE:
                elem = self._parse_start_element(chunk_start)
                if not root_element:
                    root_element = elem
                if elements_stack:
                    elements_stack[-1]["children"].append(elem)
                elements_stack.append(elem)
            elif c_type == RES_XML_END_ELEMENT_TYPE:
                if elements_stack:
                    elements_stack.pop()

            self.offset = chunk_start + c_size

        if not root_element:
            raise ManifestParseException("Failed to parse root <manifest> element")

        return root_element

    def _parse_string_pool(self, chunk_start: int):
        # String pool header
        # u16 type, u16 header_size, u32 size, u32 string_count, u32 style_count, u32 flags, u32 strings_start, u32 styles_start
        if chunk_start + 28 > len(self.data):
            return
        
        _, _, _, string_count, _, flags, strings_start, _ = struct.unpack_from("<HHIIIIII", self.data, chunk_start)
        is_utf8 = (flags & (1 << 8)) != 0

        offsets = []
        for i in range(string_count):
            off = struct.unpack_from("<I", self.data, chunk_start + 28 + i * 4)[0]
            offsets.append(off)

        strings_base = chunk_start + strings_start
        self.strings = []

        for off in offsets:
            str_pos = strings_base + off
            if str_pos >= len(self.data):
                self.strings.append("")
                continue

            if is_utf8:
                # UTF-8 encoded string in AXML
                # length can be 1 or 2 bytes
                u16_len = self.data[str_pos]
                str_pos += 1
                if u16_len & 0x80:
                    str_pos += 1  # 2-byte length
                u8_len = self.data[str_pos]
                str_pos += 1
                if u8_len & 0x80:
                    str_pos += 1
                str_bytes = self.data[str_pos:str_pos + u8_len]
                self.strings.append(str_bytes.decode("utf-8", errors="ignore"))
            else:
                # UTF-16LE encoded string in AXML
                u16_len = struct.unpack_from("<H", self.data, str_pos)[0]
                str_pos += 2
                if u16_len & 0x8000:
                    str_pos += 2
                byte_len = u16_len * 2
                str_bytes = self.data[str_pos:str_pos + byte_len]
                self.strings.append(str_bytes.decode("utf-16le", errors="ignore"))

    def _parse_start_element(self, chunk_start: int) -> Dict[str, Any]:
        # XML Start Element Header
        # line_num (u32), comment (u32), ns (u32), name (u32), attr_start (u16), attr_size (u16), attr_count (u16), id_idx (u16), class_idx (u16), style_idx (u16)
        line_num, _, _, name_idx, attr_start, attr_size, attr_count, _, _, _ = struct.unpack_from(
            "<IIIIHHHHHH", self.data, chunk_start + 8
        )
        tag_name = self._get_string(name_idx)

        attributes = {}
        attr_offset = chunk_start + 8 + attr_start

        for _ in range(attr_count):
            if attr_offset + 20 > len(self.data):
                break
            # attr structure: ns (u32), name (u32), raw_val (u32), typed_val_size (u16), res0 (u8), data_type (u8), data (u32)
            _, a_name_idx, a_val_idx, _, _, data_type, data = struct.unpack_from("<IIIHBB I", self.data, attr_offset)
            attr_name = self._get_string(a_name_idx)
            
            if a_val_idx != 0xFFFFFFFF and a_val_idx < len(self.strings):
                attr_val = self.strings[a_val_idx]
            elif data_type == 0x12:  # Boolean
                attr_val = "true" if data != 0 else "false"
            elif data_type in (0x10, 0x11):  # Integer / Hex
                attr_val = str(data)
            else:
                attr_val = str(data)

            attributes[attr_name] = attr_val
            attr_offset += attr_size if attr_size > 0 else 20

        return {
            "tag": tag_name,
            "line": line_num,
            "attributes": attributes,
            "children": []
        }

    def _get_string(self, index: int) -> str:
        if 0 <= index < len(self.strings):
            return self.strings[index]
        return ""

    def _parse_plaintext_xml(self, text: str) -> Dict[str, Any]:
        root = ET.fromstring(text)
        def element_to_dict(elem) -> Dict[str, Any]:
            tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
            attrs = {k.split("}")[-1] if "}" in k else k: v for k, v in elem.attrib.items()}
            children = [element_to_dict(c) for c in elem]
            return {
                "tag": tag,
                "line": 1,
                "attributes": attrs,
                "children": children
            }
        return element_to_dict(root)

class AndroidManifestAnalyzer:
    @staticmethod
    def parse_manifest_bytes(manifest_bytes: bytes) -> Dict[str, Any]:
        parser = BinaryXmlParser(manifest_bytes)
        manifest_tree = parser.parse()
        return AndroidManifestAnalyzer._extract_security_model(manifest_tree)

    @staticmethod
    def _extract_security_model(root: Dict[str, Any]) -> Dict[str, Any]:
        package_name = root.get("attributes", {}).get("package", "unknown.package")
        version_code = int(root.get("attributes", {}).get("versionCode", 1))
        version_name = root.get("attributes", {}).get("versionName", "1.0")

        min_sdk = 1
        target_sdk = 1
        permissions = []
        activities = []
        services = []
        receivers = []
        providers = []
        app_attributes = {}

        def traverse(node: Dict[str, Any]):
            nonlocal min_sdk, target_sdk, app_attributes
            tag = node.get("tag")
            attrs = node.get("attributes", {})

            if tag == "uses-sdk":
                if "minSdkVersion" in attrs:
                    try:
                        min_sdk = int(attrs["minSdkVersion"])
                    except ValueError:
                        pass
                if "targetSdkVersion" in attrs:
                    try:
                        target_sdk = int(attrs["targetSdkVersion"])
                    except ValueError:
                        pass
            elif tag in ("uses-permission", "permission"):
                name = attrs.get("name")
                if name and name not in permissions:
                    permissions.append(name)
            elif tag == "application":
                app_attributes = attrs
                for child in node.get("children", []):
                    c_tag = child.get("tag")
                    c_attrs = child.get("attributes", {})
                    c_name = c_attrs.get("name", "Unknown")

                    # Has intent filters?
                    has_intent_filter = any(g.get("tag") == "intent-filter" for g in child.get("children", []))
                    
                    # Android exported rule:
                    # If explicitly declared, use declaration.
                    # Otherwise, if intent-filter exists, defaults to true on older SDKs.
                    is_exported = False
                    if "exported" in c_attrs:
                        is_exported = (c_attrs["exported"].lower() == "true")
                    elif has_intent_filter:
                        is_exported = True

                    comp_data = {
                        "name": c_name,
                        "exported": is_exported,
                        "permission": c_attrs.get("permission"),
                        "has_intent_filter": has_intent_filter,
                        "line": child.get("line", 1)
                    }

                    if c_tag == "activity":
                        activities.append(comp_data)
                    elif c_tag == "service":
                        services.append(comp_data)
                    elif c_tag == "receiver":
                        receivers.append(comp_data)
                    elif c_tag == "provider":
                        providers.append(comp_data)

            for child in node.get("children", []):
                traverse(child)

        traverse(root)

        return {
            "package_name": package_name,
            "version_code": version_code,
            "version_name": version_name,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "permissions": permissions,
            "application_attributes": app_attributes,
            "components": {
                "activities": activities,
                "services": services,
                "receivers": receivers,
                "providers": providers
            }
        }
