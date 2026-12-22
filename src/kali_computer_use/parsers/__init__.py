"""Structured output parsers inheriting from BaseParser (normalized JSON)."""

from __future__ import annotations

from typing import Any

from ..core.base import BaseParser
from .curl_parser import normalize_body_for_diff, parse_curl_response
from .nikto_parser import parse_nikto_output
from .nmap_parser import parse_nmap_output
from .robots_parser import parse_robots_txt
from .whatweb_parser import parse_whatweb_output


class NmapParser(BaseParser):
    tool_name = "nmap"

    def _parse(self, raw: str) -> dict[str, Any]:
        return parse_nmap_output(raw)


class CurlParser(BaseParser):
    tool_name = "curl"

    def _parse(self, raw: str) -> dict[str, Any]:
        return parse_curl_response(raw)


class WhatWebParser(BaseParser):
    tool_name = "whatweb"

    def _parse(self, raw: str) -> dict[str, Any]:
        return parse_whatweb_output(raw)


class NiktoParser(BaseParser):
    tool_name = "nikto"

    def _parse(self, raw: str) -> dict[str, Any]:
        return parse_nikto_output(raw)


class RobotsParser(BaseParser):
    tool_name = "robots_txt"

    def _parse(self, raw: str) -> dict[str, Any]:
        return parse_robots_txt(raw)


PARSER_REGISTRY: dict[str, BaseParser] = {
    "nmap": NmapParser(),
    "curl": CurlParser(),
    "whatweb": WhatWebParser(),
    "nikto": NiktoParser(),
    "robots_txt": RobotsParser(),
}

__all__ = [
    "PARSER_REGISTRY",
    "BaseParser",
    "CurlParser",
    "NiktoParser",
    "NmapParser",
    "RobotsParser",
    "WhatWebParser",
    "normalize_body_for_diff",
    "parse_curl_response",
    "parse_nikto_output",
    "parse_nmap_output",
    "parse_robots_txt",
    "parse_whatweb_output",
]
